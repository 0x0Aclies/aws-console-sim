import { useEffect, useRef, useState } from 'react';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Checkbox from '@cloudscape-design/components/checkbox';
import ColumnLayout from '@cloudscape-design/components/column-layout';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import KeyValuePairs from '@cloudscape-design/components/key-value-pairs';
import Modal from '@cloudscape-design/components/modal';
import Select from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table from '@cloudscape-design/components/table';
import TextFilter from '@cloudscape-design/components/text-filter';
import Toggle from '@cloudscape-design/components/toggle';
import { ApiError, api } from '../../api/client';
import type { AccessDeniedDetail, Ec2AmiItem, Ec2Instance } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';

function getErrorMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

function formatShortUtc(iso: string | null | undefined): string {
  if (!iso) return '-';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toISOString().slice(0, 16).replace('T', ' ') + ' UTC';
}

export default function Ec2AmisPage() {
  const { region, activePrincipal, accountId, addFlash, refreshNonce } = useConsole();
  const [amis, setAmis] = useState<Ec2AmiItem[]>([]);
  const [selected, setSelected] = useState<Ec2AmiItem[]>([]);
  const [includeAws, setIncludeAws] = useState(false);
  const [filter, setFilter] = useState('');
  const [loading, setLoading] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);

  // Create image modal
  const [createOpen, setCreateOpen] = useState(false);
  const [instances, setInstances] = useState<Ec2Instance[]>([]);
  const [auxLoading, setAuxLoading] = useState(false);
  const [instId, setInstId] = useState('');
  const [amiName, setAmiName] = useState('');
  const [amiDesc, setAmiDesc] = useState('');
  const [noReboot, setNoReboot] = useState(true);
  const [creating, setCreating] = useState(false);

  // Deregister confirm modal
  const [deregOpen, setDeregOpen] = useState(false);
  const [deregistering, setDeregistering] = useState(false);

  const reqRef = useRef(0);
  const auxReqRef = useRef(0);

  const closeCreateModal = () => {
    auxReqRef.current++;
    setCreateOpen(false);
    setAuxLoading(false);
    setInstances([]);
    setInstId('');
    setAmiName('');
    setAmiDesc('');
    setNoReboot(true);
  };

  useEffect(() => {
    auxReqRef.current++;
    setDenied(null);
    setCreateOpen(false);
    setAuxLoading(false);
    setInstances([]);
    setInstId('');
    setDeregOpen(false);
    setSelected([]);
  }, [region, activePrincipal.arn]);

  const load = async (includeFlag = includeAws) => {
    const reqId = ++reqRef.current;
    setLoading(true);
    setDenied(null);
    try {
      const res = await api.get<{ amis: Ec2AmiItem[] }>(
        `/api/services/ec2/amis?includeAws=${includeFlag ? 'true' : 'false'}`
      );
      if (reqId !== reqRef.current) return;
      const list = res.amis || [];
      setAmis(list);
      setSelected((prev) =>
        prev
          .map((item) => list.find((a) => a.imageId === item.imageId))
          .filter((a): a is Ec2AmiItem => Boolean(a))
      );
    } catch (e: unknown) {
      if (reqId !== reqRef.current) return;
      setAmis([]);
      setSelected([]);
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else addFlash({ type: 'error', header: 'Failed to load AMIs', content: getErrorMessage(e) });
    } finally {
      if (reqId === reqRef.current) setLoading(false);
    }
  };

  useEffect(() => {
    load(includeAws);
  }, [region, activePrincipal.arn, refreshNonce, includeAws]);

  const openCreateModal = async () => {
    const reqId = ++auxReqRef.current;
    setDenied(null);
    setAmiName('');
    setAmiDesc('');
    setNoReboot(true);
    setInstances([]);
    setInstId('');
    setAuxLoading(true);
    setCreateOpen(true);
    try {
      const res = await api.get<{ instances: Ec2Instance[] }>('/api/services/ec2/instances');
      if (reqId !== auxReqRef.current) return;
      const live = (res.instances || []).filter((i) => i.state !== 'terminated');
      setInstances(live);
      setInstId(live[0]?.instanceId || '');
    } catch (e: unknown) {
      if (reqId !== auxReqRef.current) return;
      setInstances([]);
      setInstId('');
      if (e instanceof ApiError && (e.status === 403 || e.denied)) {
        closeCreateModal();
        if (e.denied) setDenied(e.denied);
      } else {
        addFlash({
          type: 'error',
          header: 'Failed to load instances',
          content: getErrorMessage(e),
        });
      }
    } finally {
      if (reqId === auxReqRef.current) setAuxLoading(false);
    }
  };

  const handleCreate = async () => {
    if (!instId) {
      addFlash({ type: 'error', header: 'Validation error', content: 'Select a source EC2 instance.' });
      return;
    }
    if (!amiName.trim()) {
      addFlash({ type: 'error', header: 'Validation error', content: 'AMI name is required.' });
      return;
    }
    setCreating(true);
    setDenied(null);
    try {
      const created = await api.post<Ec2AmiItem>('/api/services/ec2/amis', {
        instanceId: instId,
        name: amiName.trim(),
        description: amiDesc.trim(),
        noReboot,
      });
      closeCreateModal();
      addFlash({
        type: 'success',
        header: 'AMI created',
        content: (
          <span>
            Created image <code>{created.imageId}</code> ({created.name}) from <code>{instId}</code>.
          </span>
        ),
      });
      await load(includeAws);
    } catch (e: unknown) {
      if (e instanceof ApiError && (e.status === 403 || e.denied)) {
        closeCreateModal();
        if (e.denied) setDenied(e.denied);
      } else {
        addFlash({ type: 'error', header: 'Create image failed', content: getErrorMessage(e) });
      }
    } finally {
      setCreating(false);
    }
  };

  const active = selected[0] || null;
  const canDeregister = Boolean(active && active.ownerId === accountId && !active.public);

  const handleDeregister = async () => {
    if (!active) return;
    setDeregistering(true);
    setDenied(null);
    try {
      await api.delete(`/api/services/ec2/amis/${encodeURIComponent(active.imageId)}`);
      setDeregOpen(false);
      addFlash({
        type: 'success',
        header: 'AMI deregistered',
        content: (
          <span>
            Deregistered <code>{active.imageId}</code> ({active.name}).
          </span>
        ),
      });
      setSelected([]);
      await load(includeAws);
    } catch (e: unknown) {
      if (e instanceof ApiError && (e.status === 403 || e.denied)) {
        setDeregOpen(false);
        if (e.denied) setDenied(e.denied);
      } else {
        addFlash({ type: 'error', header: 'Deregister AMI failed', content: getErrorMessage(e) });
      }
    } finally {
      setDeregistering(false);
    }
  };

  const filtered = amis.filter((a) => {
    const q = filter.trim().toLowerCase();
    if (!q) return true;
    return (
      (a.name || '').toLowerCase().includes(q) ||
      a.imageId.toLowerCase().includes(q) ||
      (a.sourceInstanceId || '').toLowerCase().includes(q) ||
      (a.ownerId || '').toLowerCase().includes(q)
    );
  });

  const instanceOptions = instances.map((i) => ({
    label: `${i.name || i.instanceId} (${i.instanceId})`,
    value: i.instanceId,
    description: `${i.instanceType} • ${i.state}`,
  }));

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Manage Amazon Machine Images owned by ${accountId} or browse curated starter AMIs.`}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="ec2" size={28} />
            <span>AMIs</span>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="m">
        {denied && <AccessDeniedAlert denied={denied} />}

        <Table
          selectionType="single"
          selectedItems={selected}
          onSelectionChange={({ detail }) => setSelected(detail.selectedItems)}
          trackBy="imageId"
          loading={loading}
          loadingText="Loading AMIs..."
          header={
            <Header
              variant="h2"
              counter={
                selected.length > 0 ? `(${selected.length}/${amis.length})` : `(${amis.length})`
              }
              actions={
                <SpaceBetween direction="horizontal" size="xs">
                  <Toggle
                    checked={includeAws}
                    onChange={({ detail }) => setIncludeAws(detail.checked)}
                  >
                    Include curated starter AMIs
                  </Toggle>
                  <Button
                    iconName="refresh"
                    ariaLabel="Refresh AMIs"
                    onClick={() => load(includeAws)}
                  />
                  <Button disabled={!canDeregister} onClick={() => setDeregOpen(true)}>
                    Deregister AMI
                  </Button>
                  <Button variant="primary" onClick={openCreateModal}>
                    Create image
                  </Button>
                </SpaceBetween>
              }
            >
              {includeAws ? 'Owned & starter AMIs' : 'Owned by me'}
            </Header>
          }
          filter={
            <TextFilter
              filteringText={filter}
              onChange={({ detail }) => setFilter(detail.filteringText)}
              filteringPlaceholder="Filter AMIs by name, ID, or source instance"
            />
          }
          items={filtered}
          columnDefinitions={[
            {
              id: 'name',
              header: 'AMI name',
              minWidth: 180,
              maxWidth: 260,
              cell: (a) => (
                <span
                  style={{
                    display: 'inline-block',
                    maxWidth: 240,
                    overflow: 'hidden',
                    textOverflow: 'ellipsis',
                    whiteSpace: 'nowrap',
                    verticalAlign: 'bottom',
                  }}
                  title={a.name || undefined}
                >
                  {a.name || '-'}
                </span>
              ),
            },
            {
              id: 'imageId',
              header: 'AMI ID',
              minWidth: 170,
              cell: (a) => <code style={{ whiteSpace: 'nowrap' }}>{a.imageId}</code>,
            },
            {
              id: 'source',
              header: 'Source',
              minWidth: 130,
              maxWidth: 180,
              cell: (a) =>
                a.sourceInstanceId ? (
                  <code style={{ whiteSpace: 'nowrap' }}>{a.sourceInstanceId}</code>
                ) : a.ownerId === 'amazon' ? (
                  <span style={{ whiteSpace: 'nowrap' }}>Curated (amazon)</span>
                ) : (
                  <span style={{ whiteSpace: 'nowrap' }}>{a.ownerId}</span>
                ),
            },
            {
              id: 'state',
              header: 'State',
              width: 110,
              cell: (a) => (
                <StatusIndicator type={a.state === 'available' ? 'success' : 'in-progress'}>
                  {a.state}
                </StatusIndicator>
              ),
            },
            {
              id: 'arch',
              header: 'Architecture',
              width: 105,
              cell: (a) => <span style={{ whiteSpace: 'nowrap' }}>{a.architecture || '-'}</span>,
            },
            {
              id: 'created',
              header: 'Created',
              width: 155,
              cell: (a) => (
                <span style={{ whiteSpace: 'nowrap' }} title={a.creationDate || undefined}>
                  {formatShortUtc(a.creationDate)}
                </span>
              ),
            },
          ]}
          empty={
            <div className="sim-empty-centered">
              <strong>No AMIs</strong>
              <Box color="text-body-secondary">
                {includeAws
                  ? `No AMIs available in ${region}.`
                  : `You do not own any custom AMIs in ${region}. Toggle "Include curated starter AMIs" or create an image from an existing EC2 instance.`}
              </Box>
              <Button variant="primary" onClick={openCreateModal}>
                Create image
              </Button>
            </div>
          }
        />

        {active && (
          <Container
            header={
              <Header
                variant="h2"
                description={active.description || 'No description'}
                actions={
                  <Button disabled={!canDeregister} onClick={() => setDeregOpen(true)}>
                    Deregister AMI
                  </Button>
                }
              >
                {active.imageId}
              </Header>
            }
          >
            <ColumnLayout columns={3} variant="text-grid">
              <KeyValuePairs
                items={[
                  { label: 'AMI ID', value: <code>{active.imageId}</code> },
                  { label: 'Name', value: active.name || '-' },
                  { label: 'Owner', value: active.ownerId },
                ]}
              />
              <KeyValuePairs
                items={[
                  { label: 'Platform', value: active.platform || 'Linux/UNIX' },
                  { label: 'Architecture', value: active.architecture || '-' },
                  { label: 'Virtualization', value: active.virtualizationType || '-' },
                ]}
              />
              <KeyValuePairs
                items={[
                  { label: 'Root device type', value: active.rootDeviceType || 'ebs' },
                  { label: 'Visibility', value: active.public ? 'Public (curated)' : 'Private' },
                  { label: 'ARN', value: <code>{active.arn}</code> },
                ]}
              />
            </ColumnLayout>
          </Container>
        )}
      </SpaceBetween>

      <Modal
        visible={createOpen}
        onDismiss={closeCreateModal}
        header="Create image from instance"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button onClick={closeCreateModal}>Cancel</Button>
              <Button
                variant="primary"
                loading={creating}
                disabled={auxLoading || instances.length === 0}
                onClick={handleCreate}
              >
                Create image
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="m">
          <FormField
            label="Source EC2 instance"
            description="Only non-terminated instances in the active region can be imaged."
          >
            <Select
              selectedOption={instanceOptions.find((o) => o.value === instId) || null}
              onChange={({ detail }) => setInstId(detail.selectedOption.value || '')}
              options={instanceOptions}
              placeholder="Select an instance"
              empty="No live EC2 instances found in this region."
            />
          </FormField>
          <FormField label="Image name">
            <Input
              value={amiName}
              onChange={({ detail }) => setAmiName(detail.value)}
              placeholder="e.g. app-server-golden-v1"
            />
          </FormField>
          <FormField label="Image description (optional)">
            <Input
              value={amiDesc}
              onChange={({ detail }) => setAmiDesc(detail.value)}
              placeholder="Snapshot created for Auto Scaling"
            />
          </FormField>
          <Checkbox checked={noReboot} onChange={({ detail }) => setNoReboot(detail.checked)}>
            No reboot (avoid restarting instance during image capture)
          </Checkbox>
        </SpaceBetween>
      </Modal>

      <Modal
        visible={deregOpen}
        onDismiss={() => setDeregOpen(false)}
        header="Deregister AMI"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button onClick={() => setDeregOpen(false)}>Cancel</Button>
              <Button variant="primary" loading={deregistering} onClick={handleDeregister}>
                Deregister
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <Box>
          Deregister AMI <strong>{active?.name}</strong> (<code>{active?.imageId}</code>) in{' '}
          <code>{region}</code>?
        </Box>
      </Modal>
    </ContentLayout>
  );
}
