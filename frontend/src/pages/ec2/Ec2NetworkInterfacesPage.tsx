import { useEffect, useRef, useState } from 'react';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import ButtonDropdown from '@cloudscape-design/components/button-dropdown';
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
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type {
  AccessDeniedDetail,
  Ec2Instance,
  Ec2NetworkInterfaceItem,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';

function getErrorMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

export default function Ec2NetworkInterfacesPage() {
  const navigate = useNavigate();
  const { region, activePrincipal, addFlash, refreshNonce } = useConsole();
  const [enis, setEnis] = useState<Ec2NetworkInterfaceItem[]>([]);
  const [selected, setSelected] = useState<Ec2NetworkInterfaceItem[]>([]);
  const [filter, setFilter] = useState('');
  const [loading, setLoading] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);

  // Auxiliary options
  const [instances, setInstances] = useState<Ec2Instance[]>([]);
  const [auxLoading, setAuxLoading] = useState(false);

  // Attach modal
  const [attachOpen, setAttachOpen] = useState(false);
  const [attachInstId, setAttachInstId] = useState('');
  const [deviceIndex, setDeviceIndex] = useState('1');
  const [attaching, setAttaching] = useState(false);

  // Detach in-flight guard
  const [detaching, setDetaching] = useState(false);

  // Delete modal
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [deleting, setDeleting] = useState(false);

  const reqRef = useRef(0);
  const auxReqRef = useRef(0);

  const closeAttachModal = () => {
    auxReqRef.current++;
    setAttachOpen(false);
    setAuxLoading(false);
    setInstances([]);
    setAttachInstId('');
    setDeviceIndex('1');
  };

  useEffect(() => {
    auxReqRef.current++;
    setDenied(null);
    setAttachOpen(false);
    setDeleteOpen(false);
    setAuxLoading(false);
    setInstances([]);
    setAttachInstId('');
    setSelected([]);
  }, [region, activePrincipal.arn]);

  const load = async () => {
    const reqId = ++reqRef.current;
    setLoading(true);
    setDenied(null);
    try {
      const res = await api.get<{ networkInterfaces: Ec2NetworkInterfaceItem[] }>(
        '/api/services/ec2/network-interfaces'
      );
      if (reqId !== reqRef.current) return;
      const list = res.networkInterfaces || [];
      setEnis(list);
      setSelected((prev) =>
        prev
          .map((item) => list.find((e) => e.networkInterfaceId === item.networkInterfaceId))
          .filter((e): e is Ec2NetworkInterfaceItem => Boolean(e))
      );
    } catch (e: unknown) {
      if (reqId !== reqRef.current) return;
      setEnis([]);
      setSelected([]);
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else
        addFlash({
          type: 'error',
          header: 'Failed to load network interfaces',
          content: getErrorMessage(e),
        });
    } finally {
      if (reqId === reqRef.current) setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, [region, activePrincipal.arn, refreshNonce]);

  const active = selected[0] || null;
  const isAttached = Boolean(active?.attachment?.attachmentId);

  const openAttachModal = async () => {
    if (!active) return;
    const reqId = ++auxReqRef.current;
    setDenied(null);
    setDeviceIndex('1');
    setInstances([]);
    setAttachInstId('');
    setAuxLoading(true);
    setAttachOpen(true);
    try {
      const res = await api.get<{ instances: Ec2Instance[] }>('/api/services/ec2/instances');
      if (reqId !== auxReqRef.current) return;
      const live = (res.instances || []).filter((i) => i.state !== 'terminated');
      setInstances(live);
      setAttachInstId(live[0]?.instanceId || '');
    } catch (e: unknown) {
      if (reqId !== auxReqRef.current) return;
      setInstances([]);
      setAttachInstId('');
      if (e instanceof ApiError && (e.status === 403 || e.denied)) {
        closeAttachModal();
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

  const handleAttach = async () => {
    if (!active || !attachInstId) {
      addFlash({ type: 'error', header: 'Validation error', content: 'Select an EC2 instance.' });
      return;
    }
    const idx = Number(deviceIndex);
    if (!Number.isInteger(idx) || idx < 0 || idx > 15) {
      addFlash({
        type: 'error',
        header: 'Validation error',
        content: 'Device index must be an integer between 0 and 15.',
      });
      return;
    }
    setAttaching(true);
    setDenied(null);
    try {
      await api.post(
        `/api/services/ec2/network-interfaces/${encodeURIComponent(active.networkInterfaceId)}/attach`,
        {
          instanceId: attachInstId,
          deviceIndex: idx,
        }
      );
      closeAttachModal();
      addFlash({
        type: 'success',
        header: 'Network interface attached',
        content: (
          <span>
            Attached <code>{active.networkInterfaceId}</code> to <code>{attachInstId}</code> at device index {idx}.
          </span>
        ),
      });
      await load();
    } catch (e: unknown) {
      if (e instanceof ApiError && (e.status === 403 || e.denied)) {
        closeAttachModal();
        if (e.denied) setDenied(e.denied);
      } else {
        addFlash({
          type: 'error',
          header: 'Attach network interface failed',
          content: getErrorMessage(e),
        });
      }
    } finally {
      setAttaching(false);
    }
  };

  const handleDetach = async () => {
    if (!active || detaching) return;
    setDetaching(true);
    setDenied(null);
    try {
      await api.post(
        `/api/services/ec2/network-interfaces/${encodeURIComponent(active.networkInterfaceId)}/detach`
      );
      addFlash({
        type: 'success',
        header: 'Network interface detached',
        content: (
          <span>
            Detached <code>{active.networkInterfaceId}</code>.
          </span>
        ),
      });
      await load();
    } catch (e: unknown) {
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else
        addFlash({
          type: 'error',
          header: 'Detach network interface failed',
          content: getErrorMessage(e),
        });
    } finally {
      setDetaching(false);
    }
  };

  const handleDelete = async () => {
    if (!active) return;
    setDeleting(true);
    setDenied(null);
    try {
      await api.delete(
        `/api/services/ec2/network-interfaces/${encodeURIComponent(active.networkInterfaceId)}`
      );
      setDeleteOpen(false);
      addFlash({
        type: 'success',
        header: 'Network interface deleted',
        content: (
          <span>
            Deleted <code>{active.networkInterfaceId}</code>.
          </span>
        ),
      });
      setSelected([]);
      await load();
    } catch (e: unknown) {
      if (e instanceof ApiError && (e.status === 403 || e.denied)) {
        setDeleteOpen(false);
        if (e.denied) setDenied(e.denied);
      } else {
        addFlash({
          type: 'error',
          header: 'Delete network interface failed',
          content: getErrorMessage(e),
        });
      }
    } finally {
      setDeleting(false);
    }
  };

  const filtered = enis.filter((e) => {
    const q = filter.trim().toLowerCase();
    if (!q) return true;
    return (
      e.networkInterfaceId.toLowerCase().includes(q) ||
      (e.description || '').toLowerCase().includes(q) ||
      e.subnetId.toLowerCase().includes(q) ||
      e.vpcId.toLowerCase().includes(q) ||
      e.privateIpAddress.toLowerCase().includes(q) ||
      (e.attachment?.instanceId || '').toLowerCase().includes(q)
    );
  });

  const instanceOptions = instances.map((i) => ({
    label: `${i.name || i.instanceId} (${i.instanceId})`,
    value: i.instanceId,
    description: `${i.subnetId} • ${i.state}`,
  }));

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Manage Elastic Network Interfaces (ENIs), private IP assignments, and instance attachments.`}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="ec2" size={28} />
            <span>Network interfaces</span>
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
          trackBy="networkInterfaceId"
          loading={loading}
          loadingText="Loading network interfaces..."
          header={
            <Header
              variant="h2"
              counter={
                selected.length > 0 ? `(${selected.length}/${enis.length})` : `(${enis.length})`
              }
              actions={
                <SpaceBetween direction="horizontal" size="xs">
                  <Button iconName="refresh" ariaLabel="Refresh network interfaces" onClick={load} />
                  <ButtonDropdown
                    disabled={!active}
                    items={[
                      { id: 'attach', text: 'Attach', disabled: isAttached || detaching },
                      { id: 'detach', text: 'Detach', disabled: !isAttached || detaching },
                      { id: 'delete', text: 'Delete', disabled: isAttached || detaching },
                    ]}
                    onItemClick={({ detail }) => {
                      if (!active) return;
                      if (detail.id === 'attach') openAttachModal();
                      else if (detail.id === 'detach') handleDetach();
                      else if (detail.id === 'delete') setDeleteOpen(true);
                    }}
                  >
                    Actions
                  </ButtonDropdown>
                  <Button
                    variant="primary"
                    wrapText={false}
                    onClick={() => navigate('/ec2/network-interfaces/create')}
                  >
                    Create network interface
                  </Button>
                </SpaceBetween>
              }
            >
              Network interfaces
            </Header>
          }
          filter={
            <TextFilter
              filteringText={filter}
              onChange={({ detail }) => setFilter(detail.filteringText)}
              filteringPlaceholder="Find network interfaces by ID, IP, subnet, or instance"
            />
          }
          items={filtered}
          columnDefinitions={[
            {
              id: 'id',
              header: 'Network interface ID',
              cell: (e) => <code>{e.networkInterfaceId}</code>,
            },
            {
              id: 'status',
              header: 'Status',
              cell: (e) => (
                <StatusIndicator type={e.status === 'in-use' ? 'success' : 'info'}>
                  {e.status}
                </StatusIndicator>
              ),
            },
            { id: 'subnet', header: 'Subnet ID', cell: (e) => <code>{e.subnetId || '-'}</code> },
            { id: 'vpc', header: 'VPC ID', cell: (e) => <code>{e.vpcId || '-'}</code> },
            { id: 'ip', header: 'Private IP', cell: (e) => e.privateIpAddress || '-' },
            { id: 'desc', header: 'Description', cell: (e) => e.description || '-' },
            {
              id: 'attachment',
              header: 'Instance ID',
              cell: (e) => (e.attachment?.instanceId ? <code>{e.attachment.instanceId}</code> : '-'),
            },
          ]}
          empty={
            <div className="sim-empty-centered">
              <strong>No network interfaces</strong>
              <Box color="text-body-secondary">
                No ENIs found in {region}. Create a network interface inside an existing subnet.
              </Box>
              <Button
                variant="primary"
                wrapText={false}
                onClick={() => navigate('/ec2/network-interfaces/create')}
              >
                Create network interface
              </Button>
            </div>
          }
        />

        {active && (
          <Container
            header={
              <Header
                variant="h2"
                description={active.description || 'Elastic Network Interface details'}
                actions={
                  <SpaceBetween direction="horizontal" size="xs">
                    {!isAttached ? (
                      <Button onClick={openAttachModal}>Attach</Button>
                    ) : (
                      <Button loading={detaching} onClick={handleDetach}>
                        Detach
                      </Button>
                    )}
                    <Button disabled={isAttached} onClick={() => setDeleteOpen(true)}>
                      Delete
                    </Button>
                  </SpaceBetween>
                }
              >
                {active.networkInterfaceId}
              </Header>
            }
          >
            <ColumnLayout columns={3} variant="text-grid">
              <KeyValuePairs
                items={[
                  { label: 'Private IP address', value: <code>{active.privateIpAddress || '-'}</code> },
                  { label: 'MAC address', value: <code>{active.macAddress || '-'}</code> },
                  { label: 'Source / dest. check', value: active.sourceDestCheck ? 'Enabled' : 'Disabled' },
                ]}
              />
              <KeyValuePairs
                items={[
                  { label: 'Subnet ID', value: <code>{active.subnetId || '-'}</code> },
                  { label: 'VPC ID', value: <code>{active.vpcId || '-'}</code> },
                  { label: 'Availability Zone', value: active.availabilityZone || '-' },
                ]}
              />
              <KeyValuePairs
                items={[
                  {
                    label: 'Status',
                    value: (
                      <StatusIndicator type={active.status === 'in-use' ? 'success' : 'info'}>
                        {active.status}
                      </StatusIndicator>
                    ),
                  },
                  {
                    label: 'Attachment',
                    value: active.attachment ? (
                      <span>
                        <code>{active.attachment.instanceId}</code> (device{' '}
                        {active.attachment.deviceIndex}, {active.attachment.status})
                      </span>
                    ) : (
                      'Unattached'
                    ),
                  },
                  {
                    label: 'Security groups',
                    value:
                      active.groups?.length > 0
                        ? active.groups.map((g) => `${g.groupName} (${g.groupId})`).join(', ')
                        : '-',
                  },
                ]}
              />
            </ColumnLayout>
            <Box margin={{ top: 'm' }}>
              <KeyValuePairs
                items={[{ label: 'ARN', value: <code style={{ fontSize: 12 }}>{active.arn}</code> }]}
              />
            </Box>
          </Container>
        )}
      </SpaceBetween>

      <Modal
        visible={attachOpen}
        onDismiss={closeAttachModal}
        header={`Attach network interface (${active?.networkInterfaceId || ''})`}
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button onClick={closeAttachModal}>Cancel</Button>
              <Button
                variant="primary"
                loading={attaching}
                disabled={auxLoading || instances.length === 0}
                onClick={handleAttach}
              >
                Attach
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="m">
          <FormField label="Instance">
            <Select
              selectedOption={instanceOptions.find((o) => o.value === attachInstId) || null}
              onChange={({ detail }) => setAttachInstId(detail.selectedOption.value || '')}
              options={instanceOptions}
              placeholder="Select an EC2 instance"
              empty="No live EC2 instances available in this region."
            />
          </FormField>
          <FormField
            label="Device index"
            description="Must be unique on the instance (eth0 is index 0; secondary ENIs typically use 1)."
          >
            <Input
              type="number"
              value={deviceIndex}
              onChange={({ detail }) => setDeviceIndex(detail.value)}
            />
          </FormField>
        </SpaceBetween>
      </Modal>

      <Modal
        visible={deleteOpen}
        onDismiss={() => setDeleteOpen(false)}
        header="Delete network interface"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button onClick={() => setDeleteOpen(false)}>Cancel</Button>
              <Button variant="primary" loading={deleting} onClick={handleDelete}>
                Delete
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <Box>
          Delete network interface <code>{active?.networkInterfaceId}</code> in{' '}
          <code>{region}</code>?
        </Box>
      </Modal>
    </ContentLayout>
  );
}
