import { useEffect, useRef, useState } from 'react';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import ContentLayout from '@cloudscape-design/components/content-layout';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import Modal from '@cloudscape-design/components/modal';
import Select from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table from '@cloudscape-design/components/table';
import TextFilter from '@cloudscape-design/components/text-filter';
import { ApiError, api } from '../../api/client';
import type { AccessDeniedDetail, VpcEgressOnlyIgwItem, VpcItem } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';

function getErrorMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

export default function VpcEgressOnlyIgwsPage() {
  const { region, activePrincipal, addFlash, refreshNonce } = useConsole();
  const [items, setItems] = useState<VpcEgressOnlyIgwItem[]>([]);
  const [selected, setSelected] = useState<VpcEgressOnlyIgwItem[]>([]);
  const [filter, setFilter] = useState('');
  const [loading, setLoading] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);

  // Create modal
  const [createOpen, setCreateOpen] = useState(false);
  const [vpcs, setVpcs] = useState<VpcItem[]>([]);
  const [vpcId, setVpcId] = useState('');
  const [name, setName] = useState('');
  const [auxLoading, setAuxLoading] = useState(false);
  const [creating, setCreating] = useState(false);

  // Delete modal
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [deleting, setDeleting] = useState(false);

  const reqRef = useRef(0);
  const auxReqRef = useRef(0);

  const closeCreateModal = () => {
    auxReqRef.current++;
    setAuxLoading(false);
    setCreateOpen(false);
  };

  useEffect(() => {
    auxReqRef.current++;
    setDenied(null);
    setCreateOpen(false);
    setDeleteOpen(false);
    setAuxLoading(false);
    setItems([]);
    setSelected([]);
    setVpcs([]);
  }, [region, activePrincipal.arn]);

  const load = async () => {
    const reqId = ++reqRef.current;
    setLoading(true);
    setDenied(null);
    try {
      const res = await api.get<{ egressOnlyIgws: VpcEgressOnlyIgwItem[] }>(
        '/api/services/vpc/egress-only-igws'
      );
      if (reqId !== reqRef.current) return;
      const list = res.egressOnlyIgws || [];
      setItems(list);
      setSelected((prev) =>
        prev
          .map((x) =>
            list.find((y) => y.egressOnlyInternetGatewayId === x.egressOnlyInternetGatewayId)
          )
          .filter((x): x is VpcEgressOnlyIgwItem => Boolean(x))
      );
    } catch (e: unknown) {
      if (reqId !== reqRef.current) return;
      setItems([]);
      setSelected([]);
      if (e instanceof ApiError && (e.status === 403 || e.denied)) {
        if (e.denied) setDenied(e.denied);
        else addFlash({ type: 'error', content: e.message || 'Access denied.' });
      } else {
        addFlash({
          type: 'error',
          header: 'Failed to load egress-only internet gateways',
          content: getErrorMessage(e),
        });
      }
    } finally {
      if (reqId === reqRef.current) setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, [region, activePrincipal.arn, refreshNonce]);

  const openCreateModal = async () => {
    const reqId = ++auxReqRef.current;
    setDenied(null);
    setName('');
    setVpcId('');
    setVpcs([]);
    setAuxLoading(true);
    setCreateOpen(true);
    try {
      const res = await api.get<{ vpcs: VpcItem[] }>('/api/services/vpc/vpcs');
      if (reqId !== auxReqRef.current) return;
      const list = res.vpcs || [];
      setVpcs(list);
      setVpcId(list[0]?.vpcId || '');
    } catch (e: unknown) {
      if (reqId !== auxReqRef.current) return;
      if (e instanceof ApiError && (e.status === 403 || e.denied)) {
        closeCreateModal();
        if (e.denied) setDenied(e.denied);
        else addFlash({ type: 'error', content: e.message || 'Access denied.' });
      } else {
        addFlash({
          type: 'error',
          header: 'Failed to load VPCs',
          content: getErrorMessage(e),
        });
      }
    } finally {
      if (reqId === auxReqRef.current) setAuxLoading(false);
    }
  };

  const handleCreate = async () => {
    if (!vpcId) return;
    setCreating(true);
    setDenied(null);
    try {
      await api.post('/api/services/vpc/egress-only-igws', {
        vpcId,
        ...(name.trim() ? { name: name.trim() } : {}),
      });
      closeCreateModal();
      addFlash({ type: 'success', content: `Created egress-only internet gateway for ${vpcId}.` });
      await load();
    } catch (e: unknown) {
      if (e instanceof ApiError && (e.status === 403 || e.denied)) {
        closeCreateModal();
        if (e.denied) setDenied(e.denied);
        else addFlash({ type: 'error', content: e.message || 'Access denied.' });
      } else {
        addFlash({
          type: 'error',
          header: 'Create egress-only internet gateway failed',
          content: getErrorMessage(e),
        });
      }
    } finally {
      setCreating(false);
    }
  };

  const active = selected[0] || null;

  const handleDelete = async () => {
    if (!active) return;
    setDeleting(true);
    setDenied(null);
    try {
      await api.delete(
        `/api/services/vpc/egress-only-igws/${encodeURIComponent(
          active.egressOnlyInternetGatewayId
        )}`
      );
      setDeleteOpen(false);
      addFlash({
        type: 'success',
        content: `Deleted egress-only internet gateway ${active.egressOnlyInternetGatewayId}.`,
      });
      await load();
    } catch (e: unknown) {
      if (e instanceof ApiError && (e.status === 403 || e.denied)) {
        setDeleteOpen(false);
        if (e.denied) setDenied(e.denied);
        else addFlash({ type: 'error', content: e.message || 'Access denied.' });
      } else {
        addFlash({
          type: 'error',
          header: 'Delete egress-only internet gateway failed',
          content: getErrorMessage(e),
        });
      }
    } finally {
      setDeleting(false);
    }
  };

  const q = filter.trim().toLowerCase();
  const filtered = items.filter(
    (item) =>
      !q ||
      item.egressOnlyInternetGatewayId.toLowerCase().includes(q) ||
      (item.name || '').toLowerCase().includes(q) ||
      item.attachments.some((a) => a.vpcId.toLowerCase().includes(q))
  );

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Provide outbound-only internet access over IPv6 for VPC resources.`}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="vpc" size={28} />
            <span>Egress-only internet gateways</span>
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
          trackBy="egressOnlyInternetGatewayId"
          loading={loading}
          loadingText="Loading egress-only internet gateways..."
          header={
            <Header
              variant="h2"
              counter={
                selected.length ? `(${selected.length}/${items.length})` : `(${items.length})`
              }
              actions={
                <SpaceBetween direction="horizontal" size="xs">
                  <Button
                    iconName="refresh"
                    ariaLabel="Refresh egress-only internet gateways"
                    onClick={load}
                  />
                  <Button disabled={!active} onClick={() => setDeleteOpen(true)}>
                    Delete
                  </Button>
                  <Button variant="primary" onClick={openCreateModal}>
                    Create egress-only internet gateway
                  </Button>
                </SpaceBetween>
              }
            >
              Egress-only internet gateways
            </Header>
          }
          filter={
            <TextFilter
              filteringText={filter}
              onChange={({ detail }) => setFilter(detail.filteringText)}
              filteringPlaceholder="Filter by ID, name, or VPC ID"
            />
          }
          items={filtered}
          columnDefinitions={[
            { id: 'name', header: 'Name', cell: (i) => i.name || '-' },
            {
              id: 'id',
              header: 'Egress-only internet gateway ID',
              cell: (i) => <code>{i.egressOnlyInternetGatewayId}</code>,
            },
            {
              id: 'state',
              header: 'State',
              cell: (i) => {
                const st = i.attachments[0]?.state || 'detached';
                return (
                  <StatusIndicator type={st === 'attached' ? 'success' : 'stopped'}>
                    {st}
                  </StatusIndicator>
                );
              },
            },
            {
              id: 'vpc',
              header: 'VPC ID',
              cell: (i) =>
                i.attachments.length > 0 ? (
                  <code>{i.attachments.map((a) => a.vpcId).join(', ')}</code>
                ) : (
                  '-'
                ),
            },
          ]}
          empty={
            <div className="sim-empty-centered">
              <strong>No egress-only internet gateways</strong>
              <Box color="text-body-secondary">
                Create an egress-only internet gateway attached to a VPC in {region}.
              </Box>
            </div>
          }
        />
      </SpaceBetween>

      <Modal
        visible={createOpen}
        onDismiss={closeCreateModal}
        header="Create egress-only internet gateway"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button variant="link" onClick={closeCreateModal}>
                Cancel
              </Button>
              <Button
                variant="primary"
                loading={creating}
                disabled={auxLoading || !vpcId}
                onClick={handleCreate}
              >
                Create
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="m">
          <FormField label="Name tag (optional)">
            <Input
              value={name}
              onChange={({ detail }) => setName(detail.value)}
              placeholder="e.g. prod-ipv6-eigw"
            />
          </FormField>
          <FormField label="VPC">
            <Select
              statusType={auxLoading ? 'loading' : 'finished'}
              loadingText="Loading VPCs..."
              selectedOption={
                vpcId
                  ? (() => {
                      const v = vpcs.find((x) => x.vpcId === vpcId);
                      return {
                        label: v ? `${v.name || v.vpcId} (${v.vpcId})` : vpcId,
                        value: vpcId,
                      };
                    })()
                  : null
              }
              onChange={({ detail }) => setVpcId(detail.selectedOption.value || '')}
              options={vpcs.map((v) => ({
                label: `${v.name || v.vpcId} (${v.vpcId})`,
                value: v.vpcId,
                description: v.cidrBlock,
              }))}
              placeholder="Select a VPC"
            />
          </FormField>
        </SpaceBetween>
      </Modal>

      <Modal
        visible={deleteOpen}
        onDismiss={() => setDeleteOpen(false)}
        header="Delete egress-only internet gateway"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button variant="link" onClick={() => setDeleteOpen(false)}>
                Cancel
              </Button>
              <Button variant="primary" loading={deleting} onClick={handleDelete}>
                Delete
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <Box>
          Delete egress-only internet gateway{' '}
          <code>{active?.egressOnlyInternetGatewayId}</code>?
        </Box>
      </Modal>
    </ContentLayout>
  );
}
