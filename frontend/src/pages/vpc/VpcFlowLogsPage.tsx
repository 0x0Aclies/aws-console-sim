import { useEffect, useRef, useState } from 'react';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import ContentLayout from '@cloudscape-design/components/content-layout';
import Header from '@cloudscape-design/components/header';
import Modal from '@cloudscape-design/components/modal';
import SpaceBetween from '@cloudscape-design/components/space-between';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table from '@cloudscape-design/components/table';
import TextFilter from '@cloudscape-design/components/text-filter';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type { AccessDeniedDetail, VpcFlowLogItem } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';

function getErrorMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

export default function VpcFlowLogsPage() {
  const navigate = useNavigate();
  const { region, activePrincipal, addFlash, refreshNonce } = useConsole();
  const [items, setItems] = useState<VpcFlowLogItem[]>([]);
  const [selected, setSelected] = useState<VpcFlowLogItem[]>([]);
  const [filter, setFilter] = useState('');
  const [loading, setLoading] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);

  // Delete modal
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [deleting, setDeleting] = useState(false);

  const reqRef = useRef(0);

  useEffect(() => {
    setDenied(null);
    setDeleteOpen(false);
    setItems([]);
    setSelected([]);
  }, [region, activePrincipal.arn]);

  const load = async () => {
    const reqId = ++reqRef.current;
    setLoading(true);
    setDenied(null);
    try {
      const res = await api.get<{ flowLogs: VpcFlowLogItem[] }>('/api/services/vpc/flow-logs');
      if (reqId !== reqRef.current) return;
      const list = res.flowLogs || [];
      setItems(list);
      setSelected((prev) =>
        prev
          .map((x) => list.find((y) => y.flowLogId === x.flowLogId))
          .filter((x): x is VpcFlowLogItem => Boolean(x))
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
          header: 'Failed to load flow logs',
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

  const active = selected[0] || null;

  const handleDelete = async () => {
    if (!active) return;
    setDeleting(true);
    setDenied(null);
    try {
      await api.delete(`/api/services/vpc/flow-logs/${encodeURIComponent(active.flowLogId)}`);
      setDeleteOpen(false);
      addFlash({ type: 'success', content: `Deleted flow log ${active.flowLogId}.` });
      await load();
    } catch (e: unknown) {
      if (e instanceof ApiError && (e.status === 403 || e.denied)) {
        setDeleteOpen(false);
        if (e.denied) setDenied(e.denied);
        else addFlash({ type: 'error', content: e.message || 'Access denied.' });
      } else {
        addFlash({
          type: 'error',
          header: 'Delete flow log failed',
          content: getErrorMessage(e),
        });
      }
    } finally {
      setDeleting(false);
    }
  };

  const q = filter.trim().toLowerCase();
  const filtered = items.filter(
    (fl) =>
      !q ||
      fl.flowLogId.toLowerCase().includes(q) ||
      (fl.name || '').toLowerCase().includes(q) ||
      fl.resourceId.toLowerCase().includes(q) ||
      (fl.logGroupName || '').toLowerCase().includes(q) ||
      (fl.logDestination || '').toLowerCase().includes(q)
  );

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Capture information about IP traffic going to and from network interfaces in your VPC.`}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="vpc" size={28} />
            <span>Flow logs</span>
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
          trackBy="flowLogId"
          loading={loading}
          loadingText="Loading flow logs..."
          header={
            <Header
              variant="h2"
              counter={
                selected.length ? `(${selected.length}/${items.length})` : `(${items.length})`
              }
              actions={
                <SpaceBetween direction="horizontal" size="xs">
                  <Button iconName="refresh" ariaLabel="Refresh flow logs" onClick={load} />
                  <Button disabled={!active} onClick={() => setDeleteOpen(true)}>
                    Delete
                  </Button>
                  <Button
                    variant="primary"
                    wrapText={false}
                    onClick={() => navigate('/vpc/flow-logs/create')}
                  >
                    Create flow log
                  </Button>
                </SpaceBetween>
              }
            >
              Flow logs
            </Header>
          }
          filter={
            <TextFilter
              filteringText={filter}
              onChange={({ detail }) => setFilter(detail.filteringText)}
              filteringPlaceholder="Filter flow logs by ID, name, resource, or destination"
            />
          }
          items={filtered}
          wrapLines
          columnDefinitions={[
            { id: 'name', header: 'Name', width: 120, cell: (fl) => fl.name || '-' },
            { id: 'id', header: 'Flow log ID', width: 190, cell: (fl) => <code>{fl.flowLogId}</code> },
            { id: 'resource', header: 'Resource ID', width: 190, cell: (fl) => <code>{fl.resourceId}</code> },
            { id: 'traffic', header: 'Traffic', width: 90, cell: (fl) => fl.trafficType },
            {
              id: 'status',
              header: 'Status',
              width: 100,
              cell: (fl) => (
                <StatusIndicator
                  type={fl.flowLogStatus === 'ACTIVE' || !fl.flowLogStatus ? 'success' : 'info'}
                >
                  {fl.flowLogStatus || 'ACTIVE'}
                </StatusIndicator>
              ),
            },
            { id: 'destType', header: 'Destination type', width: 145, cell: (fl) => fl.logDestinationType },
            {
              id: 'dest',
              header: 'Destination',
              cell: (fl) => (
                <code style={{ wordBreak: 'break-all' }}>
                  {fl.logGroupName || fl.logDestination || '-'}
                </code>
              ),
            },
          ]}
          empty={
            <div className="sim-empty-centered">
              <strong>No flow logs</strong>
              <Box color="text-body-secondary">
                Create a flow log to capture accepted and rejected traffic for VPCs, subnets, or ENIs.
              </Box>
            </div>
          }
        />
      </SpaceBetween>

      <Modal
        visible={deleteOpen}
        onDismiss={() => setDeleteOpen(false)}
        header="Delete flow log"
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
          Delete flow log <code>{active?.flowLogId}</code>?
        </Box>
      </Modal>
    </ContentLayout>
  );
}
