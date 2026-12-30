import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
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
import { api } from '../../api/client';
import type {
  AccessDeniedDetail,
  LambdaEventSourceMappingItem,
  LambdaEventSourceMappingsResponse,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';
import {
  formatTimestamp,
  getErrorMessage,
  isAccessDeniedError,
  isMappingEnabled,
} from './lambdaUtils';

export default function LambdaEventSourceMappingsPage() {
  const navigate = useNavigate();
  const { region, activePrincipal, refreshNonce, addFlash, bumpRefresh } = useConsole();

  const [mappings, setMappings] = useState<LambdaEventSourceMappingItem[]>([]);
  const [filter, setFilter] = useState('');
  const [loading, setLoading] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [togglingUuid, setTogglingUuid] = useState<string | null>(null);

  // Delete modal state
  const [deleteTarget, setDeleteTarget] = useState<LambdaEventSourceMappingItem | null>(null);
  const [deleting, setDeleting] = useState(false);

  const reqRef = useRef(0);
  const contextGenRef = useRef(0);

  // Clear state cleanly on region / principal switch
  useEffect(() => {
    contextGenRef.current += 1;
    reqRef.current += 1;
    setMappings([]);
    setDenied(null);
    setLoadError(null);
    setLoading(false);
    setDeleteTarget(null);
    setTogglingUuid(null);
    setDeleting(false);
  }, [region, activePrincipal.arn]);

  const loadMappings = useCallback(async () => {
    const reqId = ++reqRef.current;
    setLoading(true);
    setDenied(null);
    setLoadError(null);
    try {
      const res = await api.get<LambdaEventSourceMappingsResponse>(
        '/api/services/lambda/event-source-mappings'
      );
      if (reqId !== reqRef.current) return;
      setMappings(res.eventSourceMappings || []);
    } catch (e: unknown) {
      if (reqId !== reqRef.current) return;
      setMappings([]);
      if (isAccessDeniedError(e) && e.denied) {
        setDenied(e.denied);
      } else {
        setLoadError(getErrorMessage(e, 'Failed to load event source mappings.'));
      }
    } finally {
      if (reqId === reqRef.current) {
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    void loadMappings();
  }, [loadMappings, region, activePrincipal.arn, refreshNonce]);

  const handleOpenCreate = () => {
    navigate('/lambda/event-source-mappings/create');
  };

  const handleToggleState = async (item: LambdaEventSourceMappingItem) => {
    const nextEnabled = !isMappingEnabled(item.state);
    const ctxGen = contextGenRef.current;
    setTogglingUuid(item.uuid);
    setDenied(null);
    try {
      await api.put(`/api/services/lambda/event-source-mappings/${encodeURIComponent(item.uuid)}`, {
        enabled: nextEnabled,
      });
      if (ctxGen !== contextGenRef.current) return;
      addFlash({
        type: 'success',
        header: nextEnabled ? 'Mapping enabled' : 'Mapping disabled',
        content: `${item.uuid} is now ${nextEnabled ? 'Enabled' : 'Disabled'}.`,
      });
      await loadMappings();
    } catch (e: unknown) {
      if (ctxGen !== contextGenRef.current) return;
      if (isAccessDeniedError(e) && e.denied) {
        setDenied(e.denied);
      } else {
        addFlash({
          type: 'error',
          header: 'Update mapping failed',
          content: getErrorMessage(e, 'Failed to update mapping state.'),
        });
      }
    } finally {
      if (ctxGen === contextGenRef.current) {
        setTogglingUuid(null);
      }
    }
  };

  const handleConfirmDelete = async () => {
    if (!deleteTarget) return;
    const ctxGen = contextGenRef.current;
    setDeleting(true);
    setDenied(null);
    try {
      await api.delete(
        `/api/services/lambda/event-source-mappings/${encodeURIComponent(deleteTarget.uuid)}`
      );
      if (ctxGen !== contextGenRef.current) return;
      addFlash({
        type: 'success',
        header: 'Event source mapping deleted',
        content: `Deleted mapping ${deleteTarget.uuid}.`,
      });
      setDeleteTarget(null);
      bumpRefresh();
      await loadMappings();
    } catch (e: unknown) {
      if (ctxGen !== contextGenRef.current) return;
      if (isAccessDeniedError(e) && e.denied) {
        setDeleteTarget(null);
        setDenied(e.denied);
      } else {
        addFlash({
          type: 'error',
          header: 'Delete mapping failed',
          content: getErrorMessage(e, 'Failed to delete event source mapping.'),
        });
      }
    } finally {
      if (ctxGen === contextGenRef.current) {
        setDeleting(false);
      }
    }
  };

  const filtered = useMemo(() => {
    const q = filter.trim().toLowerCase();
    if (!q) return mappings;
    return mappings.filter(
      (m) =>
        m.functionName.toLowerCase().includes(q) ||
        m.eventSourceArn.toLowerCase().includes(q) ||
        m.uuid.toLowerCase().includes(q) ||
        (m.state || '').toLowerCase().includes(q)
    );
  }, [mappings, filter]);

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Connect SQS queues and DynamoDB streams to Lambda functions in ${region}.`}
          actions={
            <SpaceBetween direction="horizontal" size="xs">
              <Button iconName="refresh" loading={loading} onClick={() => void loadMappings()} />
              <Button variant="primary" wrapText={false} onClick={handleOpenCreate}>
                Create event source mapping
              </Button>
            </SpaceBetween>
          }
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="lambda" size={28} />
            <span>Event source mappings</span>
            <Badge color="blue">Modeled</Badge>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="m">
        {denied && <AccessDeniedAlert denied={denied} />}
        {loadError && (
          <Alert type="error" header="Failed to load event source mappings">
            {loadError}
          </Alert>
        )}

        <Table
          trackBy="uuid"
          wrapLines
          loading={loading}
          loadingText="Loading event source mappings..."
          header={
            <Header variant="h2" counter={`(${mappings.length})`}>
              Event source mappings
            </Header>
          }
          filter={
            <TextFilter
              filteringText={filter}
              onChange={({ detail }) => setFilter(detail.filteringText)}
              filteringPlaceholder="Search by function, event source ARN, UUID, or state"
            />
          }
          items={filtered}
          columnDefinitions={[
            {
              id: 'functionName',
              header: 'Function',
              width: 155,
              cell: (item) => (
                <button
                  type="button"
                  className="sim-underlined-link"
                  style={{ textAlign: 'left', overflowWrap: 'anywhere' }}
                  onClick={() =>
                    navigate(`/lambda/functions/${encodeURIComponent(item.functionName)}`)
                  }
                >
                  {item.functionName}
                </button>
              ),
            },
            {
              id: 'eventSourceArn',
              header: 'Event source ARN',
              cell: (item) => (
                <code style={{ overflowWrap: 'anywhere', wordBreak: 'break-word' }}>
                  {item.eventSourceArn}
                </code>
              ),
            },
            {
              id: 'state',
              header: 'State',
              width: 130,
              cell: (item) => {
                const active = isMappingEnabled(item.state);
                return (
                  <StatusIndicator type={active ? 'success' : 'stopped'}>
                    {item.state || (active ? 'Enabled' : 'Disabled')}
                  </StatusIndicator>
                );
              },
            },
            {
              id: 'batchSize',
              header: 'Batch',
              width: 75,
              cell: (item) => item.batchSize,
            },
            {
              id: 'lastModified',
              header: 'Last modified',
              width: 165,
              cell: (item) => formatTimestamp(item.lastModified),
            },
            {
              id: 'actions',
              header: 'Actions',
              width: 245,
              cell: (item) => {
                const active = isMappingEnabled(item.state);
                return (
                  <SpaceBetween direction="horizontal" size="xs">
                    <Button
                      wrapText={false}
                      loading={togglingUuid === item.uuid}
                      disabled={togglingUuid !== null && togglingUuid !== item.uuid}
                      onClick={() => void handleToggleState(item)}
                    >
                      {active ? 'Disable' : 'Enable'}
                    </Button>
                    <Button
                      wrapText={false}
                      disabled={togglingUuid === item.uuid}
                      onClick={() => setDeleteTarget(item)}
                    >
                      Delete
                    </Button>
                  </SpaceBetween>
                );
              },
            },
          ]}
          empty={
            <div className="sim-empty-centered">
              <strong>No event source mappings</strong>
              <Box color="text-body-secondary">
                No event source mappings are configured in {region}.
              </Box>
              <Button variant="primary" wrapText={false} onClick={handleOpenCreate}>
                Create event source mapping
              </Button>
            </div>
          }
        />
      </SpaceBetween>

      {/* Delete Confirmation Modal */}
      <Modal
        visible={Boolean(deleteTarget)}
        onDismiss={() => setDeleteTarget(null)}
        header="Delete event source mapping"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button onClick={() => setDeleteTarget(null)}>Cancel</Button>
              <Button
                variant="primary"
                loading={deleting}
                onClick={() => void handleConfirmDelete()}
              >
                Delete
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        {deleteTarget && (
          <SpaceBetween size="s">
            <Box>
              Delete event source mapping connecting{' '}
              <code style={{ overflowWrap: 'anywhere' }}>{deleteTarget.eventSourceArn}</code> to{' '}
              <strong>{deleteTarget.functionName}</strong>?
            </Box>
            <Box fontSize="body-s" color="text-body-secondary">
              UUID: <code>{deleteTarget.uuid}</code>
            </Box>
          </SpaceBetween>
        )}
      </Modal>
    </ContentLayout>
  );
}
