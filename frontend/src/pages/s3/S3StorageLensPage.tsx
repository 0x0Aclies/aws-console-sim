import { useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import Header from '@cloudscape-design/components/header';
import KeyValuePairs from '@cloudscape-design/components/key-value-pairs';
import Modal from '@cloudscape-design/components/modal';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Spinner from '@cloudscape-design/components/spinner';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table from '@cloudscape-design/components/table';
import TextFilter from '@cloudscape-design/components/text-filter';
import { useNavigate } from 'react-router-dom';
import { api } from '../../api/client';
import type {
  AccessDeniedDetail,
  S3StorageLensDetailResponse,
  S3StorageLensItem,
  S3StorageLensListResponse,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';
import { copyToClipboard, getErrorMessage, isAccessDeniedError } from './s3Utils';

export default function S3StorageLensPage() {
  const { region, activePrincipal, addFlash, refreshNonce } = useConsole();
  const navigate = useNavigate();

  const [configs, setConfigs] = useState<S3StorageLensItem[]>([]);
  const [selected, setSelected] = useState<S3StorageLensItem[]>([]);
  const [filter, setFilter] = useState('');
  const [loading, setLoading] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);

  // Detail pane state
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailConfig, setDetailConfig] = useState<Record<string, unknown> | null>(null);
  const [detailError, setDetailError] = useState<string | null>(null);

  // Delete modal state
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [deleting, setDeleting] = useState(false);

  const reqRef = useRef(0);
  const detailReqRef = useRef(0);

  const activeConfig = selected[0] || null;

  useEffect(() => {
    reqRef.current++;
    detailReqRef.current++;
    setConfigs([]);
    setSelected([]);
    setDetailConfig(null);
    setDetailError(null);
    setDetailLoading(false);
    setFilter('');
    setDenied(null);
    setLoadError(null);
    setDeleteOpen(false);
  }, [region, activePrincipal.arn]);

  const load = async () => {
    const reqId = ++reqRef.current;
    setLoading(true);
    setDenied(null);
    setLoadError(null);
    try {
      const res = await api.get<S3StorageLensListResponse>('/api/services/s3/storage-lens');
      if (reqId !== reqRef.current) return;
      const list = res.configurations || [];
      setConfigs(list);
      setSelected((prev) =>
        prev
          .map((item) => list.find((c) => c.id === item.id))
          .filter((item): item is S3StorageLensItem => Boolean(item))
      );
    } catch (e: unknown) {
      if (reqId !== reqRef.current) return;
      setConfigs([]);
      setSelected([]);
      if (isAccessDeniedError(e)) {
        if (e.denied) setDenied(e.denied);
        else setLoadError(e.message || 'Access denied listing Storage Lens dashboards.');
      } else {
        setLoadError(getErrorMessage(e, 'Failed to load Storage Lens dashboards.'));
      }
    } finally {
      if (reqId === reqRef.current) setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, [region, activePrincipal.arn, refreshNonce]);

  const loadDetail = async (configId: string) => {
    const reqId = ++detailReqRef.current;
    setDetailLoading(true);
    setDetailError(null);
    setDetailConfig(null);
    try {
      const res = await api.get<S3StorageLensDetailResponse>(
        `/api/services/s3/storage-lens/${encodeURIComponent(configId)}`
      );
      if (reqId !== detailReqRef.current) return;
      setDetailConfig(res.configuration || {});
    } catch (e: unknown) {
      if (reqId !== detailReqRef.current) return;
      if (isAccessDeniedError(e)) {
        if (e.denied) setDenied(e.denied);
        setDetailError(e.message || 'Access denied reading dashboard configuration.');
      } else {
        setDetailError(getErrorMessage(e, 'Failed to load dashboard configuration.'));
      }
    } finally {
      if (reqId === detailReqRef.current) setDetailLoading(false);
    }
  };

  useEffect(() => {
    if (!activeConfig) {
      detailReqRef.current++;
      setDetailConfig(null);
      setDetailError(null);
      setDetailLoading(false);
      return;
    }
    loadDetail(activeConfig.id);
  }, [activeConfig?.id, region, activePrincipal.arn]);

  const handleCopy = async (label: string, value: string) => {
    try {
      await copyToClipboard(value);
      addFlash({ type: 'info', content: `Copied ${label}.` });
    } catch (e: unknown) {
      addFlash({ type: 'error', header: 'Copy failed', content: getErrorMessage(e) });
    }
  };

  const handleDelete = async () => {
    if (!activeConfig) return;
    setDeleting(true);
    setDenied(null);
    try {
      await api.delete(`/api/services/s3/storage-lens/${encodeURIComponent(activeConfig.id)}`);
      setDeleteOpen(false);
      addFlash({
        type: 'success',
        header: 'Storage Lens dashboard deleted',
        content: `Deleted "${activeConfig.id}".`,
      });
      setSelected([]);
      await load();
    } catch (e: unknown) {
      setDeleteOpen(false);
      if (isAccessDeniedError(e)) {
        if (e.denied) setDenied(e.denied);
        else addFlash({ type: 'error', header: 'Access denied', content: e.message });
      } else {
        addFlash({
          type: 'error',
          header: 'Failed to delete Storage Lens dashboard',
          content: getErrorMessage(e),
        });
      }
    } finally {
      setDeleting(false);
    }
  };

  const filtered = useMemo(() => {
    const q = filter.trim().toLowerCase();
    if (!q) return configs;
    return configs.filter(
      (c) =>
        c.id.toLowerCase().includes(q) ||
        c.homeRegion.toLowerCase().includes(q) ||
        c.storageLensArn.toLowerCase().includes(q)
    );
  }, [configs, filter]);

  const detailJson = detailConfig ? JSON.stringify(detailConfig, null, 2) : '';

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description="Organization-wide visibility into S3 storage usage, activity trends, and configuration metadata."
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="s3" size={28} />
            <span>Storage Lens</span>
            <span className="sim-region-pill">us-east-1 (Global)</span>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="l">
        {denied && <AccessDeniedAlert denied={denied} />}
        {loadError && (
          <Alert
            type="error"
            header="Unable to load Storage Lens dashboards"
            action={<Button onClick={load}>Retry</Button>}
          >
            {loadError}
          </Alert>
        )}

        <Table
          loading={loading}
          selectionType="single"
          selectedItems={selected}
          onSelectionChange={({ detail }) => setSelected(detail.selectedItems)}
          trackBy="id"
          header={
            <Header
              variant="h2"
              counter={
                selected.length > 0
                  ? `(${selected.length}/${configs.length})`
                  : `(${configs.length})`
              }
              actions={
                <SpaceBetween direction="horizontal" size="xs">
                  <Button
                    iconName="refresh"
                    ariaLabel="Refresh Storage Lens dashboards"
                    wrapText={false}
                    onClick={load}
                  />
                  <Button
                    disabled={!activeConfig}
                    wrapText={false}
                    onClick={() => setDeleteOpen(true)}
                  >
                    Delete
                  </Button>
                  <Button
                    variant="primary"
                    wrapText={false}
                    onClick={() => navigate('/s3/storage-lens/create')}
                  >
                    Create dashboard
                  </Button>
                </SpaceBetween>
              }
            >
              Dashboards
            </Header>
          }
          filter={
            <TextFilter
              filteringText={filter}
              onChange={({ detail }) => setFilter(detail.filteringText)}
              filteringPlaceholder="Find dashboards by ID or home Region"
            />
          }
          items={filtered}
          columnDefinitions={[
            {
              id: 'id',
              header: 'Dashboard name (ID)',
              cell: (c) => <strong>{c.id}</strong>,
            },
            {
              id: 'status',
              header: 'Status',
              cell: (c) => (
                <StatusIndicator type={c.isEnabled ? 'success' : 'stopped'}>
                  {c.isEnabled ? 'Enabled' : 'Disabled'}
                </StatusIndicator>
              ),
            },
            {
              id: 'homeRegion',
              header: 'Home Region',
              cell: (c) => c.homeRegion,
            },
          ]}
          empty={
            <Box textAlign="center" color="inherit">
              <b>No Storage Lens dashboards</b>
              <Box variant="p" color="inherit">
                Create a Storage Lens configuration to inspect account-wide S3 analytics settings.
              </Box>
              <Button
                wrapText={false}
                onClick={() => navigate('/s3/storage-lens/create')}
              >
                Create dashboard
              </Button>
            </Box>
          }
        />

        {activeConfig && (
          <Container
            header={
              <Header
                variant="h2"
                description={activeConfig.storageLensArn}
                actions={
                  <SpaceBetween direction="horizontal" size="xs">
                    <Button
                      iconName="copy"
                      onClick={() => handleCopy('ARN', activeConfig.storageLensArn)}
                    >
                      Copy ARN
                    </Button>
                    <Button
                      iconName="copy"
                      disabled={!detailJson}
                      onClick={() => handleCopy('configuration JSON', detailJson)}
                    >
                      Copy JSON
                    </Button>
                    <Button
                      iconName="refresh"
                      ariaLabel="Reload configuration"
                      onClick={() => loadDetail(activeConfig.id)}
                    />
                  </SpaceBetween>
                }
              >
                {activeConfig.id}
              </Header>
            }
          >
            <SpaceBetween size="m">
              <KeyValuePairs
                columns={3}
                items={[
                  { label: 'Dashboard ID', value: activeConfig.id },
                  {
                    label: 'Status',
                    value: (
                      <StatusIndicator type={activeConfig.isEnabled ? 'success' : 'stopped'}>
                        {activeConfig.isEnabled ? 'Enabled' : 'Disabled'}
                      </StatusIndicator>
                    ),
                  },
                  { label: 'Home Region', value: activeConfig.homeRegion },
                  {
                    label: 'Storage Lens ARN',
                    value: (
                      <code style={{ wordBreak: 'break-all' }}>{activeConfig.storageLensArn}</code>
                    ),
                  },
                ]}
              />

              <Box>
                <Box fontWeight="bold" fontSize="body-s" margin={{ bottom: 'xs' }}>
                  Configuration JSON
                </Box>
                {detailError ? (
                  <Alert
                    type="error"
                    header="Failed to load configuration"
                    action={<Button onClick={() => loadDetail(activeConfig.id)}>Retry</Button>}
                  >
                    {detailError}
                  </Alert>
                ) : detailLoading ? (
                  <Box padding="m">
                    <Spinner /> Loading configuration...
                  </Box>
                ) : (
                  <pre className="sim-code-block">{detailJson || '{}'}</pre>
                )}
              </Box>
            </SpaceBetween>
          </Container>
        )}
      </SpaceBetween>

      <Modal
        visible={deleteOpen}
        onDismiss={() => setDeleteOpen(false)}
        header={`Delete Storage Lens dashboard ${activeConfig?.id || ''}?`}
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button variant="link" wrapText={false} onClick={() => setDeleteOpen(false)}>
                Cancel
              </Button>
              <Button
                variant="primary"
                wrapText={false}
                loading={deleting}
                onClick={handleDelete}
              >
                Delete dashboard
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <Box>
          Deleting <strong>{activeConfig?.id}</strong> calls{' '}
          <code>DELETE /api/services/s3/storage-lens/{activeConfig?.id}</code>.
        </Box>
      </Modal>
    </ContentLayout>
  );
}
