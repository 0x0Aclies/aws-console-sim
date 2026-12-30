import React, { Suspense, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import CopyToClipboard from '@cloudscape-design/components/copy-to-clipboard';
import Header from '@cloudscape-design/components/header';
import Modal from '@cloudscape-design/components/modal';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Spinner from '@cloudscape-design/components/spinner';
import Table from '@cloudscape-design/components/table';
import TextFilter from '@cloudscape-design/components/text-filter';
import { Mode } from '@cloudscape-design/global-styles';
import { useNavigate } from 'react-router-dom';
import { api } from '../../api/client';
import type {
  AccessDeniedDetail,
  CwDashboardDetail,
  CwDashboardsListResponse,
  CwDashboardSummary,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';
import {
  extractRawDashboardBody,
  formatBytes,
  formatTimestamp,
  getErrorMessage,
  getWidgetSubtitle,
  getWidgetTitle,
  isAccessDeniedError,
  parseDashboardWidgets,
} from './cloudwatchUtils';

const LazyAceEditor = React.lazy(() => import('../../components/AceEditorInner'));

export default function CloudWatchDashboardsPage() {
  const { region, activePrincipal, refreshNonce, bumpRefresh, addFlash, mode } = useConsole();
  const navigate = useNavigate();

  const [dashboards, setDashboards] = useState<CwDashboardSummary[]>([]);
  const [selectedDashboards, setSelectedDashboards] = useState<CwDashboardSummary[]>([]);
  const [textFilter, setTextFilter] = useState('');
  const [loading, setLoading] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);

  const [detail, setDetail] = useState<CwDashboardDetail | null>(null);
  const [auxLoading, setAuxLoading] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);

  // Delete modal state
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [deleting, setDeleting] = useState(false);

  const reqRef = useRef(0);
  const auxReqRef = useRef(0);
  const ctxGenRef = useRef(0);
  const prevCtxRef = useRef(`${region}|${activePrincipal.arn}`);

  const activeDashboard = selectedDashboards[0] || null;

  // Guard context switch reset so initial mount (and StrictMode remount) never wipes state spuriously
  useEffect(() => {
    const key = `${region}|${activePrincipal.arn}`;
    if (prevCtxRef.current === key) return;
    prevCtxRef.current = key;
    reqRef.current += 1;
    auxReqRef.current += 1;
    ctxGenRef.current += 1;
    setDashboards([]);
    setSelectedDashboards([]);
    setDetail(null);
    setAuxLoading(false);
    setDetailError(null);
    setLoading(false);
    setDenied(null);
    setLoadError(null);
    setDeleting(false);
    setDeleteOpen(false);
  }, [region, activePrincipal.arn]);

  const loadDashboards = useCallback(async () => {
    const reqId = ++reqRef.current;
    setLoading(true);
    setDenied(null);
    setLoadError(null);
    try {
      const res = await api.get<CwDashboardsListResponse>('/api/services/cloudwatch/dashboards');
      if (reqId !== reqRef.current) return;
      const list = res.dashboards || [];
      setDashboards(list);
      setSelectedDashboards((prev) =>
        prev.filter((p) => list.some((d) => d.dashboardName === p.dashboardName))
      );
    } catch (e: unknown) {
      if (reqId !== reqRef.current) return;
      setDashboards([]);
      setSelectedDashboards([]);
      setDetail(null);
      if (isAccessDeniedError(e) && e.denied) {
        setDenied(e.denied);
      } else {
        setLoadError(getErrorMessage(e, 'Failed to load CloudWatch dashboards.'));
      }
    } finally {
      if (reqId === reqRef.current) {
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    void loadDashboards();
  }, [loadDashboards, region, activePrincipal.arn, refreshNonce]);

  const loadDashboardDetail = useCallback(async (name: string) => {
    const auxId = ++auxReqRef.current;
    setAuxLoading(true);
    setDetailError(null);
    try {
      const res = await api.get<CwDashboardDetail>(
        `/api/services/cloudwatch/dashboards/${encodeURIComponent(name)}`
      );
      if (auxId !== auxReqRef.current) return;
      setDetail(res);
    } catch (e: unknown) {
      if (auxId !== auxReqRef.current) return;
      setDetail(null);
      if (isAccessDeniedError(e) && e.denied) {
        setDenied(e.denied);
      } else {
        setDetailError(getErrorMessage(e, `Failed to load dashboard "${name}".`));
      }
    } finally {
      if (auxId === auxReqRef.current) {
        setAuxLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    if (!activeDashboard) {
      auxReqRef.current += 1;
      setDetail(null);
      setAuxLoading(false);
      setDetailError(null);
      return;
    }
    void loadDashboardDetail(activeDashboard.dashboardName);
  }, [activeDashboard?.dashboardName, region, activePrincipal.arn, refreshNonce, loadDashboardDetail]);

  const filteredDashboards = useMemo(() => {
    const q = textFilter.trim().toLowerCase();
    if (!q) return dashboards;
    return dashboards.filter(
      (d) =>
        d.dashboardName.toLowerCase().includes(q) ||
        d.dashboardArn.toLowerCase().includes(q)
    );
  }, [dashboards, textFilter]);

  const detailRawJson = useMemo(() => (detail ? extractRawDashboardBody(detail) : ''), [detail]);
  const detailParsed = useMemo(() => parseDashboardWidgets(detailRawJson), [detailRawJson]);

  const goCreate = () => navigate('/cloudwatch/dashboards/create');
  const goEdit = (name: string) =>
    navigate(`/cloudwatch/dashboards/${encodeURIComponent(name)}`);

  const handleDeleteDashboard = async () => {
    if (!activeDashboard) return;
    const gen = ctxGenRef.current;
    setDeleting(true);
    setDenied(null);
    try {
      await api.delete(
        `/api/services/cloudwatch/dashboards/${encodeURIComponent(activeDashboard.dashboardName)}`
      );
      if (gen !== ctxGenRef.current) return;
      addFlash({
        type: 'success',
        header: 'Dashboard deleted',
        content: activeDashboard.dashboardName,
      });
      setDeleteOpen(false);
      setSelectedDashboards([]);
      setDetail(null);
      bumpRefresh();
    } catch (e: unknown) {
      if (gen !== ctxGenRef.current) return;
      setDeleteOpen(false);
      if (isAccessDeniedError(e) && e.denied) {
        setDenied(e.denied);
      } else {
        addFlash({
          type: 'error',
          header: 'Delete failed',
          content: getErrorMessage(e, 'Failed to delete dashboard.'),
        });
      }
    } finally {
      if (gen === ctxGenRef.current) {
        setDeleting(false);
      }
    }
  };

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Console region: ${region} — Dashboard ARNs are global (arn:aws:cloudwatch::<account>:dashboard/<name>); each widget inside defines its own data region.`}
          actions={
            <SpaceBetween direction="horizontal" size="xs">
              <Button
                iconName="refresh"
                ariaLabel="Refresh dashboards"
                loading={loading}
                onClick={() => void loadDashboards()}
              />
              <Button variant="primary" wrapText={false} onClick={goCreate}>
                Create dashboard
              </Button>
            </SpaceBetween>
          }
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="cloudwatch" size={28} />
            <span>Dashboards</span>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="m">
        {denied && <AccessDeniedAlert denied={denied} />}
        {loadError && (
          <Alert type="error" header="Failed to load dashboards">
            {loadError}
          </Alert>
        )}

        <Table
          selectionType="single"
          selectedItems={selectedDashboards}
          onSelectionChange={({ detail: sel }) => setSelectedDashboards(sel.selectedItems)}
          trackBy="dashboardName"
          loading={loading}
          loadingText="Loading dashboards..."
          wrapLines
          header={
            <Header
              variant="h2"
              counter={
                selectedDashboards.length
                  ? `(${selectedDashboards.length}/${dashboards.length})`
                  : `(${dashboards.length})`
              }
              actions={
                <SpaceBetween direction="horizontal" size="xs">
                  <Button
                    wrapText={false}
                    disabled={!activeDashboard}
                    onClick={() => activeDashboard && goEdit(activeDashboard.dashboardName)}
                  >
                    Edit dashboard
                  </Button>
                  <Button
                    wrapText={false}
                    disabled={!activeDashboard}
                    onClick={() => setDeleteOpen(true)}
                  >
                    Delete
                  </Button>
                  <Button variant="primary" wrapText={false} onClick={goCreate}>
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
              filteringText={textFilter}
              onChange={({ detail: f }) => setTextFilter(f.filteringText)}
              filteringPlaceholder="Filter dashboards by name or ARN"
            />
          }
          items={filteredDashboards}
          columnDefinitions={[
            {
              id: 'name',
              header: 'Dashboard name',
              cell: (d) => (
                <button
                  type="button"
                  className="sim-underlined-link"
                  onClick={(e) => {
                    e.stopPropagation();
                    setSelectedDashboards([d]);
                  }}
                >
                  <strong>{d.dashboardName}</strong>
                </button>
              ),
            },
            {
              id: 'lastModified',
              header: 'Last modified',
              cell: (d) => formatTimestamp(d.lastModified),
            },
            {
              id: 'size',
              header: 'Size',
              cell: (d) => formatBytes(d.size),
            },
            {
              id: 'arn',
              header: 'Global ARN',
              cell: (d) => (
                <CopyToClipboard
                  copyButtonAriaLabel={`Copy global ARN for ${d.dashboardName}`}
                  copyErrorText="ARN failed to copy"
                  copySuccessText="Global ARN copied"
                  textToCopy={d.dashboardArn}
                  variant="inline"
                />
              ),
            },
          ]}
          empty={
            <div className="sim-empty-centered">
              <strong>No dashboards</strong>
              <Box variant="small" color="text-body-secondary">
                Create a CloudWatch dashboard to organize metric, KPI, log, and runbook widgets.
              </Box>
              <Button variant="primary" wrapText={false} onClick={goCreate}>
                Create dashboard
              </Button>
            </div>
          }
        />

        {/* Split Detail Pane */}
        {activeDashboard && (
          <Container
            header={
              <Header
                variant="h2"
                description={
                  <SpaceBetween size="xxs">
                    <span>
                      Global ARN:{' '}
                      <CopyToClipboard
                        copyButtonAriaLabel="Copy global dashboard ARN"
                        copyErrorText="ARN failed to copy"
                        copySuccessText="Global ARN copied"
                        textToCopy={detail?.dashboardArn || activeDashboard.dashboardArn}
                        variant="inline"
                      />
                    </span>
                    <Box variant="small" color="text-body-secondary">
                      Global ARN has no region segment; individual widgets define their own data region.
                    </Box>
                  </SpaceBetween>
                }
                actions={
                  <SpaceBetween direction="horizontal" size="xs">
                    <Button
                      iconName="refresh"
                      ariaLabel="Refresh dashboard details"
                      loading={auxLoading}
                      onClick={() => void loadDashboardDetail(activeDashboard.dashboardName)}
                    />
                    <Button
                      wrapText={false}
                      onClick={() => goEdit(activeDashboard.dashboardName)}
                    >
                      Edit dashboard
                    </Button>
                    <Button wrapText={false} onClick={() => setDeleteOpen(true)}>
                      Delete
                    </Button>
                  </SpaceBetween>
                }
              >
                {activeDashboard.dashboardName}
              </Header>
            }
          >
            {auxLoading ? (
              <Box padding="l" textAlign="center">
                <Spinner /> Loading dashboard definition...
              </Box>
            ) : detailError ? (
              <Alert type="error" header="Could not load dashboard details">
                {detailError}
              </Alert>
            ) : detail ? (
              <SpaceBetween size="m">
                {/* Widget summary cards */}
                <Box>
                  <Box fontWeight="bold" margin={{ bottom: 'xs' }}>
                    Widgets ({detailParsed.widgets.length})
                  </Box>
                  {detailParsed.widgets.length === 0 ? (
                    <Box variant="small" color="text-body-secondary">
                      This dashboard has no widgets yet. Click Edit dashboard to add widgets.
                    </Box>
                  ) : (
                    <div
                      style={{
                        display: 'grid',
                        gridTemplateColumns: 'repeat(auto-fill, minmax(260px, 1fr))',
                        gap: '12px',
                      }}
                    >
                      {detailParsed.widgets.map((w, idx) => (
                        <div
                          key={`${w.type || 'widget'}-${idx}`}
                          style={{
                            border: '1px solid var(--sim-border-color)',
                            borderRadius: '8px',
                            padding: '12px',
                            display: 'flex',
                            flexDirection: 'column',
                            gap: '6px',
                            background: 'var(--sim-surface-subtle)',
                          }}
                        >
                          <div
                            style={{
                              display: 'flex',
                              justifyContent: 'space-between',
                              alignItems: 'center',
                              gap: '8px',
                            }}
                          >
                            <Box fontWeight="bold" fontSize="body-m">
                              {getWidgetTitle(w, idx)}
                            </Box>
                            <Badge
                              color={
                                w.type === 'metric'
                                  ? 'blue'
                                  : w.type === 'log'
                                    ? 'green'
                                    : 'grey'
                              }
                            >
                              {w.type || 'custom'}
                            </Badge>
                          </div>
                          <Box fontSize="body-s" color="text-body-secondary">
                            {getWidgetSubtitle(w)}
                          </Box>
                          <Box fontSize="body-s" color="text-body-secondary">
                            Size: {w.width ?? '—'} × {w.height ?? '—'} · Pos: ({w.x ?? 0},{' '}
                            {w.y ?? 0})
                            {typeof w.properties?.region === 'string'
                              ? ` · Widget region: ${w.properties.region}`
                              : ''}
                          </Box>
                        </div>
                      ))}
                    </div>
                  )}
                </Box>

                {/* Read-only Ace JSON editor */}
                <SpaceBetween size="xs">
                  <Box fontWeight="bold" fontSize="body-s">
                    Dashboard body (JSON)
                  </Box>
                  <Suspense
                    fallback={
                      <Box padding="l" textAlign="center">
                        <Spinner /> Loading JSON editor...
                      </Box>
                    }
                  >
                    <LazyAceEditor
                      value={detailRawJson}
                      onChange={() => undefined}
                      readOnly
                      dark={mode === Mode.Dark}
                      height="300px"
                      language="json"
                    />
                  </Suspense>
                </SpaceBetween>
              </SpaceBetween>
            ) : null}
          </Container>
        )}
      </SpaceBetween>

      {/* Delete Dashboard Modal */}
      <Modal
        visible={deleteOpen}
        onDismiss={() => setDeleteOpen(false)}
        header={`Delete dashboard ${activeDashboard?.dashboardName || ''}?`}
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button variant="link" onClick={() => setDeleteOpen(false)}>
                Cancel
              </Button>
              <Button
                variant="primary"
                loading={deleting}
                onClick={() => void handleDeleteDashboard()}
              >
                Delete
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <Box>
          Permanently delete dashboard <code>{activeDashboard?.dashboardName}</code>?
        </Box>
      </Modal>
    </ContentLayout>
  );
}
