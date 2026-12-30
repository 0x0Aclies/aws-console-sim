import React, { Suspense, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import Modal from '@cloudscape-design/components/modal';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Spinner from '@cloudscape-design/components/spinner';
import Table from '@cloudscape-design/components/table';
import TextFilter from '@cloudscape-design/components/text-filter';
import { Mode } from '@cloudscape-design/global-styles';
import { useLocation, useNavigate } from 'react-router-dom';
import { api, ApiError } from '../../api/client';
import type {
  AccessDeniedDetail,
  CwDashboardDetail,
  CwDashboardsListResponse,
  CwDashboardSummary,
  CwDashboardWidget,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';
import {
  formatBytes,
  formatTimestamp,
  getErrorMessage,
  isAccessDeniedError,
  parseDashboardWidgets,
  SAMPLE_DASHBOARD_BODY,
} from './cloudwatchUtils';

const LazyAceEditor = React.lazy(() => import('../../components/AceEditorInner'));

const DASHBOARD_NAME_RE = /^[a-zA-Z0-9_-]{1,255}$/;
const MAX_DASHBOARD_BYTES = 256 * 1024;
const utf8Encoder = new TextEncoder();

function isForbiddenError(err: unknown): boolean {
  return (isAccessDeniedError(err) && Boolean(err.denied)) || (err instanceof ApiError && err.status === 403);
}

function getWidgetTitle(widget: CwDashboardWidget, idx: number): string {
  const props = widget.properties;
  if (props && typeof props.title === 'string' && props.title.trim()) {
    return props.title.trim();
  }
  return `Widget ${idx + 1}`;
}

function getWidgetSubtitle(widget: CwDashboardWidget): string {
  const props = widget.properties;
  if (!props) return 'No properties configured';
  if (widget.type === 'metric' && Array.isArray(props.metrics)) {
    return `${props.metrics.length} metric expression(s)`;
  }
  if (widget.type === 'log' && typeof props.query === 'string') {
    return props.query.length > 72 ? `${props.query.slice(0, 72)}...` : props.query;
  }
  if (widget.type === 'text' && typeof props.markdown === 'string') {
    const firstLine = props.markdown.split('\n')[0] || '';
    return firstLine.length > 72 ? `${firstLine.slice(0, 72)}...` : firstLine;
  }
  if (typeof props.region === 'string') {
    return `Region: ${props.region}`;
  }
  return 'Custom widget configuration';
}

function extractRawBody(detail: CwDashboardDetail): string {
  if (typeof detail.rawBody === 'string' && detail.rawBody.trim()) {
    try {
      return JSON.stringify(JSON.parse(detail.rawBody), null, 2);
    } catch {
      return detail.rawBody;
    }
  }
  if (typeof detail.dashboardBody === 'string') {
    try {
      return JSON.stringify(JSON.parse(detail.dashboardBody), null, 2);
    } catch {
      return detail.dashboardBody;
    }
  }
  if (detail.dashboardBody && typeof detail.dashboardBody === 'object') {
    return JSON.stringify(detail.dashboardBody, null, 2);
  }
  return JSON.stringify({ widgets: [] }, null, 2);
}

export default function CloudWatchDashboardsPage() {
  const { region, accountId, activePrincipal, refreshNonce, bumpRefresh, addFlash, mode } =
    useConsole();
  const location = useLocation();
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

  // Create / Edit modal state
  const [editorOpen, setEditorOpen] = useState(false);
  const [editorMode, setEditorMode] = useState<'create' | 'edit'>('create');
  const [editorName, setEditorName] = useState('');
  const [editorBody, setEditorBody] = useState(() =>
    JSON.stringify({ widgets: [] }, null, 2)
  );
  const [saving, setSaving] = useState(false);
  const [editorError, setEditorError] = useState<string | null>(null);

  // Delete modal state
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [deleting, setDeleting] = useState(false);

  const reqRef = useRef(0);
  const auxReqRef = useRef(0);
  const ctxGenRef = useRef(0);

  const activeDashboard = selectedDashboards[0] || null;

  // Clear state cleanly on region or principal switch
  useEffect(() => {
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
    setSaving(false);
    setDeleting(false);
    setEditorError(null);
    setEditorOpen(false);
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

  // Honor ?action=create from Overview CTA
  useEffect(() => {
    const params = new URLSearchParams(location.search);
    if (params.get('action') === 'create') {
      setEditorMode('create');
      setEditorName('');
      setEditorBody(JSON.stringify(SAMPLE_DASHBOARD_BODY, null, 2));
      setEditorOpen(true);
      navigate('/cloudwatch/dashboards', { replace: true });
    }
  }, [location.search, navigate]);

  const filteredDashboards = useMemo(() => {
    const q = textFilter.trim().toLowerCase();
    if (!q) return dashboards;
    return dashboards.filter(
      (d) =>
        d.dashboardName.toLowerCase().includes(q) ||
        d.dashboardArn.toLowerCase().includes(q)
    );
  }, [dashboards, textFilter]);

  const detailRawJson = useMemo(() => (detail ? extractRawBody(detail) : ''), [detail]);
  const detailParsed = useMemo(() => parseDashboardWidgets(detailRawJson), [detailRawJson]);
  const editorParsed = useMemo(() => parseDashboardWidgets(editorBody), [editorBody]);
  const editorByteLength = useMemo(() => utf8Encoder.encode(editorBody).length, [editorBody]);
  const editorNameError =
    editorName.length > 0 && !DASHBOARD_NAME_RE.test(editorName.trim())
      ? 'Name must be 1–255 characters using only letters, numbers, hyphens (-), and underscores (_).'
      : null;
  const editorBodySizeError =
    editorByteLength > MAX_DASHBOARD_BYTES
      ? `Dashboard body exceeds 256 KB UTF-8 limit (${formatBytes(editorByteLength)}).`
      : null;
  const editorBodyError = editorParsed.error || editorBodySizeError;

  const openCreateModal = () => {
    setEditorMode('create');
    setEditorName('');
    setEditorBody(JSON.stringify({ widgets: [] }, null, 2));
    setEditorError(null);
    setEditorOpen(true);
  };

  const openEditModal = () => {
    if (!activeDashboard || !detail) return;
    setEditorMode('edit');
    setEditorName(activeDashboard.dashboardName);
    setEditorBody(detailRawJson);
    setEditorError(null);
    setEditorOpen(true);
  };

  const handleSaveDashboard = async () => {
    const name = editorName.trim();
    if (!DASHBOARD_NAME_RE.test(name)) {
      setEditorError(
        'Dashboard name must be 1–255 characters using only letters, numbers, hyphens (-), and underscores (_).'
      );
      return;
    }
    if (editorBodyError) {
      setEditorError(editorBodyError);
      return;
    }
    const gen = ctxGenRef.current;
    setSaving(true);
    setEditorError(null);
    setDenied(null);
    try {
      const parsedBody: unknown = JSON.parse(editorBody);
      const putRes = await api.put<{ dashboardArn?: string }>(
        `/api/services/cloudwatch/dashboards/${encodeURIComponent(name)}`,
        { dashboardBody: parsedBody }
      );
      if (gen !== ctxGenRef.current) return;
      addFlash({
        type: 'success',
        header: editorMode === 'create' ? 'Dashboard created' : 'Dashboard updated',
        content: name,
      });
      setEditorOpen(false);
      setEditorError(null);
      setSelectedDashboards([
        {
          dashboardName: name,
          dashboardArn:
            putRes?.dashboardArn ||
            (detail && detail.dashboardName === name
              ? detail.dashboardArn
              : `arn:aws:cloudwatch::${accountId}:dashboard/${name}`),
          lastModified: new Date().toISOString(),
          size: editorByteLength,
        },
      ]);
      bumpRefresh();
    } catch (e: unknown) {
      if (gen !== ctxGenRef.current) return;
      if (isForbiddenError(e)) {
        setEditorOpen(false);
        setEditorError(null);
        if (isAccessDeniedError(e) && e.denied) {
          setDenied(e.denied);
        } else {
          addFlash({
            type: 'error',
            header: 'Save failed',
            content: getErrorMessage(e, 'Access denied saving dashboard.'),
          });
        }
      } else {
        setEditorError(getErrorMessage(e, 'Failed to save dashboard.'));
      }
    } finally {
      if (gen === ctxGenRef.current) {
        setSaving(false);
      }
    }
  };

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

  const handleFormatEditorJson = () => {
    try {
      setEditorBody(JSON.stringify(JSON.parse(editorBody), null, 2));
    } catch {
      // ignore invalid JSON
    }
  };

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Build and inspect custom CloudWatch dashboards with widget JSON definitions.`}
          actions={
            <SpaceBetween direction="horizontal" size="xs">
              <Button
                iconName="refresh"
                ariaLabel="Refresh dashboards"
                loading={loading}
                onClick={() => void loadDashboards()}
              />
              <Button
                variant="primary"
                wrapText={false}
                onClick={openCreateModal}
              >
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
                    disabled={!activeDashboard || !detail || auxLoading}
                    onClick={openEditModal}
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
                  <Button
                    variant="primary"
                    wrapText={false}
                    onClick={openCreateModal}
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
              header: 'ARN',
              cell: (d) => (
                <code style={{ overflowWrap: 'anywhere' }}>{d.dashboardArn}</code>
              ),
            },
          ]}
          empty={
            <div className="sim-empty-centered">
              <strong>No dashboards</strong>
              <Box variant="small" color="text-body-secondary">
                Create a CloudWatch dashboard to organize metric, log, and runbook widgets.
              </Box>
              <Button variant="primary" wrapText={false} onClick={openCreateModal}>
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
                description={detail?.dashboardArn || activeDashboard.dashboardArn}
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
                      disabled={!detail || auxLoading}
                      onClick={openEditModal}
                    >
                      Edit JSON
                    </Button>
                    <Button
                      wrapText={false}
                      onClick={() => setDeleteOpen(true)}
                    >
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
                      This dashboard has no widgets yet. Click Edit JSON to add widgets.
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
                            <Badge color={w.type === 'metric' ? 'blue' : w.type === 'log' ? 'green' : 'grey'}>
                              {w.type || 'custom'}
                            </Badge>
                          </div>
                          <Box fontSize="body-s" color="text-body-secondary">
                            {getWidgetSubtitle(w)}
                          </Box>
                          <Box fontSize="body-s" color="text-body-secondary">
                            Size: {w.width ?? '—'} × {w.height ?? '—'} · Pos: ({w.x ?? 0}, {w.y ?? 0})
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

      {/* Create / Edit Dashboard Modal */}
      <Modal
        visible={editorOpen}
        size="large"
        onDismiss={() => {
          setEditorOpen(false);
          setEditorError(null);
        }}
        header={editorMode === 'create' ? 'Create dashboard' : `Edit dashboard ${editorName}`}
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button
                variant="link"
                onClick={() => {
                  setEditorOpen(false);
                  setEditorError(null);
                }}
              >
                Cancel
              </Button>
              <Button
                variant="primary"
                loading={saving}
                disabled={
                  !DASHBOARD_NAME_RE.test(editorName.trim()) || Boolean(editorBodyError)
                }
                onClick={() => void handleSaveDashboard()}
              >
                {editorMode === 'create' ? 'Create dashboard' : 'Save changes'}
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="m">
          {editorError && (
            <Alert type="error" header="Could not save dashboard">
              {editorError}
            </Alert>
          )}
          <FormField
            label="Dashboard name"
            description="1–255 characters: alphanumeric, hyphens, and underscores (e.g. prod-api-health)."
            errorText={editorNameError || undefined}
          >
            <Input
              value={editorName}
              disabled={editorMode === 'edit'}
              onChange={({ detail: inp }) => setEditorName(inp.value)}
              placeholder="prod-api-health"
            />
          </FormField>

          <SpaceBetween size="xs">
            <div
              style={{
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                gap: '8px',
                flexWrap: 'wrap',
              }}
            >
              <Box fontWeight="bold" fontSize="body-s">
                Dashboard JSON body
              </Box>
              <SpaceBetween direction="horizontal" size="xs">
                <Button
                  wrapText={false}
                  onClick={() => setEditorBody(JSON.stringify(SAMPLE_DASHBOARD_BODY, null, 2))}
                >
                  Load sample widgets
                </Button>
                <Button
                  wrapText={false}
                  disabled={Boolean(editorParsed.error)}
                  onClick={handleFormatEditorJson}
                >
                  Format JSON
                </Button>
              </SpaceBetween>
            </div>

            <Suspense
              fallback={
                <Box padding="l" textAlign="center">
                  <Spinner /> Loading JSON editor...
                </Box>
              }
            >
              <LazyAceEditor
                value={editorBody}
                onChange={setEditorBody}
                dark={mode === Mode.Dark}
                height="320px"
                language="json"
              />
            </Suspense>

            {editorBodyError ? (
              <Alert type="error" header="Invalid dashboard JSON">
                {editorBodyError}
              </Alert>
            ) : (
              <Box fontSize="body-s" color="text-body-secondary">
                Valid JSON · {editorParsed.widgets.length} widget(s) detected ·{' '}
                {formatBytes(editorByteLength)} / 256 KB
              </Box>
            )}
          </SpaceBetween>
        </SpaceBetween>
      </Modal>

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
          Permanently delete dashboard <code>{activeDashboard?.dashboardName}</code> from{' '}
          <code>{region}</code>?
        </Box>
      </Modal>
    </ContentLayout>
  );
}
