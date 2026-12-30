import React, { Component, Suspense, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import BreadcrumbGroup from '@cloudscape-design/components/breadcrumb-group';
import Button from '@cloudscape-design/components/button';
import ColumnLayout from '@cloudscape-design/components/column-layout';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import CopyToClipboard from '@cloudscape-design/components/copy-to-clipboard';
import Form from '@cloudscape-design/components/form';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import KeyValuePairs from '@cloudscape-design/components/key-value-pairs';
import Modal from '@cloudscape-design/components/modal';
import Select from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Spinner from '@cloudscape-design/components/spinner';
import Tabs from '@cloudscape-design/components/tabs';
import Textarea from '@cloudscape-design/components/textarea';
import { Mode } from '@cloudscape-design/global-styles';
import { useNavigate, useParams } from 'react-router-dom';
import { api } from '../../api/client';
import type {
  AccessDeniedDetail,
  CwDashboardDetail,
  CwDashboardWidget,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';
import {
  autoLayoutDashboardWidgets,
  buildSampleDashboardBody,
  DASHBOARD_NAME_CONSTRAINT_TEXT,
  DASHBOARD_NAME_RE,
  extractRawDashboardBody,
  formatBytes,
  getErrorMessage,
  getWidgetTitle,
  isAccessDeniedError,
  MAX_DASHBOARD_BYTES,
  parseDashboardWidgets,
} from './cloudwatchUtils';

const LazyAceEditor = React.lazy(() => import('../../components/AceEditorInner'));
const utf8Encoder = new TextEncoder();

type WidgetKind = 'line' | 'number' | 'log' | 'text' | 'custom';
type MetricStat = 'Average' | 'Sum' | 'Maximum' | 'Minimum';
type MetricPeriod = '60' | '300';

const STAT_OPTIONS: { label: string; value: MetricStat }[] = [
  { label: 'Average', value: 'Average' },
  { label: 'Sum', value: 'Sum' },
  { label: 'Maximum', value: 'Maximum' },
  { label: 'Minimum', value: 'Minimum' },
];

const PERIOD_OPTIONS: { label: string; value: MetricPeriod }[] = [
  { label: '1 minute (60 seconds)', value: '60' },
  { label: '5 minutes (300 seconds)', value: '300' },
];

interface EditorErrorBoundaryProps {
  fallback: React.ReactNode;
  children: React.ReactNode;
}

interface EditorErrorBoundaryState {
  hasError: boolean;
}

class AceEditorErrorBoundary extends Component<
  EditorErrorBoundaryProps,
  EditorErrorBoundaryState
> {
  state: EditorErrorBoundaryState = { hasError: false };

  static getDerivedStateFromError(): EditorErrorBoundaryState {
    return { hasError: true };
  }

  componentDidCatch() {
    // Fallback textarea takes over cleanly.
  }

  render() {
    if (this.state.hasError) {
      return this.props.fallback;
    }
    return this.props.children;
  }
}

interface ParsedRootBody {
  extraProps: Record<string, unknown>;
  widgets: CwDashboardWidget[];
  error: string | null;
}

function parseRootDashboardBody(raw: string): ParsedRootBody {
  if (!raw.trim()) {
    return { extraProps: {}, widgets: [], error: 'Dashboard body cannot be empty.' };
  }
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return { extraProps: {}, widgets: [], error: 'Dashboard body must be a JSON object.' };
    }
    const obj = parsed as Record<string, unknown>;
    const { widgets: rawWidgets, ...extraProps } = obj;
    if (rawWidgets === undefined) {
      return { extraProps, widgets: [], error: null };
    }
    if (!Array.isArray(rawWidgets)) {
      return { extraProps, widgets: [], error: '"widgets" must be an array.' };
    }
    const invalidIndex = rawWidgets.findIndex(
      (item) => typeof item !== 'object' || item === null || Array.isArray(item)
    );
    if (invalidIndex !== -1) {
      return {
        extraProps,
        widgets: [],
        error: `Widget at index ${invalidIndex} must be a JSON object.`,
      };
    }
    return {
      extraProps,
      widgets: rawWidgets as CwDashboardWidget[],
      error: null,
    };
  } catch (err: unknown) {
    return {
      extraProps: {},
      widgets: [],
      error: getErrorMessage(err, 'Invalid JSON syntax.'),
    };
  }
}

function serializeDashboardBody(
  extraProps: Record<string, unknown>,
  widgets: CwDashboardWidget[]
): string {
  return JSON.stringify({ ...extraProps, widgets }, null, 2);
}

function getWidgetKind(widget: CwDashboardWidget): WidgetKind {
  if (widget.type === 'metric') {
    return widget.properties?.view === 'singleValue' ? 'number' : 'line';
  }
  if (widget.type === 'log') return 'log';
  if (widget.type === 'text') return 'text';
  return 'custom';
}

function getWidgetKindLabel(kind: WidgetKind): string {
  switch (kind) {
    case 'line':
      return 'Line metric';
    case 'number':
      return 'Number / KPI';
    case 'log':
      return 'Logs table';
    case 'text':
      return 'Text / Markdown';
    default:
      return 'Custom';
  }
}

function getWidgetBadgeColor(kind: WidgetKind): 'blue' | 'severity-medium' | 'green' | 'grey' {
  switch (kind) {
    case 'line':
      return 'blue';
    case 'number':
      return 'severity-medium';
    case 'log':
      return 'green';
    default:
      return 'grey';
  }
}

function extractPrimaryMetric(widget: CwDashboardWidget): {
  namespace: string;
  metricName: string;
  expressionCount: number;
} {
  const metrics = widget.properties?.metrics;
  if (Array.isArray(metrics) && metrics.length > 0) {
    const first = metrics[0];
    if (Array.isArray(first)) {
      const namespace = typeof first[0] === 'string' ? first[0] : 'Custom/App';
      const metricName = typeof first[1] === 'string' ? first[1] : 'RequestLatency';
      return { namespace, metricName, expressionCount: metrics.length };
    }
  }
  return { namespace: 'Custom/App', metricName: 'RequestLatency', expressionCount: 0 };
}

function normalizeStat(val: unknown): MetricStat {
  if (val === 'Average' || val === 'Sum' || val === 'Maximum' || val === 'Minimum') {
    return val;
  }
  return 'Average';
}

function normalizePeriod(val: unknown): MetricPeriod {
  return Number(val) === 300 ? '300' : '60';
}

function buildDefaultWidget(
  kind: Exclude<WidgetKind, 'custom'>,
  region: string,
  existingCount: number
): CwDashboardWidget {
  const index = existingCount + 1;
  if (kind === 'line') {
    return {
      type: 'metric',
      width: 12,
      height: 6,
      properties: {
        title: `Metric trend ${index}`,
        view: 'timeSeries',
        region,
        stat: 'Average',
        period: 60,
        metrics: [['Custom/App', 'RequestLatency']],
      },
    };
  }
  if (kind === 'number') {
    return {
      type: 'metric',
      width: 6,
      height: 3,
      properties: {
        title: `KPI metric ${index}`,
        view: 'singleValue',
        region,
        stat: 'Sum',
        period: 300,
        metrics: [['Custom/App', 'ErrorCount']],
      },
    };
  }
  if (kind === 'log') {
    return {
      type: 'log',
      width: 12,
      height: 6,
      properties: {
        title: `Error logs ${index}`,
        region,
        query:
          'fields @timestamp, @message | filter @message like /ERROR/ | sort @timestamp desc | limit 20',
      },
    };
  }
  return {
    type: 'text',
    width: 24,
    height: 3,
    properties: {
      title: `Runbook notes ${index}`,
      markdown:
        '## Runbook\nDocument triage steps, escalation contacts, and dashboard ownership here.',
    },
  };
}

interface WidgetEditDraft {
  index: number;
  kind: WidgetKind;
  title: string;
  namespace: string;
  metricName: string;
  stat: MetricStat;
  period: MetricPeriod;
  region: string;
  query: string;
  markdown: string;
}

function createDraftFromWidget(
  widget: CwDashboardWidget,
  index: number,
  defaultRegion: string
): WidgetEditDraft {
  const kind = getWidgetKind(widget);
  const props = widget.properties || {};
  const primary = extractPrimaryMetric(widget);
  return {
    index,
    kind,
    title: typeof props.title === 'string' ? props.title : '',
    namespace: primary.namespace,
    metricName: primary.metricName,
    stat: normalizeStat(props.stat),
    period: normalizePeriod(props.period),
    region: typeof props.region === 'string' && props.region.trim() ? props.region : defaultRegion,
    query: typeof props.query === 'string' ? props.query : '',
    markdown: typeof props.markdown === 'string' ? props.markdown : '',
  };
}

function validateDashboardName(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) {
    return `Dashboard name is required. ${DASHBOARD_NAME_CONSTRAINT_TEXT}`;
  }
  if (!DASHBOARD_NAME_RE.test(trimmed)) {
    return `Invalid dashboard name. ${DASHBOARD_NAME_CONSTRAINT_TEXT}`;
  }
  return null;
}

export default function CloudWatchDashboardEditorPage() {
  const { name: routeName } = useParams<{ name?: string }>();
  const navigate = useNavigate();
  const { region, accountId, activePrincipal, bumpRefresh, addFlash, mode } = useConsole();

  const decodedRouteName = useMemo(() => {
    if (!routeName) return '';
    try {
      return decodeURIComponent(routeName);
    } catch {
      return routeName;
    }
  }, [routeName]);

  const isEditMode = Boolean(decodedRouteName);

  const [dashboardName, setDashboardName] = useState(decodedRouteName);
  const [dashboardArn, setDashboardArn] = useState('');
  const [extraRootProps, setExtraRootProps] = useState<Record<string, unknown>>({});
  const [widgets, setWidgets] = useState<CwDashboardWidget[]>([]);
  const [jsonBody, setJsonBody] = useState(() => JSON.stringify({ widgets: [] }, null, 2));
  const [activeTab, setActiveTab] = useState<'visual' | 'json'>('visual');

  const [loading, setLoading] = useState(isEditMode);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);

  const [saving, setSaving] = useState(false);
  const [submitAttempted, setSubmitAttempted] = useState(false);
  const [nameError, setNameError] = useState<string | null>(null);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [tabSyncError, setTabSyncError] = useState<string | null>(null);

  const [editDraft, setEditDraft] = useState<WidgetEditDraft | null>(null);
  const [editDraftError, setEditDraftError] = useState<string | null>(null);

  const reqRef = useRef(0);
  const ctxGenRef = useRef(0);
  const prevCtxRef = useRef(`${region}|${activePrincipal.arn}`);

  const applyWidgets = useCallback(
    (nextWidgets: CwDashboardWidget[], nextExtra: Record<string, unknown> = extraRootProps) => {
      const laidOut = autoLayoutDashboardWidgets(nextWidgets);
      setExtraRootProps(nextExtra);
      setWidgets(laidOut);
      setJsonBody(serializeDashboardBody(nextExtra, laidOut));
      setTabSyncError(null);
    },
    [extraRootProps]
  );

  // Guard context switch (region/principal) without wiping initial mount state
  useEffect(() => {
    const key = `${region}|${activePrincipal.arn}`;
    if (prevCtxRef.current === key) return;
    prevCtxRef.current = key;
    reqRef.current += 1;
    ctxGenRef.current += 1;
    setDenied(null);
    setSubmitError(null);
    setLoadError(null);
    setSaving(false);
  }, [region, activePrincipal.arn]);

  const loadExistingDashboard = useCallback(
    async (targetName: string) => {
      const reqId = ++reqRef.current;
      setLoading(true);
      setDenied(null);
      setLoadError(null);
      setSubmitError(null);
      try {
        const res = await api.get<CwDashboardDetail>(
          `/api/services/cloudwatch/dashboards/${encodeURIComponent(targetName)}`
        );
        if (reqId !== reqRef.current) return;
        const raw = extractRawDashboardBody(res);
        const parsed = parseRootDashboardBody(raw);
        setDashboardName(res.dashboardName || targetName);
        setDashboardArn(res.dashboardArn || `arn:aws:cloudwatch::${accountId}:dashboard/${targetName}`);
        setJsonBody(raw);
        if (parsed.error) {
          setExtraRootProps({});
          setWidgets([]);
          setActiveTab('json');
          setTabSyncError(parsed.error);
        } else {
          setExtraRootProps(parsed.extraProps);
          setWidgets(parsed.widgets);
          setTabSyncError(null);
        }
      } catch (err: unknown) {
        if (reqId !== reqRef.current) return;
        setDashboardArn('');
        if (isAccessDeniedError(err) && err.denied) {
          setDenied(err.denied);
        } else {
          setLoadError(getErrorMessage(err, `Failed to load dashboard "${targetName}".`));
        }
      } finally {
        if (reqId === reqRef.current) {
          setLoading(false);
        }
      }
    },
    [accountId]
  );

  useEffect(() => {
    if (isEditMode) {
      setDashboardName(decodedRouteName);
      void loadExistingDashboard(decodedRouteName);
    } else {
      reqRef.current += 1;
      setLoading(false);
      setLoadError(null);
      setDenied(null);
      setDashboardArn('');
      setDashboardName('');
      setExtraRootProps({});
      setWidgets([]);
      setJsonBody(JSON.stringify({ widgets: [] }, null, 2));
      setNameError(null);
      setSubmitError(null);
      setSubmitAttempted(false);
      setTabSyncError(null);
      setActiveTab('visual');
    }
  }, [isEditMode, decodedRouteName, region, activePrincipal.arn, loadExistingDashboard]);

  const jsonParsed = useMemo(() => parseDashboardWidgets(jsonBody), [jsonBody]);
  const jsonByteLength = useMemo(() => utf8Encoder.encode(jsonBody).length, [jsonBody]);
  const jsonSizeError =
    jsonByteLength > MAX_DASHBOARD_BYTES
      ? `Dashboard body exceeds 256 KB UTF-8 limit (${formatBytes(jsonByteLength)}).`
      : null;
  const jsonError = jsonParsed.error || jsonSizeError;

  const liveNamePreviewError = useMemo(() => {
    if (!dashboardName && !submitAttempted) return null;
    return validateDashboardName(dashboardName);
  }, [dashboardName, submitAttempted]);

  const effectiveNameError = nameError || liveNamePreviewError;

  const handleTabChange = (nextTabId: string) => {
    const nextTab = nextTabId === 'json' ? 'json' : 'visual';
    if (nextTab === activeTab) return;

    if (nextTab === 'visual') {
      const parsed = parseRootDashboardBody(jsonBody);
      if (parsed.error) {
        setTabSyncError(
          `Fix JSON errors before switching to Visual builder: ${parsed.error}`
        );
        return;
      }
      setExtraRootProps(parsed.extraProps);
      setWidgets(parsed.widgets);
      setTabSyncError(null);
    } else {
      setTabSyncError(null);
    }
    setActiveTab(nextTab);
  };

  const handleAddWidget = (kind: Exclude<WidgetKind, 'custom'>) => {
    const nextWidget = buildDefaultWidget(kind, region, widgets.length);
    applyWidgets([...widgets, nextWidget]);
    setSubmitError(null);
  };

  const handleLoadSampleWidgets = () => {
    const sample = buildSampleDashboardBody(region);
    const sampleWidgets = Array.isArray(sample.widgets) ? sample.widgets : [];
    if (activeTab === 'json') {
      const parsed = parseRootDashboardBody(jsonBody);
      const nextExtra = parsed.error ? {} : parsed.extraProps;
      applyWidgets(sampleWidgets, nextExtra);
    } else {
      applyWidgets([...widgets, ...sampleWidgets]);
    }
    setSubmitError(null);
  };

  const handleMoveWidget = (index: number, delta: -1 | 1) => {
    const target = index + delta;
    if (target < 0 || target >= widgets.length) return;
    const next = [...widgets];
    const [moved] = next.splice(index, 1);
    next.splice(target, 0, moved);
    applyWidgets(next);
  };

  const handleRemoveWidget = (index: number) => {
    applyWidgets(widgets.filter((_, i) => i !== index));
  };

  const handleOpenEditWidget = (index: number) => {
    const widget = widgets[index];
    if (!widget) return;
    setEditDraft(createDraftFromWidget(widget, index, region));
    setEditDraftError(null);
  };

  const handleSaveWidgetEdit = () => {
    if (!editDraft) return;
    const target = widgets[editDraft.index];
    if (!target) {
      setEditDraft(null);
      return;
    }

    if (editDraft.kind === 'line' || editDraft.kind === 'number') {
      if (!editDraft.namespace.trim() || !editDraft.metricName.trim()) {
        setEditDraftError('Namespace and metric name are required.');
        return;
      }
      const existingProps = target.properties || {};
      const existingMetrics = Array.isArray(existingProps.metrics)
        ? [...existingProps.metrics]
        : [];
      const firstRow = existingMetrics[0];
      const nextFirstRow = Array.isArray(firstRow)
        ? [editDraft.namespace.trim(), editDraft.metricName.trim(), ...firstRow.slice(2)]
        : [editDraft.namespace.trim(), editDraft.metricName.trim()];
      if (existingMetrics.length > 0) {
        existingMetrics[0] = nextFirstRow;
      } else {
        existingMetrics.push(nextFirstRow);
      }

      const updated: CwDashboardWidget = {
        ...target,
        type: 'metric',
        properties: {
          ...existingProps,
          title: editDraft.title.trim() || undefined,
          view: editDraft.kind === 'number' ? 'singleValue' : 'timeSeries',
          region: editDraft.region.trim() || region,
          stat: editDraft.stat,
          period: Number(editDraft.period),
          metrics: existingMetrics,
        },
      };
      const next = widgets.map((w, i) => (i === editDraft.index ? updated : w));
      applyWidgets(next);
    } else if (editDraft.kind === 'log') {
      if (!editDraft.query.trim()) {
        setEditDraftError('Logs Insights query is required.');
        return;
      }
      const existingProps = target.properties || {};
      const updated: CwDashboardWidget = {
        ...target,
        type: 'log',
        properties: {
          ...existingProps,
          title: editDraft.title.trim() || undefined,
          region: editDraft.region.trim() || region,
          query: editDraft.query,
        },
      };
      const next = widgets.map((w, i) => (i === editDraft.index ? updated : w));
      applyWidgets(next);
    } else if (editDraft.kind === 'text') {
      if (!editDraft.markdown.trim()) {
        setEditDraftError('Markdown content is required.');
        return;
      }
      const existingProps = target.properties || {};
      const updated: CwDashboardWidget = {
        ...target,
        type: 'text',
        properties: {
          ...existingProps,
          title: editDraft.title.trim() || undefined,
          markdown: editDraft.markdown,
        },
      };
      const next = widgets.map((w, i) => (i === editDraft.index ? updated : w));
      applyWidgets(next);
    }

    setEditDraft(null);
    setEditDraftError(null);
  };

  const handleFormatJson = () => {
    const parsed = parseRootDashboardBody(jsonBody);
    if (parsed.error) {
      setTabSyncError(parsed.error);
      return;
    }
    const formatted = serializeDashboardBody(parsed.extraProps, parsed.widgets);
    setJsonBody(formatted);
    setExtraRootProps(parsed.extraProps);
    setWidgets(parsed.widgets);
    setTabSyncError(null);
  };

  const handleSaveDashboard = async () => {
    setSubmitAttempted(true);
    setSubmitError(null);
    setDenied(null);

    const trimmedName = dashboardName.trim();
    const validationNameError = validateDashboardName(trimmedName);
    setNameError(validationNameError);

    if (validationNameError) {
      setSubmitError(validationNameError);
      return;
    }

    const parsed = parseRootDashboardBody(jsonBody);
    if (parsed.error) {
      setSubmitError(`Invalid dashboard JSON: ${parsed.error}`);
      setTabSyncError(parsed.error);
      return;
    }

    if (jsonByteLength > MAX_DASHBOARD_BYTES) {
      const sizeMsg = `Dashboard body exceeds 256 KB UTF-8 limit (${formatBytes(jsonByteLength)}).`;
      setSubmitError(sizeMsg);
      return;
    }

    const gen = ctxGenRef.current;
    setSaving(true);
    try {
      const payload = JSON.parse(jsonBody) as Record<string, unknown>;
      await api.put<{ dashboardArn?: string }>(
        `/api/services/cloudwatch/dashboards/${encodeURIComponent(trimmedName)}`,
        { dashboardBody: payload }
      );
      if (gen !== ctxGenRef.current) return;
      addFlash({
        type: 'success',
        header: isEditMode ? 'Dashboard updated' : 'Dashboard created',
        content: `${trimmedName} (${parsed.widgets.length} widget(s), ${formatBytes(jsonByteLength)})`,
      });
      bumpRefresh();
      navigate('/cloudwatch/dashboards');
    } catch (err: unknown) {
      if (gen !== ctxGenRef.current) return;
      if (isAccessDeniedError(err) && err.denied) {
        setDenied(err.denied);
      } else {
        setSubmitError(getErrorMessage(err, 'Failed to save CloudWatch dashboard.'));
      }
    } finally {
      if (gen === ctxGenRef.current) {
        setSaving(false);
      }
    }
  };

  const resolvedArn =
    dashboardArn ||
    (DASHBOARD_NAME_RE.test(dashboardName.trim())
      ? `arn:aws:cloudwatch::${accountId}:dashboard/${dashboardName.trim()}`
      : '');

  const jsonTextareaFallback = (
    <SpaceBetween size="xs">
      <Alert type="warning" header="Syntax editor unavailable">
        Falling back to plain monospace JSON editor.
      </Alert>
      <Textarea
        value={jsonBody}
        onChange={({ detail }) => setJsonBody(detail.value)}
        rows={16}
        spellcheck={false}
        ariaLabel="Dashboard JSON source"
      />
    </SpaceBetween>
  );

  const editorActions = (
    <SpaceBetween direction="horizontal" size="xs">
      <Button
        variant="link"
        onClick={() => navigate('/cloudwatch/dashboards')}
      >
        Cancel
      </Button>
      <Button
        variant="primary"
        loading={saving}
        onClick={() => void handleSaveDashboard()}
      >
        {isEditMode ? 'Save changes' : 'Create dashboard'}
      </Button>
    </SpaceBetween>
  );

  return (
    <ContentLayout
      breadcrumbs={
        <BreadcrumbGroup
          items={[
            { text: 'CloudWatch', href: '/cloudwatch' },
            { text: 'Dashboards', href: '/cloudwatch/dashboards' },
            {
              text: isEditMode ? decodedRouteName : 'Create dashboard',
              href: isEditMode
                ? `/cloudwatch/dashboards/${encodeURIComponent(decodedRouteName)}`
                : '/cloudwatch/dashboards/create',
            },
          ]}
          onFollow={(e) => {
            e.preventDefault();
            navigate(e.detail.href);
          }}
        />
      }
      header={
        <Header
          variant="h1"
          description={
            isEditMode
              ? `Edit visual widgets or JSON source for ${decodedRouteName}. Dashboard ARNs are global; each widget specifies its own data region (default: ${region}).`
              : `Build a custom CloudWatch dashboard using visual widgets or JSON source. New widgets default to region ${region}.`
          }
          actions={!loading && !loadError && !(isEditMode && denied) ? editorActions : undefined}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="cloudwatch" size={28} />
            <span>{isEditMode ? `Edit dashboard: ${decodedRouteName}` : 'Create dashboard'}</span>
          </span>
        </Header>
      }
    >
      {loading ? (
        <Container>
          <Box padding="l" textAlign="center">
            <Spinner /> Loading dashboard definition...
          </Box>
        </Container>
      ) : isEditMode && (loadError || (denied && !dashboardArn)) ? (
        <SpaceBetween size="m">
          {denied && <AccessDeniedAlert denied={denied} />}
          {loadError && (
            <Alert type="error" header="Could not load dashboard">
              {loadError}
            </Alert>
          )}
          <Button onClick={() => navigate('/cloudwatch/dashboards')}>
            Back to dashboards
          </Button>
        </SpaceBetween>
      ) : (
        <Form actions={editorActions}>
          <SpaceBetween size="l">
            {denied && <AccessDeniedAlert denied={denied} />}
            {submitError && (
              <Alert type="error" header="Could not save dashboard">
                {submitError}
              </Alert>
            )}

            {/* Dashboard details */}
            <Container
              header={
                <Header
                  variant="h2"
                  description="Dashboard names are unique per AWS account."
                >
                  Dashboard details
                </Header>
              }
            >
              <SpaceBetween size="m">
                <FormField
                  label="Dashboard name"
                  constraintText={DASHBOARD_NAME_CONSTRAINT_TEXT}
                  errorText={effectiveNameError || undefined}
                >
                  <Input
                    value={dashboardName}
                    readOnly={isEditMode}
                    disabled={isEditMode}
                    placeholder="prod-api-health"
                    onChange={({ detail }) => {
                      setDashboardName(detail.value);
                      if (submitAttempted || nameError) {
                        setNameError(validateDashboardName(detail.value));
                      }
                    }}
                  />
                </FormField>

                {resolvedArn && (
                  <KeyValuePairs
                    columns={2}
                    items={[
                      {
                        label: 'Global dashboard ARN',
                        value: (
                          <CopyToClipboard
                            copyButtonAriaLabel="Copy dashboard ARN"
                            copyErrorText="ARN failed to copy"
                            copySuccessText="ARN copied"
                            textToCopy={resolvedArn}
                            variant="inline"
                          />
                        ),
                      },
                      {
                        label: 'Payload size',
                        value: `${formatBytes(jsonByteLength)} / 256 KB (${widgets.length} widget(s))`,
                      },
                    ]}
                  />
                )}
              </SpaceBetween>
            </Container>

            {/* Visual builder / JSON source tabs */}
            <Tabs
              activeTabId={activeTab}
              onChange={({ detail }) => handleTabChange(detail.activeTabId)}
              tabs={[
                {
                  id: 'visual',
                  label: `Visual builder (${widgets.length})`,
                  content: (
                    <SpaceBetween size="m">
                      {/* Add widget section */}
                      <Container
                        header={
                          <Header
                            variant="h2"
                            description={`Click any widget type to append it to your dashboard (default widget region: ${region}).`}
                            actions={
                              <Button onClick={handleLoadSampleWidgets}>
                                Add sample widgets
                              </Button>
                            }
                          >
                            Add widget
                          </Header>
                        }
                      >
                        <ColumnLayout columns={4} variant="text-grid">
                          <WidgetAddCard
                            title="Line metric"
                            description="Time-series trend chart for CloudWatch metrics (Average, Sum, Max, Min)."
                            badge="metric · line"
                            badgeColor="blue"
                            onAdd={() => handleAddWidget('line')}
                          />
                          <WidgetAddCard
                            title="Number / KPI"
                            description="Single-value headline metric for latency, errors, or throughput."
                            badge="metric · kpi"
                            badgeColor="severity-medium"
                            onAdd={() => handleAddWidget('number')}
                          />
                          <WidgetAddCard
                            title="Logs table"
                            description="Embed a CloudWatch Logs Insights query table directly in the layout."
                            badge="log"
                            badgeColor="green"
                            onAdd={() => handleAddWidget('log')}
                          />
                          <WidgetAddCard
                            title="Text / Markdown"
                            description="Add runbook instructions, ownership notes, or incident links."
                            badge="text"
                            badgeColor="grey"
                            onAdd={() => handleAddWidget('text')}
                          />
                        </ColumnLayout>
                      </Container>

                      {/* Live widget grid preview */}
                      <Container
                        header={
                          <Header
                            variant="h2"
                            counter={`(${widgets.length})`}
                            description="Reorder, configure, or remove widgets. Layout coordinates (24-column grid) update automatically and sync to JSON source."
                          >
                            Widget grid preview
                          </Header>
                        }
                      >
                        {widgets.length === 0 ? (
                          <div className="sim-empty-centered">
                            <strong>No widgets configured yet</strong>
                            <Box variant="small" color="text-body-secondary">
                              Add a Line metric, Number / KPI, Logs table, or Text widget above — or start with a sample layout.
                            </Box>
                            <Button onClick={handleLoadSampleWidgets}>
                              Add sample widgets
                            </Button>
                          </div>
                        ) : (
                          <div
                            style={{
                              display: 'grid',
                              gridTemplateColumns: 'repeat(2, minmax(0, 1fr))',
                              gap: '12px',
                            }}
                          >
                            {widgets.map((widget, idx) => {
                              const kind = getWidgetKind(widget);
                              const spanFull = kind === 'text' || (widget.width ?? 12) >= 18;
                              const props = widget.properties || {};
                              const primaryMetric = extractPrimaryMetric(widget);
                              const widgetRegion =
                                typeof props.region === 'string' && props.region
                                  ? props.region
                                  : region;
                              const statLabel = normalizeStat(props.stat);
                              const periodLabel = `${normalizePeriod(props.period)}s`;

                              return (
                                <div
                                  key={`${kind}-${idx}`}
                                  style={{
                                    gridColumn: spanFull ? '1 / -1' : 'span 1',
                                    border: '1px solid var(--sim-border-color)',
                                    borderRadius: '8px',
                                    padding: '14px',
                                    display: 'flex',
                                    flexDirection: 'column',
                                    justifyContent: 'space-between',
                                    gap: '10px',
                                    background: 'var(--sim-surface-subtle)',
                                  }}
                                >
                                  <div
                                    style={{
                                      display: 'flex',
                                      justifyContent: 'space-between',
                                      alignItems: 'flex-start',
                                      gap: '8px',
                                      flexWrap: 'wrap',
                                    }}
                                  >
                                    <SpaceBetween size="xxxs">
                                      <Box fontWeight="bold" fontSize="body-m">
                                        {getWidgetTitle(widget, idx)}
                                      </Box>
                                      <Badge color={getWidgetBadgeColor(kind)}>
                                        {getWidgetKindLabel(kind)}
                                      </Badge>
                                    </SpaceBetween>
                                    <SpaceBetween direction="horizontal" size="xxs">
                                      <Button
                                        iconName="angle-up"
                                        variant="icon"
                                        ariaLabel={`Move widget ${idx + 1} up`}
                                        disabled={idx === 0}
                                        onClick={() => handleMoveWidget(idx, -1)}
                                      />
                                      <Button
                                        iconName="angle-down"
                                        variant="icon"
                                        ariaLabel={`Move widget ${idx + 1} down`}
                                        disabled={idx === widgets.length - 1}
                                        onClick={() => handleMoveWidget(idx, 1)}
                                      />
                                      <Button
                                        variant="inline-link"
                                        onClick={() => handleOpenEditWidget(idx)}
                                      >
                                        Edit
                                      </Button>
                                      <Button
                                        variant="inline-link"
                                        onClick={() => handleRemoveWidget(idx)}
                                      >
                                        Remove
                                      </Button>
                                    </SpaceBetween>
                                  </div>

                                  {/* Kind-specific preview */}
                                  {kind === 'line' && (
                                    <SpaceBetween size="xs">
                                      <svg
                                        viewBox="0 0 280 56"
                                        width="100%"
                                        height="56"
                                        aria-hidden="true"
                                        style={{
                                          display: 'block',
                                          borderRadius: '4px',
                                          border: '1px solid var(--sim-border-color)',
                                          background: mode === Mode.Dark ? '#161d26' : '#ffffff',
                                        }}
                                      >
                                        <line x1="0" y1="14" x2="280" y2="14" stroke="#87959633" />
                                        <line x1="0" y1="28" x2="280" y2="28" stroke="#87959633" />
                                        <line x1="0" y1="42" x2="280" y2="42" stroke="#87959633" />
                                        <polyline
                                          fill="none"
                                          stroke="#0972d3"
                                          strokeWidth="2"
                                          points="8,42 46,35 84,38 122,22 160,26 198,16 236,24 272,18"
                                        />
                                      </svg>
                                      <Box fontSize="body-s" color="text-body-secondary">
                                        <code>
                                          {primaryMetric.namespace} / {primaryMetric.metricName}
                                        </code>
                                        {primaryMetric.expressionCount > 1
                                          ? ` (+${primaryMetric.expressionCount - 1} more)`
                                          : ''}{' '}
                                        · {statLabel} · {periodLabel} · layout preview
                                      </Box>
                                    </SpaceBetween>
                                  )}

                                  {kind === 'number' && (
                                    <div
                                      style={{
                                        border: '1px solid var(--sim-border-color)',
                                        borderRadius: '6px',
                                        padding: '10px 12px',
                                        background: mode === Mode.Dark ? '#161d26' : '#ffffff',
                                      }}
                                    >
                                      <Box fontSize="display-l" fontWeight="bold">
                                        —
                                      </Box>
                                      <Box fontSize="body-s" color="text-body-secondary">
                                        <code>
                                          {primaryMetric.namespace} / {primaryMetric.metricName}
                                        </code>{' '}
                                        · {statLabel} · {periodLabel}
                                      </Box>
                                    </div>
                                  )}

                                  {kind === 'log' && (
                                    <pre
                                      style={{
                                        margin: 0,
                                        padding: '10px',
                                        borderRadius: '6px',
                                        border: '1px solid var(--sim-border-color)',
                                        background: mode === Mode.Dark ? '#161d26' : '#ffffff',
                                        fontSize: '12px',
                                        fontFamily: 'monospace',
                                        whiteSpace: 'pre-wrap',
                                        overflowWrap: 'anywhere',
                                      }}
                                    >
                                      {typeof props.query === 'string' && props.query.trim()
                                        ? props.query
                                        : '(No query configured)'}
                                    </pre>
                                  )}

                                  {kind === 'text' && (
                                    <div
                                      style={{
                                        padding: '10px 12px',
                                        borderRadius: '6px',
                                        border: '1px solid var(--sim-border-color)',
                                        background: mode === Mode.Dark ? '#161d26' : '#ffffff',
                                        fontSize: '13px',
                                        whiteSpace: 'pre-wrap',
                                        overflowWrap: 'anywhere',
                                      }}
                                    >
                                      {typeof props.markdown === 'string' && props.markdown.trim()
                                        ? props.markdown
                                        : '(Empty markdown block)'}
                                    </div>
                                  )}

                                  {kind === 'custom' && (
                                    <Box fontSize="body-s" color="text-body-secondary">
                                      Custom widget type (<code>{widget.type || 'unknown'}</code>).
                                      Switch to the <strong>JSON source</strong> tab to edit raw properties.
                                    </Box>
                                  )}

                                  <Box fontSize="body-s" color="text-body-secondary">
                                    Size: {widget.width ?? 12} × {widget.height ?? 6} · Pos: (
                                    {widget.x ?? 0}, {widget.y ?? 0})
                                    {kind !== 'text' ? ` · Region: ${widgetRegion}` : ''}
                                  </Box>
                                </div>
                              );
                            })}
                          </div>
                        )}
                      </Container>
                    </SpaceBetween>
                  ),
                },
                {
                  id: 'json',
                  label: 'JSON source',
                  content: (
                    <Container
                      header={
                        <Header
                          variant="h2"
                          description="Edit the raw CloudWatch dashboard JSON body directly. Switch back to Visual builder to preview parsed widgets."
                          actions={
                            <SpaceBetween direction="horizontal" size="xs">
                              <Button onClick={handleLoadSampleWidgets}>
                                Load sample widgets
                              </Button>
                              <Button onClick={handleFormatJson}>
                                Format JSON
                              </Button>
                            </SpaceBetween>
                          }
                        >
                          Dashboard JSON body
                        </Header>
                      }
                    >
                      <SpaceBetween size="s">
                        {tabSyncError && (
                          <Alert type="error" header="JSON validation error">
                            {tabSyncError}
                          </Alert>
                        )}

                        <AceEditorErrorBoundary fallback={jsonTextareaFallback}>
                          <Suspense
                            fallback={
                              <Box padding="l" textAlign="center">
                                <Spinner /> Loading JSON editor...
                              </Box>
                            }
                          >
                            <LazyAceEditor
                              value={jsonBody}
                              onChange={(val) => {
                                setJsonBody(val);
                                if (tabSyncError) setTabSyncError(null);
                              }}
                              dark={mode === Mode.Dark}
                              height="420px"
                              language="json"
                            />
                          </Suspense>
                        </AceEditorErrorBoundary>

                        {jsonError ? (
                          <Alert type="error" header="Invalid dashboard JSON">
                            {jsonError}
                          </Alert>
                        ) : (
                          <Box fontSize="body-s" color="text-body-secondary">
                            Valid JSON · {jsonParsed.widgets.length} widget(s) detected ·{' '}
                            {formatBytes(jsonByteLength)} / 256 KB
                          </Box>
                        )}
                      </SpaceBetween>
                    </Container>
                  ),
                },
              ]}
            />
          </SpaceBetween>
        </Form>
      )}

      {/* Edit Widget Modal */}
      <Modal
        visible={Boolean(editDraft)}
        size="medium"
        onDismiss={() => {
          setEditDraft(null);
          setEditDraftError(null);
        }}
        header={
          editDraft
            ? `Edit ${getWidgetKindLabel(editDraft.kind)} widget`
            : 'Edit widget'
        }
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button
                variant="link"
                onClick={() => {
                  setEditDraft(null);
                  setEditDraftError(null);
                }}
              >
                Cancel
              </Button>
              {editDraft?.kind !== 'custom' ? (
                <Button variant="primary" onClick={handleSaveWidgetEdit}>
                  Apply changes
                </Button>
              ) : (
                <Button
                  variant="primary"
                  onClick={() => {
                    setEditDraft(null);
                    setEditDraftError(null);
                    setActiveTab('json');
                  }}
                >
                  Open JSON source
                </Button>
              )}
            </SpaceBetween>
          </Box>
        }
      >
        {editDraft && (
          <SpaceBetween size="m">
            {editDraftError && (
              <Alert type="error">{editDraftError}</Alert>
            )}

            {editDraft.kind === 'custom' ? (
              <Alert type="info">
                This widget uses a custom type that cannot be edited via the visual form. Use the
                <strong> JSON source</strong> tab to modify its properties safely.
              </Alert>
            ) : (
              <>
                <FormField label="Widget title">
                  <Input
                    value={editDraft.title}
                    placeholder="e.g. API Latency (p95)"
                    onChange={({ detail }) =>
                      setEditDraft({ ...editDraft, title: detail.value })
                    }
                  />
                </FormField>

                {(editDraft.kind === 'line' || editDraft.kind === 'number') && (
                  <>
                    <ColumnLayout columns={2}>
                      <FormField label="Namespace">
                        <Input
                          value={editDraft.namespace}
                          placeholder="Custom/App"
                          onChange={({ detail }) =>
                            setEditDraft({ ...editDraft, namespace: detail.value })
                          }
                        />
                      </FormField>
                      <FormField label="Metric name">
                        <Input
                          value={editDraft.metricName}
                          placeholder="RequestLatency"
                          onChange={({ detail }) =>
                            setEditDraft({ ...editDraft, metricName: detail.value })
                          }
                        />
                      </FormField>
                    </ColumnLayout>

                    <ColumnLayout columns={3}>
                      <FormField label="Statistic">
                        <Select
                          selectedOption={
                            STAT_OPTIONS.find((o) => o.value === editDraft.stat) || STAT_OPTIONS[0]
                          }
                          options={STAT_OPTIONS}
                          onChange={({ detail }) =>
                            setEditDraft({
                              ...editDraft,
                              stat: (detail.selectedOption.value as MetricStat) || 'Average',
                            })
                          }
                        />
                      </FormField>
                      <FormField label="Period">
                        <Select
                          selectedOption={
                            PERIOD_OPTIONS.find((o) => o.value === editDraft.period) ||
                            PERIOD_OPTIONS[0]
                          }
                          options={PERIOD_OPTIONS}
                          onChange={({ detail }) =>
                            setEditDraft({
                              ...editDraft,
                              period: (detail.selectedOption.value as MetricPeriod) || '60',
                            })
                          }
                        />
                      </FormField>
                      <FormField label="Widget region">
                        <Input
                          value={editDraft.region}
                          placeholder={region}
                          onChange={({ detail }) =>
                            setEditDraft({ ...editDraft, region: detail.value })
                          }
                        />
                      </FormField>
                    </ColumnLayout>
                  </>
                )}

                {editDraft.kind === 'log' && (
                  <>
                    <FormField label="Logs Insights query">
                      <Textarea
                        value={editDraft.query}
                        rows={5}
                        spellcheck={false}
                        placeholder="fields @timestamp, @message | sort @timestamp desc | limit 20"
                        onChange={({ detail }) =>
                          setEditDraft({ ...editDraft, query: detail.value })
                        }
                      />
                    </FormField>
                    <FormField label="Widget region">
                      <Input
                        value={editDraft.region}
                        placeholder={region}
                        onChange={({ detail }) =>
                          setEditDraft({ ...editDraft, region: detail.value })
                        }
                      />
                    </FormField>
                  </>
                )}

                {editDraft.kind === 'text' && (
                  <FormField
                    label="Markdown runbook content"
                    description="Supports plain text and Markdown headings/lists."
                  >
                    <Textarea
                      value={editDraft.markdown}
                      rows={6}
                      placeholder="## Runbook"
                      onChange={({ detail }) =>
                        setEditDraft({ ...editDraft, markdown: detail.value })
                      }
                    />
                  </FormField>
                )}
              </>
            )}
          </SpaceBetween>
        )}
      </Modal>
    </ContentLayout>
  );
}

interface WidgetAddCardProps {
  title: string;
  description: string;
  badge: string;
  badgeColor: 'blue' | 'severity-medium' | 'green' | 'grey';
  onAdd: () => void;
}

function WidgetAddCard({ title, description, badge, badgeColor, onAdd }: WidgetAddCardProps) {
  return (
    <div
      style={{
        border: '1px solid var(--sim-border-color)',
        borderRadius: '8px',
        padding: '12px',
        display: 'flex',
        flexDirection: 'column',
        justifyContent: 'space-between',
        gap: '10px',
        height: '100%',
        background: 'var(--sim-surface-subtle)',
      }}
    >
      <SpaceBetween size="xxs">
        <div
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            gap: '6px',
          }}
        >
          <Box fontWeight="bold" fontSize="body-m">
            {title}
          </Box>
          <Badge color={badgeColor}>{badge}</Badge>
        </div>
        <Box fontSize="body-s" color="text-body-secondary">
          {description}
        </Box>
      </SpaceBetween>
      <Box>
        <Button iconName="add-plus" fullWidth onClick={onAdd}>
          Add {title}
        </Button>
      </Box>
    </div>
  );
}
