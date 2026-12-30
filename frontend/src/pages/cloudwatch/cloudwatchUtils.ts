import { ApiError } from '../../api/client';
import type {
  CwDashboardBody,
  CwDashboardDetail,
  CwDashboardWidget,
  CwTagItem,
} from '../../api/types';

export const DASHBOARD_NAME_RE = /^[a-zA-Z0-9_-]{1,255}$/;
export const MAX_DASHBOARD_BYTES = 256 * 1024;
export const DASHBOARD_NAME_CONSTRAINT_TEXT =
  '1–255 characters: letters, numbers, hyphens (-), and underscores (_). No spaces or dots.';

export interface TimeRangeOption {
  id: string;
  label: string;
  hours: number;
}

export const TIME_RANGES: TimeRangeOption[] = [
  { id: '1h', label: '1h', hours: 1 },
  { id: '3h', label: '3h', hours: 3 },
  { id: '12h', label: '12h', hours: 12 },
  { id: '1d', label: '1d', hours: 24 },
  { id: '1w', label: '1w', hours: 24 * 7 },
];

export const RETENTION_OPTIONS = [
  { label: 'Never expire', value: '' },
  { label: '1 day', value: '1' },
  { label: '3 days', value: '3' },
  { label: '5 days', value: '5' },
  { label: '7 days', value: '7' },
  { label: '14 days', value: '14' },
  { label: '30 days', value: '30' },
  { label: '60 days', value: '60' },
  { label: '90 days', value: '90' },
  { label: '120 days', value: '120' },
  { label: '180 days', value: '180' },
  { label: '365 days', value: '365' },
  { label: '400 days', value: '400' },
  { label: '545 days', value: '545' },
  { label: '731 days (2 years)', value: '731' },
  { label: '1096 days (3 years)', value: '1096' },
  { label: '1827 days (5 years)', value: '1827' },
  { label: '2192 days (6 years)', value: '2192' },
  { label: '2557 days (7 years)', value: '2557' },
  { label: '2922 days (8 years)', value: '2922' },
  { label: '3288 days (9 years)', value: '3288' },
  { label: '3653 days (10 years)', value: '3653' },
];

export function buildSampleDashboardBody(region: string): CwDashboardBody {
  return {
    widgets: [
      {
        type: 'metric',
        x: 0,
        y: 0,
        width: 12,
        height: 6,
        properties: {
          title: 'API Request Latency & Errors',
          view: 'timeSeries',
          region,
          stat: 'Average',
          period: 60,
          metrics: [
            ['Custom/App', 'RequestLatency'],
            ['.', 'ErrorCount', { stat: 'Sum' }],
          ],
        },
      },
      {
        type: 'log',
        x: 12,
        y: 0,
        width: 12,
        height: 6,
        properties: {
          title: 'Recent Error Logs',
          region,
          query:
            'fields @timestamp, @message | filter @message like /ERROR/ | sort @timestamp desc | limit 20',
        },
      },
      {
        type: 'metric',
        x: 0,
        y: 6,
        width: 6,
        height: 3,
        properties: {
          title: 'Error Count (KPI)',
          view: 'singleValue',
          region,
          stat: 'Sum',
          period: 300,
          metrics: [['Custom/App', 'ErrorCount']],
        },
      },
      {
        type: 'text',
        x: 6,
        y: 6,
        width: 18,
        height: 3,
        properties: {
          title: 'Operational Runbook',
          markdown:
            '## Operational Runbook\nVerify active alarms, inspect Logs Insights error spikes, and validate upstream health.',
        },
      },
    ],
  };
}

export const SAMPLE_DASHBOARD_BODY: CwDashboardBody = buildSampleDashboardBody('us-east-1');

export function isForbiddenError(err: unknown): boolean {
  return (
    (isAccessDeniedError(err) && Boolean(err.denied)) ||
    (err instanceof ApiError && err.status === 403)
  );
}

export function extractRawDashboardBody(detail: CwDashboardDetail): string {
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

export function getWidgetTitle(widget: CwDashboardWidget, idx: number): string {
  const props = widget.properties;
  if (props && typeof props.title === 'string' && props.title.trim()) {
    return props.title.trim();
  }
  return `Widget ${idx + 1}`;
}

export function getWidgetSubtitle(widget: CwDashboardWidget): string {
  const props = widget.properties;
  if (!props) return 'No properties configured';
  if (widget.type === 'metric' && Array.isArray(props.metrics)) {
    const view = props.view === 'singleValue' ? 'Number / KPI' : 'Line chart';
    return `${view} · ${props.metrics.length} metric expression(s)`;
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

export function autoLayoutDashboardWidgets(widgets: CwDashboardWidget[]): CwDashboardWidget[] {
  let cursorX = 0;
  let cursorY = 0;
  let rowHeight = 0;

  return widgets.map((widget) => {
    const isNumber = widget.type === 'metric' && widget.properties?.view === 'singleValue';
    const isText = widget.type === 'text';
    const defaultWidth = isText ? 24 : isNumber ? 6 : 12;
    const defaultHeight = isText || isNumber ? 3 : 6;

    const rawWidth =
      typeof widget.width === 'number' && Number.isFinite(widget.width)
        ? Math.min(24, Math.max(1, Math.round(widget.width)))
        : defaultWidth;
    const rawHeight =
      typeof widget.height === 'number' && Number.isFinite(widget.height)
        ? Math.min(1000, Math.max(1, Math.round(widget.height)))
        : defaultHeight;

    if (cursorX + rawWidth > 24) {
      cursorX = 0;
      cursorY += rowHeight;
      rowHeight = 0;
    }

    const positioned: CwDashboardWidget = {
      ...widget,
      x: cursorX,
      y: cursorY,
      width: rawWidth,
      height: rawHeight,
    };

    cursorX += rawWidth;
    rowHeight = Math.max(rowHeight, rawHeight);
    if (cursorX >= 24) {
      cursorX = 0;
      cursorY += rowHeight;
      rowHeight = 0;
    }

    return positioned;
  });
}

export function formatBytes(bytes: number | null | undefined): string {
  if (!bytes || bytes <= 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export function formatEpochMs(ms: number | null | undefined): string {
  if (!ms) return '—';
  try {
    return new Date(ms).toLocaleString();
  } catch {
    return String(ms);
  }
}

export function formatTimestamp(value: string | null | undefined): string {
  if (!value) return '—';
  try {
    const dt = new Date(value);
    if (Number.isNaN(dt.getTime())) return value;
    return dt.toLocaleString();
  } catch {
    return value;
  }
}

export function getErrorMessage(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message) return err.message;
  return fallback;
}

export function isAccessDeniedError(err: unknown): err is ApiError {
  return err instanceof ApiError && Boolean(err.denied);
}

export function parseDashboardWidgets(raw: string): {
  widgets: CwDashboardWidget[];
  error: string | null;
} {
  if (!raw.trim()) {
    return { widgets: [], error: 'Dashboard body cannot be empty.' };
  }
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return { widgets: [], error: 'Dashboard body must be a JSON object.' };
    }
    const obj = parsed as Record<string, unknown>;
    if (!('widgets' in obj) || obj.widgets === undefined) {
      return { widgets: [], error: null };
    }
    if (!Array.isArray(obj.widgets)) {
      return { widgets: [], error: '"widgets" must be an array.' };
    }
    const widgets = obj.widgets.filter(
      (item): item is CwDashboardWidget =>
        typeof item === 'object' && item !== null && !Array.isArray(item)
    );
    return { widgets, error: null };
  } catch (e: unknown) {
    return { widgets: [], error: getErrorMessage(e, 'Invalid JSON syntax.') };
  }
}

export function sanitizeTags(tags: CwTagItem[]): CwTagItem[] {
  return tags
    .map((t) => ({ Key: t.Key.trim(), Value: t.Value }))
    .filter((t) => t.Key.length > 0);
}
