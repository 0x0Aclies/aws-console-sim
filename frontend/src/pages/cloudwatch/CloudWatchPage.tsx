import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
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
import Select from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Spinner from '@cloudscape-design/components/spinner';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table from '@cloudscape-design/components/table';
import Tabs from '@cloudscape-design/components/tabs';
import TextFilter from '@cloudscape-design/components/text-filter';
import Textarea from '@cloudscape-design/components/textarea';
import { useLocation, useNavigate } from 'react-router-dom';
import { api, ApiError } from '../../api/client';
import type {
  AccessDeniedDetail,
  CwAlarm,
  CwFilterEventsResponse,
  CwLogEvent,
  CwLogGroup,
  CwLogStream,
  CwMetric,
  CwMetricDatapoint,
  CwMetricFilterItem,
  CwMetricFiltersResponse,
  CwSubscriptionFilterItem,
  CwSubscriptionFiltersResponse,
  CwTagItem,
  CwTagsResponse,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';
import {
  formatBytes,
  formatEpochMs,
  getErrorMessage,
  isAccessDeniedError,
  RETENTION_OPTIONS,
  sanitizeTags,
  TIME_RANGES,
} from './cloudwatchUtils';

const FILTER_LIMIT_OPTIONS = [
  { label: '50 events', value: '50' },
  { label: '100 events', value: '100' },
  { label: '250 events', value: '250' },
  { label: '500 events', value: '500' },
];

const MAX_TAGS = 50;
const MAX_TAG_KEY_LEN = 128;
const MAX_TAG_VAL_LEN = 256;

interface EditableTag extends CwTagItem {
  id: string;
}

let nextTagRowId = 1;

function createTagRow(key = '', value = ''): EditableTag {
  return { id: `tag-row-${nextTagRowId++}`, Key: key, Value: value };
}

function normalizeTags(tags: CwTagItem[]): CwTagItem[] {
  const map = new Map<string, string>();
  for (const t of tags) {
    const k = t.Key.trim();
    if (!k) continue;
    map.set(k, t.Value);
  }
  return Array.from(map.entries())
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([Key, Value]) => ({ Key, Value }));
}

function validateEditableTags(tags: EditableTag[]): {
  errors: string[];
  blankKeyCount: number;
} {
  const errors: string[] = [];
  if (tags.length > MAX_TAGS) {
    errors.push(`Maximum of ${MAX_TAGS} tags allowed (currently ${tags.length}).`);
  }
  let blankKeyCount = 0;
  let keyTooLong = false;
  let valTooLong = false;
  for (const t of tags) {
    const k = t.Key.trim();
    if (k.length === 0) {
      blankKeyCount += 1;
    } else if (k.length > MAX_TAG_KEY_LEN) {
      keyTooLong = true;
    }
    if (t.Value.length > MAX_TAG_VAL_LEN) {
      valTooLong = true;
    }
  }
  if (keyTooLong) {
    errors.push(`Tag keys must be ${MAX_TAG_KEY_LEN} characters or fewer.`);
  }
  if (valTooLong) {
    errors.push(`Tag values must be ${MAX_TAG_VAL_LEN} characters or fewer.`);
  }
  return { errors, blankKeyCount };
}

function isForbiddenError(err: unknown): boolean {
  return (isAccessDeniedError(err) && Boolean(err.denied)) || (err instanceof ApiError && err.status === 403);
}

function alarmStateIndicator(state: string) {
  if (state === 'OK') return <StatusIndicator type="success">OK</StatusIndicator>;
  if (state === 'ALARM') return <StatusIndicator type="error">ALARM</StatusIndicator>;
  return <StatusIndicator type="warning">INSUFFICIENT_DATA</StatusIndicator>;
}

function TagEditorRows({
  tags,
  onChange,
  disabled,
}: {
  tags: EditableTag[];
  onChange: (next: EditableTag[]) => void;
  disabled?: boolean;
}) {
  const validation = validateEditableTags(tags);
  return (
    <SpaceBetween size="xs">
      {validation.errors.length > 0 && (
        <Alert type="error">
          {validation.errors.map((err, i) => (
            <div key={i}>{err}</div>
          ))}
        </Alert>
      )}
      {validation.blankKeyCount > 0 && (
        <Alert type="warning">
          {validation.blankKeyCount} tag row(s) have a blank key and will be ignored when saving.
        </Alert>
      )}
      {tags.length === 0 ? (
        <Box variant="small" color="text-body-secondary">
          No tags configured. Click Add tag to attach key-value metadata.
        </Box>
      ) : (
        tags.map((tag) => (
          <div
            key={tag.id}
            style={{
              display: 'grid',
              gridTemplateColumns: 'minmax(140px, 1fr) minmax(140px, 1fr) auto',
              gap: '8px',
              alignItems: 'center',
            }}
          >
            <Input
              value={tag.Key}
              disabled={disabled}
              invalid={tag.Key.trim().length > MAX_TAG_KEY_LEN}
              placeholder="Key (1–128 chars)"
              onChange={({ detail }) => {
                const next = tags.map((t) => (t.id === tag.id ? { ...t, Key: detail.value } : t));
                onChange(next);
              }}
            />
            <Input
              value={tag.Value}
              disabled={disabled}
              invalid={tag.Value.length > MAX_TAG_VAL_LEN}
              placeholder="Value (0–256 chars)"
              onChange={({ detail }) => {
                const next = tags.map((t) => (t.id === tag.id ? { ...t, Value: detail.value } : t));
                onChange(next);
              }}
            />
            <Button
              wrapText={false}
              disabled={disabled}
              onClick={() => onChange(tags.filter((t) => t.id !== tag.id))}
            >
              Remove
            </Button>
          </div>
        ))
      )}
      <Box>
        <SpaceBetween direction="horizontal" size="xs" alignItems="center">
          <Button
            wrapText={false}
            disabled={disabled || tags.length >= MAX_TAGS}
            onClick={() => onChange([...tags, createTagRow()])}
          >
            Add tag
          </Button>
          <Box variant="small" color="text-body-secondary">
            {tags.length} / {MAX_TAGS} tags
          </Box>
        </SpaceBetween>
      </Box>
    </SpaceBetween>
  );
}

export default function CloudWatchPage() {
  const { region, activePrincipal, refreshNonce, bumpRefresh, addFlash } = useConsole();
  const location = useLocation();
  const navigate = useNavigate();

  const view = useMemo((): 'logs' | 'alarms' | 'metrics' => {
    const seg = location.pathname.split('/')[2] || '';
    if (seg === 'alarms' || seg === 'metrics') return seg;
    return 'logs';
  }, [location.pathname]);

  const [rangeId, setRangeId] = useState('3h');
  const [loading, setLoading] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);

  const [logGroups, setLogGroups] = useState<CwLogGroup[]>([]);
  const [alarms, setAlarms] = useState<CwAlarm[]>([]);
  const [metrics, setMetrics] = useState<CwMetric[]>([]);

  // Log groups state
  const [lgFilter, setLgFilter] = useState('');
  const [selLogGroups, setSelLogGroups] = useState<CwLogGroup[]>([]);
  const [createLgOpen, setCreateLgOpen] = useState(false);
  const [createLgBusy, setCreateLgBusy] = useState(false);
  const [newLgName, setNewLgName] = useState('/aws/app/service');
  const [newLgRetention, setNewLgRetention] = useState('30');
  const [deleteLgOpen, setDeleteLgOpen] = useState(false);
  const [deleteLgBusy, setDeleteLgBusy] = useState(false);
  const [retentionModalOpen, setRetentionModalOpen] = useState(false);
  const [editRetentionValue, setEditRetentionValue] = useState('');
  const [retentionSaving, setRetentionSaving] = useState(false);

  // Log group detail tabs & aux state
  const [lgTab, setLgTab] = useState('streams');
  const [auxLoading, setAuxLoading] = useState(false);
  const [filterLoading, setFilterLoading] = useState(false);
  const [streams, setStreams] = useState<CwLogStream[]>([]);
  const [selStream, setSelStream] = useState<string>('');
  const [createStreamOpen, setCreateStreamOpen] = useState(false);
  const [createStreamBusy, setCreateStreamBusy] = useState(false);
  const [newStreamName, setNewStreamName] = useState('');
  const [deleteStreamTarget, setDeleteStreamTarget] = useState<string | null>(null);
  const [deleteStreamBusy, setDeleteStreamBusy] = useState(false);

  // Log events filter state
  const [putEventsOpen, setPutEventsOpen] = useState(false);
  const [putEventsBusy, setPutEventsBusy] = useState(false);
  const [eventMessages, setEventMessages] = useState('');
  const [eventFilterPattern, setEventFilterPattern] = useState('');
  const [eventLimit, setEventLimit] = useState('100');
  const [filteredEvents, setFilteredEvents] = useState<CwLogEvent[]>([]);
  const [eventsLoaded, setEventsLoaded] = useState(false);

  // Metric filters state
  const [metricFilters, setMetricFilters] = useState<CwMetricFilterItem[]>([]);
  const [metricFiltersError, setMetricFiltersError] = useState<string | null>(null);
  const [createMfOpen, setCreateMfOpen] = useState(false);
  const [mfName, setMfName] = useState('');
  const [mfPattern, setMfPattern] = useState('ERROR');
  const [mfNamespace, setMfNamespace] = useState('Custom/Logs');
  const [mfMetricName, setMfMetricName] = useState('ErrorCount');
  const [mfMetricValue, setMfMetricValue] = useState('1');
  const [mfSaving, setMfSaving] = useState(false);
  const [deleteMfTarget, setDeleteMfTarget] = useState<string | null>(null);
  const [deleteMfBusy, setDeleteMfBusy] = useState(false);

  // Subscription filters state
  const [subscriptionFilters, setSubscriptionFilters] = useState<CwSubscriptionFilterItem[]>([]);
  const [subscriptionFiltersError, setSubscriptionFiltersError] = useState<string | null>(null);

  // Log group tags state
  const [lgTags, setLgTags] = useState<EditableTag[]>([]);
  const [lgTagsStatus, setLgTagsStatus] = useState<'idle' | 'loading' | 'loaded' | 'error'>('idle');
  const [lgTagsError, setLgTagsError] = useState<string | null>(null);
  const [lgTagsDenied, setLgTagsDenied] = useState<AccessDeniedDetail | null>(null);
  const [lgTagsSaving, setLgTagsSaving] = useState(false);

  // Alarms state
  const [alarmFilter, setAlarmFilter] = useState('');
  const [alarmStateFilter, setAlarmStateFilter] = useState<
    'ALL' | 'OK' | 'ALARM' | 'INSUFFICIENT_DATA'
  >('ALL');
  const [selAlarms, setSelAlarms] = useState<CwAlarm[]>([]);
  const [createAlarmOpen, setCreateAlarmOpen] = useState(false);
  const [createAlarmBusy, setCreateAlarmBusy] = useState(false);
  const [newAlarmName, setNewAlarmName] = useState('');
  const [newAlarmNamespace, setNewAlarmNamespace] = useState('Custom/App');
  const [newAlarmMetric, setNewAlarmMetric] = useState('ErrorCount');
  const [newAlarmStat, setNewAlarmStat] = useState('Average');
  const [newAlarmOp, setNewAlarmOp] = useState('GreaterThanThreshold');
  const [newAlarmThreshold, setNewAlarmThreshold] = useState('1');
  const [newAlarmPeriod, setNewAlarmPeriod] = useState('60');
  const [newAlarmEvalPeriods, setNewAlarmEvalPeriods] = useState('1');
  const [newAlarmDesc, setNewAlarmDesc] = useState('');
  const [setStateOpen, setSetStateOpen] = useState(false);
  const [targetAlarmState, setTargetAlarmState] = useState<'OK' | 'ALARM' | 'INSUFFICIENT_DATA'>(
    'ALARM'
  );
  const [targetAlarmReason, setTargetAlarmReason] = useState(
    'Manual state transition from Console'
  );
  const [stateSaving, setStateSaving] = useState(false);
  const [deleteAlarmOpen, setDeleteAlarmOpen] = useState(false);
  const [deleteAlarmBusy, setDeleteAlarmBusy] = useState(false);

  // Alarm tags modal state
  const [alarmTagsOpen, setAlarmTagsOpen] = useState(false);
  const [alarmTagsTarget, setAlarmTagsTarget] = useState<string | null>(null);
  const [alarmTags, setAlarmTags] = useState<EditableTag[]>([]);
  const [alarmTagsLoading, setAlarmTagsLoading] = useState(false);
  const [alarmTagsSaving, setAlarmTagsSaving] = useState(false);

  // Metrics state
  const [metricFilter, setMetricFilter] = useState('');
  const [putMetricOpen, setPutMetricOpen] = useState(false);
  const [putMetricBusy, setPutMetricBusy] = useState(false);
  const [pmNamespace, setPmNamespace] = useState('Custom/App');
  const [pmName, setPmName] = useState('RequestLatency');
  const [pmValue, setPmValue] = useState('42.5');
  const [pmUnit, setPmUnit] = useState('Milliseconds');
  const [pmDimKey, setPmDimKey] = useState('');
  const [pmDimVal, setPmDimVal] = useState('');

  const [statsNamespace, setStatsNamespace] = useState('');
  const [statsMetricName, setStatsMetricName] = useState('');
  const [statsPeriod, setStatsPeriod] = useState('60');
  const [datapoints, setDatapoints] = useState<CwMetricDatapoint[]>([]);
  const [statsLoaded, setStatsLoaded] = useState(false);

  const [modalError, setModalError] = useState<string | null>(null);

  const reqRef = useRef(0);
  const auxReqRef = useRef(0);
  const filterReqRef = useRef(0);
  const ctxGenRef = useRef(0);

  const activeLg = selLogGroups[0] || null;
  const activeAlarm = selAlarms[0] || null;

  // Clear state cleanly on region or principal switch
  useEffect(() => {
    reqRef.current += 1;
    auxReqRef.current += 1;
    filterReqRef.current += 1;
    ctxGenRef.current += 1;
    setLogGroups([]);
    setAlarms([]);
    setMetrics([]);
    setSelLogGroups([]);
    setSelAlarms([]);
    setStreams([]);
    setSelStream('');
    setFilteredEvents([]);
    setEventsLoaded(false);
    setMetricFilters([]);
    setMetricFiltersError(null);
    setSubscriptionFilters([]);
    setSubscriptionFiltersError(null);
    setLgTags([]);
    setLgTagsStatus('idle');
    setLgTagsError(null);
    setLgTagsDenied(null);
    setDatapoints([]);
    setStatsLoaded(false);
    setAlarmTags([]);
    setAlarmTagsTarget(null);
    setLoading(false);
    setAuxLoading(false);
    setFilterLoading(false);
    setAlarmTagsLoading(false);
    setCreateLgBusy(false);
    setDeleteLgBusy(false);
    setRetentionSaving(false);
    setCreateStreamBusy(false);
    setDeleteStreamBusy(false);
    setPutEventsBusy(false);
    setMfSaving(false);
    setDeleteMfBusy(false);
    setLgTagsSaving(false);
    setCreateAlarmBusy(false);
    setStateSaving(false);
    setDeleteAlarmBusy(false);
    setAlarmTagsSaving(false);
    setPutMetricBusy(false);
    setModalError(null);
    setDenied(null);
    setCreateLgOpen(false);
    setDeleteLgOpen(false);
    setRetentionModalOpen(false);
    setCreateStreamOpen(false);
    setDeleteStreamTarget(null);
    setPutEventsOpen(false);
    setCreateMfOpen(false);
    setDeleteMfTarget(null);
    setCreateAlarmOpen(false);
    setSetStateOpen(false);
    setDeleteAlarmOpen(false);
    setAlarmTagsOpen(false);
    setPutMetricOpen(false);
  }, [region, activePrincipal.arn]);

  // Clear AccessDenied alert when switching between CloudWatch sub-views
  useEffect(() => {
    setDenied(null);
  }, [view]);

  // Honor ?state= filter from Overview page
  useEffect(() => {
    if (view !== 'alarms') return;
    const params = new URLSearchParams(location.search);
    const st = params.get('state');
    if (st === 'OK' || st === 'ALARM' || st === 'INSUFFICIENT_DATA') {
      setAlarmStateFilter(st);
    }
  }, [view, location.search]);

  const loadAll = useCallback(async () => {
    const reqId = ++reqRef.current;
    setLoading(true);
    setDenied(null);

    if (view === 'logs') {
      try {
        const res = await api.get<{ logGroups: CwLogGroup[] }>(
          '/api/services/cloudwatch/log-groups'
        );
        if (reqId !== reqRef.current) return;
        setLogGroups(res.logGroups);
        setSelLogGroups((prev) =>
          prev.filter((p) => res.logGroups.some((g) => g.logGroupName === p.logGroupName))
        );
      } catch (err: unknown) {
        if (reqId !== reqRef.current) return;
        setLogGroups([]);
        setSelLogGroups([]);
        setStreams([]);
        setSelStream('');
        setFilteredEvents([]);
        setEventsLoaded(false);
        setMetricFilters([]);
        setMetricFiltersError(null);
        setSubscriptionFilters([]);
        setSubscriptionFiltersError(null);
        setLgTags([]);
        setLgTagsStatus('idle');
        setLgTagsError(null);
        setLgTagsDenied(null);
        if (isAccessDeniedError(err) && err.denied) {
          setDenied(err.denied);
        } else {
          addFlash({
            type: 'error',
            content: getErrorMessage(err, 'Failed to load log groups.'),
          });
        }
      } finally {
        if (reqId === reqRef.current) setLoading(false);
      }
      return;
    }

    if (view === 'alarms') {
      try {
        const res = await api.get<{ alarms: CwAlarm[] }>('/api/services/cloudwatch/alarms');
        if (reqId !== reqRef.current) return;
        setAlarms(res.alarms);
        setSelAlarms((prev) =>
          prev.filter((p) => res.alarms.some((a) => a.alarmName === p.alarmName))
        );
      } catch (err: unknown) {
        if (reqId !== reqRef.current) return;
        setAlarms([]);
        setSelAlarms([]);
        if (isAccessDeniedError(err) && err.denied) {
          setDenied(err.denied);
        } else {
          addFlash({
            type: 'error',
            content: getErrorMessage(err, 'Failed to load alarms.'),
          });
        }
      } finally {
        if (reqId === reqRef.current) setLoading(false);
      }
      return;
    }

    try {
      const res = await api.get<{ metrics: CwMetric[] }>('/api/services/cloudwatch/metrics');
      if (reqId !== reqRef.current) return;
      setMetrics(res.metrics);
    } catch (err: unknown) {
      if (reqId !== reqRef.current) return;
      setMetrics([]);
      setDatapoints([]);
      setStatsLoaded(false);
      if (isAccessDeniedError(err) && err.denied) {
        setDenied(err.denied);
      } else {
        addFlash({
          type: 'error',
          content: getErrorMessage(err, 'Failed to load metrics.'),
        });
      }
    } finally {
      if (reqId === reqRef.current) setLoading(false);
    }
  }, [addFlash, view]);

  useEffect(() => {
    void loadAll();
  }, [loadAll, region, activePrincipal.arn, refreshNonce]);

  const loadLogGroupDetails = useCallback(
    async (lgName: string, pattern = '', limitStr = '100', streamName = '') => {
      const auxId = ++auxReqRef.current;
      const filterId = ++filterReqRef.current;
      setAuxLoading(true);
      setFilterLoading(true);
      setLgTagsStatus('loading');
      setLgTagsError(null);
      setLgTagsDenied(null);
      setMetricFiltersError(null);
      setSubscriptionFiltersError(null);
      const streamQs = streamName ? `&logStreamName=${encodeURIComponent(streamName)}` : '';
      try {
        const [sRes, eRes, mfRes, sfRes, tRes] = await Promise.allSettled([
          api.get<{ logStreams: CwLogStream[] }>(
            `/api/services/cloudwatch/log-groups/streams?logGroupName=${encodeURIComponent(lgName)}`
          ),
          api.get<CwFilterEventsResponse>(
            `/api/services/cloudwatch/log-groups/filter-events?logGroupName=${encodeURIComponent(lgName)}&filterPattern=${encodeURIComponent(pattern)}&limit=${encodeURIComponent(limitStr)}${streamQs}`
          ),
          api.get<CwMetricFiltersResponse>(
            `/api/services/cloudwatch/log-groups/metric-filters?logGroupName=${encodeURIComponent(lgName)}`
          ),
          api.get<CwSubscriptionFiltersResponse>(
            `/api/services/cloudwatch/log-groups/subscription-filters?logGroupName=${encodeURIComponent(lgName)}`
          ),
          api.get<CwTagsResponse>(
            `/api/services/cloudwatch/log-groups/tags?logGroupName=${encodeURIComponent(lgName)}`
          ),
        ]);
        if (auxId !== auxReqRef.current) return;

        let firstDenied: AccessDeniedDetail | null = null;
        if (sRes.status === 'fulfilled') {
          setStreams(sRes.value.logStreams || []);
        } else {
          setStreams([]);
          setSelStream('');
          if (isAccessDeniedError(sRes.reason) && sRes.reason.denied) {
            firstDenied = firstDenied || sRes.reason.denied;
          } else {
            addFlash({
              type: 'error',
              content: getErrorMessage(sRes.reason, 'Failed to load log streams.'),
            });
          }
        }

        if (filterId === filterReqRef.current) {
          if (eRes.status === 'fulfilled') {
            setFilteredEvents(eRes.value.events || []);
            setEventsLoaded(true);
          } else {
            setFilteredEvents([]);
            setEventsLoaded(false);
            if (isAccessDeniedError(eRes.reason) && eRes.reason.denied) {
              firstDenied = firstDenied || eRes.reason.denied;
            } else {
              addFlash({
                type: 'error',
                content: getErrorMessage(eRes.reason, 'Failed to filter log events.'),
              });
            }
          }
        }

        if (mfRes.status === 'fulfilled') {
          setMetricFilters(mfRes.value.metricFilters || []);
          setMetricFiltersError(null);
        } else {
          setMetricFilters([]);
          if (isAccessDeniedError(mfRes.reason) && mfRes.reason.denied) {
            firstDenied = firstDenied || mfRes.reason.denied;
            setMetricFiltersError(mfRes.reason.denied.message || 'Access denied loading metric filters.');
          } else {
            const msg = getErrorMessage(mfRes.reason, 'Failed to load metric filters.');
            setMetricFiltersError(msg);
            addFlash({ type: 'error', content: msg });
          }
        }

        if (sfRes.status === 'fulfilled') {
          setSubscriptionFilters(sfRes.value.subscriptionFilters || []);
          setSubscriptionFiltersError(null);
        } else {
          setSubscriptionFilters([]);
          if (isAccessDeniedError(sfRes.reason) && sfRes.reason.denied) {
            firstDenied = firstDenied || sfRes.reason.denied;
            setSubscriptionFiltersError(
              sfRes.reason.denied.message || 'Access denied loading subscription filters.'
            );
          } else {
            const msg = getErrorMessage(sfRes.reason, 'Failed to load subscription filters.');
            setSubscriptionFiltersError(msg);
            addFlash({ type: 'error', content: msg });
          }
        }

        if (tRes.status === 'fulfilled') {
          const normalized = normalizeTags(tRes.value.tags || []);
          setLgTags(normalized.map((t) => createTagRow(t.Key, t.Value)));
          setLgTagsStatus('loaded');
          setLgTagsError(null);
          setLgTagsDenied(null);
        } else {
          setLgTags([]);
          setLgTagsStatus('error');
          if (isAccessDeniedError(tRes.reason) && tRes.reason.denied) {
            firstDenied = firstDenied || tRes.reason.denied;
            setLgTagsDenied(tRes.reason.denied);
            setLgTagsError(tRes.reason.denied.message || 'Access denied loading tags.');
          } else {
            setLgTagsDenied(null);
            setLgTagsError(getErrorMessage(tRes.reason, 'Failed to load log group tags.'));
          }
        }

        if (firstDenied) setDenied(firstDenied);
      } finally {
        if (auxId === auxReqRef.current) {
          setAuxLoading(false);
        }
        if (filterId === filterReqRef.current) {
          setFilterLoading(false);
        }
      }
    },
    [addFlash]
  );

  const runFilterEvents = useCallback(
    async (lgName: string, pattern: string, limitStr: string, streamName = '') => {
      const filterId = ++filterReqRef.current;
      setFilterLoading(true);
      const streamQs = streamName ? `&logStreamName=${encodeURIComponent(streamName)}` : '';
      try {
        const res = await api.get<CwFilterEventsResponse>(
          `/api/services/cloudwatch/log-groups/filter-events?logGroupName=${encodeURIComponent(lgName)}&filterPattern=${encodeURIComponent(pattern)}&limit=${encodeURIComponent(limitStr)}${streamQs}`
        );
        if (filterId !== filterReqRef.current) return;
        setFilteredEvents(res.events || []);
        setEventsLoaded(true);
      } catch (e: unknown) {
        if (filterId !== filterReqRef.current) return;
        setFilteredEvents([]);
        setEventsLoaded(false);
        if (isAccessDeniedError(e) && e.denied) setDenied(e.denied);
        else addFlash({ type: 'error', content: getErrorMessage(e, 'Failed to filter events.') });
      } finally {
        if (filterId === filterReqRef.current) {
          setFilterLoading(false);
        }
      }
    },
    [addFlash]
  );

  useEffect(() => {
    auxReqRef.current += 1;
    filterReqRef.current += 1;
    setStreams([]);
    setFilteredEvents([]);
    setEventsLoaded(false);
    setSelStream('');
    setEventFilterPattern('');
    setMetricFilters([]);
    setMetricFiltersError(null);
    setSubscriptionFilters([]);
    setSubscriptionFiltersError(null);
    setLgTags([]);
    setLgTagsStatus('idle');
    setLgTagsError(null);
    setLgTagsDenied(null);
    setAuxLoading(false);
    setFilterLoading(false);
    if (view === 'logs' && activeLg) {
      void loadLogGroupDetails(activeLg.logGroupName, '', eventLimit, '');
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [view, activeLg?.logGroupName, region, activePrincipal.arn]);

  const handleModalError = (err: unknown, fallback: string, closeModal: () => void) => {
    if (isForbiddenError(err)) {
      setModalError(null);
      closeModal();
      if (isAccessDeniedError(err) && err.denied) setDenied(err.denied);
      else addFlash({ type: 'error', content: getErrorMessage(err, 'Access denied.') });
    } else {
      setModalError(getErrorMessage(err, fallback));
    }
  };

  const openAlarmTagsModal = async (alarmName: string) => {
    setAlarmTagsTarget(alarmName);
    setAlarmTags([]);
    setModalError(null);
    setAlarmTagsOpen(true);
    const auxId = ++auxReqRef.current;
    const gen = ctxGenRef.current;
    setAlarmTagsLoading(true);
    try {
      const res = await api.get<CwTagsResponse>(
        `/api/services/cloudwatch/alarms/${encodeURIComponent(alarmName)}/tags`
      );
      if (auxId !== auxReqRef.current || gen !== ctxGenRef.current) return;
      setAlarmTags(normalizeTags(res.tags || []).map((t) => createTagRow(t.Key, t.Value)));
    } catch (e: unknown) {
      if (auxId !== auxReqRef.current || gen !== ctxGenRef.current) return;
      setAlarmTagsOpen(false);
      if (isAccessDeniedError(e) && e.denied) setDenied(e.denied);
      else addFlash({ type: 'error', content: getErrorMessage(e, 'Failed to load alarm tags.') });
    } finally {
      if (auxId === auxReqRef.current && gen === ctxGenRef.current) {
        setAlarmTagsLoading(false);
      }
    }
  };

  const handleSaveAlarmTags = async () => {
    if (!alarmTagsTarget) return;
    const { errors } = validateEditableTags(alarmTags);
    if (errors.length > 0) {
      setModalError(errors.join(' '));
      return;
    }
    const gen = ctxGenRef.current;
    setAlarmTagsSaving(true);
    setModalError(null);
    setDenied(null);
    try {
      const clean = sanitizeTags(alarmTags);
      await api.put(
        `/api/services/cloudwatch/alarms/${encodeURIComponent(alarmTagsTarget)}/tags`,
        { tags: clean }
      );
      if (gen !== ctxGenRef.current) return;
      addFlash({
        type: 'success',
        header: 'Alarm tags updated',
        content: `${clean.length} tag(s) saved for ${alarmTagsTarget}.`,
      });
      setAlarmTagsOpen(false);
    } catch (e: unknown) {
      if (gen !== ctxGenRef.current) return;
      handleModalError(e, 'Failed to save alarm tags.', () => setAlarmTagsOpen(false));
    } finally {
      if (gen === ctxGenRef.current) {
        setAlarmTagsSaving(false);
      }
    }
  };

  const handleSaveLogGroupTags = async () => {
    if (!activeLg || lgTagsStatus !== 'loaded') return;
    const { errors } = validateEditableTags(lgTags);
    if (errors.length > 0) {
      addFlash({ type: 'error', content: errors.join(' ') });
      return;
    }
    const gen = ctxGenRef.current;
    setLgTagsSaving(true);
    setDenied(null);
    try {
      const clean = sanitizeTags(lgTags);
      const res = await api.put<CwTagsResponse>('/api/services/cloudwatch/log-groups/tags', {
        logGroupName: activeLg.logGroupName,
        tags: clean,
      });
      if (gen !== ctxGenRef.current) return;
      const saved = normalizeTags(res?.tags ?? clean);
      setLgTags(saved.map((t) => createTagRow(t.Key, t.Value)));
      setLgTagsStatus('loaded');
      setLgTagsError(null);
      setLgTagsDenied(null);
      addFlash({
        type: 'success',
        header: 'Log group tags updated',
        content: `${saved.length} tag(s) saved for ${activeLg.logGroupName}.`,
      });
    } catch (e: unknown) {
      if (gen !== ctxGenRef.current) return;
      if (isAccessDeniedError(e) && e.denied) setDenied(e.denied);
      else
        addFlash({ type: 'error', content: getErrorMessage(e, 'Failed to save log group tags.') });
    } finally {
      if (gen === ctxGenRef.current) {
        setLgTagsSaving(false);
      }
    }
  };

  const handleSaveRetention = async () => {
    if (!activeLg) return;
    const gen = ctxGenRef.current;
    setRetentionSaving(true);
    setModalError(null);
    setDenied(null);
    try {
      const days = editRetentionValue ? Number(editRetentionValue) : null;
      await api.put('/api/services/cloudwatch/log-groups/retention', {
        logGroupName: activeLg.logGroupName,
        retentionInDays: days,
      });
      if (gen !== ctxGenRef.current) return;
      addFlash({
        type: 'success',
        header: 'Retention updated',
        content: `${activeLg.logGroupName}: ${days ? `${days} days` : 'Never expire'}`,
      });
      setRetentionModalOpen(false);
      bumpRefresh();
    } catch (e: unknown) {
      if (gen !== ctxGenRef.current) return;
      handleModalError(e, 'Failed to update retention.', () => setRetentionModalOpen(false));
    } finally {
      if (gen === ctxGenRef.current) {
        setRetentionSaving(false);
      }
    }
  };

  const handleDeleteStream = async () => {
    if (!activeLg || !deleteStreamTarget) return;
    const gen = ctxGenRef.current;
    setDeleteStreamBusy(true);
    setModalError(null);
    setDenied(null);
    try {
      await api.delete(
        `/api/services/cloudwatch/log-groups/streams?logGroupName=${encodeURIComponent(activeLg.logGroupName)}&logStreamName=${encodeURIComponent(deleteStreamTarget)}`
      );
      if (gen !== ctxGenRef.current) return;
      addFlash({
        type: 'success',
        content: `Deleted log stream ${deleteStreamTarget}`,
      });
      const nextStream = selStream === deleteStreamTarget ? '' : selStream;
      if (selStream === deleteStreamTarget) setSelStream('');
      setDeleteStreamTarget(null);
      await loadLogGroupDetails(activeLg.logGroupName, eventFilterPattern, eventLimit, nextStream);
    } catch (e: unknown) {
      if (gen !== ctxGenRef.current) return;
      handleModalError(e, 'Failed to delete log stream.', () => setDeleteStreamTarget(null));
    } finally {
      if (gen === ctxGenRef.current) {
        setDeleteStreamBusy(false);
      }
    }
  };

  const handleCreateMetricFilter = async () => {
    if (!activeLg || !mfName.trim() || !mfNamespace.trim() || !mfMetricName.trim()) return;
    const gen = ctxGenRef.current;
    setMfSaving(true);
    setModalError(null);
    setDenied(null);
    try {
      await api.post('/api/services/cloudwatch/log-groups/metric-filters', {
        logGroupName: activeLg.logGroupName,
        filterName: mfName.trim(),
        filterPattern: mfPattern.trim(),
        metricNamespace: mfNamespace.trim(),
        metricName: mfMetricName.trim(),
        metricValue: mfMetricValue.trim() || '1',
      });
      if (gen !== ctxGenRef.current) return;
      addFlash({
        type: 'success',
        header: 'Metric filter created',
        content: mfName.trim(),
      });
      setMfName('');
      setCreateMfOpen(false);
      await loadLogGroupDetails(activeLg.logGroupName, eventFilterPattern, eventLimit, selStream);
      bumpRefresh();
    } catch (e: unknown) {
      if (gen !== ctxGenRef.current) return;
      handleModalError(e, 'Failed to create metric filter.', () => setCreateMfOpen(false));
    } finally {
      if (gen === ctxGenRef.current) {
        setMfSaving(false);
      }
    }
  };

  const handleDeleteMetricFilter = async () => {
    if (!activeLg || !deleteMfTarget) return;
    const gen = ctxGenRef.current;
    setDeleteMfBusy(true);
    setModalError(null);
    setDenied(null);
    try {
      await api.delete(
        `/api/services/cloudwatch/log-groups/metric-filters?logGroupName=${encodeURIComponent(activeLg.logGroupName)}&filterName=${encodeURIComponent(deleteMfTarget)}`
      );
      if (gen !== ctxGenRef.current) return;
      addFlash({
        type: 'success',
        content: `Deleted metric filter ${deleteMfTarget}`,
      });
      setDeleteMfTarget(null);
      await loadLogGroupDetails(activeLg.logGroupName, eventFilterPattern, eventLimit, selStream);
      bumpRefresh();
    } catch (e: unknown) {
      if (gen !== ctxGenRef.current) return;
      handleModalError(e, 'Failed to delete metric filter.', () => setDeleteMfTarget(null));
    } finally {
      if (gen === ctxGenRef.current) {
        setDeleteMfBusy(false);
      }
    }
  };

  const fetchStatistics = async (ns: string, mn: string, periodStr: string) => {
    if (!ns.trim() || !mn.trim()) return;
    const auxId = ++auxReqRef.current;
    const gen = ctxGenRef.current;
    setAuxLoading(true);
    setDenied(null);
    const rangeObj = TIME_RANGES.find((r) => r.id === rangeId) || TIME_RANGES[1];
    const now = new Date();
    const start = new Date(now.getTime() - rangeObj.hours * 3600 * 1000);
    try {
      const res = await api.get<{ datapoints: CwMetricDatapoint[] }>(
        `/api/services/cloudwatch/metrics/statistics?namespace=${encodeURIComponent(ns.trim())}&metricName=${encodeURIComponent(mn.trim())}&period=${encodeURIComponent(periodStr)}&startTime=${encodeURIComponent(start.toISOString())}&endTime=${encodeURIComponent(now.toISOString())}`
      );
      if (auxId !== auxReqRef.current || gen !== ctxGenRef.current) return;
      setDatapoints(res.datapoints);
      setStatsLoaded(true);
    } catch (e: unknown) {
      if (auxId !== auxReqRef.current || gen !== ctxGenRef.current) return;
      setDatapoints([]);
      setStatsLoaded(false);
      if (isAccessDeniedError(e) && e.denied) setDenied(e.denied);
      else
        addFlash({
          type: 'error',
          content: getErrorMessage(e, 'Failed to load metric statistics.'),
        });
    } finally {
      if (auxId === auxReqRef.current && gen === ctxGenRef.current) {
        setAuxLoading(false);
      }
    }
  };

  useEffect(() => {
    if (statsLoaded && statsNamespace.trim() && statsMetricName.trim()) {
      void fetchStatistics(statsNamespace, statsMetricName, statsPeriod);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [rangeId]);

  const alarmCounts = useMemo(() => {
    const ok = alarms.filter((a) => a.stateValue === 'OK').length;
    const inAlarm = alarms.filter((a) => a.stateValue === 'ALARM').length;
    const insuf = alarms.filter((a) => a.stateValue !== 'OK' && a.stateValue !== 'ALARM').length;
    return { ok, inAlarm, insuf };
  }, [alarms]);

  const filteredLogGroups = useMemo(
    () =>
      logGroups.filter((g) =>
        g.logGroupName.toLowerCase().includes(lgFilter.trim().toLowerCase())
      ),
    [logGroups, lgFilter]
  );

  const visibleEvents = useMemo(() => {
    const base = !selStream
      ? filteredEvents
      : filteredEvents.filter((ev) => !ev.logStreamName || ev.logStreamName === selStream);
    return base.map((ev, idx) => ({
      ...ev,
      __rowKey: ev.eventId || `${ev.logStreamName || 'stream'}-${ev.timestamp ?? 'na'}-${idx}`,
    }));
  }, [filteredEvents, selStream]);

  const datapointRows = useMemo(
    () =>
      datapoints.map((dp, idx) => ({
        ...dp,
        __dpKey: `${dp.timestamp ?? 'na'}-${dp.unit ?? 'none'}-${dp.sampleCount ?? 0}-${idx}`,
      })),
    [datapoints]
  );

  // Client-side validation state for modals & tags
  const lgTagsValidation = useMemo(() => validateEditableTags(lgTags), [lgTags]);
  const alarmTagsValidation = useMemo(() => validateEditableTags(alarmTags), [alarmTags]);

  const alarmThresholdNum = Number(newAlarmThreshold);
  const alarmThresholdError =
    newAlarmThreshold.trim() === '' || !Number.isFinite(alarmThresholdNum)
      ? 'Threshold must be a finite number.'
      : null;
  const alarmPeriodNum = Number(newAlarmPeriod);
  const alarmPeriodError =
    newAlarmPeriod.trim() === '' ||
    !Number.isFinite(alarmPeriodNum) ||
    !Number.isInteger(alarmPeriodNum) ||
    alarmPeriodNum < 60
      ? 'Period must be an integer of at least 60 seconds.'
      : null;
  const alarmEvalNum = Number(newAlarmEvalPeriods);
  const alarmEvalError =
    newAlarmEvalPeriods.trim() === '' ||
    !Number.isFinite(alarmEvalNum) ||
    !Number.isInteger(alarmEvalNum) ||
    alarmEvalNum < 1
      ? 'Evaluation periods must be an integer of at least 1.'
      : null;
  const createAlarmInvalid =
    !newAlarmName.trim() ||
    !newAlarmNamespace.trim() ||
    !newAlarmMetric.trim() ||
    Boolean(alarmThresholdError) ||
    Boolean(alarmPeriodError) ||
    Boolean(alarmEvalError);

  const alarmReasonTrimmed = targetAlarmReason.trim();
  const alarmReasonError =
    alarmReasonTrimmed.length < 1 || alarmReasonTrimmed.length > 1024
      ? 'State reason must be between 1 and 1,024 characters.'
      : null;

  const pmValueNum = Number(pmValue);
  const pmValueError =
    pmValue.trim() === '' || !Number.isFinite(pmValueNum)
      ? 'Value must be a finite number.'
      : null;
  const pmDimPairError =
    (pmDimKey.trim().length > 0) !== (pmDimVal.trim().length > 0)
      ? 'Provide both dimension name and value, or leave both blank.'
      : null;
  const putMetricInvalid =
    !pmNamespace.trim() ||
    !pmName.trim() ||
    Boolean(pmValueError) ||
    Boolean(pmDimPairError);

  const filteredAlarms = useMemo(() => {
    const q = alarmFilter.trim().toLowerCase();
    return alarms.filter((a) => {
      if (alarmStateFilter !== 'ALL' && a.stateValue !== alarmStateFilter) return false;
      if (!q) return true;
      return (
        a.alarmName.toLowerCase().includes(q) ||
        a.namespace.toLowerCase().includes(q) ||
        a.metricName.toLowerCase().includes(q) ||
        a.stateReason.toLowerCase().includes(q)
      );
    });
  }, [alarms, alarmFilter, alarmStateFilter]);

  const filteredMetrics = useMemo(() => {
    const q = metricFilter.trim().toLowerCase();
    if (!q) return metrics;
    return metrics.filter(
      (m) =>
        m.namespace.toLowerCase().includes(q) ||
        m.metricName.toLowerCase().includes(q) ||
        m.dimensions.some((d) => `${d.name}=${d.value}`.toLowerCase().includes(q))
    );
  }, [metrics, metricFilter]);

  const maxDpVal = useMemo(() => {
    return Math.max(...datapoints.map((d) => d.average ?? d.maximum ?? d.sum ?? 0), 1);
  }, [datapoints]);

  const titleByView: Record<'logs' | 'alarms' | 'metrics', string> = {
    logs: 'Log groups',
    alarms: 'Alarms',
    metrics: 'Metrics',
  };

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Live CloudWatch Logs, Alarms, and Custom Metrics backed by Moto with IAM enforcement.`}
          actions={
            <SpaceBetween direction="horizontal" size="xs">
              {view === 'metrics' && (
                <div className="sim-range-strip" role="group" aria-label="Time range">
                  {TIME_RANGES.map((r) => (
                    <button
                      key={r.id}
                      type="button"
                      className={`sim-range-btn ${rangeId === r.id ? 'is-active' : ''}`}
                      onClick={() => setRangeId(r.id)}
                    >
                      {r.label}
                    </button>
                  ))}
                </div>
              )}
              <Button
                iconName="refresh"
                ariaLabel="Refresh CloudWatch"
                loading={loading}
                onClick={() => void loadAll()}
              />
            </SpaceBetween>
          }
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="cloudwatch" size={28} />
            <span>{titleByView[view]}</span>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="m">
        {denied && <AccessDeniedAlert denied={denied} />}

        {/* LOG GROUPS */}
        {view === 'logs' && (
          <SpaceBetween size="m">
            <Table
              selectionType="multi"
              selectedItems={selLogGroups}
              onSelectionChange={({ detail }) => setSelLogGroups(detail.selectedItems)}
              trackBy="logGroupName"
              loading={loading}
              loadingText="Loading log groups..."
              wrapLines
              header={
                <Header
                  variant="h2"
                  counter={
                    selLogGroups.length
                      ? `(${selLogGroups.length}/${logGroups.length})`
                      : `(${logGroups.length})`
                  }
                  actions={
                    <SpaceBetween direction="horizontal" size="xs">
                      <Button
                        iconName="refresh"
                        ariaLabel="Refresh log groups"
                        onClick={() => void loadAll()}
                      />
                      <Button
                        wrapText={false}
                        onClick={() => navigate('/cloudwatch/logs/insights')}
                      >
                        Logs Insights
                      </Button>
                      <Button
                        wrapText={false}
                        disabled={!activeLg}
                        onClick={() => {
                          if (!activeLg) return;
                          setEditRetentionValue(
                            activeLg.retentionInDays ? String(activeLg.retentionInDays) : ''
                          );
                          setModalError(null);
                          setRetentionModalOpen(true);
                        }}
                      >
                        Edit retention
                      </Button>
                      <Button
                        wrapText={false}
                        disabled={selLogGroups.length !== 1}
                        onClick={() => {
                          setModalError(null);
                          setDeleteLgOpen(true);
                        }}
                      >
                        Delete
                      </Button>
                      <Button
                        variant="primary"
                        wrapText={false}
                        onClick={() => navigate('/cloudwatch/logs/create')}
                      >
                        Create log group
                      </Button>
                    </SpaceBetween>
                  }
                >
                  Log groups
                </Header>
              }
              filter={
                <TextFilter
                  filteringText={lgFilter}
                  onChange={({ detail }) => setLgFilter(detail.filteringText)}
                  filteringPlaceholder="Filter log groups by name"
                />
              }
              items={filteredLogGroups}
              columnDefinitions={[
                {
                  id: 'name',
                  header: 'Log group name',
                  cell: (g) => (
                    <button
                      type="button"
                      className="sim-underlined-link"
                      onClick={(e) => {
                        e.stopPropagation();
                        setSelLogGroups([g]);
                      }}
                    >
                      <code>{g.logGroupName}</code>
                    </button>
                  ),
                },
                {
                  id: 'retention',
                  header: 'Retention',
                  cell: (g) => (
                    <button
                      type="button"
                      className="sim-underlined-link"
                      onClick={(e) => {
                        e.stopPropagation();
                        setSelLogGroups([g]);
                        setEditRetentionValue(g.retentionInDays ? String(g.retentionInDays) : '');
                        setModalError(null);
                        setRetentionModalOpen(true);
                      }}
                    >
                      {g.retentionInDays ? `${g.retentionInDays} days` : 'Never expire'}
                    </button>
                  ),
                },
                { id: 'metricFilters', header: 'Metric filters', cell: (g) => g.metricFilterCount },
                { id: 'bytes', header: 'Stored bytes', cell: (g) => formatBytes(g.storedBytes) },
                { id: 'created', header: 'Created', cell: (g) => formatEpochMs(g.creationTime) },
              ]}
              empty={
                <div className="sim-empty-centered">
                  <strong>No log groups</strong>
                  <Box variant="small" color="text-body-secondary">
                    Create a CloudWatch log group to store streams and search log events.
                  </Box>
                  <Button
                    variant="primary"
                    wrapText={false}
                    onClick={() => navigate('/cloudwatch/logs/create')}
                  >
                    Create log group
                  </Button>
                </div>
              }
            />

            {activeLg && (
              <Container
                header={
                  <Header
                    variant="h2"
                    description={activeLg.arn}
                    actions={
                      <SpaceBetween direction="horizontal" size="xs">
                        <Button
                          wrapText={false}
                          loading={auxLoading}
                          onClick={() =>
                            void loadLogGroupDetails(
                              activeLg.logGroupName,
                              eventFilterPattern,
                              eventLimit,
                              selStream
                            )
                          }
                        >
                          Refresh details
                        </Button>
                        <Button
                          wrapText={false}
                          onClick={() => {
                            setEditRetentionValue(
                              activeLg.retentionInDays ? String(activeLg.retentionInDays) : ''
                            );
                            setModalError(null);
                            setRetentionModalOpen(true);
                          }}
                        >
                          Edit retention
                        </Button>
                        <Button
                          wrapText={false}
                          onClick={() => {
                            setModalError(null);
                            setCreateStreamOpen(true);
                          }}
                        >
                          Create stream
                        </Button>
                        <Button
                          variant="primary"
                          wrapText={false}
                          disabled={streams.length === 0}
                          onClick={() => {
                            if (!selStream && streams[0]) setSelStream(streams[0].logStreamName);
                            setModalError(null);
                            setPutEventsOpen(true);
                          }}
                        >
                          Put log events
                        </Button>
                      </SpaceBetween>
                    }
                  >
                    <code>{activeLg.logGroupName}</code>
                  </Header>
                }
              >
                <Tabs
                  activeTabId={lgTab}
                  onChange={({ detail }) => setLgTab(detail.activeTabId)}
                  tabs={[
                    {
                      id: 'streams',
                      label: `Log streams (${streams.length})`,
                      content: (
                        <Table
                          trackBy="logStreamName"
                          loading={auxLoading}
                          loadingText="Loading log streams..."
                          wrapLines
                          items={streams}
                          columnDefinitions={[
                            {
                              id: 'name',
                              header: 'Log stream name',
                              cell: (s) => (
                                <button
                                  type="button"
                                  className="sim-underlined-link"
                                  onClick={() => {
                                    setSelStream(s.logStreamName);
                                    setLgTab('events');
                                    void runFilterEvents(
                                      activeLg.logGroupName,
                                      eventFilterPattern,
                                      eventLimit,
                                      s.logStreamName
                                    );
                                  }}
                                >
                                  <code>{s.logStreamName}</code>
                                </button>
                              ),
                            },
                            {
                              id: 'lastEvent',
                              header: 'Last event time',
                              cell: (s) => formatEpochMs(s.lastEventTimestamp),
                            },
                            {
                              id: 'created',
                              header: 'Created',
                              cell: (s) => formatEpochMs(s.creationTime),
                            },
                            {
                              id: 'bytes',
                              header: 'Stored bytes',
                              cell: (s) => formatBytes(s.storedBytes),
                            },
                            {
                              id: 'actions',
                              header: 'Actions',
                              width: 140,
                              minWidth: 140,
                              cell: (s) => (
                                <Button
                                  wrapText={false}
                                  onClick={() => {
                                    setModalError(null);
                                    setDeleteStreamTarget(s.logStreamName);
                                  }}
                                >
                                  Delete stream
                                </Button>
                              ),
                            },
                          ]}
                          empty="No log streams yet. Click Create stream to add one."
                        />
                      ),
                    },
                    {
                      id: 'events',
                      label: `Filter events (${visibleEvents.length})`,
                      content: (
                        <SpaceBetween size="s">
                          <div
                            style={{
                              display: 'flex',
                              gap: '8px',
                              flexWrap: 'wrap',
                              alignItems: 'center',
                            }}
                          >
                            <div style={{ flex: 1, minWidth: '220px' }}>
                              <Input
                                value={eventFilterPattern}
                                onChange={({ detail }) => setEventFilterPattern(detail.value)}
                                placeholder="Filter pattern (e.g. ERROR, timeout, 500)"
                                onKeyDown={(e) => {
                                  if (e.detail.key === 'Enter') {
                                    void runFilterEvents(
                                      activeLg.logGroupName,
                                      eventFilterPattern,
                                      eventLimit,
                                      selStream
                                    );
                                  }
                                }}
                              />
                            </div>
                            <div style={{ minWidth: '180px' }}>
                              <Select
                                selectedOption={
                                  selStream
                                    ? { label: selStream, value: selStream }
                                    : { label: 'All streams', value: '' }
                                }
                                onChange={({ detail }) => {
                                  const nextStream = detail.selectedOption.value || '';
                                  setSelStream(nextStream);
                                  void runFilterEvents(
                                    activeLg.logGroupName,
                                    eventFilterPattern,
                                    eventLimit,
                                    nextStream
                                  );
                                }}
                                options={[
                                  { label: 'All streams', value: '' },
                                  ...streams.map((s) => ({
                                    label: s.logStreamName,
                                    value: s.logStreamName,
                                  })),
                                ]}
                              />
                            </div>
                            <div style={{ minWidth: '130px' }}>
                              <Select
                                selectedOption={
                                  FILTER_LIMIT_OPTIONS.find((o) => o.value === eventLimit) ||
                                  FILTER_LIMIT_OPTIONS[1]
                                }
                                onChange={({ detail }) => {
                                  const nextLimit = detail.selectedOption.value || '100';
                                  setEventLimit(nextLimit);
                                  void runFilterEvents(
                                    activeLg.logGroupName,
                                    eventFilterPattern,
                                    nextLimit,
                                    selStream
                                  );
                                }}
                                options={FILTER_LIMIT_OPTIONS}
                              />
                            </div>
                            <Button
                              variant="primary"
                              wrapText={false}
                              loading={filterLoading}
                              onClick={() =>
                                void runFilterEvents(
                                  activeLg.logGroupName,
                                  eventFilterPattern,
                                  eventLimit,
                                  selStream
                                )
                              }
                            >
                              Filter events
                            </Button>
                          </div>

                          <Table
                            trackBy="__rowKey"
                            loading={filterLoading}
                            loadingText="Filtering log events..."
                            wrapLines
                            items={visibleEvents}
                            columnDefinitions={[
                              {
                                id: 'ts',
                                header: 'Timestamp',
                                width: 190,
                                cell: (ev) => formatEpochMs(ev.timestamp),
                              },
                              {
                                id: 'stream',
                                header: 'Stream',
                                width: 180,
                                cell: (ev) => <code>{ev.logStreamName || selStream || '—'}</code>,
                              },
                              {
                                id: 'msg',
                                header: 'Message',
                                cell: (ev) => (
                                  <span
                                    style={{
                                      fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace',
                                      fontSize: '12px',
                                      overflowWrap: 'anywhere',
                                    }}
                                  >
                                    {ev.message}
                                  </span>
                                ),
                              },
                            ]}
                            empty={
                              eventsLoaded
                                ? 'No log events matched your filter pattern.'
                                : 'Select a log group to inspect events.'
                            }
                          />
                        </SpaceBetween>
                      ),
                    },
                    {
                      id: 'metric-filters',
                      label: `Metric filters (${metricFilters.length})`,
                      content: (
                        <SpaceBetween size="s">
                          {metricFiltersError && (
                            <Alert type="error" header="Failed to load metric filters">
                              {metricFiltersError}
                            </Alert>
                          )}
                          <Table
                            trackBy="filterName"
                            loading={auxLoading}
                            loadingText="Loading metric filters..."
                            wrapLines
                            header={
                              <Header
                                variant="h3"
                                counter={`(${metricFilters.length})`}
                                actions={
                                  <Button
                                    variant="primary"
                                    wrapText={false}
                                    onClick={() => {
                                      setModalError(null);
                                      setCreateMfOpen(true);
                                    }}
                                  >
                                    Create metric filter
                                  </Button>
                                }
                              >
                                Metric filters
                              </Header>
                            }
                            items={metricFilters}
                            columnDefinitions={[
                              {
                                id: 'name',
                                header: 'Filter name',
                                cell: (mf) => <strong>{mf.filterName}</strong>,
                              },
                              {
                                id: 'pattern',
                                header: 'Filter pattern',
                                cell: (mf) => <code>{mf.filterPattern || '(all events)'}</code>,
                              },
                              {
                                id: 'transform',
                                header: 'Metric transformation',
                                cell: (mf) => {
                                  const first = mf.metricTransformations?.[0];
                                  if (!first) return '—';
                                  return (
                                    <span>
                                      <code>
                                        {first.metricNamespace}/{first.metricName}
                                      </code>{' '}
                                      = <code>{first.metricValue}</code>
                                    </span>
                                  );
                                },
                              },
                              {
                                id: 'created',
                                header: 'Created',
                                cell: (mf) => formatEpochMs(mf.creationTime),
                              },
                              {
                                id: 'actions',
                                header: 'Actions',
                                width: 120,
                                minWidth: 120,
                                cell: (mf) => (
                                  <Button
                                    wrapText={false}
                                    onClick={() => {
                                      setModalError(null);
                                      setDeleteMfTarget(mf.filterName);
                                    }}
                                  >
                                    Delete
                                  </Button>
                                ),
                              },
                            ]}
                            empty="No metric filters configured on this log group."
                          />
                        </SpaceBetween>
                      ),
                    },
                    {
                      id: 'subscription-filters',
                      label: `Subscription filters (${subscriptionFilters.length})`,
                      content: (
                        <SpaceBetween size="s">
                          {subscriptionFiltersError && (
                            <Alert type="error" header="Failed to load subscription filters">
                              {subscriptionFiltersError}
                            </Alert>
                          )}
                          <Table
                            trackBy="filterName"
                            loading={auxLoading}
                            loadingText="Loading subscription filters..."
                            wrapLines
                            items={subscriptionFilters}
                            columnDefinitions={[
                              {
                                id: 'name',
                                header: 'Filter name',
                                cell: (sf) => <strong>{sf.filterName}</strong>,
                              },
                              {
                                id: 'pattern',
                                header: 'Filter pattern',
                                cell: (sf) => <code>{sf.filterPattern || '(all events)'}</code>,
                              },
                              {
                                id: 'dest',
                                header: 'Destination ARN',
                                cell: (sf) => (
                                  <code style={{ overflowWrap: 'anywhere' }}>
                                    {sf.destinationArn}
                                  </code>
                                ),
                              },
                              {
                                id: 'dist',
                                header: 'Distribution',
                                cell: (sf) => sf.distribution || 'ByLogStream',
                              },
                            ]}
                            empty="No subscription filters configured on this log group."
                          />
                        </SpaceBetween>
                      ),
                    },
                    {
                      id: 'tags',
                      label: `Tags (${lgTags.length})`,
                      content: (
                        <SpaceBetween size="m">
                          {lgTagsStatus === 'loading' && (
                            <Box padding="s">
                              <Spinner /> Loading tags...
                            </Box>
                          )}
                          {lgTagsStatus === 'error' &&
                            (lgTagsDenied ? (
                              <AccessDeniedAlert denied={lgTagsDenied} />
                            ) : (
                              <Alert type="error" header="Failed to load log group tags">
                                {lgTagsError || 'Tags could not be loaded; editing is disabled to prevent overwriting existing tags.'}
                              </Alert>
                            ))}
                          {lgTagsStatus === 'idle' && (
                            <Alert type="info">
                              Tags have not finished loading yet. Editing is disabled to prevent overwriting existing tags.
                            </Alert>
                          )}
                          <TagEditorRows
                            tags={lgTags}
                            onChange={setLgTags}
                            disabled={lgTagsSaving || lgTagsStatus !== 'loaded'}
                          />
                          <Box>
                            <Button
                              variant="primary"
                              wrapText={false}
                              loading={lgTagsSaving}
                              disabled={
                                lgTagsStatus !== 'loaded' || lgTagsValidation.errors.length > 0
                              }
                              onClick={() => void handleSaveLogGroupTags()}
                            >
                              Save tags
                            </Button>
                          </Box>
                        </SpaceBetween>
                      ),
                    },
                  ]}
                />
              </Container>
            )}
          </SpaceBetween>
        )}

        {/* ALARMS */}
        {view === 'alarms' && (
          <SpaceBetween size="m">
            <Container>
              <div className="sim-quick-filter-row">
                <Box fontWeight="bold" fontSize="body-s" color="text-body-secondary">
                  Quick filters:
                </Box>
                {(['ALL', 'ALARM', 'OK', 'INSUFFICIENT_DATA'] as const).map((st) => (
                  <button
                    key={st}
                    type="button"
                    className={`sim-filter-pill ${alarmStateFilter === st ? 'is-active' : ''}`}
                    onClick={() => setAlarmStateFilter(st)}
                  >
                    <span>{st === 'ALL' ? 'All states' : st}</span>
                    <span>
                      (
                      {st === 'ALL'
                        ? alarms.length
                        : st === 'OK'
                          ? alarmCounts.ok
                          : st === 'ALARM'
                            ? alarmCounts.inAlarm
                            : alarmCounts.insuf}
                      )
                    </span>
                  </button>
                ))}
              </div>
            </Container>

            <Table
              selectionType="multi"
              selectedItems={selAlarms}
              onSelectionChange={({ detail }) => setSelAlarms(detail.selectedItems)}
              trackBy="alarmName"
              loading={loading}
              loadingText="Loading alarms..."
              wrapLines
              header={
                <Header
                  variant="h2"
                  counter={
                    selAlarms.length
                      ? `(${selAlarms.length}/${alarms.length})`
                      : `(${alarms.length})`
                  }
                  actions={
                    <SpaceBetween direction="horizontal" size="xs">
                      <Button
                        iconName="refresh"
                        ariaLabel="Refresh alarms"
                        onClick={() => void loadAll()}
                      />
                      <Button
                        wrapText={false}
                        disabled={selAlarms.length === 0}
                        onClick={() => setSelAlarms([])}
                      >
                        Clear selection
                      </Button>
                      <Button
                        wrapText={false}
                        disabled={selAlarms.length !== 1}
                        onClick={() => {
                          if (activeAlarm) {
                            setTargetAlarmState(
                              activeAlarm.stateValue === 'ALARM' ? 'OK' : 'ALARM'
                            );
                            setModalError(null);
                            setSetStateOpen(true);
                          }
                        }}
                      >
                        Set state
                      </Button>
                      <Button
                        wrapText={false}
                        disabled={selAlarms.length !== 1}
                        onClick={() => {
                          if (activeAlarm) void openAlarmTagsModal(activeAlarm.alarmName);
                        }}
                      >
                        Tags
                      </Button>
                      <Button
                        wrapText={false}
                        disabled={selAlarms.length === 0}
                        onClick={() => {
                          setModalError(null);
                          setDeleteAlarmOpen(true);
                        }}
                      >
                        Delete
                      </Button>
                      <Button
                        variant="primary"
                        wrapText={false}
                        onClick={() => navigate('/cloudwatch/alarms/create')}
                      >
                        Create alarm
                      </Button>
                    </SpaceBetween>
                  }
                >
                  Alarms
                </Header>
              }
              filter={
                <TextFilter
                  filteringText={alarmFilter}
                  onChange={({ detail }) => setAlarmFilter(detail.filteringText)}
                  filteringPlaceholder="Search alarms by name, metric, or reason"
                />
              }
              items={filteredAlarms}
              columnDefinitions={[
                { id: 'name', header: 'Name', cell: (a) => <strong>{a.alarmName}</strong> },
                {
                  id: 'state',
                  header: 'State',
                  width: 175,
                  minWidth: 175,
                  cell: (a) => (
                    <span style={{ whiteSpace: 'nowrap', display: 'inline-block' }}>
                      {alarmStateIndicator(a.stateValue)}
                    </span>
                  ),
                },
                {
                  id: 'metric',
                  header: 'Namespace / Metric',
                  cell: (a) => (
                    <span>
                      <code>{a.namespace}</code> / <code>{a.metricName}</code>
                    </span>
                  ),
                },
                {
                  id: 'threshold',
                  header: 'Threshold',
                  cell: (a) => `${a.statistic} ${a.comparisonOperator} ${a.threshold}`,
                },
                { id: 'reason', header: 'Reason', cell: (a) => a.stateReason || '—' },
                {
                  id: 'actions',
                  header: 'Actions',
                  width: 230,
                  minWidth: 230,
                  cell: (a) => (
                    <div
                      style={{
                        display: 'flex',
                        flexWrap: 'nowrap',
                        gap: '8px',
                        alignItems: 'center',
                      }}
                    >
                      <Button
                        wrapText={false}
                        onClick={() => {
                          setSelAlarms([a]);
                          setTargetAlarmState(a.stateValue === 'ALARM' ? 'OK' : 'ALARM');
                          setModalError(null);
                          setSetStateOpen(true);
                        }}
                      >
                        Set state
                      </Button>
                      <Button
                        wrapText={false}
                        onClick={() => {
                          setSelAlarms([a]);
                          void openAlarmTagsModal(a.alarmName);
                        }}
                      >
                        Tags
                      </Button>
                    </div>
                  ),
                },
              ]}
              empty={
                <div className="sim-empty-centered">
                  <strong>No alarms found</strong>
                  <Box variant="small" color="text-body-secondary">
                    Create a CloudWatch alarm to monitor metrics and simulate state transitions.
                  </Box>
                  <Button
                    variant="primary"
                    wrapText={false}
                    onClick={() => navigate('/cloudwatch/alarms/create')}
                  >
                    Create alarm
                  </Button>
                </div>
              }
            />
          </SpaceBetween>
        )}

        {/* METRICS */}
        {view === 'metrics' && (
          <SpaceBetween size="m">
            <Table
              trackBy={(m) =>
                `${m.namespace}::${m.metricName}::${m.dimensions
                  .map((d) => `${d.name}=${d.value}`)
                  .sort()
                  .join('&')}`
              }
              loading={loading}
              loadingText="Loading metrics..."
              wrapLines
              header={
                <Header
                  variant="h2"
                  counter={`(${metrics.length})`}
                  actions={
                    <SpaceBetween direction="horizontal" size="xs">
                      <Button
                        iconName="refresh"
                        ariaLabel="Refresh metrics"
                        onClick={() => void loadAll()}
                      />
                      <Button
                        variant="primary"
                        wrapText={false}
                        onClick={() => {
                          setModalError(null);
                          setPutMetricOpen(true);
                        }}
                      >
                        Put custom metric
                      </Button>
                    </SpaceBetween>
                  }
                >
                  Metrics
                </Header>
              }
              filter={
                <TextFilter
                  filteringText={metricFilter}
                  onChange={({ detail }) => setMetricFilter(detail.filteringText)}
                  filteringPlaceholder="Filter by namespace, metric name, or dimension"
                />
              }
              items={filteredMetrics}
              columnDefinitions={[
                { id: 'ns', header: 'Namespace', cell: (m) => <code>{m.namespace}</code> },
                { id: 'name', header: 'Metric name', cell: (m) => <strong>{m.metricName}</strong> },
                {
                  id: 'dims',
                  header: 'Dimensions',
                  cell: (m) =>
                    m.dimensions.length > 0 ? (
                      <SpaceBetween direction="horizontal" size="xxs">
                        {m.dimensions.map((d, i) => (
                          <Badge key={i} color="grey">
                            {d.name}={d.value}
                          </Badge>
                        ))}
                      </SpaceBetween>
                    ) : (
                      '—'
                    ),
                },
                {
                  id: 'actions',
                  header: 'Statistics',
                  width: 155,
                  minWidth: 155,
                  cell: (m) => (
                    <Button
                      wrapText={false}
                      onClick={() => {
                        setStatsNamespace(m.namespace);
                        setStatsMetricName(m.metricName);
                        void fetchStatistics(m.namespace, m.metricName, statsPeriod);
                      }}
                    >
                      Get statistics
                    </Button>
                  ),
                },
              ]}
              empty={
                <div className="sim-empty-centered">
                  <strong>No metrics published in {region}</strong>
                  <Box variant="small" color="text-body-secondary">
                    Publish a custom metric datum to inspect statistics and attach alarms.
                  </Box>
                  <Button
                    variant="primary"
                    wrapText={false}
                    onClick={() => {
                      setModalError(null);
                      setPutMetricOpen(true);
                    }}
                  >
                    Put custom metric
                  </Button>
                </div>
              }
            />

            <Container
              header={
                <Header
                  variant="h2"
                  description={`Quick statistics lookup for range ${rangeId}`}
                >
                  Get metric statistics
                </Header>
              }
            >
              <SpaceBetween size="m">
                <div
                  style={{
                    display: 'grid',
                    gridTemplateColumns: '1fr 1fr 140px auto',
                    gap: '10px',
                    alignItems: 'end',
                  }}
                >
                  <FormField label="Namespace">
                    <Input
                      value={statsNamespace}
                      onChange={({ detail }) => setStatsNamespace(detail.value)}
                      placeholder="Custom/App"
                    />
                  </FormField>
                  <FormField label="Metric name">
                    <Input
                      value={statsMetricName}
                      onChange={({ detail }) => setStatsMetricName(detail.value)}
                      placeholder="RequestLatency"
                    />
                  </FormField>
                  <FormField label="Period (sec)">
                    <Select
                      selectedOption={{ label: `${statsPeriod}s`, value: statsPeriod }}
                      onChange={({ detail }) => setStatsPeriod(detail.selectedOption.value || '60')}
                      options={[
                        { label: '60s', value: '60' },
                        { label: '300s', value: '300' },
                        { label: '900s', value: '900' },
                        { label: '3600s', value: '3600' },
                      ]}
                    />
                  </FormField>
                  <Button
                    variant="primary"
                    wrapText={false}
                    loading={auxLoading}
                    disabled={!statsNamespace.trim() || !statsMetricName.trim()}
                    onClick={() => void fetchStatistics(statsNamespace, statsMetricName, statsPeriod)}
                  >
                    Query
                  </Button>
                </div>

                {statsLoaded && datapoints.length === 0 && (
                  <Alert type="info">
                    No datapoints found for <code>{statsNamespace}</code> /{' '}
                    <code>{statsMetricName}</code> in the last {rangeId}.
                  </Alert>
                )}

                {datapoints.length > 0 && (
                  <SpaceBetween size="s">
                    <div
                      className="sim-cw-bar-chart"
                      role="img"
                      aria-label="Metric statistics bar strip"
                    >
                      {datapoints.map((dp, i) => {
                        const val = dp.average ?? dp.maximum ?? dp.sum ?? 0;
                        const pct = Math.max(4, Math.round((val / maxDpVal) * 92));
                        const shortTs = dp.timestamp
                          ? new Date(dp.timestamp).toLocaleTimeString([], {
                              hour: '2-digit',
                              minute: '2-digit',
                            })
                          : `#${i + 1}`;
                        return (
                          <div key={i} className="sim-cw-bar-col">
                            <span className="sim-cw-bar-val">{Number(val.toFixed(1))}</span>
                            <div className="sim-cw-bar-fill" style={{ height: `${pct}%` }} />
                            <span className="sim-cw-bar-label">{shortTs}</span>
                          </div>
                        );
                      })}
                    </div>

                    <Table
                      trackBy="__dpKey"
                      items={datapointRows}
                      columnDefinitions={[
                        { id: 'ts', header: 'Timestamp', cell: (d) => d.timestamp || '—' },
                        { id: 'avg', header: 'Average', cell: (d) => d.average?.toFixed(2) ?? '—' },
                        { id: 'min', header: 'Minimum', cell: (d) => d.minimum?.toFixed(2) ?? '—' },
                        { id: 'max', header: 'Maximum', cell: (d) => d.maximum?.toFixed(2) ?? '—' },
                        { id: 'sum', header: 'Sum', cell: (d) => d.sum?.toFixed(2) ?? '—' },
                        { id: 'count', header: 'Samples', cell: (d) => d.sampleCount ?? '—' },
                        { id: 'unit', header: 'Unit', cell: (d) => d.unit || 'None' },
                      ]}
                    />
                  </SpaceBetween>
                )}
              </SpaceBetween>
            </Container>
          </SpaceBetween>
        )}
      </SpaceBetween>

      {/* Edit Log Group Retention Modal */}
      <Modal
        visible={retentionModalOpen}
        onDismiss={() => {
          setRetentionModalOpen(false);
          setModalError(null);
        }}
        header={`Edit retention for ${activeLg?.logGroupName || ''}`}
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button
                variant="link"
                onClick={() => {
                  setRetentionModalOpen(false);
                  setModalError(null);
                }}
              >
                Cancel
              </Button>
              <Button
                variant="primary"
                loading={retentionSaving}
                onClick={() => void handleSaveRetention()}
              >
                Save retention
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="m">
          {modalError && <Alert type="error">{modalError}</Alert>}
          <FormField
            label="Retention setting"
            description="Select how long log events are retained (Never expire or 1–3653 days)."
          >
            <Select
              selectedOption={
                RETENTION_OPTIONS.find((o) => o.value === editRetentionValue) || {
                  label: editRetentionValue ? `${editRetentionValue} days` : 'Never expire',
                  value: editRetentionValue,
                }
              }
              onChange={({ detail }) => setEditRetentionValue(detail.selectedOption.value || '')}
              options={RETENTION_OPTIONS}
            />
          </FormField>
        </SpaceBetween>
      </Modal>

      {/* Delete Log Group Modal */}
      <Modal
        visible={deleteLgOpen}
        onDismiss={() => {
          setDeleteLgOpen(false);
          setModalError(null);
        }}
        header={`Delete log group ${activeLg?.logGroupName || ''}?`}
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button
                variant="link"
                onClick={() => {
                  setDeleteLgOpen(false);
                  setModalError(null);
                }}
              >
                Cancel
              </Button>
              <Button
                variant="primary"
                loading={deleteLgBusy}
                onClick={async () => {
                  if (!activeLg) return;
                  const gen = ctxGenRef.current;
                  setDeleteLgBusy(true);
                  setModalError(null);
                  setDenied(null);
                  try {
                    await api.delete(
                      `/api/services/cloudwatch/log-groups?logGroupName=${encodeURIComponent(activeLg.logGroupName)}`
                    );
                    if (gen !== ctxGenRef.current) return;
                    addFlash({
                      type: 'success',
                      content: `Deleted log group ${activeLg.logGroupName}`,
                    });
                    setDeleteLgOpen(false);
                    setSelLogGroups([]);
                    bumpRefresh();
                  } catch (e: unknown) {
                    if (gen !== ctxGenRef.current) return;
                    handleModalError(e, 'Failed to delete log group.', () =>
                      setDeleteLgOpen(false)
                    );
                  } finally {
                    if (gen === ctxGenRef.current) setDeleteLgBusy(false);
                  }
                }}
              >
                Delete
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="m">
          {modalError && <Alert type="error">{modalError}</Alert>}
          <Box>
            All streams and events in <code>{activeLg?.logGroupName}</code> will be deleted.
          </Box>
        </SpaceBetween>
      </Modal>

      {/* Create Log Stream Modal */}
      <Modal
        visible={createStreamOpen}
        onDismiss={() => {
          setCreateStreamOpen(false);
          setModalError(null);
        }}
        header="Create log stream"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button
                variant="link"
                onClick={() => {
                  setCreateStreamOpen(false);
                  setModalError(null);
                }}
              >
                Cancel
              </Button>
              <Button
                variant="primary"
                loading={createStreamBusy}
                disabled={!activeLg || !newStreamName.trim()}
                onClick={async () => {
                  if (!activeLg) return;
                  const createdStream = newStreamName.trim();
                  const lgName = activeLg.logGroupName;
                  const gen = ctxGenRef.current;
                  setCreateStreamBusy(true);
                  setModalError(null);
                  setDenied(null);
                  try {
                    await api.post('/api/services/cloudwatch/log-groups/streams', {
                      logGroupName: lgName,
                      logStreamName: createdStream,
                    });
                    if (gen !== ctxGenRef.current) return;
                    addFlash({
                      type: 'success',
                      content: `Created stream ${createdStream}`,
                    });
                    setSelStream(createdStream);
                    setNewStreamName('');
                    setCreateStreamOpen(false);
                    await loadLogGroupDetails(lgName, eventFilterPattern, eventLimit, createdStream);
                  } catch (e: unknown) {
                    if (gen !== ctxGenRef.current) return;
                    handleModalError(e, 'Failed to create log stream.', () =>
                      setCreateStreamOpen(false)
                    );
                  } finally {
                    if (gen === ctxGenRef.current) setCreateStreamBusy(false);
                  }
                }}
              >
                Create stream
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="m">
          {modalError && <Alert type="error">{modalError}</Alert>}
          <FormField label="Log stream name" description={`Inside ${activeLg?.logGroupName || ''}`}>
            <Input
              value={newStreamName}
              onChange={({ detail }) => setNewStreamName(detail.value)}
              placeholder="2026/12/23/[$LATEST]abc123"
            />
          </FormField>
        </SpaceBetween>
      </Modal>

      {/* Delete Log Stream Modal */}
      <Modal
        visible={Boolean(deleteStreamTarget)}
        onDismiss={() => {
          setDeleteStreamTarget(null);
          setModalError(null);
        }}
        header={`Delete log stream ${deleteStreamTarget || ''}?`}
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button
                variant="link"
                onClick={() => {
                  setDeleteStreamTarget(null);
                  setModalError(null);
                }}
              >
                Cancel
              </Button>
              <Button
                variant="primary"
                loading={deleteStreamBusy}
                onClick={() => void handleDeleteStream()}
              >
                Delete stream
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="m">
          {modalError && <Alert type="error">{modalError}</Alert>}
          <Box>
            Delete stream <code>{deleteStreamTarget}</code> and its events from{' '}
            <code>{activeLg?.logGroupName}</code>?
          </Box>
        </SpaceBetween>
      </Modal>

      {/* Put Log Events Modal */}
      <Modal
        visible={putEventsOpen}
        onDismiss={() => {
          setPutEventsOpen(false);
          setModalError(null);
        }}
        header="Put log events"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button
                variant="link"
                onClick={() => {
                  setPutEventsOpen(false);
                  setModalError(null);
                }}
              >
                Cancel
              </Button>
              <Button
                variant="primary"
                loading={putEventsBusy}
                disabled={!activeLg || !selStream || !eventMessages.trim()}
                onClick={async () => {
                  if (!activeLg || !selStream) return;
                  const lgName = activeLg.logGroupName;
                  const targetStream = selStream;
                  const lines = eventMessages
                    .split('\n')
                    .map((l) => l.trim())
                    .filter(Boolean);
                  const gen = ctxGenRef.current;
                  setPutEventsBusy(true);
                  setModalError(null);
                  setDenied(null);
                  try {
                    await api.post('/api/services/cloudwatch/log-groups/events', {
                      logGroupName: lgName,
                      logStreamName: targetStream,
                      events: lines.map((message) => ({ message })),
                    });
                    if (gen !== ctxGenRef.current) return;
                    addFlash({
                      type: 'success',
                      content: `Ingested ${lines.length} log event(s).`,
                    });
                    setEventMessages('');
                    setPutEventsOpen(false);
                    await loadLogGroupDetails(lgName, eventFilterPattern, eventLimit, targetStream);
                  } catch (e: unknown) {
                    if (gen !== ctxGenRef.current) return;
                    handleModalError(e, 'Failed to publish log events.', () =>
                      setPutEventsOpen(false)
                    );
                  } finally {
                    if (gen === ctxGenRef.current) setPutEventsBusy(false);
                  }
                }}
              >
                Publish events
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="m">
          {modalError && <Alert type="error">{modalError}</Alert>}
          <FormField label="Target log stream">
            <Select
              selectedOption={selStream ? { label: selStream, value: selStream } : null}
              onChange={({ detail }) => setSelStream(detail.selectedOption.value || '')}
              options={streams.map((s) => ({
                label: s.logStreamName,
                value: s.logStreamName,
              }))}
            />
          </FormField>
          <FormField label="Log messages (one event per line)">
            <Textarea
              rows={6}
              value={eventMessages}
              onChange={({ detail }) => setEventMessages(detail.value)}
              placeholder={'INFO Starting worker\nERROR Database timeout after 3000ms'}
            />
          </FormField>
        </SpaceBetween>
      </Modal>

      {/* Create Metric Filter Modal */}
      <Modal
        visible={createMfOpen}
        onDismiss={() => {
          setCreateMfOpen(false);
          setModalError(null);
        }}
        header="Create metric filter"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button
                variant="link"
                onClick={() => {
                  setCreateMfOpen(false);
                  setModalError(null);
                }}
              >
                Cancel
              </Button>
              <Button
                variant="primary"
                loading={mfSaving}
                disabled={
                  !activeLg ||
                  !mfName.trim() ||
                  !mfNamespace.trim() ||
                  !mfMetricName.trim()
                }
                onClick={() => void handleCreateMetricFilter()}
              >
                Create filter
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="s">
          {modalError && <Alert type="error">{modalError}</Alert>}
          <FormField label="Filter name" description={`Log group: ${activeLg?.logGroupName || ''}`}>
            <Input
              value={mfName}
              onChange={({ detail }) => setMfName(detail.value)}
              placeholder="error-count-filter"
            />
          </FormField>
          <FormField label="Filter pattern" description="e.g. ERROR or 5xx">
            <Input
              value={mfPattern}
              onChange={({ detail }) => setMfPattern(detail.value)}
              placeholder="ERROR"
            />
          </FormField>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '10px' }}>
            <FormField label="Metric namespace">
              <Input
                value={mfNamespace}
                onChange={({ detail }) => setMfNamespace(detail.value)}
                placeholder="Custom/Logs"
              />
            </FormField>
            <FormField label="Metric name">
              <Input
                value={mfMetricName}
                onChange={({ detail }) => setMfMetricName(detail.value)}
                placeholder="ErrorCount"
              />
            </FormField>
          </div>
          <FormField label="Metric value" description="Numeric value emitted on match (e.g. 1).">
            <Input
              value={mfMetricValue}
              onChange={({ detail }) => setMfMetricValue(detail.value)}
              placeholder="1"
            />
          </FormField>
        </SpaceBetween>
      </Modal>

      {/* Delete Metric Filter Modal */}
      <Modal
        visible={Boolean(deleteMfTarget)}
        onDismiss={() => {
          setDeleteMfTarget(null);
          setModalError(null);
        }}
        header={`Delete metric filter ${deleteMfTarget || ''}?`}
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button
                variant="link"
                onClick={() => {
                  setDeleteMfTarget(null);
                  setModalError(null);
                }}
              >
                Cancel
              </Button>
              <Button
                variant="primary"
                loading={deleteMfBusy}
                onClick={() => void handleDeleteMetricFilter()}
              >
                Delete
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="m">
          {modalError && <Alert type="error">{modalError}</Alert>}
          <Box>
            Delete metric filter <code>{deleteMfTarget}</code> from{' '}
            <code>{activeLg?.logGroupName}</code>?
          </Box>
        </SpaceBetween>
      </Modal>

      {/* Set Alarm State Modal */}
      <Modal
        visible={setStateOpen}
        onDismiss={() => {
          setSetStateOpen(false);
          setModalError(null);
        }}
        header={`Set state for ${activeAlarm?.alarmName || ''}`}
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button
                variant="link"
                onClick={() => {
                  setSetStateOpen(false);
                  setModalError(null);
                }}
              >
                Cancel
              </Button>
              <Button
                variant="primary"
                loading={stateSaving}
                disabled={Boolean(alarmReasonError)}
                onClick={async () => {
                  if (!activeAlarm || alarmReasonError) return;
                  const gen = ctxGenRef.current;
                  setStateSaving(true);
                  setModalError(null);
                  setDenied(null);
                  try {
                    await api.post(
                      `/api/services/cloudwatch/alarms/${encodeURIComponent(activeAlarm.alarmName)}/state`,
                      { stateValue: targetAlarmState, stateReason: alarmReasonTrimmed }
                    );
                    if (gen !== ctxGenRef.current) return;
                    addFlash({
                      type: 'success',
                      content: `Set ${activeAlarm.alarmName} to ${targetAlarmState}.`,
                    });
                    setSetStateOpen(false);
                    bumpRefresh();
                  } catch (e: unknown) {
                    if (gen !== ctxGenRef.current) return;
                    handleModalError(e, 'Failed to set alarm state.', () =>
                      setSetStateOpen(false)
                    );
                  } finally {
                    if (gen === ctxGenRef.current) {
                      setStateSaving(false);
                    }
                  }
                }}
              >
                Apply state
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="m">
          {modalError && <Alert type="error">{modalError}</Alert>}
          <FormField label="New state">
            <Select
              selectedOption={{ label: targetAlarmState, value: targetAlarmState }}
              onChange={({ detail }) =>
                setTargetAlarmState(
                  (detail.selectedOption.value || 'OK') as 'OK' | 'ALARM' | 'INSUFFICIENT_DATA'
                )
              }
              options={[
                { label: 'OK', value: 'OK' },
                { label: 'ALARM', value: 'ALARM' },
                { label: 'INSUFFICIENT_DATA', value: 'INSUFFICIENT_DATA' },
              ]}
            />
          </FormField>
          <FormField
            label="State reason"
            description="1–1,024 characters."
            errorText={alarmReasonError || undefined}
          >
            <Input
              value={targetAlarmReason}
              onChange={({ detail }) => setTargetAlarmReason(detail.value)}
            />
          </FormField>
        </SpaceBetween>
      </Modal>

      {/* Alarm Tags Modal */}
      <Modal
        visible={alarmTagsOpen}
        onDismiss={() => {
          setAlarmTagsOpen(false);
          setModalError(null);
        }}
        header={`Tags for ${alarmTagsTarget || ''}`}
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button
                variant="link"
                onClick={() => {
                  setAlarmTagsOpen(false);
                  setModalError(null);
                }}
              >
                Cancel
              </Button>
              <Button
                variant="primary"
                loading={alarmTagsSaving}
                disabled={alarmTagsLoading || alarmTagsValidation.errors.length > 0}
                onClick={() => void handleSaveAlarmTags()}
              >
                Save tags
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        {alarmTagsLoading ? (
          <Box padding="m" textAlign="center">
            <Spinner /> Loading alarm tags...
          </Box>
        ) : (
          <SpaceBetween size="s">
            {modalError && <Alert type="error">{modalError}</Alert>}
            <TagEditorRows tags={alarmTags} onChange={setAlarmTags} disabled={alarmTagsSaving} />
          </SpaceBetween>
        )}
      </Modal>

      {/* Delete Alarms Modal */}
      <Modal
        visible={deleteAlarmOpen}
        onDismiss={() => {
          setDeleteAlarmOpen(false);
          setModalError(null);
        }}
        header={`Delete ${selAlarms.length} alarm(s)?`}
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button
                variant="link"
                onClick={() => {
                  setDeleteAlarmOpen(false);
                  setModalError(null);
                }}
              >
                Cancel
              </Button>
              <Button
                variant="primary"
                loading={deleteAlarmBusy}
                onClick={async () => {
                  const gen = ctxGenRef.current;
                  setDeleteAlarmBusy(true);
                  setModalError(null);
                  setDenied(null);
                  try {
                    await api.post('/api/services/cloudwatch/alarms/delete', {
                      alarmNames: selAlarms.map((a) => a.alarmName),
                    });
                    if (gen !== ctxGenRef.current) return;
                    addFlash({
                      type: 'success',
                      content: `Deleted ${selAlarms.length} alarm(s).`,
                    });
                    setSelAlarms([]);
                    setDeleteAlarmOpen(false);
                    bumpRefresh();
                  } catch (e: unknown) {
                    if (gen !== ctxGenRef.current) return;
                    handleModalError(e, 'Failed to delete alarms.', () =>
                      setDeleteAlarmOpen(false)
                    );
                  } finally {
                    if (gen === ctxGenRef.current) setDeleteAlarmBusy(false);
                  }
                }}
              >
                Delete
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="m">
          {modalError && <Alert type="error">{modalError}</Alert>}
          <Box>Selected alarms: {selAlarms.map((a) => a.alarmName).join(', ')}</Box>
        </SpaceBetween>
      </Modal>

      {/* Put Custom Metric Modal */}
      <Modal
        visible={putMetricOpen}
        onDismiss={() => {
          setPutMetricOpen(false);
          setModalError(null);
        }}
        header="Put custom metric datum"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button
                variant="link"
                onClick={() => {
                  setPutMetricOpen(false);
                  setModalError(null);
                }}
              >
                Cancel
              </Button>
              <Button
                variant="primary"
                loading={putMetricBusy}
                disabled={putMetricInvalid}
                onClick={async () => {
                  if (putMetricInvalid) return;
                  const gen = ctxGenRef.current;
                  setPutMetricBusy(true);
                  setModalError(null);
                  setDenied(null);
                  const dims =
                    pmDimKey.trim() && pmDimVal.trim()
                      ? [{ name: pmDimKey.trim(), value: pmDimVal.trim() }]
                      : [];
                  try {
                    await api.post('/api/services/cloudwatch/metrics', {
                      namespace: pmNamespace.trim(),
                      metricData: [
                        {
                          metricName: pmName.trim(),
                          value: pmValueNum,
                          unit: pmUnit,
                          dimensions: dims,
                        },
                      ],
                    });
                    if (gen !== ctxGenRef.current) return;
                    addFlash({
                      type: 'success',
                      content: `Published ${pmNamespace}/${pmName} = ${pmValue}`,
                    });
                    setPutMetricOpen(false);
                    setStatsNamespace(pmNamespace.trim());
                    setStatsMetricName(pmName.trim());
                    bumpRefresh();
                  } catch (e: unknown) {
                    if (gen !== ctxGenRef.current) return;
                    handleModalError(e, 'Failed to publish metric.', () =>
                      setPutMetricOpen(false)
                    );
                  } finally {
                    if (gen === ctxGenRef.current) setPutMetricBusy(false);
                  }
                }}
              >
                Publish datum
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="s">
          {modalError && <Alert type="error">{modalError}</Alert>}
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '10px' }}>
            <FormField label="Namespace">
              <Input
                value={pmNamespace}
                onChange={({ detail }) => setPmNamespace(detail.value)}
              />
            </FormField>
            <FormField label="Metric name">
              <Input value={pmName} onChange={({ detail }) => setPmName(detail.value)} />
            </FormField>
          </div>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '10px' }}>
            <FormField label="Value" errorText={pmValueError || undefined}>
              <Input
                type="number"
                value={pmValue}
                onChange={({ detail }) => setPmValue(detail.value)}
              />
            </FormField>
            <FormField label="Unit">
              <Select
                selectedOption={{ label: pmUnit, value: pmUnit }}
                onChange={({ detail }) => setPmUnit(detail.selectedOption.value || 'None')}
                options={['None', 'Count', 'Milliseconds', 'Seconds', 'Percent', 'Bytes'].map(
                  (u) => ({ label: u, value: u })
                )}
              />
            </FormField>
          </div>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '10px' }}>
            <FormField
              label="Dimension name (optional)"
              errorText={pmDimPairError && !pmDimKey.trim() ? pmDimPairError : undefined}
            >
              <Input
                value={pmDimKey}
                onChange={({ detail }) => setPmDimKey(detail.value)}
                placeholder="Environment"
              />
            </FormField>
            <FormField
              label="Dimension value (optional)"
              errorText={pmDimPairError && !pmDimVal.trim() ? pmDimPairError : undefined}
            >
              <Input
                value={pmDimVal}
                onChange={({ detail }) => setPmDimVal(detail.value)}
                placeholder="prod"
              />
            </FormField>
          </div>
        </SpaceBetween>
      </Modal>
    </ContentLayout>
  );
}
