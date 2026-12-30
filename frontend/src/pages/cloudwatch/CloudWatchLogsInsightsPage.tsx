import React, { Suspense, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Multiselect, { MultiselectProps } from '@cloudscape-design/components/multiselect';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Spinner from '@cloudscape-design/components/spinner';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table, { TableProps } from '@cloudscape-design/components/table';
import { Mode } from '@cloudscape-design/global-styles';
import { api } from '../../api/client';
import type {
  AccessDeniedDetail,
  CwInsightsResultResponse,
  CwInsightsStartResponse,
  CwLogGroup,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';
import {
  formatBytes,
  getErrorMessage,
  isAccessDeniedError,
  TIME_RANGES,
} from './cloudwatchUtils';

const LazyAceEditor = React.lazy(() => import('../../components/AceEditorInner'));

const DEFAULT_QUERY = 'fields @timestamp, @message | sort @timestamp desc | limit 20';
const MAX_INSIGHTS_LOG_GROUPS = 20;
const MAX_INSIGHTS_QUERY_LENGTH = 10000;
const TERMINAL_QUERY_STATUSES = new Set(['Complete', 'Failed', 'Cancelled']);

const SAMPLE_QUERIES = [
  {
    label: 'Latest 20 events',
    query: DEFAULT_QUERY,
  },
  {
    label: 'Errors only',
    query: 'fields @timestamp, @logStream, @message | filter @message like /ERROR/ | sort @timestamp desc | limit 50',
  },
  {
    label: 'Count by stream',
    query: 'stats count(*) as eventCount by @logStream | sort eventCount desc | limit 20',
  },
];

function statusIndicatorForQuery(status: string) {
  if (status === 'Complete') return <StatusIndicator type="success">Complete</StatusIndicator>;
  if (status === 'Running' || status === 'Scheduled') {
    return <StatusIndicator type="in-progress">{status}</StatusIndicator>;
  }
  if (status === 'Failed' || status === 'Timeout' || status === 'Cancelled') {
    return <StatusIndicator type="error">{status}</StatusIndicator>;
  }
  return <StatusIndicator type="info">{status || 'Idle'}</StatusIndicator>;
}

type InsightRow = Record<string, string> & { __rowKey: string };

export default function CloudWatchLogsInsightsPage() {
  const { region, activePrincipal, refreshNonce, addFlash, mode } = useConsole();

  const [logGroups, setLogGroups] = useState<CwLogGroup[]>([]);
  const [selectedOptions, setSelectedOptions] = useState<readonly MultiselectProps.Option[]>([]);
  const [rangeId, setRangeId] = useState('1d');
  const [queryString, setQueryString] = useState(DEFAULT_QUERY);

  const [loadingGroups, setLoadingGroups] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);

  const [auxLoading, setAuxLoading] = useState(false);
  const [queryResult, setQueryResult] = useState<CwInsightsResultResponse | null>(null);
  const [queryError, setQueryError] = useState<string | null>(null);
  const [pollWarning, setPollWarning] = useState<string | null>(null);

  const reqRef = useRef(0);
  const auxReqRef = useRef(0);

  // Clear state cleanly on region or principal switch
  useEffect(() => {
    reqRef.current += 1;
    auxReqRef.current += 1;
    setLogGroups([]);
    setSelectedOptions([]);
    setLoadingGroups(false);
    setAuxLoading(false);
    setQueryResult(null);
    setQueryError(null);
    setPollWarning(null);
    setDenied(null);
    setLoadError(null);
  }, [region, activePrincipal.arn]);

  const loadLogGroups = useCallback(async () => {
    const reqId = ++reqRef.current;
    setLoadingGroups(true);
    setDenied(null);
    setLoadError(null);
    try {
      const res = await api.get<{ logGroups: CwLogGroup[] }>(
        '/api/services/cloudwatch/log-groups'
      );
      if (reqId !== reqRef.current) return;
      const list = res.logGroups || [];
      setLogGroups(list);
      setSelectedOptions((prev) =>
        prev.filter((opt) => list.some((g) => g.logGroupName === opt.value))
      );
    } catch (e: unknown) {
      if (reqId !== reqRef.current) return;
      setLogGroups([]);
      setSelectedOptions([]);
      if (isAccessDeniedError(e) && e.denied) {
        setDenied(e.denied);
      } else {
        setLoadError(getErrorMessage(e, 'Failed to load log groups.'));
      }
    } finally {
      if (reqId === reqRef.current) {
        setLoadingGroups(false);
      }
    }
  }, []);

  useEffect(() => {
    void loadLogGroups();
  }, [loadLogGroups, region, activePrincipal.arn, refreshNonce]);

  const trimmedQuery = queryString.trim();
  const logGroupsValidationError =
    selectedOptions.length > MAX_INSIGHTS_LOG_GROUPS
      ? `Select at most ${MAX_INSIGHTS_LOG_GROUPS} log groups (currently ${selectedOptions.length}).`
      : null;
  const queryValidationError =
    trimmedQuery.length > MAX_INSIGHTS_QUERY_LENGTH
      ? `Query string must be ${MAX_INSIGHTS_QUERY_LENGTH.toLocaleString()} characters or fewer (currently ${trimmedQuery.length.toLocaleString()}).`
      : null;

  const handleRunQuery = async () => {
    const names = selectedOptions
      .map((o) => o.value)
      .filter((v): v is string => Boolean(v));
    if (names.length === 0 || !trimmedQuery) return;
    if (names.length > MAX_INSIGHTS_LOG_GROUPS) {
      setQueryError(
        `Select at most ${MAX_INSIGHTS_LOG_GROUPS} log groups (currently ${names.length}).`
      );
      return;
    }
    if (trimmedQuery.length > MAX_INSIGHTS_QUERY_LENGTH) {
      setQueryError(
        `Query string must be ${MAX_INSIGHTS_QUERY_LENGTH.toLocaleString()} characters or fewer (currently ${trimmedQuery.length.toLocaleString()}).`
      );
      return;
    }

    const auxId = ++auxReqRef.current;
    setAuxLoading(true);
    setQueryError(null);
    setPollWarning(null);
    setDenied(null);
    setQueryResult(null);

    const range = TIME_RANGES.find((r) => r.id === rangeId) || TIME_RANGES[3];
    const endTime = Math.floor(Date.now() / 1000);
    const startTime = endTime - range.hours * 3600;

    try {
      const startRes = await api.post<CwInsightsStartResponse>(
        '/api/services/cloudwatch/insights/query',
        {
          logGroupNames: names,
          queryString: trimmedQuery,
          startTime,
          endTime,
        }
      );
      if (auxId !== auxReqRef.current) return;

      const queryId = startRes.queryId;
      let latest: CwInsightsResultResponse | null = null;
      for (let attempt = 0; attempt < 12; attempt += 1) {
        const res = await api.get<CwInsightsResultResponse>(
          `/api/services/cloudwatch/insights/query/${encodeURIComponent(queryId)}`
        );
        if (auxId !== auxReqRef.current) return;
        latest = res;
        setQueryResult(res);
        if (TERMINAL_QUERY_STATUSES.has(res.status)) {
          break;
        }
        await new Promise<void>((resolve) => {
          window.setTimeout(resolve, 400);
        });
        if (auxId !== auxReqRef.current) return;
      }

      if (latest && latest.status === 'Complete') {
        addFlash({
          type: 'success',
          content: `Query complete — ${latest.results?.length ?? 0} row(s) returned.`,
        });
      } else if (!latest || !TERMINAL_QUERY_STATUSES.has(latest.status)) {
        const statusLabel = latest?.status || 'Unknown';
        const notice = `Query ${queryId} did not reach a terminal status after 12 polls (last status: ${statusLabel}). Try narrowing the time range or re-running the query.`;
        setPollWarning(notice);
        addFlash({
          type: 'warning',
          header: 'Query polling ended early',
          content: notice,
        });
      }
    } catch (e: unknown) {
      if (auxId !== auxReqRef.current) return;
      if (isAccessDeniedError(e) && e.denied) {
        setDenied(e.denied);
      } else {
        setQueryError(getErrorMessage(e, 'Logs Insights query failed.'));
      }
    } finally {
      if (auxId === auxReqRef.current) {
        setAuxLoading(false);
      }
    }
  };

  const logGroupOptions: MultiselectProps.Option[] = useMemo(
    () =>
      logGroups.map((g) => ({
        label: g.logGroupName,
        value: g.logGroupName,
        description: `${formatBytes(g.storedBytes)} · ${
          g.retentionInDays ? `${g.retentionInDays}d retention` : 'Never expire'
        }`,
      })),
    [logGroups]
  );

  const { columns, rows } = useMemo((): {
    columns: TableProps.ColumnDefinition<InsightRow>[];
    rows: InsightRow[];
  } => {
    const rawRows = queryResult?.results || [];
    if (rawRows.length === 0) return { columns: [], rows: [] };

    const fieldOrder: string[] = [];
    const seen = new Set<string>();

    const parsedRows: InsightRow[] = rawRows.map((entry, idx) => {
      const row: InsightRow = { __rowKey: `row-${idx}` };
      for (const pair of entry) {
        if (!pair || typeof pair.field !== 'string') continue;
        if (!seen.has(pair.field)) {
          seen.add(pair.field);
          fieldOrder.push(pair.field);
        }
        row[pair.field] = pair.value ?? '';
      }
      return row;
    });

    const cols: TableProps.ColumnDefinition<InsightRow>[] = fieldOrder.map((field) => ({
      id: field,
      header: field,
      cell: (item) => (
        <span
          style={{
            fontFamily:
              field === '@message' || field === '@timestamp' || field === '@logStream'
                ? 'ui-monospace, SFMono-Regular, Menlo, monospace'
                : undefined,
            fontSize: field === '@message' ? '12px' : undefined,
            overflowWrap: 'anywhere',
          }}
        >
          {item[field] ?? '—'}
        </span>
      ),
    }));

    return { columns: cols, rows: parsedRows };
  }, [queryResult]);

  const recordsMatched =
    queryResult?.statistics?.recordsMatched ?? queryResult?.results?.length ?? 0;
  const recordsScanned = queryResult?.statistics?.recordsScanned;
  const bytesScanned = queryResult?.statistics?.bytesScanned;

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Run interactive Logs Insights queries across CloudWatch log groups.`}
          actions={
            <SpaceBetween direction="horizontal" size="xs">
              <div className="sim-range-strip" role="group" aria-label="Query time range">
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
              <Button
                iconName="refresh"
                ariaLabel="Refresh log groups"
                loading={loadingGroups}
                onClick={() => void loadLogGroups()}
              />
            </SpaceBetween>
          }
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="cloudwatch" size={28} />
            <span>Logs Insights</span>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="m">
        {denied && <AccessDeniedAlert denied={denied} />}
        {loadError && (
          <Alert type="error" header="Failed to load log groups">
            {loadError}
          </Alert>
        )}

        <Container
          header={
            <Header
              variant="h2"
              description="Select one or more log groups and author a CloudWatch Logs Insights query."
              actions={
                <Button
                  variant="primary"
                  wrapText={false}
                  loading={auxLoading}
                  disabled={
                    selectedOptions.length === 0 ||
                    !trimmedQuery ||
                    Boolean(logGroupsValidationError) ||
                    Boolean(queryValidationError)
                  }
                  onClick={() => void handleRunQuery()}
                >
                  Run query
                </Button>
              }
            >
              Query editor
            </Header>
          }
        >
          <SpaceBetween size="m">
            <FormField
              label="Log groups"
              description={
                logGroups.length === 0 && !loadingGroups
                  ? 'No log groups available in this region.'
                  : `Choose up to ${MAX_INSIGHTS_LOG_GROUPS} log groups to query.`
              }
              errorText={logGroupsValidationError || undefined}
            >
              <Multiselect
                selectedOptions={selectedOptions}
                onChange={({ detail }) => setSelectedOptions(detail.selectedOptions)}
                options={logGroupOptions}
                placeholder="Select log group(s)"
                filteringType="auto"
                loadingText="Loading log groups..."
                statusType={loadingGroups ? 'loading' : 'finished'}
                empty="No log groups found"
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
                  Query string
                </Box>
                <SpaceBetween direction="horizontal" size="xs">
                  {SAMPLE_QUERIES.map((sample) => (
                    <Button
                      key={sample.label}
                      wrapText={false}
                      onClick={() => setQueryString(sample.query)}
                    >
                      {sample.label}
                    </Button>
                  ))}
                </SpaceBetween>
              </div>
              <Suspense
                fallback={
                  <Box padding="l" textAlign="center">
                    <Spinner /> Loading query editor...
                  </Box>
                }
              >
                <LazyAceEditor
                  value={queryString}
                  onChange={setQueryString}
                  dark={mode === Mode.Dark}
                  height="160px"
                  language="text"
                />
              </Suspense>
              {queryValidationError ? (
                <Alert type="error">{queryValidationError}</Alert>
              ) : (
                <Box fontSize="body-s" color="text-body-secondary">
                  {trimmedQuery.length.toLocaleString()} / {MAX_INSIGHTS_QUERY_LENGTH.toLocaleString()} characters
                </Box>
              )}
            </SpaceBetween>
          </SpaceBetween>
        </Container>

        {queryError && (
          <Alert type="error" header="Query failed">
            {queryError}
          </Alert>
        )}

        {pollWarning && (
          <Alert type="warning" header="Query still in progress">
            {pollWarning}
          </Alert>
        )}

        {/* Stats strip */}
        {queryResult && (
          <Container>
            <div
              style={{
                display: 'grid',
                gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))',
                gap: '12px',
                alignItems: 'center',
              }}
            >
              <div>
                <div className="sim-stat-label">Status</div>
                <Box margin={{ top: 'xxs' }}>{statusIndicatorForQuery(queryResult.status)}</Box>
              </div>
              <div>
                <div className="sim-stat-label">Records matched</div>
                <div className="sim-stat-value">{recordsMatched}</div>
              </div>
              <div>
                <div className="sim-stat-label">Records scanned</div>
                <div className="sim-stat-value">
                  {typeof recordsScanned === 'number' ? recordsScanned : '—'}
                </div>
              </div>
              <div>
                <div className="sim-stat-label">Bytes scanned</div>
                <div className="sim-stat-value">
                  {typeof bytesScanned === 'number' ? formatBytes(bytesScanned) : '—'}
                </div>
              </div>
            </div>
          </Container>
        )}

        {/* Dynamic results table */}
        <Table
          trackBy="__rowKey"
          loading={auxLoading}
          loadingText="Running Logs Insights query..."
          wrapLines
          header={
            <Header
              variant="h2"
              counter={queryResult ? `(${rows.length})` : undefined}
              description={queryResult ? `Query ID: ${queryResult.queryId}` : undefined}
            >
              Results
            </Header>
          }
          items={rows}
          columnDefinitions={
            columns.length > 0
              ? columns
              : [
                  { id: 'ts', header: '@timestamp', cell: () => '—' },
                  { id: 'msg', header: '@message', cell: () => '—' },
                ]
          }
          empty={
            <div className="sim-empty-centered">
              <strong>
                {queryResult ? 'No matching records' : 'Ready to run a query'}
              </strong>
              <Box variant="small" color="text-body-secondary">
                {queryResult
                  ? 'Try broadening the time range or adjusting your filter expression.'
                  : 'Select one or more log groups above and click Run query.'}
              </Box>
            </div>
          }
        />
      </SpaceBetween>
    </ContentLayout>
  );
}
