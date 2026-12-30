import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import DatePicker from '@cloudscape-design/components/date-picker';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Select, { type SelectProps } from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Spinner from '@cloudscape-design/components/spinner';
import Table, { type TableProps } from '@cloudscape-design/components/table';
import { ApiError, api } from '../../api/client';
import type { AccessDeniedDetail } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import { useConsole } from '../../state/ConsoleContext';
import {
  displayOrDash,
  formatUsd,
  getDefaultCostExplorerDates,
  getErrorMessage,
  parseCostExplorerResults,
} from './billingUtils';
import type {
  CeGranularity,
  CostExplorerQueryPayload,
  CostExplorerQueryResponse,
} from './types';

interface FlatCeRow {
  rowKey: string;
  start: string;
  end: string;
  groupKey: string;
  metricName: string;
  amount: string;
  unit: string;
  estimated: string;
}

const GRANULARITY_OPTIONS: SelectProps.Option[] = [
  { value: 'MONTHLY', label: 'Monthly' },
  { value: 'DAILY', label: 'Daily' },
  { value: 'HOURLY', label: 'Hourly' },
];

const METRIC_OPTIONS: SelectProps.Option[] = [
  { value: 'UnblendedCost', label: 'Unblended costs' },
  { value: 'BlendedCost', label: 'Blended costs' },
  { value: 'AmortizedCost', label: 'Amortized costs' },
  { value: 'NetUnblendedCost', label: 'Net unblended costs' },
  { value: 'UsageQuantity', label: 'Usage quantity' },
];

const GROUP_BY_OPTIONS: SelectProps.Option[] = [
  { value: '', label: 'None (Total)' },
  { value: 'SERVICE', label: 'Service' },
  { value: 'REGION', label: 'Region' },
  { value: 'LINKED_ACCOUNT', label: 'Linked account' },
  { value: 'USAGE_TYPE', label: 'Usage type' },
  { value: 'INSTANCE_TYPE', label: 'Instance type' },
];

export default function BillingCostExplorerPage() {
  const { region, activePrincipal, refreshNonce } = useConsole();
  const defaults = useMemo(() => getDefaultCostExplorerDates(), []);

  const ctxGenRef = useRef(0);
  const reqIdRef = useRef(0);

  const [startDate, setStartDate] = useState(defaults.startDate);
  const [endDate, setEndDate] = useState(defaults.endDate);
  const [granularity, setGranularity] = useState<CeGranularity>('MONTHLY');
  const [metric, setMetric] = useState('UnblendedCost');
  const [groupByDimension, setGroupByDimension] = useState('');

  const [result, setResult] = useState<CostExplorerQueryResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [validationError, setValidationError] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);

  const runQuery = useCallback(
    async (params: {
      startDate: string;
      endDate: string;
      granularity: CeGranularity;
      metric: string;
      groupByDimension: string;
    }) => {
      setValidationError(null);
      setError(null);
      setDenied(null);

      if (!/^\d{4}-\d{2}-\d{2}$/.test(params.startDate) || !/^\d{4}-\d{2}-\d{2}$/.test(params.endDate)) {
        setValidationError('Dates must be in YYYY-MM-DD format.');
        return;
      }
      if (params.startDate >= params.endDate) {
        setValidationError('Start date must be earlier than end date.');
        return;
      }

      const gen = ctxGenRef.current;
      const reqId = ++reqIdRef.current;
      setLoading(true);

      const payload: CostExplorerQueryPayload = {
        startDate: params.startDate,
        endDate: params.endDate,
        granularity: params.granularity,
        metrics: [params.metric],
        ...(params.groupByDimension ? { groupByDimension: params.groupByDimension } : {}),
      };

      try {
        const data = await api.post<CostExplorerQueryResponse>(
          '/api/services/billing/cost-explorer/query',
          payload
        );
        if (gen !== ctxGenRef.current || reqId !== reqIdRef.current) return;
        setResult(data);
      } catch (err: unknown) {
        if (gen !== ctxGenRef.current || reqId !== reqIdRef.current) return;
        setResult(null);
        if (err instanceof ApiError && err.status === 403) {
          if (err.denied) {
            setDenied(err.denied);
          } else {
            setError(err.message || 'Access denied to query Cost Explorer.');
          }
        } else {
          setError(getErrorMessage(err, 'Failed to query Cost Explorer.'));
        }
      } finally {
        if (gen === ctxGenRef.current && reqId === reqIdRef.current) {
          setLoading(false);
        }
      }
    },
    []
  );

  useEffect(() => {
    ctxGenRef.current += 1;
    setResult(null);
    setError(null);
    setDenied(null);
    void runQuery({
      startDate: defaults.startDate,
      endDate: defaults.endDate,
      granularity: 'MONTHLY',
      metric: 'UnblendedCost',
      groupByDimension: '',
    });
  }, [region, activePrincipal.arn, refreshNonce, defaults.startDate, defaults.endDate, runQuery]);

  const parsedResults = useMemo(
    () => (Array.isArray(result?.resultsByTime) ? parseCostExplorerResults(result.resultsByTime) : []),
    [result]
  );

  const flatRows: FlatCeRow[] = useMemo(() => {
    const rows: FlatCeRow[] = [];
    parsedResults.forEach((entry, idx) => {
      const start = displayOrDash(entry.TimePeriod?.Start);
      const end = displayOrDash(entry.TimePeriod?.End);
      const estimated = entry.Estimated === undefined ? '-' : entry.Estimated ? 'Yes' : 'No';

      if (entry.Groups && entry.Groups.length > 0) {
        entry.Groups.forEach((group, gIdx) => {
          const groupKey =
            group.Keys && group.Keys.length > 0 ? group.Keys.join(' / ') : 'Ungrouped';
          const metricsObj = group.Metrics || {};
          const metricEntries = Object.entries(metricsObj);
          if (metricEntries.length === 0) {
            rows.push({
              rowKey: `${idx}-${gIdx}-none`,
              start,
              end,
              groupKey,
              metricName: '-',
              amount: '-',
              unit: '-',
              estimated,
            });
          } else {
            metricEntries.forEach(([mName, mVal]) => {
              rows.push({
                rowKey: `${idx}-${gIdx}-${mName}`,
                start,
                end,
                groupKey,
                metricName: mName,
                amount: displayOrDash(mVal?.Amount),
                unit: displayOrDash(mVal?.Unit),
                estimated,
              });
            });
          }
        });
      } else if (entry.Total) {
        Object.entries(entry.Total).forEach(([mName, mVal]) => {
          rows.push({
            rowKey: `${idx}-total-${mName}`,
            start,
            end,
            groupKey: 'Total',
            metricName: mName,
            amount: displayOrDash(mVal?.Amount),
            unit: displayOrDash(mVal?.Unit),
            estimated,
          });
        });
      }
    });
    return rows;
  }, [parsedResults]);

  const serviceCount = useMemo(() => {
    if (!parsedResults.length) return 0;
    const keys = new Set<string>();
    for (const entry of parsedResults) {
      if (entry.Groups) {
        for (const g of entry.Groups) {
          if (g.Keys && g.Keys[0]) keys.add(g.Keys[0]);
        }
      }
    }
    return keys.size;
  }, [parsedResults]);

  const averageMonthlyCost = useMemo(() => {
    if (!result) return null;
    if (result.simulatedZeroCost) return 0;
    const start = new Date(`${result.timePeriod.start}T00:00:00Z`);
    const end = new Date(`${result.timePeriod.end}T00:00:00Z`);
    if (Number.isNaN(start.getTime()) || Number.isNaN(end.getTime())) return result.totalCostUsd;
    const months = Math.max(
      1,
      (end.getUTCFullYear() - start.getUTCFullYear()) * 12 + (end.getUTCMonth() - start.getUTCMonth()) + 1
    );
    return result.totalCostUsd / months;
  }, [result]);

  const columns: TableProps.ColumnDefinition<FlatCeRow>[] = [
    {
      id: 'period',
      header: 'Time period',
      minWidth: 190,
      cell: (item) => `${item.start} → ${item.end}`,
    },
    {
      id: 'group',
      header: 'Group / Dimension',
      minWidth: 180,
      cell: (item) => (
        <span className="sim-billing-ellipsis" title={item.groupKey}>
          {item.groupKey}
        </span>
      ),
    },
    {
      id: 'metric',
      header: 'Metric',
      minWidth: 140,
      cell: (item) => item.metricName,
    },
    {
      id: 'amount',
      header: 'Amount',
      minWidth: 110,
      cell: (item) =>
        item.unit === 'USD' && item.amount !== '-' ? formatUsd(item.amount) : item.amount,
    },
    {
      id: 'unit',
      header: 'Unit',
      minWidth: 80,
      cell: (item) => item.unit,
    },
    {
      id: 'estimated',
      header: 'Estimated',
      minWidth: 85,
      cell: (item) => item.estimated,
    },
  ];

  const handleRunClick = () => {
    void runQuery({ startDate, endDate, granularity, metric, groupByDimension });
  };

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description="Analyze simulated cost and usage data via Moto Cost Explorer (ce:GetCostAndUsage)."
        >
          <span className="sim-service-heading">
            <span>Cost Explorer</span>
            <Badge color="blue">Modeled</Badge>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="l">
        {denied && <AccessDeniedAlert denied={denied} />}

        {error && (
          <Alert type="error" header="Cost Explorer query failed">
            {error}
          </Alert>
        )}

        <div className="sim-billing-ce-layout">
          <SpaceBetween size="l">
            <Container header={<Header variant="h2">Cost and usage overview</Header>}>
              <div className="sim-billing-ce-kpi-row">
                <div className="sim-billing-kpi-card">
                  <span className="sim-billing-kpi-label">Total cost</span>
                  <span className="sim-billing-kpi-value">
                    {loading ? (
                      <Spinner />
                    ) : denied ? (
                      '-'
                    ) : result ? (
                      formatUsd(result.totalCostUsd)
                    ) : (
                      '-'
                    )}
                  </span>
                  <span className="sim-billing-kpi-sub">
                    {result ? `${result.timePeriod.start} to ${result.timePeriod.end}` : 'Selected range'}
                  </span>
                </div>

                <div className="sim-billing-kpi-card">
                  <span className="sim-billing-kpi-label">Average monthly cost</span>
                  <span className="sim-billing-kpi-value">
                    {loading ? (
                      <Spinner />
                    ) : denied ? (
                      '-'
                    ) : averageMonthlyCost !== null ? (
                      formatUsd(averageMonthlyCost)
                    ) : (
                      '-'
                    )}
                  </span>
                  <span className="sim-billing-kpi-sub">Normalized over date range</span>
                </div>

                <div className="sim-billing-kpi-card">
                  <span className="sim-billing-kpi-label">Service count</span>
                  <span className="sim-billing-kpi-value">
                    {loading ? <Spinner /> : denied ? '-' : String(serviceCount)}
                  </span>
                  <span className="sim-billing-kpi-sub">
                    {result?.groupByDimension
                      ? `Grouped by ${result.groupByDimension}`
                      : 'Distinct grouped keys'}
                  </span>
                </div>
              </div>
            </Container>

            <Container
              header={
                <Header
                  variant="h2"
                  description={
                    result
                      ? `Granularity: ${result.granularity} • Metric: ${result.metrics.join(', ') || '-'}`
                      : 'Run a query using the report parameters panel.'
                  }
                >
                  Cost and usage graph
                </Header>
              }
            >
              {loading ? (
                <Box textAlign="center" padding="xl">
                  <Spinner /> Querying Cost Explorer...
                </Box>
              ) : denied ? (
                <Box textAlign="center" padding="l" color="text-body-secondary">
                  Cost graph unavailable due to IAM AccessDenied on <code>ce:GetCostAndUsage</code>.
                </Box>
              ) : flatRows.length === 0 ? (
                <div className="sim-billing-zero-chart">
                  <svg
                    viewBox="0 0 640 160"
                    className="sim-billing-zero-svg"
                    role="img"
                    aria-label="Flat $0.00 simulated cost baseline chart"
                  >
                    <line x1="56" y1="24" x2="620" y2="24" className="sim-billing-grid-line" />
                    <line x1="56" y1="74" x2="620" y2="74" className="sim-billing-grid-line" />
                    <line x1="56" y1="124" x2="620" y2="124" className="sim-billing-axis-line" />
                    <text x="46" y="28" textAnchor="end" className="sim-billing-axis-label">
                      $10
                    </text>
                    <text x="46" y="78" textAnchor="end" className="sim-billing-axis-label">
                      $5
                    </text>
                    <text x="46" y="128" textAnchor="end" className="sim-billing-axis-label">
                      $0
                    </text>
                    <line x1="56" y1="123" x2="620" y2="123" className="sim-billing-zero-series" />
                    <text x="338" y="148" textAnchor="middle" className="sim-billing-axis-label">
                      {result
                        ? `${result.timePeriod.start} — ${result.timePeriod.end}`
                        : `${startDate} — ${endDate}`}
                    </text>
                  </svg>
                  <Box textAlign="center" color="text-body-secondary" fontSize="body-s">
                    <strong>$0.00 simulated cost.</strong> Moto returned no cost records for this
                    query ({result?.motoBackend ? 'Moto ce backend reachable' : 'simulated zero baseline'}).
                  </Box>
                </div>
              ) : (
                <Table<FlatCeRow>
                  variant="embedded"
                  wrapLines
                  trackBy="rowKey"
                  items={flatRows}
                  columnDefinitions={columns}
                />
              )}
            </Container>
          </SpaceBetween>

          <div className="sim-billing-ce-sidebar">
            <Container header={<Header variant="h2">Report parameters</Header>}>
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  handleRunClick();
                }}
              >
                <SpaceBetween size="m">
                  {validationError && (
                    <Alert type="error" header="Invalid parameters">
                      {validationError}
                    </Alert>
                  )}

                  <FormField
                    label="Start date"
                    description="YYYY/MM/DD (inclusive; sent as YYYY-MM-DD)"
                  >
                    <DatePicker
                      value={startDate}
                      placeholder="YYYY/MM/DD"
                      onChange={({ detail }) => setStartDate(detail.value)}
                    />
                  </FormField>

                  <FormField
                    label="End date"
                    description="YYYY/MM/DD (exclusive; sent as YYYY-MM-DD)"
                  >
                    <DatePicker
                      value={endDate}
                      placeholder="YYYY/MM/DD"
                      onChange={({ detail }) => setEndDate(detail.value)}
                    />
                  </FormField>

                  <FormField label="Granularity">
                    <Select
                      selectedOption={
                        GRANULARITY_OPTIONS.find((o) => o.value === granularity) ??
                        GRANULARITY_OPTIONS[0]
                      }
                      options={GRANULARITY_OPTIONS}
                      onChange={({ detail }) =>
                        setGranularity((detail.selectedOption.value || 'MONTHLY') as CeGranularity)
                      }
                    />
                  </FormField>

                  <FormField label="Metric">
                    <Select
                      selectedOption={
                        METRIC_OPTIONS.find((o) => o.value === metric) ?? METRIC_OPTIONS[0]
                      }
                      options={METRIC_OPTIONS}
                      onChange={({ detail }) =>
                        setMetric(detail.selectedOption.value || 'UnblendedCost')
                      }
                    />
                  </FormField>

                  <FormField label="Group by dimension">
                    <Select
                      selectedOption={
                        GROUP_BY_OPTIONS.find((o) => o.value === groupByDimension) ??
                        GROUP_BY_OPTIONS[0]
                      }
                      options={GROUP_BY_OPTIONS}
                      onChange={({ detail }) =>
                        setGroupByDimension(detail.selectedOption.value || '')
                      }
                    />
                  </FormField>

                  <Button variant="primary" fullWidth formAction="submit" loading={loading}>
                    Run query
                  </Button>
                </SpaceBetween>
              </form>
            </Container>
          </div>
        </div>
      </SpaceBetween>
    </ContentLayout>
  );
}
