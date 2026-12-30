import { useCallback, useEffect, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import Header from '@cloudscape-design/components/header';
import Link from '@cloudscape-design/components/link';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Spinner from '@cloudscape-design/components/spinner';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table, { type TableProps } from '@cloudscape-design/components/table';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type { AccessDeniedDetail } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { formatAccountId, useConsole } from '../../state/ConsoleContext';
import {
  displayOrDash,
  formatBudgetAmount,
  formatBudgetTypeLabel,
  formatUsd,
  getErrorMessage,
} from './billingUtils';
import type {
  BillingFeatureStatus,
  BillingOverviewResponse,
  BillingSupportMatrixItem,
  BudgetSummary,
} from './types';

function renderMaturityIndicator(status: BillingFeatureStatus) {
  if (status === 'live') {
    return <StatusIndicator type="success">Live</StatusIndicator>;
  }
  if (status === 'modeled') {
    return <StatusIndicator type="info">Modeled</StatusIndicator>;
  }
  return <StatusIndicator type="pending">Preview</StatusIndicator>;
}

export default function BillingHomePage() {
  const navigate = useNavigate();
  const { region, accountId, activePrincipal, refreshNonce } = useConsole();

  const ctxGenRef = useRef(0);
  const reqIdRef = useRef(0);

  const [overview, setOverview] = useState<BillingOverviewResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadOverview = useCallback(async () => {
    const gen = ctxGenRef.current;
    const reqId = ++reqIdRef.current;
    setLoading(true);
    setDenied(null);
    setError(null);

    try {
      const data = await api.get<BillingOverviewResponse>('/api/services/billing/overview');
      if (gen !== ctxGenRef.current || reqId !== reqIdRef.current) return;
      setOverview(data);
    } catch (err: unknown) {
      if (gen !== ctxGenRef.current || reqId !== reqIdRef.current) return;
      if (err instanceof ApiError && err.status === 403) {
        if (err.denied) {
          setDenied(err.denied);
        } else {
          setError(err.message || 'Access denied to Billing and Cost Management overview.');
        }
      } else {
        setError(getErrorMessage(err, 'Failed to load Billing overview.'));
      }
      setOverview(null);
    } finally {
      if (gen === ctxGenRef.current && reqId === reqIdRef.current) {
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    ctxGenRef.current += 1;
    setOverview(null);
    setDenied(null);
    setError(null);
    void loadOverview();
  }, [region, activePrincipal.arn, refreshNonce, loadOverview]);

  const budgetRows: BudgetSummary[] = Array.isArray(overview?.budgets) ? overview.budgets : [];
  const matrixRows: BillingSupportMatrixItem[] = Array.isArray(overview?.serviceSupportMatrix)
    ? overview.serviceSupportMatrix
    : [];

  const formattedAccount = formatAccountId(overview?.accountId || accountId || '123456789012');

  const budgetColumns: TableProps.ColumnDefinition<BudgetSummary>[] = [
    {
      id: 'name',
      header: 'Budget name',
      minWidth: 200,
      cell: (item) => (
        <span className="sim-billing-ellipsis" title={item.budgetName}>
          <Link
            href={`/billing/budgets/${encodeURIComponent(item.budgetName)}`}
            onFollow={(e) => {
              e.preventDefault();
              navigate(`/billing/budgets/${encodeURIComponent(item.budgetName)}`);
            }}
          >
            {item.budgetName}
          </Link>
        </span>
      ),
    },
    {
      id: 'type',
      header: 'Type',
      minWidth: 120,
      cell: (item) => formatBudgetTypeLabel(item.budgetType),
    },
    {
      id: 'period',
      header: 'Period',
      minWidth: 100,
      cell: (item) => displayOrDash(item.timeUnit),
    },
    {
      id: 'limit',
      header: 'Budgeted limit',
      minWidth: 130,
      cell: (item) => formatBudgetAmount(item.limitAmount, item.limitUnit),
    },
    {
      id: 'actual',
      header: 'Actual spend',
      minWidth: 130,
      cell: (item) =>
        item.actualSpend !== undefined && item.actualSpend !== null
          ? formatBudgetAmount(item.actualSpend, item.limitUnit)
          : '$0.00',
    },
    {
      id: 'alerts',
      header: 'Alerts',
      minWidth: 90,
      cell: (item) => {
        const list = Array.isArray(item.notifications) ? item.notifications : [];
        return `${list.length}`;
      },
    },
  ];

  const matrixColumns: TableProps.ColumnDefinition<BillingSupportMatrixItem>[] = [
    {
      id: 'feature',
      header: 'Feature',
      minWidth: 190,
      cell: (item) => (
        <span className="sim-billing-bold-cell" title={item.feature}>
          {displayOrDash(item.feature)}
        </span>
      ),
    },
    {
      id: 'status',
      header: 'Status',
      minWidth: 130,
      cell: (item) => (
        <span style={{ whiteSpace: 'nowrap' }}>{renderMaturityIndicator(item.status)}</span>
      ),
    },
    {
      id: 'api',
      header: 'API',
      minWidth: 210,
      cell: (item) => (
        <code className="sim-billing-mono-wrap" title={item.api}>
          {displayOrDash(item.api)}
        </code>
      ),
    },
    {
      id: 'notes',
      header: 'Notes',
      minWidth: 260,
      cell: (item) => displayOrDash(item.notes),
    },
  ];

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Account ${formattedAccount} (Global) — Monitor simulated costs, configure AWS Budgets, and review billing preferences.`}
          actions={
            <SpaceBetween direction="horizontal" size="xs">
              <Button
                iconName="refresh"
                ariaLabel="Refresh Billing overview"
                wrapText={false}
                loading={loading}
                onClick={() => void loadOverview()}
              />
              <Button wrapText={false} onClick={() => navigate('/billing/cost-explorer')}>
                Open Cost Explorer
              </Button>
              <Button
                variant="primary"
                wrapText={false}
                onClick={() => navigate('/billing/budgets/create')}
              >
                Create budget
              </Button>
            </SpaceBetween>
          }
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="billing" size={28} />
            <span>Billing and Cost Management</span>
            <Badge color="blue">Modeled</Badge>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="l">
        <Alert type="info" header="Local simulator billing mode — $0.00 actual cost">
          Account <strong>{formattedAccount}</strong> runs strictly in a local Moto sandbox with no
          connected payment method or real AWS charges. Spend values display{' '}
          <strong>$0.00</strong> unless Moto returns explicit Cost Explorer rows. Budgets and alert
          notifications are persisted live in Moto <code>5.2.7</code>.
        </Alert>

        {denied && <AccessDeniedAlert denied={denied} />}

        {error && (
          <Alert type="error" header="Unable to load Billing overview">
            {error}
          </Alert>
        )}

        {overview?.budgetsDenied && (
          <Alert type="error" header="Access denied to AWS Budgets">
            Your active principal (<code>{activePrincipal.arn}</code>) does not have permission to
            call <code>budgets:ViewBudget</code> / <code>budgets:DescribeBudgets</code>. Budget KPI
            counts are hidden.
          </Alert>
        )}

        {overview?.costExplorerDenied && (
          <Alert type="error" header="Access denied to AWS Cost Explorer">
            Your active principal (<code>{activePrincipal.arn}</code>) does not have permission to
            call <code>ce:GetCostAndUsage</code>. Cost Explorer data is unavailable.
          </Alert>
        )}

        <Container
          header={
            <Header
              variant="h2"
              description="Simulated billing summary for the current calendar month (USD)."
            >
              Cost summary
            </Header>
          }
        >
          <div className="sim-billing-kpi-grid">
            <div className="sim-billing-kpi-card">
              <span className="sim-billing-kpi-label">Month-to-date cost</span>
              <span className="sim-billing-kpi-value">
                {loading ? (
                  <Spinner />
                ) : overview?.costExplorerDenied ? (
                  '-'
                ) : overview ? (
                  formatUsd(overview.monthToDateCost)
                ) : (
                  '-'
                )}
              </span>
              <span
                className={`sim-billing-kpi-sub${overview?.costExplorerDenied ? ' is-denied' : ''}`}
              >
                {overview?.costExplorerDenied
                  ? 'Access denied (ce:GetCostAndUsage)'
                  : 'Local simulator USD spend'}
              </span>
            </div>

            <div className="sim-billing-kpi-card">
              <span className="sim-billing-kpi-label">Forecasted month-end</span>
              <span className="sim-billing-kpi-value">
                {loading ? (
                  <Spinner />
                ) : overview?.costExplorerDenied ? (
                  '-'
                ) : overview ? (
                  formatUsd(overview.forecastedMonthEndCost)
                ) : (
                  '-'
                )}
              </span>
              <span
                className={`sim-billing-kpi-sub${overview?.costExplorerDenied ? ' is-denied' : ''}`}
              >
                {overview?.costExplorerDenied
                  ? 'Access denied'
                  : 'Projected current month total'}
              </span>
            </div>

            <div className="sim-billing-kpi-card">
              <span className="sim-billing-kpi-label">Credits remaining</span>
              <span className="sim-billing-kpi-value">
                {loading ? <Spinner /> : overview ? formatUsd(overview.creditsRemaining) : '-'}
              </span>
              <span className="sim-billing-kpi-sub">Synthetic account balance</span>
            </div>

            <button
              type="button"
              className="sim-billing-kpi-card is-interactive"
              onClick={() => navigate('/billing/budgets')}
            >
              <span className="sim-billing-kpi-label">Active budgets</span>
              <span className="sim-billing-kpi-value">
                {loading ? (
                  <Spinner />
                ) : overview?.budgetsDenied || overview?.budgetsCount === null || !overview ? (
                  '-'
                ) : (
                  String(overview.budgetsCount)
                )}
              </span>
              <span className={`sim-billing-kpi-sub${overview?.budgetsDenied ? ' is-denied' : ''}`}>
                {overview?.budgetsDenied
                  ? 'Access denied (budgets:DescribeBudgets)'
                  : overview?.budgetsAlarmedCount !== null &&
                      overview?.budgetsAlarmedCount !== undefined
                    ? `${overview.budgetsAlarmedCount} alarmed`
                    : 'Manage budgets and alerts'}
              </span>
            </button>
          </div>
        </Container>

        <Container header={<Header variant="h2">Quick actions</Header>}>
          <div className="sim-billing-quick-grid">
            <div className="sim-billing-quick-card">
              <Box fontWeight="bold">Budgets</Box>
              <Box variant="small" color="text-body-secondary">
                Create cost and usage budgets with threshold alerts persisted in Moto.
              </Box>
              <Box>
                <Button variant="inline-link" onClick={() => navigate('/billing/budgets')}>
                  Open Budgets
                </Button>
              </Box>
            </div>

            <div className="sim-billing-quick-card">
              <Box fontWeight="bold">Cost Explorer</Box>
              <Box variant="small" color="text-body-secondary">
                Query time-series spend by granularity, metric, and grouping dimension.
              </Box>
              <Box>
                <Button variant="inline-link" onClick={() => navigate('/billing/cost-explorer')}>
                  Open Cost Explorer
                </Button>
              </Box>
            </div>

            <div className="sim-billing-quick-card">
              <Box fontWeight="bold">Bills &amp; Credits</Box>
              <Box variant="small" color="text-body-secondary">
                Inspect monthly $0.00 statements, credits, payments, and active local resources.
              </Box>
              <Box>
                <Button variant="inline-link" onClick={() => navigate('/billing/bills')}>
                  Open Bills
                </Button>
              </Box>
            </div>

            <div className="sim-billing-quick-card">
              <Box fontWeight="bold">Billing Preferences</Box>
              <Box variant="small" color="text-body-secondary">
                Configure local-only invoice delivery, Free Tier alerts, and alert email settings.
              </Box>
              <Box>
                <Button variant="inline-link" onClick={() => navigate('/billing/preferences')}>
                  Open Preferences
                </Button>
              </Box>
            </div>
          </div>
        </Container>

        {!overview?.budgetsDenied && (
          <Table<BudgetSummary>
            variant="container"
            wrapLines
            loading={loading}
            loadingText="Loading budgets..."
            trackBy="budgetName"
            items={budgetRows.slice(0, 5)}
            columnDefinitions={budgetColumns}
            header={
              <Header
                variant="h2"
                counter={`(${overview?.budgetsCount ?? budgetRows.length})`}
                actions={
                  <SpaceBetween direction="horizontal" size="xs">
                    <Button onClick={() => navigate('/billing/budgets')}>View all</Button>
                    <Button variant="primary" onClick={() => navigate('/billing/budgets/create')}>
                      Create budget
                    </Button>
                  </SpaceBetween>
                }
              >
                Budgets overview
              </Header>
            }
            empty={
              <Box textAlign="center" padding={{ vertical: 'm' }} color="text-body-secondary">
                <SpaceBetween size="xs">
                  <Box variant="strong">No budgets configured yet</Box>
                  <Box variant="p">
                    Create a simulated cost or usage budget with threshold alerts backed by Moto.
                  </Box>
                  <Button onClick={() => navigate('/billing/budgets/create')}>Create budget</Button>
                </SpaceBetween>
              </Box>
            }
          />
        )}

        <Table<BillingSupportMatrixItem>
          variant="container"
          wrapLines
          loading={loading}
          loadingText="Loading feature matrix..."
          trackBy="feature"
          items={matrixRows}
          columnDefinitions={matrixColumns}
          header={
            <Header
              variant="h2"
              description="Honest emulation coverage for Billing and Cost Management in this local simulator."
            >
              Local simulator feature matrix
            </Header>
          }
          empty={
            <Box textAlign="center" padding={{ vertical: 'm' }} color="text-body-secondary">
              Feature matrix unavailable.
            </Box>
          }
        />
      </SpaceBetween>
    </ContentLayout>
  );
}
