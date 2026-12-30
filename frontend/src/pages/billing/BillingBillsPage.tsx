import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Select, { type SelectProps } from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Spinner from '@cloudscape-design/components/spinner';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table, { type TableProps } from '@cloudscape-design/components/table';
import Tabs from '@cloudscape-design/components/tabs';
import { useLocation, useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type { AccessDeniedDetail } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import { formatAccountId, useConsole } from '../../state/ConsoleContext';
import { displayOrDash, formatUsd, getErrorMessage } from './billingUtils';
import type { BillingBillsResponse, BillingChargeItem } from './types';

interface ActiveResourceRow {
  service: string;
  count: number | null;
}

function resolveTabFromPath(pathname: string): 'bills' | 'credits' | 'payments' {
  if (pathname.startsWith('/billing/credits')) return 'credits';
  if (pathname.startsWith('/billing/payments')) return 'payments';
  return 'bills';
}

export default function BillingBillsPage() {
  const location = useLocation();
  const navigate = useNavigate();
  const { region, accountId, activePrincipal, refreshNonce } = useConsole();

  const ctxGenRef = useRef(0);
  const reqIdRef = useRef(0);

  const activeTab = resolveTabFromPath(location.pathname);

  const [data, setData] = useState<BillingBillsResponse | null>(null);
  const [selectedMonth, setSelectedMonth] = useState('');
  const [loading, setLoading] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadBills = useCallback(async () => {
    const gen = ctxGenRef.current;
    const reqId = ++reqIdRef.current;
    setLoading(true);
    setDenied(null);
    setError(null);

    try {
      const resp = await api.get<BillingBillsResponse>('/api/services/billing/bills');
      if (gen !== ctxGenRef.current || reqId !== reqIdRef.current) return;
      setData(resp);
      const monthsList = Array.isArray(resp.months) ? resp.months : [];
      if (monthsList.length > 0) {
        setSelectedMonth((prev) =>
          prev && monthsList.some((m) => m.month === prev) ? prev : monthsList[0].month
        );
      } else {
        setSelectedMonth('');
      }
    } catch (err: unknown) {
      if (gen !== ctxGenRef.current || reqId !== reqIdRef.current) return;
      setData(null);
      if (err instanceof ApiError && err.status === 403) {
        if (err.denied) {
          setDenied(err.denied);
        } else {
          setError(err.message || 'Access denied to view billing statements.');
        }
      } else {
        setError(getErrorMessage(err, 'Failed to load billing statements.'));
      }
    } finally {
      if (gen === ctxGenRef.current && reqId === reqIdRef.current) {
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    ctxGenRef.current += 1;
    setData(null);
    setDenied(null);
    setError(null);
    void loadBills();
  }, [region, activePrincipal.arn, refreshNonce, loadBills]);

  const monthOptions: SelectProps.Option[] = useMemo(() => {
    const list = Array.isArray(data?.months) ? data.months : [];
    return list.map((m) => ({
      value: m.month,
      label: `${m.month} (${m.status})`,
    }));
  }, [data]);

  const currentMonth = useMemo(() => {
    const list = Array.isArray(data?.months) ? data.months : [];
    return list.find((m) => m.month === selectedMonth) || list[0] || null;
  }, [data, selectedMonth]);

  const resourceRows: ActiveResourceRow[] = useMemo(() => {
    if (!data?.activeResourcesSummary) return [];
    return Object.entries(data.activeResourcesSummary).map(([service, count]) => ({
      service,
      count,
    }));
  }, [data]);

  const chargeColumns: TableProps.ColumnDefinition<BillingChargeItem>[] = [
    {
      id: 'service',
      header: 'Service',
      minWidth: 260,
      cell: (item) => displayOrDash(item.service),
    },
    {
      id: 'amount',
      header: 'Amount (USD)',
      minWidth: 160,
      cell: (item) => formatUsd(item.amountUsd),
    },
  ];

  const resourceColumns: TableProps.ColumnDefinition<ActiveResourceRow>[] = [
    {
      id: 'service',
      header: 'Local resource type',
      minWidth: 240,
      cell: (item) => displayOrDash(item.service),
    },
    {
      id: 'count',
      header: 'Active count',
      minWidth: 120,
      cell: (item) => (item.count === null ? '-' : String(item.count)),
    },
    {
      id: 'access',
      header: 'Status',
      minWidth: 160,
      cell: (item) =>
        item.count === null ? (
          <StatusIndicator type="error">Access denied</StatusIndicator>
        ) : (
          <StatusIndicator type="success">Accessible</StatusIndicator>
        ),
    },
  ];

  const formattedAccount = formatAccountId(accountId || '123456789012');

  const handleTabChange = (tabId: string) => {
    if (tabId === 'credits') navigate('/billing/credits');
    else if (tabId === 'payments') navigate('/billing/payments');
    else navigate('/billing/bills');
  };

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Account ${formattedAccount} — Monthly simulated statements, credits, and payment status.`}
          actions={
            <Button
              iconName="refresh"
              ariaLabel="Refresh bills"
              loading={loading}
              onClick={() => void loadBills()}
            />
          }
        >
          <span className="sim-service-heading">
            <span>Billing and Payments</span>
            <Badge color="blue">Modeled</Badge>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="l">
        {denied && <AccessDeniedAlert denied={denied} />}

        {error && (
          <Alert type="error" header="Failed to load billing records">
            {error}
          </Alert>
        )}

        <Tabs
          activeTabId={activeTab}
          onChange={({ detail }) => handleTabChange(detail.activeTabId)}
          tabs={[
            {
              id: 'bills',
              label: 'Bills',
              content: (
                <SpaceBetween size="l">
                  <Alert type="info" header="Zero charges in local simulator">
                    All monthly bills for account <strong>{formattedAccount}</strong> total{' '}
                    <strong>$0.00 USD</strong>. No live AWS invoices or tax documents are generated.
                  </Alert>

                  <Container
                    header={
                      <Header
                        variant="h2"
                        actions={
                          monthOptions.length > 0 ? (
                            <div className="sim-billing-month-select">
                              <FormField label="Billing period" stretch>
                                <Select
                                  selectedOption={
                                    monthOptions.find((o) => o.value === selectedMonth) ??
                                    monthOptions[0]
                                  }
                                  options={monthOptions}
                                  onChange={({ detail }) =>
                                    setSelectedMonth(detail.selectedOption.value || '')
                                  }
                                />
                              </FormField>
                            </div>
                          ) : undefined
                        }
                      >
                        Billing summary
                      </Header>
                    }
                  >
                    {loading && !data ? (
                      <Box textAlign="center" padding="m">
                        <Spinner /> Loading statements...
                      </Box>
                    ) : (
                      <div className="sim-billing-ce-kpi-row">
                        <div className="sim-billing-kpi-card">
                          <span className="sim-billing-kpi-label">Total due</span>
                          <span className="sim-billing-kpi-value">
                            {currentMonth ? formatUsd(currentMonth.totalUsd) : '$0.00'}
                          </span>
                          <span className="sim-billing-kpi-sub">Currency: {data?.currency || 'USD'}</span>
                        </div>
                        <div className="sim-billing-kpi-card">
                          <span className="sim-billing-kpi-label">Billing period</span>
                          <span className="sim-billing-kpi-value">
                            {currentMonth ? currentMonth.month : '-'}
                          </span>
                          <span className="sim-billing-kpi-sub">Simulated monthly cycle</span>
                        </div>
                        <div className="sim-billing-kpi-card">
                          <span className="sim-billing-kpi-label">Statement status</span>
                          <span className="sim-billing-kpi-value">
                            {currentMonth ? displayOrDash(currentMonth.status) : '-'}
                          </span>
                          <span className="sim-billing-kpi-sub">Local simulator only</span>
                        </div>
                      </div>
                    )}
                  </Container>

                  <Table<BillingChargeItem>
                    variant="container"
                    wrapLines
                    loading={loading}
                    trackBy="service"
                    items={Array.isArray(currentMonth?.charges) ? currentMonth.charges : []}
                    columnDefinitions={chargeColumns}
                    header={<Header variant="h2">Charges by service</Header>}
                    empty={
                      <Box textAlign="center" padding="m" color="text-body-secondary">
                        No billable charges recorded for this period ($0.00 USD).
                      </Box>
                    }
                  />

                  <Table<ActiveResourceRow>
                    variant="container"
                    wrapLines
                    loading={loading}
                    trackBy="service"
                    items={resourceRows}
                    columnDefinitions={resourceColumns}
                    header={
                      <Header
                        variant="h2"
                        description="Counts fail closed ('-' / Access denied) when your active IAM principal lacks read permissions."
                      >
                        Active local resources
                      </Header>
                    }
                    empty={
                      <Box textAlign="center" padding="m" color="text-body-secondary">
                        No active resource summary returned.
                      </Box>
                    }
                  />
                </SpaceBetween>
              ),
            },
            {
              id: 'credits',
              label: 'Credits',
              content: (
                <SpaceBetween size="l">
                  <Container header={<Header variant="h2">Credits summary</Header>}>
                    <div className="sim-billing-ce-kpi-row">
                      <div className="sim-billing-kpi-card">
                        <span className="sim-billing-kpi-label">Remaining balance</span>
                        <span className="sim-billing-kpi-value">$0.00</span>
                        <span className="sim-billing-kpi-sub">No promotional credits issued</span>
                      </div>
                      <div className="sim-billing-kpi-card">
                        <span className="sim-billing-kpi-label">Credits used (MTD)</span>
                        <span className="sim-billing-kpi-value">$0.00</span>
                        <span className="sim-billing-kpi-sub">Local simulator mode</span>
                      </div>
                      <div className="sim-billing-kpi-card">
                        <span className="sim-billing-kpi-label">Active credits</span>
                        <span className="sim-billing-kpi-value">0</span>
                        <span className="sim-billing-kpi-sub">Account {formattedAccount}</span>
                      </div>
                    </div>
                  </Container>
                  <Alert type="info" header="No credits in local sandbox">
                    Promotional credits and voucher redemption are not emulated locally because all
                    simulated resources cost <strong>$0.00</strong>.
                  </Alert>
                </SpaceBetween>
              ),
            },
            {
              id: 'payments',
              label: 'Payments',
              content: (
                <SpaceBetween size="l">
                  <Container header={<Header variant="h2">Payments summary</Header>}>
                    <div className="sim-billing-ce-kpi-row">
                      <div className="sim-billing-kpi-card">
                        <span className="sim-billing-kpi-label">Total unpaid balance</span>
                        <span className="sim-billing-kpi-value">$0.00</span>
                        <span className="sim-billing-kpi-sub">No invoices due</span>
                      </div>
                      <div className="sim-billing-kpi-card">
                        <span className="sim-billing-kpi-label">Last payment</span>
                        <span className="sim-billing-kpi-value">-</span>
                        <span className="sim-billing-kpi-sub">No payment method attached</span>
                      </div>
                      <div className="sim-billing-kpi-card">
                        <span className="sim-billing-kpi-label">Payment methods</span>
                        <span className="sim-billing-kpi-value">0</span>
                        <span className="sim-billing-kpi-sub">Offline simulator</span>
                      </div>
                    </div>
                  </Container>
                  <Alert type="info" header="Local sandbox — no payment instruments">
                    This simulator never stores credit cards, bank accounts, or real billing
                    addresses.
                  </Alert>
                </SpaceBetween>
              ),
            },
          ]}
        />
      </SpaceBetween>
    </ContentLayout>
  );
}
