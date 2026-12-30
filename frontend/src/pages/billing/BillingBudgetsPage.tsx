import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import ContentLayout from '@cloudscape-design/components/content-layout';
import Header from '@cloudscape-design/components/header';
import Link from '@cloudscape-design/components/link';
import Modal from '@cloudscape-design/components/modal';
import SpaceBetween from '@cloudscape-design/components/space-between';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table, { type TableProps } from '@cloudscape-design/components/table';
import TextFilter from '@cloudscape-design/components/text-filter';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type { AccessDeniedDetail } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import { useConsole } from '../../state/ConsoleContext';
import {
  displayOrDash,
  formatBudgetAmount,
  formatBudgetTypeLabel,
  getErrorMessage,
} from './billingUtils';
import type { BillingBudgetsResponse, BudgetSummary, DeleteBudgetResponse } from './types';

export default function BillingBudgetsPage() {
  const navigate = useNavigate();
  const { region, activePrincipal, refreshNonce, addFlash } = useConsole();

  const ctxGenRef = useRef(0);
  const reqIdRef = useRef(0);

  const [budgets, setBudgets] = useState<BudgetSummary[]>([]);
  const [filterText, setFilterText] = useState('');
  const [loading, setLoading] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [error, setError] = useState<string | null>(null);

  const [deleteTarget, setDeleteTarget] = useState<BudgetSummary | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [deleteError, setDeleteError] = useState<string | null>(null);
  const [deleteDenied, setDeleteDenied] = useState<AccessDeniedDetail | null>(null);

  const loadBudgets = useCallback(async () => {
    const gen = ctxGenRef.current;
    const reqId = ++reqIdRef.current;
    setLoading(true);
    setDenied(null);
    setError(null);

    try {
      const data = await api.get<BillingBudgetsResponse>('/api/services/billing/budgets');
      if (gen !== ctxGenRef.current || reqId !== reqIdRef.current) return;
      setBudgets(Array.isArray(data.budgets) ? data.budgets : []);
    } catch (err: unknown) {
      if (gen !== ctxGenRef.current || reqId !== reqIdRef.current) return;
      setBudgets([]);
      if (err instanceof ApiError && err.status === 403) {
        if (err.denied) {
          setDenied(err.denied);
        } else {
          setError(err.message || 'Access denied to list AWS Budgets.');
        }
      } else {
        setError(getErrorMessage(err, 'Failed to load budgets.'));
      }
    } finally {
      if (gen === ctxGenRef.current && reqId === reqIdRef.current) {
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    ctxGenRef.current += 1;
    setBudgets([]);
    setDenied(null);
    setError(null);
    setDeleteTarget(null);
    setDeleteError(null);
    setDeleteDenied(null);
    void loadBudgets();
  }, [region, activePrincipal.arn, refreshNonce, loadBudgets]);

  const filteredBudgets = useMemo(() => {
    const q = filterText.trim().toLowerCase();
    if (!q) return budgets;
    return budgets.filter(
      (b) =>
        b.budgetName.toLowerCase().includes(q) ||
        (b.budgetType || '').toLowerCase().includes(q) ||
        (b.timeUnit || '').toLowerCase().includes(q)
    );
  }, [budgets, filterText]);

  const handleConfirmDelete = async () => {
    if (!deleteTarget) return;
    setDeleting(true);
    setDeleteError(null);
    setDeleteDenied(null);
    try {
      await api.delete<DeleteBudgetResponse>(
        `/api/services/billing/budgets/${encodeURIComponent(deleteTarget.budgetName)}`
      );
      const removedName = deleteTarget.budgetName;
      setDeleteTarget(null);
      addFlash({
        type: 'success',
        header: 'Budget deleted',
        content: `Budget "${removedName}" was removed from Moto.`,
      });
      await loadBudgets();
    } catch (err: unknown) {
      if (err instanceof ApiError && err.status === 403) {
        if (err.denied) {
          setDeleteDenied(err.denied);
        } else {
          setDeleteError(err.message || 'Access denied to delete budget.');
        }
      } else {
        setDeleteError(getErrorMessage(err, 'Failed to delete budget.'));
      }
    } finally {
      setDeleting(false);
    }
  };

  const columns: TableProps.ColumnDefinition<BudgetSummary>[] = [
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
      minWidth: 95,
      cell: (item) => displayOrDash(item.timeUnit),
    },
    {
      id: 'limit',
      header: 'Budgeted limit',
      minWidth: 125,
      cell: (item) => formatBudgetAmount(item.limitAmount, item.limitUnit),
    },
    {
      id: 'actual',
      header: 'Actual spend',
      minWidth: 125,
      cell: (item) =>
        item.actualSpend !== undefined && item.actualSpend !== null
          ? formatBudgetAmount(item.actualSpend, item.limitUnit)
          : '$0.00',
    },
    {
      id: 'alerts',
      header: 'Alerts',
      minWidth: 95,
      cell: (item) => {
        const list = Array.isArray(item.notifications) ? item.notifications : [];
        const hasAlarm = list.some((n) => n.notificationState === 'ALARM');
        if (list.length === 0) return '0';
        return hasAlarm ? (
          <StatusIndicator type="warning">{list.length} (Alarm)</StatusIndicator>
        ) : (
          <StatusIndicator type="success">{list.length} configured</StatusIndicator>
        );
      },
    },
    {
      id: 'actions',
      header: 'Actions',
      minWidth: 135,
      cell: (item) => (
        <div className="sim-billing-action-cell">
          <Button
            variant="inline-link"
            onClick={() => navigate(`/billing/budgets/${encodeURIComponent(item.budgetName)}`)}
          >
            View
          </Button>
          <Button
            variant="inline-link"
            onClick={() => {
              setDeleteError(null);
              setDeleteDenied(null);
              setDeleteTarget(item);
            }}
          >
            Delete
          </Button>
        </div>
      ),
    },
  ];

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description="Set custom cost and usage budgets and configure threshold notifications backed locally by Moto."
          actions={
            <SpaceBetween direction="horizontal" size="xs">
              <Button
                iconName="refresh"
                ariaLabel="Refresh budgets"
                wrapText={false}
                loading={loading}
                onClick={() => void loadBudgets()}
              />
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
            <span>AWS Budgets</span>
            <Badge color="green">Live</Badge>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="l">
        {denied && <AccessDeniedAlert denied={denied} />}

        {error && (
          <Alert type="error" header="Failed to load budgets">
            {error}
          </Alert>
        )}

        <Table<BudgetSummary>
          variant="container"
          wrapLines
          loading={loading}
          loadingText="Loading budgets..."
          trackBy="budgetName"
          items={filteredBudgets}
          columnDefinitions={columns}
          filter={
            <TextFilter
              filteringText={filterText}
              filteringPlaceholder="Filter budgets by name, type, or period"
              filteringAriaLabel="Filter budgets"
              onChange={({ detail }) => setFilterText(detail.filteringText)}
            />
          }
          header={
            <Header
              variant="h2"
              counter={
                filterText.trim()
                  ? `(${filteredBudgets.length}/${budgets.length})`
                  : `(${budgets.length})`
              }
            >
              Budgets
            </Header>
          }
          empty={
            <Box textAlign="center" padding={{ vertical: 'l' }} color="text-body-secondary">
              <SpaceBetween size="s">
                <Box variant="strong">
                  {filterText.trim() ? 'No matching budgets' : 'No budgets found'}
                </Box>
                <Box variant="p">
                  {filterText.trim()
                    ? 'Try clearing your filter query.'
                    : 'Create a budget to monitor simulated cost or usage thresholds.'}
                </Box>
                {filterText.trim() ? (
                  <Button onClick={() => setFilterText('')}>Clear filter</Button>
                ) : (
                  <Button variant="primary" onClick={() => navigate('/billing/budgets/create')}>
                    Create budget
                  </Button>
                )}
              </SpaceBetween>
            </Box>
          }
        />

        <div className="sim-billing-note-box">
          <strong>Moto 5.2.7 support note:</strong> Creating and deleting budgets and threshold
          notifications are supported live. Updating existing budget definitions (
          <code>update_budget</code>) and listing notification subscribers are not implemented in
          Moto <code>5.2.7</code>.
        </div>
      </SpaceBetween>

      <Modal
        visible={deleteTarget !== null}
        onDismiss={() => {
          if (!deleting) {
            setDeleteTarget(null);
            setDeleteError(null);
            setDeleteDenied(null);
          }
        }}
        header={`Delete budget "${deleteTarget?.budgetName ?? ''}"?`}
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button
                disabled={deleting}
                onClick={() => {
                  setDeleteTarget(null);
                  setDeleteError(null);
                  setDeleteDenied(null);
                }}
              >
                Cancel
              </Button>
              <Button variant="primary" loading={deleting} onClick={() => void handleConfirmDelete()}>
                Delete budget
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="s">
          {deleteDenied && <AccessDeniedAlert denied={deleteDenied} />}
          {deleteError && (
            <Alert type="error" header="Delete failed">
              {deleteError}
            </Alert>
          )}
          <Box>
            This permanently deletes budget <strong>{deleteTarget?.budgetName}</strong> and its
            configured notifications from the local Moto sandbox.
          </Box>
        </SpaceBetween>
      </Modal>
    </ContentLayout>
  );
}
