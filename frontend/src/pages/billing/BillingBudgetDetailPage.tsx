import { useCallback, useEffect, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import KeyValuePairs from '@cloudscape-design/components/key-value-pairs';
import Modal from '@cloudscape-design/components/modal';
import Select, { type SelectProps } from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Spinner from '@cloudscape-design/components/spinner';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table, { type TableProps } from '@cloudscape-design/components/table';
import { useNavigate, useParams } from 'react-router-dom';
import { ApiError, api, apiRequest } from '../../api/client';
import type { AccessDeniedDetail } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import { useConsole } from '../../state/ConsoleContext';
import {
  COST_TYPE_LABELS,
  displayOrDash,
  formatBudgetAmount,
  formatBudgetTypeLabel,
  formatDateTime,
  formatOperatorSymbol,
  formatThreshold,
  getErrorMessage,
  safeDecodeBudgetName,
} from './billingUtils';
import type {
  BudgetNotification,
  BudgetNotificationInput,
  BudgetSummary,
  ComparisonOperator,
  DeleteBudgetResponse,
  DeleteNotificationPayload,
  NotificationType,
  SubscriberSubscriptionType,
  ThresholdType,
} from './types';

const NOTIFICATION_TYPE_OPTIONS: SelectProps.Option[] = [
  { value: 'ACTUAL', label: 'Actual' },
  { value: 'FORECASTED', label: 'Forecasted' },
];

const COMPARISON_OPTIONS: SelectProps.Option[] = [
  { value: 'GREATER_THAN', label: 'Greater than (>)' },
  { value: 'LESS_THAN', label: 'Less than (<)' },
  { value: 'EQUAL_TO', label: 'Equal to (=)' },
];

const THRESHOLD_TYPE_OPTIONS: SelectProps.Option[] = [
  { value: 'PERCENTAGE', label: '% of budgeted amount' },
  { value: 'ABSOLUTE_VALUE', label: 'Absolute value' },
];

const SUBSCRIBER_TYPE_OPTIONS: SelectProps.Option[] = [
  { value: 'EMAIL', label: 'Email' },
  { value: 'SNS', label: 'SNS topic ARN' },
];

function notificationRowKey(n: BudgetNotification): string {
  return `${n.notificationType}|${n.comparisonOperator}|${n.threshold}|${n.thresholdType}`;
}

export default function BillingBudgetDetailPage() {
  const { budgetName: rawBudgetName } = useParams();
  const budgetName = safeDecodeBudgetName(rawBudgetName);
  const navigate = useNavigate();
  const { region, activePrincipal, refreshNonce, addFlash } = useConsole();

  const ctxGenRef = useRef(0);
  const reqIdRef = useRef(0);

  const [budget, setBudget] = useState<BudgetSummary | null>(null);
  const [loading, setLoading] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [error, setError] = useState<string | null>(null);

  const [addModalOpen, setAddModalOpen] = useState(false);
  const [notifType, setNotifType] = useState<NotificationType>('ACTUAL');
  const [compOp, setCompOp] = useState<ComparisonOperator>('GREATER_THAN');
  const [thresholdVal, setThresholdVal] = useState('90');
  const [thresholdType, setThresholdType] = useState<ThresholdType>('PERCENTAGE');
  const [subscriberType, setSubscriberType] = useState<SubscriberSubscriptionType>('EMAIL');
  const [subscriberAddr, setSubscriberAddr] = useState('');
  const [savingNotif, setSavingNotif] = useState(false);
  const [notifError, setNotifError] = useState<string | null>(null);
  const [subscriberError, setSubscriberError] = useState<string | null>(null);
  const [notifDenied, setNotifDenied] = useState<AccessDeniedDetail | null>(null);

  const [deleteNotifTarget, setDeleteNotifTarget] = useState<BudgetNotification | null>(null);
  const [deletingNotif, setDeletingNotif] = useState(false);
  const [deleteNotifError, setDeleteNotifError] = useState<string | null>(null);

  const [deleteBudgetOpen, setDeleteBudgetOpen] = useState(false);
  const [deletingBudget, setDeletingBudget] = useState(false);
  const [deleteBudgetError, setDeleteBudgetError] = useState<string | null>(null);
  const [deleteBudgetDenied, setDeleteBudgetDenied] = useState<AccessDeniedDetail | null>(null);

  const loadBudget = useCallback(async () => {
    if (!budgetName) return;
    const gen = ctxGenRef.current;
    const reqId = ++reqIdRef.current;
    setLoading(true);
    setDenied(null);
    setError(null);

    try {
      const data = await api.get<BudgetSummary>(
        `/api/services/billing/budgets/${encodeURIComponent(budgetName)}`
      );
      if (gen !== ctxGenRef.current || reqId !== reqIdRef.current) return;
      setBudget(data);
    } catch (err: unknown) {
      if (gen !== ctxGenRef.current || reqId !== reqIdRef.current) return;
      setBudget(null);
      if (err instanceof ApiError && err.status === 403) {
        if (err.denied) {
          setDenied(err.denied);
        } else {
          setError(err.message || 'Access denied to view this budget.');
        }
      } else {
        setError(getErrorMessage(err, 'Failed to load budget details.'));
      }
    } finally {
      if (gen === ctxGenRef.current && reqId === reqIdRef.current) {
        setLoading(false);
      }
    }
  }, [budgetName]);

  useEffect(() => {
    ctxGenRef.current += 1;
    setBudget(null);
    setDenied(null);
    setError(null);
    setAddModalOpen(false);
    setDeleteNotifTarget(null);
    setDeleteBudgetOpen(false);
    void loadBudget();
  }, [budgetName, region, activePrincipal.arn, refreshNonce, loadBudget]);

  if (!budgetName) {
    return (
      <ContentLayout header={<Header variant="h1">Invalid budget name</Header>}>
        <SpaceBetween size="m">
          <Alert type="error" header="Invalid budget route parameter">
            The requested budget name could not be safely decoded.
          </Alert>
          <Button onClick={() => navigate('/billing/budgets')}>Back to Budgets</Button>
        </SpaceBetween>
      </ContentLayout>
    );
  }

  const handleAddNotification = async () => {
    setNotifError(null);
    setSubscriberError(null);
    setNotifDenied(null);

    const parsedThreshold = Number(thresholdVal.trim());
    if (!thresholdVal.trim() || !Number.isFinite(parsedThreshold) || parsedThreshold <= 0) {
      setNotifError('Threshold must be a positive number.');
      return;
    }

    const trimmedAddr = subscriberAddr.trim();
    if (!trimmedAddr) {
      const msg =
        'Subscriber address is required (Moto requires at least 1 subscriber per notification).';
      setSubscriberError(msg);
      setNotifError(msg);
      return;
    }
    if (subscriberType === 'EMAIL' && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmedAddr)) {
      const msg = 'Please enter a valid email address.';
      setSubscriberError(msg);
      setNotifError(msg);
      return;
    }
    if (subscriberType === 'SNS' && !trimmedAddr.startsWith('arn:aws:sns:')) {
      const msg = 'SNS topic ARN must start with arn:aws:sns:.';
      setSubscriberError(msg);
      setNotifError(msg);
      return;
    }

    const payload: BudgetNotificationInput = {
      notificationType: notifType,
      comparisonOperator: compOp,
      threshold: parsedThreshold,
      thresholdType,
      subscribers: [
        {
          subscriptionType: subscriberType,
          address: trimmedAddr,
        },
      ],
    };

    setSavingNotif(true);
    try {
      await api.post<{ created: boolean }>(
        `/api/services/billing/budgets/${encodeURIComponent(budgetName)}/notifications`,
        payload
      );
      setAddModalOpen(false);
      setSubscriberAddr('');
      addFlash({
        type: 'success',
        header: 'Notification added',
        content: `Added ${notifType} alert (${formatOperatorSymbol(compOp)} ${formatThreshold(parsedThreshold, thresholdType)}).`,
      });
      await loadBudget();
    } catch (err: unknown) {
      if (err instanceof ApiError && err.status === 403) {
        if (err.denied) {
          setNotifDenied(err.denied);
        } else {
          setNotifError(err.message || 'Access denied to create notification.');
        }
      } else {
        setNotifError(getErrorMessage(err, 'Failed to add notification.'));
      }
    } finally {
      setSavingNotif(false);
    }
  };

  const handleDeleteNotification = async () => {
    if (!deleteNotifTarget) return;
    setDeletingNotif(true);
    setDeleteNotifError(null);
    const body: DeleteNotificationPayload = {
      notificationType: deleteNotifTarget.notificationType,
      comparisonOperator: deleteNotifTarget.comparisonOperator,
      threshold: deleteNotifTarget.threshold,
      thresholdType: deleteNotifTarget.thresholdType,
    };

    try {
      await apiRequest<{ deleted: boolean }>(
        `/api/services/billing/budgets/${encodeURIComponent(budgetName)}/notifications`,
        {
          method: 'DELETE',
          body: JSON.stringify(body),
        }
      );
      setDeleteNotifTarget(null);
      addFlash({
        type: 'success',
        header: 'Notification deleted',
        content: 'The budget notification rule was deleted.',
      });
      await loadBudget();
    } catch (err: unknown) {
      setDeleteNotifError(getErrorMessage(err, 'Failed to delete notification.'));
    } finally {
      setDeletingNotif(false);
    }
  };

  const handleDeleteBudget = async () => {
    setDeletingBudget(true);
    setDeleteBudgetError(null);
    setDeleteBudgetDenied(null);
    try {
      await api.delete<DeleteBudgetResponse>(
        `/api/services/billing/budgets/${encodeURIComponent(budgetName)}`
      );
      addFlash({
        type: 'success',
        header: 'Budget deleted',
        content: `Budget "${budgetName}" was deleted.`,
      });
      navigate('/billing/budgets');
    } catch (err: unknown) {
      if (err instanceof ApiError && err.status === 403) {
        if (err.denied) {
          setDeleteBudgetDenied(err.denied);
        } else {
          setDeleteBudgetError(err.message || 'Access denied to delete budget.');
        }
      } else {
        setDeleteBudgetError(getErrorMessage(err, 'Failed to delete budget.'));
      }
    } finally {
      setDeletingBudget(false);
    }
  };

  const notificationsList: BudgetNotification[] = Array.isArray(budget?.notifications)
    ? budget.notifications
    : [];

  const notifColumns: TableProps.ColumnDefinition<BudgetNotification>[] = [
    {
      id: 'type',
      header: 'Type',
      minWidth: 120,
      cell: (item) => displayOrDash(item.notificationType),
    },
    {
      id: 'condition',
      header: 'Condition',
      minWidth: 140,
      cell: (item) =>
        `${formatOperatorSymbol(item.comparisonOperator)} ${displayOrDash(item.comparisonOperator)}`,
    },
    {
      id: 'threshold',
      header: 'Threshold',
      minWidth: 140,
      cell: (item) => formatThreshold(item.threshold, item.thresholdType),
    },
    {
      id: 'state',
      header: 'State',
      minWidth: 120,
      cell: (item) => {
        if (item.notificationState === 'ALARM') {
          return <StatusIndicator type="warning">ALARM</StatusIndicator>;
        }
        if (item.notificationState === 'OK') {
          return <StatusIndicator type="success">OK</StatusIndicator>;
        }
        return displayOrDash(item.notificationState);
      },
    },
    {
      id: 'actions',
      header: 'Actions',
      minWidth: 100,
      cell: (item) => (
        <Button
          variant="inline-link"
          onClick={() => {
            setDeleteNotifError(null);
            setDeleteNotifTarget(item);
          }}
        >
          Delete
        </Button>
      ),
    },
  ];

  const periodRange =
    budget?.timePeriod?.start || budget?.timePeriod?.end
      ? `${displayOrDash(budget.timePeriod.start)} → ${displayOrDash(budget.timePeriod.end)}`
      : '-';

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description="Budget configuration, simulated spend summary, and live Moto threshold notifications."
          actions={
            <SpaceBetween direction="horizontal" size="xs">
              <Button
                iconName="refresh"
                ariaLabel="Refresh budget"
                loading={loading}
                onClick={() => void loadBudget()}
              />
              <Button onClick={() => navigate('/billing/budgets')}>All budgets</Button>
              <Button
                disabled={!budget}
                onClick={() => {
                  setDeleteBudgetError(null);
                  setDeleteBudgetDenied(null);
                  setDeleteBudgetOpen(true);
                }}
              >
                Delete budget
              </Button>
            </SpaceBetween>
          }
        >
          <span className="sim-service-heading sim-billing-heading-wrap">
            <span className="sim-billing-detail-title" title={budgetName}>
              {budgetName}
            </span>
            <Badge color="green">Live</Badge>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="l">
        {denied && <AccessDeniedAlert denied={denied} />}

        {error && (
          <Alert type="error" header="Failed to load budget">
            {error}
          </Alert>
        )}

        {loading && !budget && (
          <Container>
            <Box textAlign="center" padding="l">
              <Spinner /> Loading budget details...
            </Box>
          </Container>
        )}

        {budget && (
          <>
            <Container header={<Header variant="h2">Budget summary</Header>}>
              <KeyValuePairs
                columns={3}
                items={[
                  { label: 'Budget name', value: displayOrDash(budget.budgetName) },
                  { label: 'Budget type', value: formatBudgetTypeLabel(budget.budgetType) },
                  { label: 'Time unit', value: displayOrDash(budget.timeUnit) },
                  {
                    label: 'Budgeted limit',
                    value: formatBudgetAmount(budget.limitAmount, budget.limitUnit),
                  },
                  {
                    label: 'Actual spend',
                    value:
                      budget.actualSpend !== undefined && budget.actualSpend !== null
                        ? formatBudgetAmount(budget.actualSpend, budget.limitUnit)
                        : '$0.00',
                  },
                  {
                    label: 'Forecasted spend',
                    value:
                      budget.forecastedSpend !== undefined && budget.forecastedSpend !== null
                        ? formatBudgetAmount(budget.forecastedSpend, budget.limitUnit)
                        : '-',
                  },
                  { label: 'Time period', value: periodRange },
                  { label: 'Last updated', value: formatDateTime(budget.lastUpdatedTime) },
                  {
                    label: 'ARN',
                    value: budget.arn ? (
                      <code className="sim-billing-mono-wrap" title={budget.arn}>
                        {budget.arn}
                      </code>
                    ) : (
                      '-'
                    ),
                  },
                ]}
              />
            </Container>

            <Container header={<Header variant="h2">Cost types</Header>}>
              {budget.costTypes ? (
                <KeyValuePairs
                  columns={3}
                  items={COST_TYPE_LABELS.map((item) => ({
                    label: item.label,
                    value:
                      budget.costTypes?.[item.key] === undefined ? (
                        '-'
                      ) : budget.costTypes[item.key] ? (
                        <StatusIndicator type="success">Included</StatusIndicator>
                      ) : (
                        <StatusIndicator type="stopped">Excluded</StatusIndicator>
                      ),
                  }))}
                />
              ) : (
                <Box color="text-body-secondary">-</Box>
              )}
            </Container>

            <Table<BudgetNotification>
              variant="container"
              wrapLines
              loading={loading}
              trackBy={notificationRowKey}
              items={notificationsList}
              columnDefinitions={notifColumns}
              header={
                <Header
                  variant="h2"
                  counter={`(${notificationsList.length})`}
                  actions={
                    <Button
                      variant="primary"
                      iconName="add-plus"
                      onClick={() => {
                        setNotifError(null);
                        setSubscriberError(null);
                        setNotifDenied(null);
                        setAddModalOpen(true);
                      }}
                    >
                      Add notification
                    </Button>
                  }
                >
                  Notifications
                </Header>
              }
              empty={
                <Box textAlign="center" padding={{ vertical: 'm' }} color="text-body-secondary">
                  <SpaceBetween size="xs">
                    <Box variant="strong">No notifications configured</Box>
                    <Box variant="p">
                      Add an alert threshold to evaluate actual or forecasted spend.
                    </Box>
                    <Button
                      onClick={() => {
                        setNotifError(null);
                        setSubscriberError(null);
                        setNotifDenied(null);
                        setAddModalOpen(true);
                      }}
                    >
                      Add notification
                    </Button>
                  </SpaceBetween>
                </Box>
              }
            />

            <div className="sim-billing-note-box">
              <strong>Moto 5.2.7 limitation:</strong> Creating and deleting budgets and
              notifications are live. Editing budget limits (<code>update_budget</code>) and
              listing notification subscribers are unsupported in Moto <code>5.2.7</code>.
            </div>
          </>
        )}
      </SpaceBetween>

      <Modal
        visible={addModalOpen}
        onDismiss={() => {
          if (!savingNotif) {
            setSubscriberError(null);
            setAddModalOpen(false);
          }
        }}
        header="Add budget notification"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button
                disabled={savingNotif}
                onClick={() => {
                  setSubscriberError(null);
                  setAddModalOpen(false);
                }}
              >
                Cancel
              </Button>
              <Button
                variant="primary"
                loading={savingNotif}
                onClick={() => void handleAddNotification()}
              >
                Add notification
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="m">
          {notifDenied && <AccessDeniedAlert denied={notifDenied} />}
          {notifError && (
            <Alert type="error" header="Could not add notification">
              {notifError}
            </Alert>
          )}

          <div className="sim-billing-modal-grid">
            <FormField label="Trigger type">
              <Select
                selectedOption={
                  NOTIFICATION_TYPE_OPTIONS.find((o) => o.value === notifType) ??
                  NOTIFICATION_TYPE_OPTIONS[0]
                }
                options={NOTIFICATION_TYPE_OPTIONS}
                onChange={({ detail }) =>
                  setNotifType((detail.selectedOption.value || 'ACTUAL') as NotificationType)
                }
              />
            </FormField>

            <FormField label="Comparison operator">
              <Select
                selectedOption={
                  COMPARISON_OPTIONS.find((o) => o.value === compOp) ?? COMPARISON_OPTIONS[0]
                }
                options={COMPARISON_OPTIONS}
                onChange={({ detail }) =>
                  setCompOp((detail.selectedOption.value || 'GREATER_THAN') as ComparisonOperator)
                }
              />
            </FormField>

            <FormField label="Threshold">
              <Input
                type="number"
                inputMode="decimal"
                value={thresholdVal}
                placeholder="90"
                onChange={({ detail }) => setThresholdVal(detail.value)}
              />
            </FormField>

            <FormField label="Threshold type">
              <Select
                selectedOption={
                  THRESHOLD_TYPE_OPTIONS.find((o) => o.value === thresholdType) ??
                  THRESHOLD_TYPE_OPTIONS[0]
                }
                options={THRESHOLD_TYPE_OPTIONS}
                onChange={({ detail }) =>
                  setThresholdType((detail.selectedOption.value || 'PERCENTAGE') as ThresholdType)
                }
              />
            </FormField>
          </div>

          <FormField label="Subscriber type">
            <Select
              selectedOption={
                SUBSCRIBER_TYPE_OPTIONS.find((o) => o.value === subscriberType) ??
                SUBSCRIBER_TYPE_OPTIONS[0]
              }
              options={SUBSCRIBER_TYPE_OPTIONS}
              onChange={({ detail }) => {
                setSubscriberType(
                  (detail.selectedOption.value || 'EMAIL') as SubscriberSubscriptionType
                );
                if (subscriberError) setSubscriberError(null);
              }}
            />
          </FormField>

          <FormField
            label="Subscriber address"
            description="Required by Moto (at least 1 subscriber per notification). No real messages are sent."
            errorText={subscriberError}
          >
            <Input
              value={subscriberAddr}
              placeholder={
                subscriberType === 'EMAIL'
                  ? 'alerts@example.local'
                  : 'arn:aws:sns:us-east-1:123456789012:billing-alerts'
              }
              onChange={({ detail }) => {
                setSubscriberAddr(detail.value);
                if (subscriberError) setSubscriberError(null);
              }}
            />
          </FormField>
        </SpaceBetween>
      </Modal>

      <Modal
        visible={deleteNotifTarget !== null}
        onDismiss={() => {
          if (!deletingNotif) setDeleteNotifTarget(null);
        }}
        header="Delete notification?"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button disabled={deletingNotif} onClick={() => setDeleteNotifTarget(null)}>
                Cancel
              </Button>
              <Button
                variant="primary"
                loading={deletingNotif}
                onClick={() => void handleDeleteNotification()}
              >
                Delete notification
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="s">
          {deleteNotifError && (
            <Alert type="error" header="Delete failed">
              {deleteNotifError}
            </Alert>
          )}
          <Box>
            Delete the{' '}
            <strong>{displayOrDash(deleteNotifTarget?.notificationType)}</strong> notification ({' '}
            {formatOperatorSymbol(deleteNotifTarget?.comparisonOperator)}{' '}
            {formatThreshold(deleteNotifTarget?.threshold, deleteNotifTarget?.thresholdType)})?
          </Box>
        </SpaceBetween>
      </Modal>

      <Modal
        visible={deleteBudgetOpen}
        onDismiss={() => {
          if (!deletingBudget) setDeleteBudgetOpen(false);
        }}
        header={`Delete budget "${budgetName}"?`}
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button disabled={deletingBudget} onClick={() => setDeleteBudgetOpen(false)}>
                Cancel
              </Button>
              <Button
                variant="primary"
                loading={deletingBudget}
                onClick={() => void handleDeleteBudget()}
              >
                Delete budget
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="s">
          {deleteBudgetDenied && <AccessDeniedAlert denied={deleteBudgetDenied} />}
          {deleteBudgetError && (
            <Alert type="error" header="Delete failed">
              {deleteBudgetError}
            </Alert>
          )}
          <Box>
            This permanently deletes budget <strong>{budgetName}</strong> and its notifications
            from Moto.
          </Box>
        </SpaceBetween>
      </Modal>
    </ContentLayout>
  );
}
