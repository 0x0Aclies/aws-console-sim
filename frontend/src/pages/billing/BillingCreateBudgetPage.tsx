import { useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Checkbox from '@cloudscape-design/components/checkbox';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import Form from '@cloudscape-design/components/form';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import Select, { type SelectProps } from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type { AccessDeniedDetail } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import { useConsole } from '../../state/ConsoleContext';
import { COST_TYPE_LABELS, getErrorMessage } from './billingUtils';
import type {
  BudgetCostTypes,
  BudgetNotificationInput,
  BudgetTimeUnit,
  BudgetType,
  ComparisonOperator,
  CreateBudgetPayload,
  CreateBudgetResponse,
  NotificationType,
  SubscriberSubscriptionType,
  ThresholdType,
} from './types';

interface NotificationDraft {
  id: number;
  notificationType: NotificationType;
  comparisonOperator: ComparisonOperator;
  threshold: string;
  thresholdType: ThresholdType;
  subscriberType: SubscriberSubscriptionType;
  subscriberAddress: string;
}

const BUDGET_TYPE_OPTIONS: SelectProps.Option[] = [
  { value: 'COST', label: 'Cost budget', description: 'Track spend against a target USD limit.' },
  { value: 'USAGE', label: 'Usage budget', description: 'Track service consumption units.' },
  { value: 'RI_UTILIZATION', label: 'RI utilization', description: 'Track Reserved Instance utilization.' },
  { value: 'RI_COVERAGE', label: 'RI coverage', description: 'Track Reserved Instance coverage.' },
  {
    value: 'SAVINGS_PLANS_UTILIZATION',
    label: 'Savings Plans utilization',
    description: 'Track Savings Plans commitment utilization.',
  },
  {
    value: 'SAVINGS_PLANS_COVERAGE',
    label: 'Savings Plans coverage',
    description: 'Track eligible spend covered by Savings Plans.',
  },
];

const TIME_UNIT_OPTIONS: SelectProps.Option[] = [
  { value: 'DAILY', label: 'Daily' },
  { value: 'MONTHLY', label: 'Monthly' },
  { value: 'QUARTERLY', label: 'Quarterly' },
  { value: 'ANNUALLY', label: 'Annually' },
];

const UNIT_OPTIONS: SelectProps.Option[] = [
  { value: 'USD', label: 'USD' },
  { value: 'GB', label: 'GB' },
  { value: 'Hours', label: 'Hours' },
  { value: 'Requests', label: 'Requests' },
  { value: 'PERCENTAGE', label: 'Percentage (%)' },
];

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

const BUDGET_NAME_PATTERN = /^[A-Za-z0-9._-]{1,100}$/;

function isValidBudgetName(name: string): boolean {
  return BUDGET_NAME_PATTERN.test(name) && !name.includes('..');
}

export default function BillingCreateBudgetPage() {
  const navigate = useNavigate();
  const { addFlash } = useConsole();

  const [budgetType, setBudgetType] = useState<BudgetType>('COST');
  const [budgetName, setBudgetName] = useState('');
  const [timeUnit, setTimeUnit] = useState<BudgetTimeUnit>('MONTHLY');
  const [limitAmount, setLimitAmount] = useState('100');
  const [limitUnit, setLimitUnit] = useState('USD');

  const [costTypes, setCostTypes] = useState<BudgetCostTypes>({
    IncludeTax: true,
    IncludeSubscription: true,
    UseBlended: false,
    IncludeRefund: false,
    IncludeCredit: false,
    UseAmortized: false,
  });

  const [nextDraftId, setNextDraftId] = useState(2);
  const [notifications, setNotifications] = useState<NotificationDraft[]>([
    {
      id: 1,
      notificationType: 'ACTUAL',
      comparisonOperator: 'GREATER_THAN',
      threshold: '80',
      thresholdType: 'PERCENTAGE',
      subscriberType: 'EMAIL',
      subscriberAddress: '',
    },
  ]);

  const [submitting, setSubmitting] = useState(false);
  const [validationError, setValidationError] = useState<string | null>(null);
  const [nameError, setNameError] = useState<string | null>(null);
  const [subscriberErrors, setSubscriberErrors] = useState<Record<number, string>>({});
  const [serverError, setServerError] = useState<string | null>(null);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);

  const handleAddNotification = () => {
    const id = nextDraftId;
    setNextDraftId((prev) => prev + 1);
    setNotifications((prev) => [
      ...prev,
      {
        id,
        notificationType: 'FORECASTED',
        comparisonOperator: 'GREATER_THAN',
        threshold: '100',
        thresholdType: 'PERCENTAGE',
        subscriberType: 'EMAIL',
        subscriberAddress: '',
      },
    ]);
  };

  const handleUpdateNotification = <K extends keyof NotificationDraft>(
    id: number,
    field: K,
    value: NotificationDraft[K]
  ) => {
    setNotifications((prev) =>
      prev.map((row) => (row.id === id ? { ...row, [field]: value } : row))
    );
    if (field === 'subscriberAddress' || field === 'subscriberType') {
      setSubscriberErrors((prev) => {
        if (!(id in prev)) return prev;
        const next = { ...prev };
        delete next[id];
        return next;
      });
    }
  };

  const handleRemoveNotification = (id: number) => {
    setNotifications((prev) => prev.filter((row) => row.id !== id));
    setSubscriberErrors((prev) => {
      if (!(id in prev)) return prev;
      const next = { ...prev };
      delete next[id];
      return next;
    });
  };

  const handleSubmit = async () => {
    setValidationError(null);
    setNameError(null);
    setSubscriberErrors({});
    setServerError(null);
    setDenied(null);

    const trimmedName = budgetName.trim();
    if (!trimmedName) {
      const msg = 'Budget name is required.';
      setNameError(msg);
      setValidationError(msg);
      return;
    }
    if (!isValidBudgetName(trimmedName)) {
      const msg =
        "Budget name must be 1–100 characters using only letters, numbers, '.', '_', and '-' (no spaces, colons, or '..').";
      setNameError(msg);
      setValidationError(msg);
      return;
    }

    const numericLimit = Number(limitAmount.trim());
    if (!limitAmount.trim() || !Number.isFinite(numericLimit) || numericLimit <= 0) {
      setValidationError('Budgeted amount must be a positive number.');
      return;
    }

    const builtNotifications: BudgetNotificationInput[] = [];
    const nextSubscriberErrors: Record<number, string> = {};
    let firstSubscriberError: string | null = null;

    for (let i = 0; i < notifications.length; i++) {
      const row = notifications[i];
      const thresholdNum = Number(row.threshold.trim());
      if (!row.threshold.trim() || !Number.isFinite(thresholdNum) || thresholdNum <= 0) {
        setValidationError(`Alert threshold #${i + 1} must be a positive number.`);
        return;
      }
      const trimmedAddr = row.subscriberAddress.trim();
      if (!trimmedAddr) {
        const errMsg =
          'Subscriber address is required (Moto requires at least 1 subscriber per notification).';
        nextSubscriberErrors[row.id] = errMsg;
        if (!firstSubscriberError) {
          firstSubscriberError = `Alert threshold #${i + 1}: ${errMsg}`;
        }
        continue;
      }
      if (row.subscriberType === 'EMAIL' && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmedAddr)) {
        const errMsg = 'Enter a valid email address.';
        nextSubscriberErrors[row.id] = errMsg;
        if (!firstSubscriberError) {
          firstSubscriberError = `Alert threshold #${i + 1}: ${errMsg}`;
        }
        continue;
      }
      if (row.subscriberType === 'SNS' && !trimmedAddr.startsWith('arn:aws:sns:')) {
        const errMsg = 'SNS topic ARN must start with arn:aws:sns:.';
        nextSubscriberErrors[row.id] = errMsg;
        if (!firstSubscriberError) {
          firstSubscriberError = `Alert threshold #${i + 1}: ${errMsg}`;
        }
        continue;
      }
      builtNotifications.push({
        notificationType: row.notificationType,
        comparisonOperator: row.comparisonOperator,
        threshold: thresholdNum,
        thresholdType: row.thresholdType,
        subscribers: [
          {
            subscriptionType: row.subscriberType,
            address: trimmedAddr,
          },
        ],
      });
    }

    if (firstSubscriberError) {
      setSubscriberErrors(nextSubscriberErrors);
      setValidationError(firstSubscriberError);
      return;
    }

    const payload: CreateBudgetPayload = {
      budgetName: trimmedName,
      budgetType,
      timeUnit,
      limitAmount: numericLimit,
      limitUnit: limitUnit.trim() || 'USD',
      costTypes,
      ...(builtNotifications.length > 0 ? { notifications: builtNotifications } : {}),
    };

    setSubmitting(true);
    try {
      const res = await api.post<CreateBudgetResponse>('/api/services/billing/budgets', payload);
      addFlash({
        type: 'success',
        header: 'Budget created',
        content: `Budget "${res.budgetName || trimmedName}" was created in Moto.`,
      });
      navigate('/billing/budgets');
    } catch (err: unknown) {
      if (err instanceof ApiError && err.status === 403) {
        if (err.denied) {
          setDenied(err.denied);
        } else {
          setServerError(err.message || 'Access denied to create budget.');
        }
      } else {
        setServerError(getErrorMessage(err, 'Failed to create budget.'));
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description="Define a simulated cost or usage budget with optional threshold alerts stored locally in Moto."
        >
          Create budget
        </Header>
      }
    >
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void handleSubmit();
        }}
      >
        <Form
          actions={
            <SpaceBetween direction="horizontal" size="xs">
              <Button disabled={submitting} onClick={() => navigate('/billing/budgets')}>
                Cancel
              </Button>
              <Button variant="primary" formAction="submit" loading={submitting}>
                Create budget
              </Button>
            </SpaceBetween>
          }
          errorText={validationError}
        >
          <SpaceBetween size="l">
            {denied && <AccessDeniedAlert denied={denied} />}
            {serverError && (
              <Alert type="error" header="Failed to create budget">
                {serverError}
              </Alert>
            )}

            <Container header={<Header variant="h2">1. Budget details</Header>}>
              <SpaceBetween size="m">
                <FormField
                  label="Budget type"
                  description="Choose what kind of metric this budget tracks."
                >
                  <Select
                    selectedOption={
                      BUDGET_TYPE_OPTIONS.find((opt) => opt.value === budgetType) ??
                      BUDGET_TYPE_OPTIONS[0]
                    }
                    options={BUDGET_TYPE_OPTIONS}
                    onChange={({ detail }) => {
                      const next = (detail.selectedOption.value || 'COST') as BudgetType;
                      setBudgetType(next);
                      if (next === 'RI_UTILIZATION' || next === 'RI_COVERAGE' || next === 'SAVINGS_PLANS_UTILIZATION' || next === 'SAVINGS_PLANS_COVERAGE') {
                        setLimitUnit('PERCENTAGE');
                      } else if (next === 'COST') {
                        setLimitUnit('USD');
                      }
                    }}
                  />
                </FormField>

                <FormField
                  label="Budget name"
                  description="Use a unique name within account 1234-5678-9012 (1–100 characters: letters, numbers, '.', '_', and '-'; no spaces, colons, or '..')."
                  errorText={nameError}
                >
                  <Input
                    value={budgetName}
                    placeholder="monthly-sandbox-cost"
                    onChange={({ detail }) => {
                      setBudgetName(detail.value);
                      if (nameError) setNameError(null);
                    }}
                  />
                </FormField>

                <div className="sim-billing-form-row-3">
                  <FormField label="Period">
                    <Select
                      selectedOption={
                        TIME_UNIT_OPTIONS.find((opt) => opt.value === timeUnit) ??
                        TIME_UNIT_OPTIONS[1]
                      }
                      options={TIME_UNIT_OPTIONS}
                      onChange={({ detail }) =>
                        setTimeUnit((detail.selectedOption.value || 'MONTHLY') as BudgetTimeUnit)
                      }
                    />
                  </FormField>

                  <FormField label="Budgeted amount">
                    <Input
                      type="number"
                      inputMode="decimal"
                      value={limitAmount}
                      placeholder="100"
                      onChange={({ detail }) => setLimitAmount(detail.value)}
                    />
                  </FormField>

                  <FormField label="Unit">
                    <Select
                      selectedOption={
                        UNIT_OPTIONS.find((opt) => opt.value === limitUnit) ?? UNIT_OPTIONS[0]
                      }
                      options={UNIT_OPTIONS}
                      onChange={({ detail }) => setLimitUnit(detail.selectedOption.value || 'USD')}
                    />
                  </FormField>
                </div>
              </SpaceBetween>
            </Container>

            <Container
              header={
                <Header
                  variant="h2"
                  description="Optional AWS Cost Types flags attached to this budget definition."
                >
                  2. Cost types (optional)
                </Header>
              }
            >
              <div className="sim-billing-checkbox-grid">
                {COST_TYPE_LABELS.map((item) => (
                  <Checkbox
                    key={item.key}
                    checked={Boolean(costTypes[item.key])}
                    description={item.description}
                    onChange={({ detail }) =>
                      setCostTypes((prev) => ({
                        ...prev,
                        [item.key]: detail.checked,
                      }))
                    }
                  >
                    {item.label}
                  </Checkbox>
                ))}
              </div>
            </Container>

            <Container
              header={
                <Header
                  variant="h2"
                  description="Define alert rules evaluated against actual or forecasted spend. Each configured threshold requires at least one subscriber (stored locally — no real emails are sent)."
                  actions={
                    <Button iconName="add-plus" onClick={handleAddNotification}>
                      Add alert threshold
                    </Button>
                  }
                >
                  3. Alert thresholds (optional)
                </Header>
              }
            >
              {notifications.length === 0 ? (
                <Box color="text-body-secondary">
                  No alert thresholds configured. Click <strong>Add alert threshold</strong> to add
                  one.
                </Box>
              ) : (
                <SpaceBetween size="m">
                  {notifications.map((row, idx) => (
                    <div key={row.id} className="sim-billing-threshold-card">
                      <SpaceBetween size="s">
                        <div className="sim-billing-threshold-head">
                          <Box fontWeight="bold">Alert threshold #{idx + 1}</Box>
                          <Button
                            variant="inline-link"
                            onClick={() => handleRemoveNotification(row.id)}
                          >
                            Remove
                          </Button>
                        </div>

                        <div className="sim-billing-threshold-grid">
                          <FormField label="Trigger">
                            <Select
                              selectedOption={
                                NOTIFICATION_TYPE_OPTIONS.find(
                                  (o) => o.value === row.notificationType
                                ) ?? NOTIFICATION_TYPE_OPTIONS[0]
                              }
                              options={NOTIFICATION_TYPE_OPTIONS}
                              onChange={({ detail }) =>
                                handleUpdateNotification(
                                  row.id,
                                  'notificationType',
                                  (detail.selectedOption.value || 'ACTUAL') as NotificationType
                                )
                              }
                            />
                          </FormField>

                          <FormField label="Condition">
                            <Select
                              selectedOption={
                                COMPARISON_OPTIONS.find(
                                  (o) => o.value === row.comparisonOperator
                                ) ?? COMPARISON_OPTIONS[0]
                              }
                              options={COMPARISON_OPTIONS}
                              onChange={({ detail }) =>
                                handleUpdateNotification(
                                  row.id,
                                  'comparisonOperator',
                                  (detail.selectedOption.value ||
                                    'GREATER_THAN') as ComparisonOperator
                                )
                              }
                            />
                          </FormField>

                          <FormField label="Threshold">
                            <Input
                              type="number"
                              inputMode="decimal"
                              value={row.threshold}
                              placeholder="80"
                              onChange={({ detail }) =>
                                handleUpdateNotification(row.id, 'threshold', detail.value)
                              }
                            />
                          </FormField>

                          <FormField label="Threshold type">
                            <Select
                              selectedOption={
                                THRESHOLD_TYPE_OPTIONS.find((o) => o.value === row.thresholdType) ??
                                THRESHOLD_TYPE_OPTIONS[0]
                              }
                              options={THRESHOLD_TYPE_OPTIONS}
                              onChange={({ detail }) =>
                                handleUpdateNotification(
                                  row.id,
                                  'thresholdType',
                                  (detail.selectedOption.value || 'PERCENTAGE') as ThresholdType
                                )
                              }
                            />
                          </FormField>
                        </div>

                        <div className="sim-billing-subscriber-grid">
                          <FormField label="Subscriber type">
                            <Select
                              selectedOption={
                                SUBSCRIBER_TYPE_OPTIONS.find(
                                  (o) => o.value === row.subscriberType
                                ) ?? SUBSCRIBER_TYPE_OPTIONS[0]
                              }
                              options={SUBSCRIBER_TYPE_OPTIONS}
                              onChange={({ detail }) =>
                                handleUpdateNotification(
                                  row.id,
                                  'subscriberType',
                                  (detail.selectedOption.value ||
                                    'EMAIL') as SubscriberSubscriptionType
                                )
                              }
                            />
                          </FormField>

                          <FormField
                            label="Subscriber address"
                            description="Required by Moto (at least 1 subscriber per notification). Local sandbox only — no real emails are sent."
                            errorText={subscriberErrors[row.id]}
                          >
                            <Input
                              value={row.subscriberAddress}
                              placeholder={
                                row.subscriberType === 'EMAIL'
                                  ? 'alerts@example.local'
                                  : 'arn:aws:sns:us-east-1:123456789012:billing-alerts'
                              }
                              onChange={({ detail }) =>
                                handleUpdateNotification(row.id, 'subscriberAddress', detail.value)
                              }
                            />
                          </FormField>
                        </div>
                      </SpaceBetween>
                    </div>
                  ))}
                </SpaceBetween>
              )}
            </Container>
          </SpaceBetween>
        </Form>
      </form>
    </ContentLayout>
  );
}
