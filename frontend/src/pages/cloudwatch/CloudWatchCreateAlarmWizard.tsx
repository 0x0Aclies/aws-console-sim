import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import ColumnLayout from '@cloudscape-design/components/column-layout';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import KeyValuePairs from '@cloudscape-design/components/key-value-pairs';
import Select from '@cloudscape-design/components/select';
import type { SelectProps } from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Textarea from '@cloudscape-design/components/textarea';
import Toggle from '@cloudscape-design/components/toggle';
import Wizard from '@cloudscape-design/components/wizard';
import { useNavigate } from 'react-router-dom';
import { api, ApiError } from '../../api/client';
import type { AccessDeniedDetail, CwAlarm, CwDimension, CwMetric } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';
import { getErrorMessage, isAccessDeniedError } from './cloudwatchUtils';

const STATISTIC_OPTIONS: SelectProps.Option[] = [
  { label: 'Average', value: 'Average' },
  { label: 'Sum', value: 'Sum' },
  { label: 'Minimum', value: 'Minimum' },
  { label: 'Maximum', value: 'Maximum' },
  { label: 'SampleCount', value: 'SampleCount' },
];

const PERIOD_OPTIONS: SelectProps.Option[] = [
  { label: '1 minute (60 seconds)', value: '60' },
  { label: '5 minutes (300 seconds)', value: '300' },
  { label: '15 minutes (900 seconds)', value: '900' },
  { label: '1 hour (3600 seconds)', value: '3600' },
];

const COMPARISON_OPTIONS: SelectProps.Option[] = [
  {
    label: 'Greater (> threshold)',
    value: 'GreaterThanThreshold',
    description: 'GreaterThanThreshold',
  },
  {
    label: 'Greater/Equal (>= threshold)',
    value: 'GreaterThanOrEqualToThreshold',
    description: 'GreaterThanOrEqualToThreshold',
  },
  {
    label: 'Lower (< threshold)',
    value: 'LessThanThreshold',
    description: 'LessThanThreshold',
  },
  {
    label: 'Lower/Equal (<= threshold)',
    value: 'LessThanOrEqualToThreshold',
    description: 'LessThanOrEqualToThreshold',
  },
];

const MISSING_DATA_OPTIONS: SelectProps.Option[] = [
  {
    label: 'Treat missing data as missing',
    value: 'missing',
    description: 'Maintain current alarm state if data points are missing.',
  },
  {
    label: 'Treat missing data as good (not breaching threshold)',
    value: 'notBreaching',
    description: 'Within threshold when no data is reported.',
  },
  {
    label: 'Treat missing data as bad (breaching threshold)',
    value: 'breaching',
    description: 'Breaching threshold when no data is reported.',
  },
  {
    label: 'Treat missing data as ignore',
    value: 'ignore',
    description: 'Keep the current state unchanged.',
  },
];

const UNIT_OPTIONS: SelectProps.Option[] = [
  { label: 'None (unspecified)', value: 'None' },
  { label: 'Count', value: 'Count' },
  { label: 'Milliseconds', value: 'Milliseconds' },
  { label: 'Seconds', value: 'Seconds' },
  { label: 'Percent', value: 'Percent' },
  { label: 'Bytes', value: 'Bytes' },
];

const MAX_ALARM_NAME_LEN = 255;
const MAX_ALARM_DESC_LEN = 1024;

interface EditableDimension extends CwDimension {
  id: string;
}

let nextDimId = 1;

function createDimRow(name = '', value = ''): EditableDimension {
  return { id: `dim-row-${nextDimId++}`, name, value };
}

function metricOptionValue(m: CwMetric): string {
  const dimKey = m.dimensions
    .map((d) => `${d.name}=${d.value}`)
    .sort()
    .join('&');
  return `${m.namespace}::${m.metricName}::${dimKey}`;
}

function parseArnLines(raw: string): string[] {
  return raw
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
}

function isForbiddenError(err: unknown): boolean {
  return (isAccessDeniedError(err) && Boolean(err.denied)) || (err instanceof ApiError && err.status === 403);
}

export default function CloudWatchCreateAlarmWizard() {
  const { region, activePrincipal, addFlash, bumpRefresh } = useConsole();
  const navigate = useNavigate();

  const ctxGenRef = useRef(0);
  const metricsReqRef = useRef(0);

  const [activeStepIndex, setActiveStepIndex] = useState(0);
  const [stepValidationShown, setStepValidationShown] = useState<Record<number, boolean>>({});

  // Discovered metrics for picker
  const [metrics, setMetrics] = useState<CwMetric[]>([]);
  const [metricsLoading, setMetricsLoading] = useState(false);
  const [metricsError, setMetricsError] = useState<string | null>(null);
  const [metricsDenied, setMetricsDenied] = useState<AccessDeniedDetail | null>(null);
  const [selectedMetricKey, setSelectedMetricKey] = useState<string>('');

  // Step 1: Metric & Conditions
  const [namespace, setNamespace] = useState('Custom/App');
  const [metricName, setMetricName] = useState('');
  const [dimensions, setDimensions] = useState<EditableDimension[]>([]);
  const [statistic, setStatistic] = useState('Average');
  const [period, setPeriod] = useState('60');
  const [comparisonOperator, setComparisonOperator] = useState('GreaterThanThreshold');
  const [threshold, setThreshold] = useState('1');
  const [evaluationPeriods, setEvaluationPeriods] = useState('1');
  const [treatMissingData, setTreatMissingData] = useState('missing');
  const [unit, setUnit] = useState('None');

  // Step 2: Actions
  const [actionsEnabled, setActionsEnabled] = useState(true);
  const [alarmActionsText, setAlarmActionsText] = useState('');
  const [okActionsText, setOkActionsText] = useState('');

  // Step 3: Name & Description
  const [alarmName, setAlarmName] = useState('');
  const [alarmDescription, setAlarmDescription] = useState('');

  // Submit state
  const [submitting, setSubmitting] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [submitError, setSubmitError] = useState<string | null>(null);

  const loadMetrics = useCallback(async () => {
    const gen = ctxGenRef.current;
    const reqId = ++metricsReqRef.current;
    setMetricsLoading(true);
    setMetricsError(null);
    setMetricsDenied(null);
    try {
      const res = await api.get<{ metrics: CwMetric[] }>('/api/services/cloudwatch/metrics');
      if (gen !== ctxGenRef.current || reqId !== metricsReqRef.current) return;
      setMetrics(res.metrics || []);
    } catch (err: unknown) {
      if (gen !== ctxGenRef.current || reqId !== metricsReqRef.current) return;
      setMetrics([]);
      if (isAccessDeniedError(err) && err.denied) {
        setMetricsDenied(err.denied);
      } else {
        setMetricsError(getErrorMessage(err, 'Failed to load existing metrics.'));
      }
    } finally {
      if (gen === ctxGenRef.current && reqId === metricsReqRef.current) {
        setMetricsLoading(false);
      }
    }
  }, []);

  // Guard stale responses and clear context-bound alerts on region or principal switch
  useEffect(() => {
    ctxGenRef.current += 1;
    metricsReqRef.current += 1;
    setMetrics([]);
    setSelectedMetricKey('');
    setMetricsError(null);
    setMetricsDenied(null);
    setDenied(null);
    setSubmitError(null);
    setSubmitting(false);
    void loadMetrics();
  }, [region, activePrincipal.arn, loadMetrics]);

  const metricByKey = useMemo(() => {
    const map = new Map<string, CwMetric>();
    for (const m of metrics) {
      map.set(metricOptionValue(m), m);
    }
    return map;
  }, [metrics]);

  const metricSelectOptions: SelectProps.Option[] = useMemo(() => {
    return metrics.map((m) => ({
      label: `${m.namespace} / ${m.metricName}`,
      value: metricOptionValue(m),
      description:
        m.dimensions.length > 0
          ? m.dimensions.map((d) => `${d.name}=${d.value}`).join(', ')
          : 'No dimensions',
    }));
  }, [metrics]);

  // Validation
  const trimmedNamespace = namespace.trim();
  const trimmedMetric = metricName.trim();
  const namespaceError = trimmedNamespace ? undefined : 'Namespace is required.';
  const metricNameError = trimmedMetric ? undefined : 'Metric name is required.';

  const thresholdNum = Number(threshold);
  const thresholdError =
    threshold.trim() === '' || !Number.isFinite(thresholdNum)
      ? 'Threshold must be a finite number.'
      : undefined;

  const evalPeriodsNum = Number(evaluationPeriods);
  const evalPeriodsError =
    evaluationPeriods.trim() === '' ||
    !Number.isFinite(evalPeriodsNum) ||
    !Number.isInteger(evalPeriodsNum) ||
    evalPeriodsNum < 1
      ? 'Evaluation periods must be an integer of at least 1.'
      : undefined;

  const dimensionRowErrors = useMemo(() => {
    return dimensions.map((d) => {
      const hasName = d.name.trim().length > 0;
      const hasVal = d.value.trim().length > 0;
      if (hasName !== hasVal) {
        return 'Provide both dimension name and value, or remove this row.';
      }
      return undefined;
    });
  }, [dimensions]);

  const hasDimensionError = dimensionRowErrors.some(Boolean);
  const step1Invalid = Boolean(
    namespaceError || metricNameError || thresholdError || evalPeriodsError || hasDimensionError
  );

  const trimmedAlarmName = alarmName.trim();
  let alarmNameError: string | undefined;
  if (!trimmedAlarmName) {
    alarmNameError = 'Alarm name is required.';
  } else if (trimmedAlarmName === '*') {
    alarmNameError = 'Alarm name cannot be "*".';
  } else if (trimmedAlarmName.length > MAX_ALARM_NAME_LEN) {
    alarmNameError = `Alarm name must be ${MAX_ALARM_NAME_LEN} characters or fewer.`;
  }

  const alarmDescError =
    alarmDescription.length > MAX_ALARM_DESC_LEN
      ? `Description must be ${MAX_ALARM_DESC_LEN} characters or fewer.`
      : undefined;
  const step3Invalid = Boolean(alarmNameError || alarmDescError);

  const cleanDimensions = useMemo(
    () =>
      dimensions
        .map((d) => ({ name: d.name.trim(), value: d.value.trim() }))
        .filter((d) => d.name.length > 0 && d.value.length > 0),
    [dimensions]
  );

  const alarmActions = useMemo(() => parseArnLines(alarmActionsText), [alarmActionsText]);
  const okActions = useMemo(() => parseArnLines(okActionsText), [okActionsText]);

  const selectedComparisonOption =
    COMPARISON_OPTIONS.find((o) => o.value === comparisonOperator) || COMPARISON_OPTIONS[0];
  const selectedPeriodOption =
    PERIOD_OPTIONS.find((o) => o.value === period) || PERIOD_OPTIONS[0];
  const selectedStatOption =
    STATISTIC_OPTIONS.find((o) => o.value === statistic) || STATISTIC_OPTIONS[0];
  const selectedMissingOption =
    MISSING_DATA_OPTIONS.find((o) => o.value === treatMissingData) || MISSING_DATA_OPTIONS[0];
  const selectedUnitOption = UNIT_OPTIONS.find((o) => o.value === unit) || UNIT_OPTIONS[0];

  const handleSelectExistingMetric = (value: string) => {
    setSelectedMetricKey(value);
    const chosen = metricByKey.get(value);
    if (!chosen) return;
    setNamespace(chosen.namespace);
    setMetricName(chosen.metricName);
    setDimensions(chosen.dimensions.map((d) => createDimRow(d.name, d.value)));
  };

  const handleSubmit = async () => {
    if (step1Invalid) {
      setStepValidationShown((prev) => ({ ...prev, 0: true }));
      setActiveStepIndex(0);
      return;
    }
    if (step3Invalid) {
      setStepValidationShown((prev) => ({ ...prev, 2: true }));
      setActiveStepIndex(2);
      return;
    }

    const gen = ctxGenRef.current;
    setSubmitting(true);
    setDenied(null);
    setSubmitError(null);

    const payload = {
      alarmName: trimmedAlarmName,
      namespace: trimmedNamespace,
      metricName: trimmedMetric,
      statistic,
      period: Number(period),
      evaluationPeriods: evalPeriodsNum,
      threshold: thresholdNum,
      comparisonOperator,
      alarmDescription: alarmDescription.trim(),
      ...(unit !== 'None' ? { unit } : {}),
      ...(cleanDimensions.length > 0 ? { dimensions: cleanDimensions } : {}),
      actionsEnabled,
      alarmActions,
      okActions,
      treatMissingData,
    };

    try {
      const created = await api.post<Partial<CwAlarm>>('/api/services/cloudwatch/alarms', payload);
      if (gen !== ctxGenRef.current) return;
      addFlash({
        type: 'success',
        header: 'Alarm created',
        content: created?.alarmArn
          ? `${trimmedAlarmName} (${created.alarmArn})`
          : trimmedAlarmName,
      });
      bumpRefresh();
      navigate('/cloudwatch/alarms');
    } catch (err: unknown) {
      if (gen !== ctxGenRef.current) return;
      if (isForbiddenError(err)) {
        if (isAccessDeniedError(err) && err.denied) {
          setDenied(err.denied);
        } else {
          setSubmitError(getErrorMessage(err, 'Access denied while creating alarm.'));
        }
      } else {
        setSubmitError(getErrorMessage(err, 'Failed to create metric alarm.'));
      }
    } finally {
      if (gen === ctxGenRef.current) {
        setSubmitting(false);
      }
    }
  };

  const showStep1Errors = Boolean(stepValidationShown[0]);
  const showStep3Errors = Boolean(stepValidationShown[2]);

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Define a CloudWatch metric alarm with IAM-enforced PutMetricAlarm.`}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="cloudwatch" size={28} />
            <span>Create alarm</span>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="m">
        {denied && <AccessDeniedAlert denied={denied} />}
        {submitError && (
          <Alert
            type="error"
            header="Could not create metric alarm"
            dismissible
            onDismiss={() => setSubmitError(null)}
          >
            {submitError}
          </Alert>
        )}

        <Wizard
          i18nStrings={{
            stepNumberLabel: (stepNumber) => `Step ${stepNumber}`,
            collapsedStepsLabel: (stepNumber, stepsCount) => `Step ${stepNumber} of ${stepsCount}`,
            skipToButtonLabel: (step) => `Skip to ${step.title}`,
            navigationAriaLabel: 'Create alarm steps',
            cancelButton: 'Cancel',
            previousButton: 'Previous',
            nextButton: 'Next',
            submitButton: 'Create alarm',
            optional: 'optional',
          }}
          isLoadingNextStep={submitting}
          activeStepIndex={activeStepIndex}
          onCancel={() => navigate('/cloudwatch/alarms')}
          onNavigate={({ detail }) => {
            const target = detail.requestedStepIndex;
            if (target > activeStepIndex) {
              if (activeStepIndex === 0 && step1Invalid) {
                setStepValidationShown((prev) => ({ ...prev, 0: true }));
                return;
              }
              if (activeStepIndex === 2 && step3Invalid) {
                setStepValidationShown((prev) => ({ ...prev, 2: true }));
                return;
              }
              if (target === 3 && (step1Invalid || step3Invalid)) {
                setStepValidationShown((prev) => ({
                  ...prev,
                  0: step1Invalid,
                  2: step3Invalid,
                }));
                setActiveStepIndex(step1Invalid ? 0 : 2);
                return;
              }
            }
            setSubmitError(null);
            setActiveStepIndex(target);
          }}
          onSubmit={() => void handleSubmit()}
          steps={[
            {
              title: 'Specify metric and conditions',
              description: 'Choose an existing metric or enter a custom namespace and metric name, then define the evaluation threshold.',
              content: (
                <SpaceBetween size="l">
                  <Container
                    header={
                      <Header
                        variant="h2"
                        description="Select from published metrics in this region or enter custom metric identifiers manually."
                        actions={
                          <Button
                            iconName="refresh"
                            ariaLabel="Refresh metrics list"
                            loading={metricsLoading}
                            onClick={() => void loadMetrics()}
                          />
                        }
                      >
                        Metric
                      </Header>
                    }
                  >
                    <SpaceBetween size="m">
                      {metricsDenied && (
                        <Alert type="info" header="Metric catalog unavailable (AccessDenied)">
                          {metricsDenied.message} You can still specify a namespace and metric name
                          manually below.
                        </Alert>
                      )}
                      {metricsError && (
                        <Alert type="warning" header="Could not load existing metrics">
                          {metricsError} You can still specify a namespace and metric name manually
                          below.
                        </Alert>
                      )}

                      <FormField
                        label="Select existing metric - optional"
                        description="Populates namespace, metric name, and dimensions from GET /api/services/cloudwatch/metrics."
                      >
                        <Select
                          selectedOption={
                            selectedMetricKey
                              ? metricSelectOptions.find((o) => o.value === selectedMetricKey) ||
                                null
                              : null
                          }
                          onChange={({ detail }) =>
                            handleSelectExistingMetric(detail.selectedOption.value || '')
                          }
                          options={metricSelectOptions}
                          filteringType="auto"
                          statusType={
                            metricsLoading
                              ? 'loading'
                              : metricsError
                                ? 'error'
                                : 'finished'
                          }
                          loadingText="Loading metrics..."
                          placeholder={
                            metrics.length > 0
                              ? 'Choose a discovered metric'
                              : 'No discovered metrics — enter manually below'
                          }
                          empty="No matching metrics found"
                          disabled={metricsLoading || metrics.length === 0}
                        />
                      </FormField>

                      <ColumnLayout columns={2}>
                        <FormField
                          label="Namespace"
                          description="e.g. Custom/App or AWS/EC2"
                          errorText={showStep1Errors ? namespaceError : undefined}
                        >
                          <Input
                            value={namespace}
                            onChange={({ detail }) => {
                              setNamespace(detail.value);
                              setSelectedMetricKey('');
                            }}
                            placeholder="Custom/App"
                          />
                        </FormField>
                        <FormField
                          label="Metric name"
                          description="e.g. ErrorCount or RequestLatency"
                          errorText={showStep1Errors ? metricNameError : undefined}
                        >
                          <Input
                            value={metricName}
                            onChange={({ detail }) => {
                              setMetricName(detail.value);
                              setSelectedMetricKey('');
                            }}
                            placeholder="ErrorCount"
                          />
                        </FormField>
                      </ColumnLayout>

                      <ColumnLayout columns={3}>
                        <FormField label="Statistic">
                          <Select
                            selectedOption={selectedStatOption}
                            onChange={({ detail }) =>
                              setStatistic(detail.selectedOption.value || 'Average')
                            }
                            options={STATISTIC_OPTIONS}
                          />
                        </FormField>
                        <FormField label="Period">
                          <Select
                            selectedOption={selectedPeriodOption}
                            onChange={({ detail }) =>
                              setPeriod(detail.selectedOption.value || '60')
                            }
                            options={PERIOD_OPTIONS}
                          />
                        </FormField>
                        <FormField label="Unit - optional">
                          <Select
                            selectedOption={selectedUnitOption}
                            onChange={({ detail }) =>
                              setUnit(detail.selectedOption.value || 'None')
                            }
                            options={UNIT_OPTIONS}
                          />
                        </FormField>
                      </ColumnLayout>

                      <FormField
                        label="Dimensions - optional"
                        description="Optional key-value pairs that uniquely identify the metric series."
                      >
                        <SpaceBetween size="xs">
                          {dimensions.map((dim, idx) => (
                            <div
                              key={dim.id}
                              style={{
                                display: 'grid',
                                gridTemplateColumns:
                                  'minmax(140px, 1fr) minmax(140px, 1fr) auto',
                                gap: '8px',
                                alignItems: 'start',
                              }}
                            >
                              <FormField errorText={showStep1Errors ? dimensionRowErrors[idx] : undefined}>
                                <Input
                                  value={dim.name}
                                  placeholder="Dimension name (e.g. Service)"
                                  onChange={({ detail }) => {
                                    setSelectedMetricKey('');
                                    setDimensions((prev) =>
                                      prev.map((row) =>
                                        row.id === dim.id ? { ...row, name: detail.value } : row
                                      )
                                    );
                                  }}
                                />
                              </FormField>
                              <Input
                                value={dim.value}
                                placeholder="Dimension value (e.g. api)"
                                onChange={({ detail }) => {
                                  setSelectedMetricKey('');
                                  setDimensions((prev) =>
                                    prev.map((row) =>
                                      row.id === dim.id ? { ...row, value: detail.value } : row
                                    )
                                  );
                                }}
                              />
                              <Button
                                wrapText={false}
                                onClick={() =>
                                  setDimensions((prev) => prev.filter((row) => row.id !== dim.id))
                                }
                              >
                                Remove
                              </Button>
                            </div>
                          ))}
                          <Box>
                            <Button
                              wrapText={false}
                              onClick={() => setDimensions((prev) => [...prev, createDimRow()])}
                            >
                              Add dimension
                            </Button>
                          </Box>
                        </SpaceBetween>
                      </FormField>
                    </SpaceBetween>
                  </Container>

                  <Container
                    header={
                      <Header
                        variant="h2"
                        description="Configure the static threshold condition that determines when this alarm triggers."
                      >
                        Conditions
                      </Header>
                    }
                  >
                    <SpaceBetween size="m">
                      <KeyValuePairs
                        columns={1}
                        items={[
                          {
                            label: 'Threshold type',
                            value: <Badge color="blue">Static</Badge>,
                          },
                        ]}
                      />

                      <ColumnLayout columns={2}>
                        <FormField
                          label={`Whenever ${trimmedMetric || 'metric'} is...`}
                          description="Comparison operator"
                        >
                          <Select
                            selectedOption={selectedComparisonOption}
                            onChange={({ detail }) =>
                              setComparisonOperator(
                                detail.selectedOption.value || 'GreaterThanThreshold'
                              )
                            }
                            options={COMPARISON_OPTIONS}
                          />
                        </FormField>
                        <FormField
                          label="than..."
                          description="Threshold value (finite number)"
                          errorText={
                            showStep1Errors || threshold.trim() !== ''
                              ? thresholdError
                              : undefined
                          }
                        >
                          <Input
                            type="number"
                            value={threshold}
                            onChange={({ detail }) => setThreshold(detail.value)}
                            placeholder="1"
                          />
                        </FormField>
                      </ColumnLayout>

                      <ColumnLayout columns={2}>
                        <FormField
                          label="Evaluation periods"
                          description="Number of consecutive periods (>= 1) to evaluate."
                          errorText={
                            showStep1Errors || evaluationPeriods.trim() !== ''
                              ? evalPeriodsError
                              : undefined
                          }
                        >
                          <Input
                            type="number"
                            value={evaluationPeriods}
                            onChange={({ detail }) => setEvaluationPeriods(detail.value)}
                            placeholder="1"
                          />
                        </FormField>
                        <FormField label="Missing data treatment">
                          <Select
                            selectedOption={selectedMissingOption}
                            onChange={({ detail }) =>
                              setTreatMissingData(detail.selectedOption.value || 'missing')
                            }
                            options={MISSING_DATA_OPTIONS}
                          />
                        </FormField>
                      </ColumnLayout>
                    </SpaceBetween>
                  </Container>
                </SpaceBetween>
              ),
            },
            {
              title: 'Configure actions',
              isOptional: true,
              description: 'Optionally record notification action ARNs and whether alarm actions are enabled.',
              content: (
                <SpaceBetween size="l">
                  <Alert type="info" header="Local sandbox behavior for alarm actions">
                    SNS notifications, Auto Scaling actions, and EC2 recovery actions are{' '}
                    <strong>modeled</strong> in this local sandbox and are not automatically
                    dispatched when alarm state changes. The <code>actionsEnabled</code> flag and
                    any action ARNs you enter below are persisted on the alarm configuration via{' '}
                    <code>POST /api/services/cloudwatch/alarms</code>.
                  </Alert>

                  <Container header={<Header variant="h2">Notification actions</Header>}>
                    <SpaceBetween size="m">
                      <FormField
                        label="Alarm actions enabled"
                        description="Controls whether configured actions are marked enabled on the alarm."
                      >
                        <Toggle
                          checked={actionsEnabled}
                          onChange={({ detail }) => setActionsEnabled(detail.checked)}
                        >
                          {actionsEnabled ? 'Enabled' : 'Disabled'}
                        </Toggle>
                      </FormField>

                      <FormField
                        label="In alarm actions (SNS / action ARNs) - optional"
                        description="One ARN per line. Persisted in alarmActions; delivery is modeled locally."
                      >
                        <Textarea
                          rows={3}
                          value={alarmActionsText}
                          onChange={({ detail }) => setAlarmActionsText(detail.value)}
                          placeholder={`arn:aws:sns:${region}:123456789012:ops-alerts`}
                        />
                      </FormField>

                      <FormField
                        label="OK actions (SNS / action ARNs) - optional"
                        description="One ARN per line. Persisted in okActions; delivery is modeled locally."
                      >
                        <Textarea
                          rows={3}
                          value={okActionsText}
                          onChange={({ detail }) => setOkActionsText(detail.value)}
                          placeholder={`arn:aws:sns:${region}:123456789012:ops-recovery`}
                        />
                      </FormField>
                    </SpaceBetween>
                  </Container>

                  <Container header={<Header variant="h2">Auto Scaling and EC2 actions</Header>}>
                    <Box color="text-body-secondary">
                      <StatusIndicator type="info">
                        Modeled only — Auto Scaling policy triggers, EC2 reboot/terminate actions,
                        and Systems Manager OpsItem creation are not executed automatically in the
                        local sandbox.
                      </StatusIndicator>
                    </Box>
                  </Container>
                </SpaceBetween>
              ),
            },
            {
              title: 'Add name and description',
              description: 'Provide a unique alarm name within this region and an optional description.',
              content: (
                <Container header={<Header variant="h2">Name and description</Header>}>
                  <SpaceBetween size="m">
                    <FormField
                      label="Alarm name"
                      description="Must be unique within the region, non-blank, and cannot be *."
                      constraintText="1–255 characters."
                      errorText={showStep3Errors ? alarmNameError : undefined}
                    >
                      <Input
                        value={alarmName}
                        onChange={({ detail }) => setAlarmName(detail.value)}
                        placeholder="HighErrorRate"
                      />
                    </FormField>
                    <FormField
                      label="Alarm description - optional"
                      description="Helpful context for responders when the alarm enters ALARM state."
                      constraintText="Up to 1,024 characters."
                      errorText={showStep3Errors || alarmDescription.length > MAX_ALARM_DESC_LEN ? alarmDescError : undefined}
                    >
                      <Textarea
                        rows={4}
                        value={alarmDescription}
                        onChange={({ detail }) => setAlarmDescription(detail.value)}
                        placeholder="Triggers when API error count exceeds threshold for consecutive evaluation periods."
                      />
                    </FormField>
                  </SpaceBetween>
                </Container>
              ),
            },
            {
              title: 'Preview and create',
              description: 'Review all alarm settings before submitting to CloudWatch.',
              content: (
                <SpaceBetween size="l">
                  <Container
                    header={
                      <Header
                        variant="h2"
                        actions={
                          <Button wrapText={false} onClick={() => setActiveStepIndex(0)}>
                            Edit
                          </Button>
                        }
                      >
                        Step 1: Metric and conditions
                      </Header>
                    }
                  >
                    <KeyValuePairs
                      columns={2}
                      items={[
                        { label: 'Namespace', value: <code>{trimmedNamespace || '—'}</code> },
                        { label: 'Metric name', value: <code>{trimmedMetric || '—'}</code> },
                        {
                          label: 'Dimensions',
                          value:
                            cleanDimensions.length > 0 ? (
                              <SpaceBetween direction="horizontal" size="xxs">
                                {cleanDimensions.map((d, i) => (
                                  <Badge key={i} color="grey">
                                    {d.name}={d.value}
                                  </Badge>
                                ))}
                              </SpaceBetween>
                            ) : (
                              'None'
                            ),
                        },
                        { label: 'Statistic', value: statistic },
                        { label: 'Period', value: selectedPeriodOption.label || `${period}s` },
                        { label: 'Unit', value: unit === 'None' ? 'Unspecified' : unit },
                        {
                          label: 'Condition',
                          value: (
                            <span>
                              {statistic} <code>{comparisonOperator}</code>{' '}
                              <strong>{threshold}</strong>
                            </span>
                          ),
                        },
                        { label: 'Evaluation periods', value: evaluationPeriods },
                        {
                          label: 'Missing data treatment',
                          value: treatMissingData,
                        },
                      ]}
                    />
                  </Container>

                  <Container
                    header={
                      <Header
                        variant="h2"
                        actions={
                          <Button wrapText={false} onClick={() => setActiveStepIndex(1)}>
                            Edit
                          </Button>
                        }
                      >
                        Step 2: Actions
                      </Header>
                    }
                  >
                    <KeyValuePairs
                      columns={2}
                      items={[
                        {
                          label: 'Actions enabled',
                          value: actionsEnabled ? (
                            <StatusIndicator type="success">Enabled</StatusIndicator>
                          ) : (
                            <StatusIndicator type="stopped">Disabled</StatusIndicator>
                          ),
                        },
                        {
                          label: 'Delivery mode',
                          value: <Badge color="grey">Modeled in local sandbox</Badge>,
                        },
                        {
                          label: 'In alarm actions',
                          value:
                            alarmActions.length > 0 ? (
                              <SpaceBetween size="xxs">
                                {alarmActions.map((arn, i) => (
                                  <code key={i} style={{ overflowWrap: 'anywhere' }}>
                                    {arn}
                                  </code>
                                ))}
                              </SpaceBetween>
                            ) : (
                              'None configured'
                            ),
                        },
                        {
                          label: 'OK actions',
                          value:
                            okActions.length > 0 ? (
                              <SpaceBetween size="xxs">
                                {okActions.map((arn, i) => (
                                  <code key={i} style={{ overflowWrap: 'anywhere' }}>
                                    {arn}
                                  </code>
                                ))}
                              </SpaceBetween>
                            ) : (
                              'None configured'
                            ),
                        },
                      ]}
                    />
                  </Container>

                  <Container
                    header={
                      <Header
                        variant="h2"
                        actions={
                          <Button wrapText={false} onClick={() => setActiveStepIndex(2)}>
                            Edit
                          </Button>
                        }
                      >
                        Step 3: Name and description
                      </Header>
                    }
                  >
                    <KeyValuePairs
                      columns={2}
                      items={[
                        { label: 'Alarm name', value: <strong>{trimmedAlarmName || '—'}</strong> },
                        { label: 'Region', value: <code>{region}</code> },
                        {
                          label: 'Alarm description',
                          value: alarmDescription.trim() || '—',
                        },
                      ]}
                    />
                  </Container>
                </SpaceBetween>
              ),
            },
          ]}
        />
      </SpaceBetween>
    </ContentLayout>
  );
}
