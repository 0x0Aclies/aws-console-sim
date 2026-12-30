import { useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import ColumnLayout from '@cloudscape-design/components/column-layout';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import Form from '@cloudscape-design/components/form';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import RadioGroup from '@cloudscape-design/components/radio-group';
import Select from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Toggle from '@cloudscape-design/components/toggle';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type { AccessDeniedDetail, EventBusItem } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import JsonPolicyEditor from '../../components/JsonPolicyEditor';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';

type RuleType = 'pattern' | 'schedule';

interface PutRuleResponse {
  name: string;
  ruleArn: string;
  state: 'ENABLED' | 'DISABLED';
}

const RULE_NAME_REGEX = /^[a-zA-Z0-9._-]{1,64}$/;
const SCHEDULE_EXPR_REGEX = /^(rate\(.+\)|cron\(.+\))$/;

const SAMPLE_PATTERNS: { label: string; value: Record<string, unknown> }[] = [
  {
    label: 'Orders sample',
    value: {
      source: ['app.orders'],
      'detail-type': ['OrderCreated'],
    },
  },
  {
    label: 'EC2 state change',
    value: {
      source: ['aws.ec2'],
      'detail-type': ['EC2 Instance State-change Notification'],
      detail: { state: ['running', 'stopped'] },
    },
  },
  {
    label: 'S3 Object Created',
    value: {
      source: ['aws.s3'],
      'detail-type': ['Object Created'],
      detail: { bucket: { name: ['my-bucket'] } },
    },
  },
];

function getErrorMessage(e: unknown, fallback: string): string {
  if (e instanceof Error && e.message) return e.message;
  if (typeof e === 'string' && e) return e;
  return fallback;
}

function isAccessDeniedError(e: unknown): e is ApiError {
  return e instanceof ApiError && (e.status === 403 || Boolean(e.denied));
}

function validateRuleName(raw: string): string | undefined {
  const name = raw.trim();
  if (!name) return 'Rule name is required.';
  if (name.length > 64) return 'Rule name must be 64 characters or fewer.';
  if (!RULE_NAME_REGEX.test(name)) {
    return "Rule name can only contain letters, numbers, '.', '_', or '-'.";
  }
  return undefined;
}

function parseEventPattern(raw: string): {
  parsed?: Record<string, unknown>;
  error?: string;
} {
  if (!raw.trim()) {
    return { error: 'Event pattern JSON is required for event pattern rules.' };
  }
  try {
    const value: unknown = JSON.parse(raw);
    if (typeof value !== 'object' || value === null || Array.isArray(value)) {
      return { error: 'Event pattern must be a valid JSON object.' };
    }
    return { parsed: value as Record<string, unknown> };
  } catch (e: unknown) {
    return { error: getErrorMessage(e, 'Invalid JSON syntax.') };
  }
}

export default function EventBridgeCreateRulePage() {
  const navigate = useNavigate();
  const { region, accountId, activePrincipal, addFlash, bumpRefresh } = useConsole();

  const [ruleName, setRuleName] = useState('');
  const [nameTouched, setNameTouched] = useState(false);
  const [attemptedSubmit, setAttemptedSubmit] = useState(false);

  const [description, setDescription] = useState('');
  const [buses, setBuses] = useState<EventBusItem[]>([]);
  const [busesLoading, setBusesLoading] = useState(false);
  const [busLoadError, setBusLoadError] = useState<string | null>(null);
  const [eventBusName, setEventBusName] = useState('default');

  const [ruleType, setRuleType] = useState<RuleType>('pattern');
  const [enabled, setEnabled] = useState(true);
  const [eventPatternJson, setEventPatternJson] = useState(() =>
    JSON.stringify(SAMPLE_PATTERNS[0].value, null, 2)
  );
  const [scheduleExpression, setScheduleExpression] = useState('rate(5 minutes)');

  const [submitting, setSubmitting] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [submitError, setSubmitError] = useState<string | null>(null);

  const genRef = useRef(0);
  const busReqRef = useRef(0);

  const loadBuses = async (expectedGen: number) => {
    const reqId = ++busReqRef.current;
    setBusesLoading(true);
    setBusLoadError(null);
    try {
      const res = await api.get<{ buses: EventBusItem[] }>('/api/services/events/buses');
      if (expectedGen !== genRef.current || reqId !== busReqRef.current) return;
      const list = res.buses || [];
      setBuses(list);
      if (list.length > 0) {
        setEventBusName((prev) =>
          list.some((b) => b.name === prev) ? prev : list[0].name
        );
      }
    } catch (e: unknown) {
      if (expectedGen !== genRef.current || reqId !== busReqRef.current) return;
      if (isAccessDeniedError(e)) {
        if (e.denied) setDenied(e.denied);
        else setBusLoadError(e.message || 'Access denied listing event buses.');
      } else {
        setBusLoadError(
          getErrorMessage(e, 'Could not load event buses; defaulting to "default".')
        );
      }
    } finally {
      if (expectedGen === genRef.current && reqId === busReqRef.current) {
        setBusesLoading(false);
      }
    }
  };

  useEffect(() => {
    const gen = ++genRef.current;
    busReqRef.current += 1;
    setSubmitting(false);
    setDenied(null);
    setSubmitError(null);
    loadBuses(gen);
  }, [region, activePrincipal.arn]);

  const trimmedName = ruleName.trim();
  const nameError = useMemo(() => validateRuleName(ruleName), [ruleName]);
  const showNameError = nameTouched || attemptedSubmit || ruleName.length > 0;

  const descriptionError =
    description.length > 512 ? 'Description must be 512 characters or fewer.' : undefined;

  const patternCheck = useMemo(
    () => (ruleType === 'pattern' ? parseEventPattern(eventPatternJson) : {}),
    [ruleType, eventPatternJson]
  );

  const trimmedSchedule = scheduleExpression.trim();
  const scheduleError = useMemo(() => {
    if (ruleType !== 'schedule') return undefined;
    if (!trimmedSchedule) return 'Schedule expression is required.';
    if (!SCHEDULE_EXPR_REGEX.test(trimmedSchedule)) {
      return 'Use AWS format: rate(5 minutes) or cron(0 12 * * ? *).';
    }
    return undefined;
  }, [ruleType, trimmedSchedule]);

  const isValid =
    !nameError && !descriptionError && !patternCheck.error && !scheduleError;

  const busOptions = useMemo(() => {
    if (buses.length === 0) {
      return [{ label: 'default', value: 'default', description: 'AWS default event bus' }];
    }
    return buses.map((b) => ({
      label: b.name,
      value: b.name,
      description: b.arn,
    }));
  }, [buses]);

  const handleSubmit = async () => {
    setAttemptedSubmit(true);
    setDenied(null);
    setSubmitError(null);

    if (!isValid) return;

    const gen = genRef.current;
    setSubmitting(true);
    try {
      const payload: {
        name: string;
        eventBusName: string;
        description: string;
        state: 'ENABLED' | 'DISABLED';
        eventPattern?: Record<string, unknown>;
        scheduleExpression?: string;
      } = {
        name: trimmedName,
        eventBusName,
        description: description.trim(),
        state: enabled ? 'ENABLED' : 'DISABLED',
      };

      if (ruleType === 'pattern' && patternCheck.parsed) {
        payload.eventPattern = patternCheck.parsed;
      } else if (ruleType === 'schedule') {
        payload.scheduleExpression = trimmedSchedule;
      }

      const created = await api.post<PutRuleResponse>(
        '/api/services/events/rules',
        payload
      );
      if (gen !== genRef.current) return;
      bumpRefresh();
      addFlash({
        type: 'success',
        header: 'Rule created',
        content: `Created EventBridge rule "${created.name || trimmedName}" (${created.state}) on bus "${eventBusName}".`,
      });
      navigate('/eventbridge/rules');
    } catch (e: unknown) {
      if (gen !== genRef.current) return;
      if (isAccessDeniedError(e)) {
        if (e.denied) setDenied(e.denied);
        else setSubmitError(e.message || 'Access denied creating EventBridge rule.');
      } else {
        setSubmitError(getErrorMessage(e, 'Failed to create EventBridge rule.'));
      }
    } finally {
      if (gen === genRef.current) setSubmitting(false);
    }
  };

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description="Define a rule that matches incoming events or runs on a schedule to route to SQS, SNS, or simulated Lambda targets."
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="eventbridge" size={28} />
            <span>Create rule</span>
            <Badge color="green">Live</Badge>
            <span className="sim-region-pill">{region}</span>
          </span>
        </Header>
      }
    >
      <Form
        actions={
          <SpaceBetween direction="horizontal" size="xs">
            <Button
              variant="link"
              wrapText={false}
              disabled={submitting}
              onClick={() => navigate('/eventbridge/rules')}
            >
              Cancel
            </Button>
            <Button
              variant="primary"
              wrapText={false}
              loading={submitting}
              onClick={handleSubmit}
            >
              Create rule
            </Button>
          </SpaceBetween>
        }
        errorText={
          attemptedSubmit && !isValid
            ? 'Fix the highlighted validation errors before creating the rule.'
            : undefined
        }
      >
        <SpaceBetween size="l">
          {denied && <AccessDeniedAlert denied={denied} />}

          {submitError && (
            <Alert
              type="error"
              header="Failed to create EventBridge rule"
              dismissible
              onDismiss={() => setSubmitError(null)}
            >
              {submitError}
            </Alert>
          )}

          {busLoadError && (
            <Alert
              type="warning"
              header="Event bus list unavailable"
              action={
                <Button wrapText={false} onClick={() => loadBuses(genRef.current)}>
                  Retry
                </Button>
              }
            >
              {busLoadError}
            </Alert>
          )}

          <Container
            header={
              <Header
                variant="h2"
                description="Specify rule identity, target event bus, trigger type, and initial state."
              >
                Define rule detail
              </Header>
            }
          >
            <SpaceBetween size="m">
              <FormField
                label="Name"
                description="1–64 characters containing letters, numbers, periods (.), underscores (_), or hyphens (-)."
                constraintText="Example: orders-to-sqs"
                errorText={showNameError ? nameError : undefined}
              >
                <Input
                  value={ruleName}
                  onChange={({ detail }) => setRuleName(detail.value)}
                  onBlur={() => setNameTouched(true)}
                  placeholder="orders-to-sqs"
                  spellcheck={false}
                />
              </FormField>

              <FormField
                label="Description - optional"
                description="Describe the purpose of this EventBridge rule."
                errorText={descriptionError}
              >
                <Input
                  value={description}
                  onChange={({ detail }) => setDescription(detail.value)}
                  placeholder="Routes OrderCreated events to the fulfillment queue"
                />
              </FormField>

              <FormField
                label="Event bus"
                description="EventBridge matches events sent to this bus against the rule."
              >
                <Select
                  selectedOption={
                    busOptions.find((o) => o.value === eventBusName) || busOptions[0]
                  }
                  onChange={({ detail }) =>
                    setEventBusName(detail.selectedOption.value || 'default')
                  }
                  options={busOptions}
                  loadingText="Loading event buses..."
                  statusType={busesLoading ? 'loading' : 'finished'}
                />
              </FormField>

              <FormField label="Rule type">
                <RadioGroup
                  value={ruleType}
                  onChange={({ detail }) => setRuleType(detail.value as RuleType)}
                  items={[
                    {
                      value: 'pattern',
                      label: 'Rule with an event pattern',
                      description:
                        'Trigger this rule whenever a PutEvents entry matches your JSON event pattern.',
                    },
                    {
                      value: 'schedule',
                      label: 'Schedule',
                      description:
                        'Define a rate() or cron() schedule expression (stored in Moto rule metadata).',
                    },
                  ]}
                />
              </FormField>

              <FormField
                label="Rule state"
                description="Disabled rules do not match incoming PutEvents calls."
              >
                <Toggle
                  checked={enabled}
                  onChange={({ detail }) => setEnabled(detail.checked)}
                >
                  {enabled ? 'Enabled (ENABLED)' : 'Disabled (DISABLED)'}
                </Toggle>
              </FormField>

              <ColumnLayout columns={2} variant="text-grid">
                <div>
                  <Box variant="awsui-key-label">AWS Region</Box>
                  <div>{region}</div>
                </div>
                <div>
                  <Box variant="awsui-key-label">Resulting ARN pattern</Box>
                  <div>
                    <code>
                      arn:aws:events:{region}:{accountId}:rule/
                      {trimmedName || '<rule-name>'}
                    </code>
                  </div>
                </div>
              </ColumnLayout>
            </SpaceBetween>
          </Container>

          {ruleType === 'pattern' ? (
            <Container
              header={
                <Header
                  variant="h2"
                  description="Match events published to the event bus by source, detail-type, or nested detail fields."
                  actions={
                    <SpaceBetween direction="horizontal" size="xs">
                      {SAMPLE_PATTERNS.map((sample) => (
                        <Button
                          key={sample.label}
                          wrapText={false}
                          onClick={() =>
                            setEventPatternJson(JSON.stringify(sample.value, null, 2))
                          }
                        >
                          {sample.label}
                        </Button>
                      ))}
                    </SpaceBetween>
                  }
                >
                  Build event pattern
                </Header>
              }
            >
              <SpaceBetween size="s">
                <JsonPolicyEditor
                  value={eventPatternJson}
                  onChange={setEventPatternJson}
                  label="Event pattern (JSON)"
                  height="260px"
                />
                {attemptedSubmit && patternCheck.error && (
                  <Alert type="error" header="Invalid event pattern">
                    {patternCheck.error}
                  </Alert>
                )}
              </SpaceBetween>
            </Container>
          ) : (
            <Container
              header={
                <Header
                  variant="h2"
                  description="Enter a valid EventBridge rate or cron expression."
                >
                  Define schedule pattern
                </Header>
              }
            >
              <SpaceBetween size="m">
                <FormField
                  label="Schedule expression"
                  description="Examples: rate(5 minutes), rate(1 hour), cron(0 12 * * ? *)"
                  errorText={
                    attemptedSubmit || trimmedSchedule ? scheduleError : undefined
                  }
                >
                  <Input
                    value={scheduleExpression}
                    onChange={({ detail }) => setScheduleExpression(detail.value)}
                    placeholder="rate(5 minutes)"
                    spellcheck={false}
                  />
                </FormField>

                <SpaceBetween direction="horizontal" size="xs">
                  {['rate(5 minutes)', 'rate(1 hour)', 'cron(0 12 * * ? *)'].map(
                    (expr) => (
                      <Button
                        key={expr}
                        wrapText={false}
                        onClick={() => setScheduleExpression(expr)}
                      >
                        {expr}
                      </Button>
                    )
                  )}
                </SpaceBetween>

                <Alert type="info" header="Schedule execution note">
                  Schedule expressions are persisted on the rule in Moto. Background cron
                  dispatch is not automatically executed in the local simulator; add targets
                  after creation to inspect or test rule configuration.
                </Alert>
              </SpaceBetween>
            </Container>
          )}
        </SpaceBetween>
      </Form>
    </ContentLayout>
  );
}
