import { useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Checkbox from '@cloudscape-design/components/checkbox';
import ColumnLayout from '@cloudscape-design/components/column-layout';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import ExpandableSection from '@cloudscape-design/components/expandable-section';
import Form from '@cloudscape-design/components/form';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import Select from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Tiles from '@cloudscape-design/components/tiles';
import Toggle from '@cloudscape-design/components/toggle';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type { AccessDeniedDetail, SqsQueueItem, SqsTagItem } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import JsonPolicyEditor from '../../components/JsonPolicyEditor';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';
import {
  MAX_DELAY_SECONDS,
  MAX_MAX_RECEIVE_COUNT,
  MAX_RETENTION_SECONDS,
  MAX_SQS_TAGS,
  MAX_VISIBILITY_TIMEOUT,
  MAX_WAIT_TIME_SECONDS,
  MIN_DELAY_SECONDS,
  MIN_MAX_RECEIVE_COUNT,
  MIN_RETENTION_SECONDS,
  MIN_VISIBILITY_TIMEOUT,
  MIN_WAIT_TIME_SECONDS,
  buildDefaultQueuePolicy,
  formatDurationSeconds,
  getErrorMessage,
  parseJsonObjectString,
  parseStrictInteger,
  validateTagItems,
} from './sqsUtils';

type QueueType = 'standard' | 'fifo';
type RetentionUnit = 'seconds' | 'minutes' | 'hours' | 'days';

const RETENTION_UNIT_OPTIONS: Array<{ label: string; value: RetentionUnit; multiplier: number }> = [
  { label: 'Seconds', value: 'seconds', multiplier: 1 },
  { label: 'Minutes', value: 'minutes', multiplier: 60 },
  { label: 'Hours', value: 'hours', multiplier: 3600 },
  { label: 'Days', value: 'days', multiplier: 86400 },
];

const QUEUE_BASE_NAME_RE = /^[A-Za-z0-9_-]+$/;

interface CreateQueuePayload {
  queueName: string;
  fifo: boolean;
  contentBasedDeduplication: boolean;
  visibilityTimeout: number;
  messageRetentionPeriod: number;
  delaySeconds: number;
  receiveMessageWaitTimeSeconds: number;
  deadLetterQueueArn: string | null;
  maxReceiveCount: number;
  policy?: string | null;
  tags?: SqsTagItem[];
}

function validateQueueName(raw: string, queueType: QueueType): string | undefined {
  const trimmed = raw.trim();
  if (!trimmed) {
    return 'Queue name is required.';
  }
  if (trimmed.length > 80) {
    return 'Queue name must be 80 characters or fewer.';
  }
  if (queueType === 'fifo') {
    if (!trimmed.endsWith('.fifo')) {
      return 'FIFO queue names must end with ".fifo" (for example, orders.fifo).';
    }
    const base = trimmed.slice(0, -5);
    if (!base) {
      return 'Enter a queue name before the ".fifo" suffix.';
    }
    if (!QUEUE_BASE_NAME_RE.test(base)) {
      return 'Queue name can contain only alphanumeric characters, hyphens (-), and underscores (_) before ".fifo".';
    }
    return undefined;
  }
  if (trimmed.endsWith('.fifo')) {
    return 'Standard queue names cannot end with ".fifo". Switch queue type to FIFO or remove the suffix.';
  }
  if (!QUEUE_BASE_NAME_RE.test(trimmed)) {
    return 'Queue name can contain only alphanumeric characters, hyphens (-), and underscores (_).';
  }
  return undefined;
}

export default function SqsCreateQueuePage() {
  const { region, accountId, activePrincipal, addFlash, bumpRefresh } = useConsole();
  const navigate = useNavigate();

  const ctxGenRef = useRef(0);

  const [queueType, setQueueType] = useState<QueueType>('standard');
  const [queueName, setQueueName] = useState('');
  const [visibilityTimeout, setVisibilityTimeout] = useState('30');
  const [retentionValue, setRetentionValue] = useState('4');
  const [retentionUnit, setRetentionUnit] = useState<RetentionUnit>('days');
  const [delaySeconds, setDelaySeconds] = useState('0');
  const [waitTimeSeconds, setWaitTimeSeconds] = useState('0');
  const [contentBasedDeduplication, setContentBasedDeduplication] = useState(false);

  const [attachPolicy, setAttachPolicy] = useState(false);
  const [policyDirty, setPolicyDirty] = useState(false);
  const [policyJson, setPolicyJson] = useState(() =>
    buildDefaultQueuePolicy(region, accountId, 'my-queue')
  );

  const [dlqArn, setDlqArn] = useState('');
  const [maxReceiveCount, setMaxReceiveCount] = useState('5');

  const [tags, setTags] = useState<SqsTagItem[]>([]);

  const [showValidation, setShowValidation] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [submitError, setSubmitError] = useState<string | null>(null);

  useEffect(() => {
    ctxGenRef.current += 1;
    setDenied(null);
    setSubmitError(null);
    setSubmitting(false);
  }, [region, activePrincipal.arn]);

  useEffect(() => {
    if (!policyDirty) {
      setPolicyJson(buildDefaultQueuePolicy(region, accountId, queueName || 'my-queue'));
    }
  }, [region, accountId, queueName, policyDirty]);

  const isFifo = queueType === 'fifo';
  const selectedRetentionUnit =
    RETENTION_UNIT_OPTIONS.find((opt) => opt.value === retentionUnit) || RETENTION_UNIT_OPTIONS[3];

  const nameError = useMemo(() => validateQueueName(queueName, queueType), [queueName, queueType]);

  const parsedVisibilityTimeout = useMemo(
    () => parseStrictInteger(visibilityTimeout),
    [visibilityTimeout]
  );
  const visibilityError = useMemo(() => {
    if (parsedVisibilityTimeout === null) {
      return 'Visibility timeout must be a whole number of seconds.';
    }
    if (
      parsedVisibilityTimeout < MIN_VISIBILITY_TIMEOUT ||
      parsedVisibilityTimeout > MAX_VISIBILITY_TIMEOUT
    ) {
      return `Visibility timeout must be between ${MIN_VISIBILITY_TIMEOUT} and ${MAX_VISIBILITY_TIMEOUT.toLocaleString()} seconds (12 hours).`;
    }
    return undefined;
  }, [parsedVisibilityTimeout]);

  const parsedRetentionSeconds = useMemo(() => {
    const num = parseStrictInteger(retentionValue);
    if (num === null) return null;
    return num * selectedRetentionUnit.multiplier;
  }, [retentionValue, selectedRetentionUnit]);
  const retentionError = useMemo(() => {
    if (parsedRetentionSeconds === null) {
      return 'Message retention period must be a whole number.';
    }
    if (
      parsedRetentionSeconds < MIN_RETENTION_SECONDS ||
      parsedRetentionSeconds > MAX_RETENTION_SECONDS
    ) {
      return 'Message retention period must be between 60 seconds (1 minute) and 1,209,600 seconds (14 days).';
    }
    return undefined;
  }, [parsedRetentionSeconds]);

  const parsedDelaySeconds = useMemo(() => parseStrictInteger(delaySeconds), [delaySeconds]);
  const delayError = useMemo(() => {
    if (parsedDelaySeconds === null) {
      return 'Delivery delay must be a whole number of seconds.';
    }
    if (parsedDelaySeconds < MIN_DELAY_SECONDS || parsedDelaySeconds > MAX_DELAY_SECONDS) {
      return `Delivery delay must be between ${MIN_DELAY_SECONDS} and ${MAX_DELAY_SECONDS} seconds (15 minutes).`;
    }
    return undefined;
  }, [parsedDelaySeconds]);

  const parsedWaitTimeSeconds = useMemo(
    () => parseStrictInteger(waitTimeSeconds),
    [waitTimeSeconds]
  );
  const waitTimeError = useMemo(() => {
    if (parsedWaitTimeSeconds === null) {
      return 'Receive message wait time must be a whole number of seconds.';
    }
    if (
      parsedWaitTimeSeconds < MIN_WAIT_TIME_SECONDS ||
      parsedWaitTimeSeconds > MAX_WAIT_TIME_SECONDS
    ) {
      return `Receive message wait time must be between ${MIN_WAIT_TIME_SECONDS} and ${MAX_WAIT_TIME_SECONDS} seconds.`;
    }
    return undefined;
  }, [parsedWaitTimeSeconds]);

  const policyCheck = useMemo(
    () => (attachPolicy ? parseJsonObjectString(policyJson) : { formatted: undefined, error: undefined }),
    [attachPolicy, policyJson]
  );

  const trimmedDlqArn = dlqArn.trim();
  const dlqError = useMemo(() => {
    if (!trimmedDlqArn) return undefined;
    if (!trimmedDlqArn.startsWith('arn:aws:sqs:')) {
      return 'Dead-letter queue ARN must start with "arn:aws:sqs:".';
    }
    if (isFifo && !trimmedDlqArn.endsWith('.fifo')) {
      return 'A FIFO queue must use a FIFO dead-letter queue whose ARN ends with ".fifo".';
    }
    return undefined;
  }, [trimmedDlqArn, isFifo]);

  const parsedMaxReceiveCount = useMemo(
    () => parseStrictInteger(maxReceiveCount),
    [maxReceiveCount]
  );
  const maxReceiveError = useMemo(() => {
    if (!trimmedDlqArn) return undefined;
    if (parsedMaxReceiveCount === null) {
      return 'Maximum receives must be a whole number.';
    }
    if (
      parsedMaxReceiveCount < MIN_MAX_RECEIVE_COUNT ||
      parsedMaxReceiveCount > MAX_MAX_RECEIVE_COUNT
    ) {
      return `Maximum receives must be between ${MIN_MAX_RECEIVE_COUNT} and ${MAX_MAX_RECEIVE_COUNT}.`;
    }
    return undefined;
  }, [trimmedDlqArn, parsedMaxReceiveCount]);

  const tagCheck = useMemo(() => validateTagItems(tags), [tags]);

  const hasValidationErrors = Boolean(
    nameError ||
      visibilityError ||
      retentionError ||
      delayError ||
      waitTimeError ||
      policyCheck.error ||
      dlqError ||
      maxReceiveError ||
      !tagCheck.valid
  );

  const handleAddTag = () => {
    if (tags.length >= MAX_SQS_TAGS) return;
    setTags((prev) => [...prev, { Key: '', Value: '' }]);
  };

  const handleUpdateTag = (index: number, field: 'Key' | 'Value', value: string) => {
    setTags((prev) => prev.map((item, idx) => (idx === index ? { ...item, [field]: value } : item)));
  };

  const handleRemoveTag = (index: number) => {
    setTags((prev) => prev.filter((_, idx) => idx !== index));
  };

  const handleSubmit = async () => {
    setShowValidation(true);
    if (
      hasValidationErrors ||
      parsedVisibilityTimeout === null ||
      parsedRetentionSeconds === null ||
      parsedDelaySeconds === null ||
      parsedWaitTimeSeconds === null
    ) {
      return;
    }

    const gen = ctxGenRef.current;
    const payload: CreateQueuePayload = {
      queueName: queueName.trim(),
      fifo: isFifo,
      contentBasedDeduplication: isFifo ? contentBasedDeduplication : false,
      visibilityTimeout: parsedVisibilityTimeout,
      messageRetentionPeriod: parsedRetentionSeconds,
      delaySeconds: parsedDelaySeconds,
      receiveMessageWaitTimeSeconds: parsedWaitTimeSeconds,
      deadLetterQueueArn: trimmedDlqArn || null,
      maxReceiveCount: trimmedDlqArn ? (parsedMaxReceiveCount ?? 5) : 5,
    };

    if (attachPolicy && policyCheck.formatted) {
      payload.policy = policyCheck.formatted;
    }
    if (tagCheck.normalized.length > 0) {
      payload.tags = tagCheck.normalized;
    }

    setSubmitting(true);
    setDenied(null);
    setSubmitError(null);

    try {
      const created = await api.post<SqsQueueItem>('/api/services/sqs/queues', payload);
      if (gen !== ctxGenRef.current) return;

      addFlash({
        type: 'success',
        header: 'Queue created',
        content: created.queueArn
          ? `Created queue ${created.queueName} (${created.queueArn}).`
          : `Created queue ${created.queueName} in ${region}.`,
      });
      bumpRefresh();
      navigate(`/sqs/queues/${encodeURIComponent(created.queueName)}`);
    } catch (err: unknown) {
      if (gen !== ctxGenRef.current) return;
      if (err instanceof ApiError && err.status === 403) {
        if (err.denied) {
          setDenied(err.denied);
        } else {
          setSubmitError(getErrorMessage(err, 'Access denied while creating queue.'));
        }
      } else {
        setSubmitError(getErrorMessage(err, 'Failed to create queue.'));
      }
    } finally {
      if (gen === ctxGenRef.current) {
        setSubmitting(false);
      }
    }
  };

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Live Moto-backed Standard and FIFO message queues.`}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="sqs" size={28} />
            <span>Create queue</span>
            <Badge color="green">Live</Badge>
          </span>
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
              <Button
                variant="link"
                wrapText={false}
                disabled={submitting}
                onClick={() => navigate('/sqs/queues')}
              >
                Cancel
              </Button>
              <Button
                variant="primary"
                formAction="submit"
                wrapText={false}
                loading={submitting}
              >
                Create queue
              </Button>
            </SpaceBetween>
          }
        >
          <SpaceBetween size="l">
            {denied && <AccessDeniedAlert denied={denied} />}
            {submitError && (
              <Alert
                type="error"
                header="Could not create queue"
                dismissible
                onDismiss={() => setSubmitError(null)}
              >
                {submitError}
              </Alert>
            )}

            <Container header={<Header variant="h2">Details</Header>}>
              <SpaceBetween size="m">
                <FormField
                  label="Type"
                  description="You can't change the queue type after you create a queue."
                >
                  <Tiles
                    columns={2}
                    value={queueType}
                    onChange={({ detail }) => {
                      if (submitting) return;
                      const next = detail.value === 'fifo' ? 'fifo' : 'standard';
                      setQueueType(next);
                      if (next === 'standard') {
                        setContentBasedDeduplication(false);
                      }
                    }}
                    items={[
                      {
                        value: 'standard',
                        label: 'Standard',
                        description:
                          'At-least-once delivery, best-effort ordering, nearly unlimited throughput.',
                      },
                      {
                        value: 'fifo',
                        label: 'FIFO',
                        description:
                          'First-In-First-Out delivery, exactly-once processing. Queue name must end with .fifo.',
                      },
                    ]}
                  />
                </FormField>

                <FormField
                  label="Name"
                  description={
                    isFifo
                      ? 'A FIFO queue name must end with the ".fifo" suffix.'
                      : 'Enter a unique queue name for this region.'
                  }
                  constraintText="Maximum 80 characters; alphanumeric characters, hyphens (-), and underscores (_) are allowed."
                  errorText={showValidation || queueName.length > 0 ? nameError : undefined}
                >
                  <Input
                    value={queueName}
                    disabled={submitting}
                    placeholder={isFifo ? 'orders-queue.fifo' : 'orders-queue'}
                    onChange={({ detail }) => setQueueName(detail.value)}
                  />
                </FormField>
              </SpaceBetween>
            </Container>

            <Container
              header={
                <Header
                  variant="h2"
                  description="Configure delivery, retention, visibility, and long-polling defaults for messages in this queue."
                >
                  Configuration
                </Header>
              }
            >
              <SpaceBetween size="m">
                <ColumnLayout columns={2}>
                  <FormField
                    label="Visibility timeout"
                    description="Length of time that a message received from a queue is invisible to other receiving components."
                    constraintText="Range: 0 seconds to 43,200 seconds (12 hours)."
                    errorText={visibilityError}
                  >
                    <Input
                      type="number"
                      value={visibilityTimeout}
                      disabled={submitting}
                      onChange={({ detail }) => setVisibilityTimeout(detail.value)}
                    />
                  </FormField>

                  <FormField
                    label="Message retention period"
                    description="Length of time Amazon SQS retains a message before deleting it."
                    constraintText={
                      parsedRetentionSeconds !== null && !retentionError
                        ? `Current setting: ${formatDurationSeconds(parsedRetentionSeconds)}. Range: 1 minute to 14 days.`
                        : 'Range: 60 seconds (1 minute) to 1,209,600 seconds (14 days).'
                    }
                    errorText={retentionError}
                  >
                    <SpaceBetween direction="horizontal" size="xs">
                      <Input
                        type="number"
                        value={retentionValue}
                        disabled={submitting}
                        onChange={({ detail }) => setRetentionValue(detail.value)}
                      />
                      <Select
                        selectedOption={selectedRetentionUnit}
                        disabled={submitting}
                        onChange={({ detail }) => {
                          const next = detail.selectedOption.value as RetentionUnit | undefined;
                          if (next) setRetentionUnit(next);
                        }}
                        options={RETENTION_UNIT_OPTIONS.map((o) => ({
                          label: o.label,
                          value: o.value,
                        }))}
                      />
                    </SpaceBetween>
                  </FormField>

                  <FormField
                    label="Delivery delay"
                    description="Amount of time to delay the first delivery of all messages added to the queue."
                    constraintText="Range: 0 seconds to 900 seconds (15 minutes)."
                    errorText={delayError}
                  >
                    <Input
                      type="number"
                      value={delaySeconds}
                      disabled={submitting}
                      onChange={({ detail }) => setDelaySeconds(detail.value)}
                    />
                  </FormField>

                  <FormField
                    label="Receive message wait time"
                    description="Maximum amount of time that polling waits for messages to become available (long polling)."
                    constraintText="Range: 0 seconds (short polling) to 20 seconds (long polling)."
                    errorText={waitTimeError}
                  >
                    <Input
                      type="number"
                      value={waitTimeSeconds}
                      disabled={submitting}
                      onChange={({ detail }) => setWaitTimeSeconds(detail.value)}
                    />
                  </FormField>
                </ColumnLayout>

                {isFifo && (
                  <FormField
                    label="FIFO deduplication"
                    description="Automatically generate a message deduplication ID using a SHA-256 hash of the message body."
                  >
                    <Checkbox
                      checked={contentBasedDeduplication}
                      disabled={submitting}
                      onChange={({ detail }) => setContentBasedDeduplication(detail.checked)}
                    >
                      Content-based deduplication
                    </Checkbox>
                  </FormField>
                )}

                <Alert type="info" header="Sandbox notes">
                  Maximum message size is enforced at <strong>256 KB</strong>. Encryption (SSE-KMS)
                  defaults to sandbox-managed behavior in Moto.
                </Alert>
              </SpaceBetween>
            </Container>

            <Container
              header={
                <Header
                  variant="h2"
                  description="Optionally attach a resource-based access policy JSON document when creating the queue."
                >
                  Access policy - optional
                </Header>
              }
            >
              <SpaceBetween size="m">
                <Toggle
                  checked={attachPolicy}
                  disabled={submitting}
                  onChange={({ detail }) => setAttachPolicy(detail.checked)}
                >
                  Attach custom access policy
                </Toggle>

                {attachPolicy && (
                  <SpaceBetween size="xs">
                    <Box>
                      <Button
                        wrapText={false}
                        disabled={submitting}
                        onClick={() => {
                          setPolicyDirty(false);
                          setPolicyJson(
                            buildDefaultQueuePolicy(region, accountId, queueName || 'my-queue')
                          );
                        }}
                      >
                        Load default policy
                      </Button>
                    </Box>
                    <JsonPolicyEditor
                      label="Queue access policy (JSON)"
                      value={policyJson}
                      onChange={(val) => {
                        setPolicyDirty(true);
                        setPolicyJson(val);
                      }}
                      readOnly={submitting}
                      height="260px"
                    />
                    {showValidation && policyCheck.error && (
                      <Alert type="error" header="Invalid access policy">
                        {policyCheck.error}
                      </Alert>
                    )}
                  </SpaceBetween>
                )}
              </SpaceBetween>
            </Container>

            <Container
              header={
                <Header
                  variant="h2"
                  description="Optionally specify an existing SQS queue ARN to receive messages that cannot be processed successfully."
                >
                  Dead-letter queue - optional
                </Header>
              }
            >
              <SpaceBetween size="m">
                <FormField
                  label="Dead-letter queue ARN"
                  description="Target queue must already exist in this region."
                  errorText={showValidation || trimmedDlqArn.length > 0 ? dlqError : undefined}
                >
                  <Input
                    value={dlqArn}
                    disabled={submitting}
                    placeholder={
                      isFifo
                        ? `arn:aws:sqs:${region}:${accountId}:my-dlq.fifo`
                        : `arn:aws:sqs:${region}:${accountId}:my-dlq`
                    }
                    onChange={({ detail }) => setDlqArn(detail.value)}
                  />
                </FormField>

                {trimmedDlqArn && (
                  <FormField
                    label="Maximum receives"
                    description="Number of times a message is delivered to the source queue before being moved to the dead-letter queue."
                    constraintText="Range: 1 to 1,000."
                    errorText={maxReceiveError}
                  >
                    <Input
                      type="number"
                      value={maxReceiveCount}
                      disabled={submitting}
                      onChange={({ detail }) => setMaxReceiveCount(detail.value)}
                    />
                  </FormField>
                )}
              </SpaceBetween>
            </Container>

            <ExpandableSection
              variant="container"
              headerText={`Tags - optional (${tags.length})`}
              headerDescription="Organize and identify your queue with key-value tags."
            >
              <SpaceBetween size="s">
                {tags.length === 0 ? (
                  <Box color="text-body-secondary">No tags added yet.</Box>
                ) : (
                  tags.map((tag, idx) => (
                    <div key={`create-tag-${idx}`} className="sim-sqs-tag-row">
                      <Input
                        value={tag.Key}
                        disabled={submitting}
                        placeholder="Key (e.g. env)"
                        ariaLabel={`Tag key ${idx + 1}`}
                        onChange={({ detail }) => handleUpdateTag(idx, 'Key', detail.value)}
                      />
                      <Input
                        value={tag.Value}
                        disabled={submitting}
                        placeholder="Value (e.g. test)"
                        ariaLabel={`Tag value ${idx + 1}`}
                        onChange={({ detail }) => handleUpdateTag(idx, 'Value', detail.value)}
                      />
                      <Button
                        wrapText={false}
                        disabled={submitting}
                        onClick={() => handleRemoveTag(idx)}
                      >
                        Remove
                      </Button>
                    </div>
                  ))
                )}

                {showValidation && !tagCheck.valid && tagCheck.error && (
                  <Alert type="error" header="Tag validation error">
                    {tagCheck.error}
                  </Alert>
                )}

                <Box>
                  <Button
                    wrapText={false}
                    disabled={submitting || tags.length >= MAX_SQS_TAGS}
                    onClick={handleAddTag}
                  >
                    Add tag
                  </Button>
                </Box>
              </SpaceBetween>
            </ExpandableSection>
          </SpaceBetween>
        </Form>
      </form>
    </ContentLayout>
  );
}
