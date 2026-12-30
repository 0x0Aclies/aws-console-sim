import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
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
import Select, { type SelectProps } from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Spinner from '@cloudscape-design/components/spinner';
import Toggle from '@cloudscape-design/components/toggle';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { api } from '../../api/client';
import type {
  AccessDeniedDetail,
  LambdaEventSourceMappingItem,
  LambdaFunctionSummary,
  SqsQueueItem,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';
import {
  getErrorMessage,
  isAccessDeniedError,
  isValidEsmArn,
} from './lambdaUtils';

const STARTING_POSITION_OPTIONS: SelectProps.Option[] = [
  {
    label: 'LATEST',
    value: 'LATEST',
    description: 'Read only new records added after the mapping is created.',
  },
  {
    label: 'TRIM_HORIZON',
    value: 'TRIM_HORIZON',
    description: 'Read from the oldest available record in the shard.',
  },
  {
    label: 'AT_TIMESTAMP',
    value: 'AT_TIMESTAMP',
    description: 'Start reading from a specific timestamp.',
  },
];

function extractArnRegion(arn: string): string | null {
  const parts = arn.trim().split(':');
  if (parts.length < 6 || parts[0] !== 'arn') return null;
  return parts[3] || null;
}

function isStreamSourceArn(arn: string): boolean {
  const lower = arn.trim().toLowerCase();
  return lower.startsWith('arn:aws:dynamodb:') || lower.startsWith('arn:aws:kinesis:');
}

export default function LambdaCreateEsmPage() {
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const prefillFunction = (searchParams.get('functionName') || '').trim();

  const { region, activePrincipal, accountId, addFlash, bumpRefresh } = useConsole();

  const [functions, setFunctions] = useState<LambdaFunctionSummary[]>([]);
  const [queues, setQueues] = useState<SqsQueueItem[]>([]);
  const [auxLoading, setAuxLoading] = useState(false);
  const [fnLoadError, setFnLoadError] = useState<string | null>(null);
  const [sqsLoadError, setSqsLoadError] = useState<string | null>(null);

  const [functionName, setFunctionName] = useState(prefillFunction);
  const [eventSourceArn, setEventSourceArn] = useState('');
  const [batchSize, setBatchSize] = useState('10');
  const [enabled, setEnabled] = useState(true);

  // Modeled-only AWS Console parity fields (omitted by local CreateEventSourceMapping API)
  const [maxBatchingWindow, setMaxBatchingWindow] = useState('0');
  const [startingPosition, setStartingPosition] = useState('LATEST');

  const [submitting, setSubmitting] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [formError, setFormError] = useState<string | null>(null);

  const auxReqRef = useRef(0);
  const contextGenRef = useRef(0);

  useEffect(() => {
    if (prefillFunction) {
      setFunctionName(prefillFunction);
    }
  }, [prefillFunction]);

  const loadAuxResources = useCallback(async () => {
    const reqId = ++auxReqRef.current;
    setAuxLoading(true);
    setFnLoadError(null);
    setSqsLoadError(null);
    try {
      const [fnRes, sqsRes] = await Promise.allSettled([
        api.get<{ functions: LambdaFunctionSummary[] }>('/api/services/lambda/functions'),
        api.get<{ queues: SqsQueueItem[] }>('/api/services/sqs/queues'),
      ]);
      if (reqId !== auxReqRef.current) return;

      if (fnRes.status === 'fulfilled') {
        const list = fnRes.value.functions || [];
        setFunctions(list);
        if (list.length > 0) {
          setFunctionName((prev) => prev || list[0].functionName);
        }
      } else {
        setFunctions([]);
        setFnLoadError(
          isAccessDeniedError(fnRes.reason)
            ? 'Unable to list Lambda functions (access denied). You can type a function name manually.'
            : getErrorMessage(fnRes.reason, 'Could not load Lambda functions.')
        );
      }

      if (sqsRes.status === 'fulfilled') {
        setQueues(sqsRes.value.queues || []);
      } else {
        setQueues([]);
        setSqsLoadError(
          isAccessDeniedError(sqsRes.reason)
            ? 'Unable to list SQS queues (access denied). You can paste an event source ARN manually.'
            : getErrorMessage(sqsRes.reason, 'Could not load SQS queues.')
        );
      }
    } finally {
      if (reqId === auxReqRef.current) {
        setAuxLoading(false);
      }
    }
  }, []);

  // Reset & reload cleanly on region / principal switch
  useEffect(() => {
    contextGenRef.current += 1;
    auxReqRef.current += 1;
    setFunctions([]);
    setQueues([]);
    setFnLoadError(null);
    setSqsLoadError(null);
    setDenied(null);
    setFormError(null);
    setSubmitting(false);
    void loadAuxResources();
  }, [region, activePrincipal.arn, loadAuxResources]);

  const functionOptions = useMemo<SelectProps.Option[]>(
    () =>
      functions.map((f) => ({
        label: f.functionName,
        value: f.functionName,
        description: f.runtime,
      })),
    [functions]
  );

  const queueOptions = useMemo<SelectProps.Option[]>(
    () =>
      queues.map((q) => ({
        label: q.queueName,
        value: q.queueArn,
        description: q.queueArn,
      })),
    [queues]
  );

  const cleanAccount = accountId.replace(/\D/g, '') || '123456789012';
  const trimmedArn = eventSourceArn.trim();
  const isStream = isStreamSourceArn(trimmedArn);
  const arnInlineError = useMemo(() => {
    if (!trimmedArn) return undefined;
    if (!isValidEsmArn(trimmedArn, accountId)) {
      return `Must match arn:aws:(sqs|dynamodb|kinesis):${region}:${cleanAccount}:<resource>.`;
    }
    const arnRegion = extractArnRegion(trimmedArn);
    if (arnRegion && arnRegion !== region) {
      return `Event source ARN region (${arnRegion}) must match active region (${region}).`;
    }
    return undefined;
  }, [trimmedArn, accountId, cleanAccount, region]);

  const batchInlineError = useMemo(() => {
    if (!batchSize.trim()) return undefined;
    const n = Number(batchSize);
    if (!Number.isFinite(n) || !Number.isInteger(n) || n < 1 || n > 1000) {
      return 'Batch size must be an integer between 1 and 1,000.';
    }
    return undefined;
  }, [batchSize]);

  const handleSubmit = async () => {
    const trimmedFn = functionName.trim();
    const parsedBatch = Number(batchSize);

    if (!trimmedFn) {
      setFormError('Select or enter a target Lambda function name.');
      return;
    }
    if (!isValidEsmArn(trimmedArn, accountId)) {
      setFormError(
        `Invalid event source ARN. Must match arn:aws:(sqs|dynamodb|kinesis):${region}:${cleanAccount}:<resource>.`
      );
      return;
    }
    const arnRegion = extractArnRegion(trimmedArn);
    if (arnRegion && arnRegion !== region) {
      setFormError(
        `Event source ARN region (${arnRegion}) must match the active region (${region}).`
      );
      return;
    }
    if (!Number.isFinite(parsedBatch) || !Number.isInteger(parsedBatch) || parsedBatch < 1 || parsedBatch > 1000) {
      setFormError('Batch size must be an integer between 1 and 1,000.');
      return;
    }

    const ctxGen = contextGenRef.current;
    setSubmitting(true);
    setDenied(null);
    setFormError(null);
    try {
      await api.post<LambdaEventSourceMappingItem>('/api/services/lambda/event-source-mappings', {
        functionName: trimmedFn,
        eventSourceArn: trimmedArn,
        batchSize: parsedBatch,
        enabled,
      });
      if (ctxGen !== contextGenRef.current) return;
      addFlash({
        type: 'success',
        header: 'Event source mapping created',
        content: `Connected ${trimmedArn} to ${trimmedFn}.`,
      });
      bumpRefresh();
      navigate('/lambda/event-source-mappings');
    } catch (e: unknown) {
      if (ctxGen !== contextGenRef.current) return;
      if (isAccessDeniedError(e) && e.denied) {
        setDenied(e.denied);
      } else {
        setFormError(getErrorMessage(e, 'Failed to create event source mapping.'));
      }
    } finally {
      if (ctxGen === contextGenRef.current) {
        setSubmitting(false);
      }
    }
  };

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Connect an SQS queue, DynamoDB stream, or Kinesis stream to a Lambda function in ${region}.`}
          actions={
            <Button
              wrapText={false}
              onClick={() => navigate('/lambda/event-source-mappings')}
            >
              Back to mappings
            </Button>
          }
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="lambda" size={28} />
            <span>Create event source mapping</span>
            <Badge color="blue">Modeled</Badge>
          </span>
        </Header>
      }
    >
      <Form
        errorText={formError || undefined}
        actions={
          <SpaceBetween direction="horizontal" size="xs">
            <Button
              variant="link"
              wrapText={false}
              disabled={submitting}
              onClick={() => navigate('/lambda/event-source-mappings')}
            >
              Cancel
            </Button>
            <Button
              variant="primary"
              wrapText={false}
              loading={submitting}
              onClick={() => void handleSubmit()}
            >
              Create
            </Button>
          </SpaceBetween>
        }
      >
        <SpaceBetween size="m">
          {denied && <AccessDeniedAlert denied={denied} />}

          <Container header={<Header variant="h2">Target Lambda function</Header>}>
            <SpaceBetween size="s">
              {auxLoading && (
                <Box fontSize="body-s" color="text-body-secondary">
                  <Spinner /> Loading Lambda functions and SQS queues in {region}...
                </Box>
              )}
              {fnLoadError && <Alert type="info">{fnLoadError}</Alert>}
              <FormField
                label="Lambda function"
                description="Choose an existing function in this region or enter its name manually."
              >
                <SpaceBetween size="xs">
                  {functionOptions.length > 0 && (
                    <Select
                      selectedOption={functionOptions.find((o) => o.value === functionName) || null}
                      onChange={({ detail }) => {
                        setFunctionName(detail.selectedOption.value || '');
                        if (formError) setFormError(null);
                      }}
                      options={functionOptions}
                      placeholder="Select a Lambda function"
                      filteringType="auto"
                      disabled={auxLoading}
                    />
                  )}
                  <Input
                    value={functionName}
                    onChange={({ detail }) => {
                      setFunctionName(detail.value);
                      if (formError) setFormError(null);
                    }}
                    placeholder="orders-processor"
                  />
                </SpaceBetween>
              </FormField>
            </SpaceBetween>
          </Container>

          <Container header={<Header variant="h2">Event source</Header>}>
            <SpaceBetween size="s">
              {sqsLoadError && <Alert type="info">{sqsLoadError}</Alert>}
              <FormField
                label="Event source ARN"
                description={`Pick an SQS queue in ${region} or paste an SQS queue, DynamoDB stream, or Kinesis stream ARN.`}
                errorText={arnInlineError}
              >
                <SpaceBetween size="xs">
                  {queueOptions.length > 0 && (
                    <Select
                      selectedOption={queueOptions.find((o) => o.value === eventSourceArn) || null}
                      onChange={({ detail }) => {
                        setEventSourceArn(detail.selectedOption.value || '');
                        if (formError) setFormError(null);
                      }}
                      options={queueOptions}
                      placeholder="Pick an SQS queue (optional helper)"
                      filteringType="auto"
                      disabled={auxLoading}
                    />
                  )}
                  <Input
                    value={eventSourceArn}
                    onChange={({ detail }) => {
                      setEventSourceArn(detail.value);
                      if (formError) setFormError(null);
                    }}
                    placeholder={`arn:aws:sqs:${region}:${cleanAccount}:my-queue`}
                  />
                </SpaceBetween>
              </FormField>
            </SpaceBetween>
          </Container>

          <Container
            header={
              <Header
                variant="h2"
                description="Control polling batch size and initial trigger activation."
              >
                Batch and activation settings
              </Header>
            }
          >
            <SpaceBetween size="m">
              <ColumnLayout columns={2}>
                <FormField
                  label="Batch size"
                  constraintText="Integer between 1 and 1,000 records per batch."
                  errorText={batchInlineError}
                >
                  <Input
                    type="number"
                    value={batchSize}
                    onChange={({ detail }) => {
                      setBatchSize(detail.value);
                      if (formError) setFormError(null);
                    }}
                  />
                </FormField>

                <FormField
                  label="Maximum batching window (seconds) - optional"
                  description="Modeled preview only — omitted by local CreateEventSourceMapping API."
                  info={<Badge color="grey">Not persisted</Badge>}
                >
                  <Input
                    type="number"
                    value={maxBatchingWindow}
                    onChange={({ detail }) => setMaxBatchingWindow(detail.value)}
                  />
                </FormField>
              </ColumnLayout>

              {isStream && (
                <FormField
                  label="Starting position"
                  description="Detected stream ARN (DynamoDB or Kinesis). Modeled preview only — omitted by local CreateEventSourceMapping API."
                  info={<Badge color="grey">Not persisted</Badge>}
                >
                  <Select
                    selectedOption={
                      STARTING_POSITION_OPTIONS.find((o) => o.value === startingPosition) ||
                      STARTING_POSITION_OPTIONS[0]
                    }
                    onChange={({ detail }) =>
                      setStartingPosition(detail.selectedOption.value || 'LATEST')
                    }
                    options={STARTING_POSITION_OPTIONS}
                  />
                </FormField>
              )}

              <FormField label="Activate trigger">
                <Toggle checked={enabled} onChange={({ detail }) => setEnabled(detail.checked)}>
                  {enabled ? 'Enabled — start polling immediately' : 'Disabled — create in paused state'}
                </Toggle>
              </FormField>
            </SpaceBetween>
          </Container>
        </SpaceBetween>
      </Form>
    </ContentLayout>
  );
}
