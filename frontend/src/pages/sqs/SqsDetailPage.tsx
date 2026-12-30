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
import Modal from '@cloudscape-design/components/modal';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Spinner from '@cloudscape-design/components/spinner';
import Table from '@cloudscape-design/components/table';
import Tabs from '@cloudscape-design/components/tabs';
import Textarea from '@cloudscape-design/components/textarea';
import { useNavigate, useParams, useSearchParams } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type {
  AccessDeniedDetail,
  SqsDeadLetterSource,
  SqsMessageItem,
  SqsQueueItem,
  SqsTagItem,
} from '../../api/types';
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
  extractRedrivePolicy,
  formatCreatedTimestamp,
  formatDurationSeconds,
  getErrorMessage,
  normalizeDeadLetterSources,
  normalizeTagItems,
  parseJsonObjectString,
  parseStrictInteger,
  prettyJson,
  validateTagItems,
} from './sqsUtils';

type LoadStatus = 'idle' | 'loading' | 'loaded' | 'denied' | 'error';

interface UpdateQueuePayload {
  visibilityTimeout?: number;
  messageRetentionPeriod?: number;
  delaySeconds?: number;
  receiveMessageWaitTimeSeconds?: number;
  deadLetterQueueArn?: string | null;
  maxReceiveCount?: number;
  policy?: string | null;
}

interface SendMessagePayload {
  messageBody: string;
  messageGroupId?: string;
}

export default function SqsDetailPage() {
  const { name = '' } = useParams();
  const decodedName = useMemo(() => {
    try {
      return decodeURIComponent(name);
    } catch {
      return name;
    }
  }, [name]);
  const [searchParams] = useSearchParams();
  const navigate = useNavigate();
  const { region, accountId, activePrincipal, addFlash, refreshNonce } = useConsole();

  const ctxGenRef = useRef(0);
  const queueReqRef = useRef(0);
  const dlqReqRef = useRef(0);
  const tagsReqRef = useRef(0);

  const [queue, setQueue] = useState<SqsQueueItem | null>(null);
  const [messages, setMessages] = useState<SqsMessageItem[]>([]);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const initialTab = searchParams.get('tab');
  const [activeTab, setActiveTab] = useState(
    initialTab === 'messages' ||
      initialTab === 'policy' ||
      initialTab === 'dlq-sources' ||
      initialTab === 'tags'
      ? initialTab
      : 'details'
  );

  // Send / receive messages state
  const [msgBody, setMsgBody] = useState('{"event": "hello-sqs"}');
  const [groupId, setGroupId] = useState('default');
  const [sending, setSending] = useState(false);
  const [receiving, setReceiving] = useState(false);
  const [busyAction, setBusyAction] = useState(false);

  // Edit queue modal state
  const [editOpen, setEditOpen] = useState(false);
  const [editVisibility, setEditVisibility] = useState('30');
  const [editRetention, setEditRetention] = useState('345600');
  const [editDelay, setEditDelay] = useState('0');
  const [editWaitTime, setEditWaitTime] = useState('0');
  const [editDlqArn, setEditDlqArn] = useState('');
  const [editMaxReceive, setEditMaxReceive] = useState('5');
  const [editSaving, setEditSaving] = useState(false);
  const [editDenied, setEditDenied] = useState<AccessDeniedDetail | null>(null);
  const [editError, setEditError] = useState<string | null>(null);

  // Access policy tab state
  const [policyDraft, setPolicyDraft] = useState('');
  const [policySaving, setPolicySaving] = useState(false);
  const [policyDenied, setPolicyDenied] = useState<AccessDeniedDetail | null>(null);
  const [policyError, setPolicyError] = useState<string | null>(null);

  // Dead-letter source queues tab state
  const [dlqSources, setDlqSources] = useState<SqsDeadLetterSource[]>([]);
  const [dlqStatus, setDlqStatus] = useState<LoadStatus>('idle');
  const [dlqDenied, setDlqDenied] = useState<AccessDeniedDetail | null>(null);
  const [dlqError, setDlqError] = useState<string | null>(null);

  // Tags tab state (fail-closed)
  const [tags, setTags] = useState<SqsTagItem[]>([]);
  const [tagsStatus, setTagsStatus] = useState<LoadStatus>('idle');
  const [tagsDenied, setTagsDenied] = useState<AccessDeniedDetail | null>(null);
  const [tagsError, setTagsError] = useState<string | null>(null);
  const [tagsSaving, setTagsSaving] = useState(false);

  const encodedName = encodeURIComponent(decodedName);

  const loadQueue = useCallback(async () => {
    const gen = ctxGenRef.current;
    const reqId = ++queueReqRef.current;
    setLoading(true);
    setDenied(null);
    setErrorMsg(null);
    try {
      const q = await api.get<SqsQueueItem>(`/api/services/sqs/queues/${encodedName}`);
      if (gen !== ctxGenRef.current || reqId !== queueReqRef.current) return;
      setQueue(q);
      const rawPolicy =
        typeof q.policy === 'string' && q.policy.trim()
          ? q.policy
          : q.attributes?.Policy || '';
      setPolicyDraft(rawPolicy ? prettyJson(rawPolicy) : '');
    } catch (err: unknown) {
      if (gen !== ctxGenRef.current || reqId !== queueReqRef.current) return;
      setQueue(null);
      setPolicyDraft('');
      if (err instanceof ApiError && err.status === 403 && err.denied) {
        setDenied(err.denied);
      } else {
        setErrorMsg(getErrorMessage(err, 'Failed to load queue details.'));
      }
    } finally {
      if (gen === ctxGenRef.current && reqId === queueReqRef.current) {
        setLoading(false);
      }
    }
  }, [encodedName]);

  const loadDlqSources = useCallback(async () => {
    const gen = ctxGenRef.current;
    const reqId = ++dlqReqRef.current;
    setDlqStatus('loading');
    setDlqDenied(null);
    setDlqError(null);
    try {
      const res = await api.get<unknown>(
        `/api/services/sqs/queues/${encodedName}/dead-letter-sources`
      );
      if (gen !== ctxGenRef.current || reqId !== dlqReqRef.current) return;
      setDlqSources(normalizeDeadLetterSources(res));
      setDlqStatus('loaded');
    } catch (err: unknown) {
      if (gen !== ctxGenRef.current || reqId !== dlqReqRef.current) return;
      setDlqSources([]);
      if (err instanceof ApiError && err.status === 403) {
        setDlqStatus('denied');
        if (err.denied) setDlqDenied(err.denied);
        else setDlqError(getErrorMessage(err, 'Access denied loading dead-letter source queues.'));
      } else {
        setDlqStatus('error');
        setDlqError(getErrorMessage(err, 'Failed to load dead-letter source queues.'));
      }
    }
  }, [encodedName]);

  const loadTags = useCallback(async () => {
    const gen = ctxGenRef.current;
    const reqId = ++tagsReqRef.current;
    setTagsStatus('loading');
    setTagsDenied(null);
    setTagsError(null);
    try {
      const res = await api.get<unknown>(`/api/services/sqs/queues/${encodedName}/tags`);
      if (gen !== ctxGenRef.current || reqId !== tagsReqRef.current) return;
      setTags(normalizeTagItems(res));
      setTagsStatus('loaded');
    } catch (err: unknown) {
      if (gen !== ctxGenRef.current || reqId !== tagsReqRef.current) return;
      setTags([]);
      if (err instanceof ApiError && err.status === 403) {
        setTagsStatus('denied');
        if (err.denied) setTagsDenied(err.denied);
        else setTagsError(getErrorMessage(err, 'Access denied loading queue tags.'));
      } else {
        setTagsStatus('error');
        setTagsError(getErrorMessage(err, 'Failed to load queue tags.'));
      }
    }
  }, [encodedName]);

  // Clear stale state cleanly on context switch or queue change
  useEffect(() => {
    ctxGenRef.current += 1;
    queueReqRef.current += 1;
    dlqReqRef.current += 1;
    tagsReqRef.current += 1;

    setQueue(null);
    setMessages([]);
    setDenied(null);
    setErrorMsg(null);
    setEditOpen(false);
    setEditDenied(null);
    setEditError(null);
    setPolicyDraft('');
    setPolicyDenied(null);
    setPolicyError(null);
    setDlqSources([]);
    setDlqStatus('idle');
    setDlqDenied(null);
    setDlqError(null);
    setTags([]);
    setTagsStatus('idle');
    setTagsDenied(null);
    setTagsError(null);

    void loadQueue();
    void loadDlqSources();
    void loadTags();
  }, [decodedName, region, activePrincipal.arn, refreshNonce, loadQueue, loadDlqSources, loadTags]);

  const currentWaitTime = useMemo(() => {
    if (!queue) return 0;
    if (typeof queue.receiveMessageWaitTimeSeconds === 'number') {
      return queue.receiveMessageWaitTimeSeconds;
    }
    const attr = queue.attributes?.ReceiveMessageWaitTimeSeconds;
    const parsed = attr !== undefined ? parseStrictInteger(attr) : null;
    return parsed ?? 0;
  }, [queue]);

  const currentRedrive = useMemo(
    () => (queue ? extractRedrivePolicy(queue.redrivePolicy) : null),
    [queue]
  );

  const openEditModal = () => {
    if (!queue) return;
    setEditVisibility(String(queue.visibilityTimeout));
    setEditRetention(String(queue.messageRetentionPeriod));
    setEditDelay(String(queue.delaySeconds));
    setEditWaitTime(String(currentWaitTime));
    setEditDlqArn(currentRedrive?.deadLetterTargetArn || '');
    setEditMaxReceive(String(currentRedrive?.maxReceiveCount ?? 5));
    setEditDenied(null);
    setEditError(null);
    setEditOpen(true);
  };

  const editValidation = useMemo(() => {
    const vt = parseStrictInteger(editVisibility);
    const ret = parseStrictInteger(editRetention);
    const del = parseStrictInteger(editDelay);
    const wt = parseStrictInteger(editWaitTime);
    const dlq = editDlqArn.trim();
    const mr = parseStrictInteger(editMaxReceive);

    const vtErr =
      vt === null || vt < MIN_VISIBILITY_TIMEOUT || vt > MAX_VISIBILITY_TIMEOUT
        ? `Must be between ${MIN_VISIBILITY_TIMEOUT} and ${MAX_VISIBILITY_TIMEOUT.toLocaleString()} seconds.`
        : undefined;
    const retErr =
      ret === null || ret < MIN_RETENTION_SECONDS || ret > MAX_RETENTION_SECONDS
        ? `Must be between ${MIN_RETENTION_SECONDS} and ${MAX_RETENTION_SECONDS.toLocaleString()} seconds.`
        : undefined;
    const delErr =
      del === null || del < MIN_DELAY_SECONDS || del > MAX_DELAY_SECONDS
        ? `Must be between ${MIN_DELAY_SECONDS} and ${MAX_DELAY_SECONDS} seconds.`
        : undefined;
    const wtErr =
      wt === null || wt < MIN_WAIT_TIME_SECONDS || wt > MAX_WAIT_TIME_SECONDS
        ? `Must be between ${MIN_WAIT_TIME_SECONDS} and ${MAX_WAIT_TIME_SECONDS} seconds.`
        : undefined;
    const dlqErr =
      dlq && !dlq.startsWith('arn:aws:sqs:')
        ? 'Dead-letter queue ARN must start with "arn:aws:sqs:".'
        : dlq && queue?.isFifo && !dlq.endsWith('.fifo')
          ? 'FIFO queues must use a FIFO dead-letter queue (.fifo).'
          : undefined;
    const mrErr =
      dlq && (mr === null || mr < MIN_MAX_RECEIVE_COUNT || mr > MAX_MAX_RECEIVE_COUNT)
        ? `Must be between ${MIN_MAX_RECEIVE_COUNT} and ${MAX_MAX_RECEIVE_COUNT}.`
        : undefined;

    return {
      vt,
      ret,
      del,
      wt,
      dlq,
      mr,
      vtErr,
      retErr,
      delErr,
      wtErr,
      dlqErr,
      mrErr,
      hasError: Boolean(vtErr || retErr || delErr || wtErr || dlqErr || mrErr),
    };
  }, [editVisibility, editRetention, editDelay, editWaitTime, editDlqArn, editMaxReceive, queue?.isFifo]);

  const handleSaveEdit = async () => {
    if (
      editValidation.hasError ||
      editValidation.vt === null ||
      editValidation.ret === null ||
      editValidation.del === null ||
      editValidation.wt === null
    ) {
      return;
    }
    const gen = ctxGenRef.current;
    setEditSaving(true);
    setEditDenied(null);
    setEditError(null);
    try {
      const payload: UpdateQueuePayload = {
        visibilityTimeout: editValidation.vt,
        messageRetentionPeriod: editValidation.ret,
        delaySeconds: editValidation.del,
        receiveMessageWaitTimeSeconds: editValidation.wt,
        deadLetterQueueArn: editValidation.dlq,
        ...(editValidation.dlq ? { maxReceiveCount: editValidation.mr ?? 5 } : {}),
      };
      await api.put<SqsQueueItem>(`/api/services/sqs/queues/${encodedName}`, payload);
      if (gen !== ctxGenRef.current) return;
      setEditOpen(false);
      addFlash({
        type: 'success',
        header: 'Queue updated',
        content: `Updated configuration for ${decodedName}.`,
      });
      void loadQueue();
    } catch (err: unknown) {
      if (gen !== ctxGenRef.current) return;
      if (err instanceof ApiError && err.status === 403 && err.denied) {
        setEditDenied(err.denied);
      } else {
        setEditError(getErrorMessage(err, 'Failed to update queue attributes.'));
      }
    } finally {
      if (gen === ctxGenRef.current) {
        setEditSaving(false);
      }
    }
  };

  const handleSavePolicy = async () => {
    const trimmed = policyDraft.trim();
    let policyPayload = '';
    if (trimmed) {
      const checked = parseJsonObjectString(trimmed);
      if (checked.error || !checked.formatted) {
        setPolicyError(checked.error || 'Access policy must be a valid JSON object.');
        return;
      }
      policyPayload = checked.formatted;
    }
    const gen = ctxGenRef.current;
    setPolicySaving(true);
    setPolicyDenied(null);
    setPolicyError(null);
    try {
      await api.put<SqsQueueItem>(`/api/services/sqs/queues/${encodedName}`, {
        policy: policyPayload,
      });
      if (gen !== ctxGenRef.current) return;
      addFlash({
        type: 'success',
        header: 'Access policy saved',
        content: policyPayload
          ? `Updated access policy for ${decodedName}.`
          : `Cleared access policy for ${decodedName}.`,
      });
      void loadQueue();
    } catch (err: unknown) {
      if (gen !== ctxGenRef.current) return;
      if (err instanceof ApiError && err.status === 403 && err.denied) {
        setPolicyDenied(err.denied);
      } else {
        setPolicyError(getErrorMessage(err, 'Failed to save access policy.'));
      }
    } finally {
      if (gen === ctxGenRef.current) {
        setPolicySaving(false);
      }
    }
  };

  const handleSaveTags = async () => {
    if (tagsStatus !== 'loaded') return;
    const checked = validateTagItems(tags);
    if (!checked.valid) {
      setTagsError(checked.error || 'Invalid tags.');
      return;
    }
    const gen = ctxGenRef.current;
    setTagsSaving(true);
    setTagsDenied(null);
    setTagsError(null);
    try {
      await api.put(`/api/services/sqs/queues/${encodedName}/tags`, {
        tags: checked.normalized,
      });
      if (gen !== ctxGenRef.current) return;
      setTags(checked.normalized);
      addFlash({
        type: 'success',
        header: 'Tags saved',
        content: `Saved ${checked.normalized.length} tag(s) on ${decodedName}.`,
      });
    } catch (err: unknown) {
      if (gen !== ctxGenRef.current) return;
      if (err instanceof ApiError && err.status === 403 && err.denied) {
        setTagsDenied(err.denied);
      } else {
        setTagsError(getErrorMessage(err, 'Failed to save tags.'));
      }
    } finally {
      if (gen === ctxGenRef.current) {
        setTagsSaving(false);
      }
    }
  };

  const handleSend = async () => {
    if (!msgBody.trim()) {
      setErrorMsg('Message body cannot be empty.');
      return;
    }
    const gen = ctxGenRef.current;
    setSending(true);
    setDenied(null);
    setErrorMsg(null);
    try {
      const body: SendMessagePayload = { messageBody: msgBody };
      if (queue?.isFifo) body.messageGroupId = groupId.trim() || 'default';
      const res = await api.post<{ messageId: string }>(
        `/api/services/sqs/queues/${encodedName}/messages`,
        body
      );
      if (gen !== ctxGenRef.current) return;
      addFlash({ type: 'success', header: 'Message sent', content: `MessageId: ${res.messageId}` });
      void loadQueue();
    } catch (err: unknown) {
      if (gen !== ctxGenRef.current) return;
      if (err instanceof ApiError && err.status === 403 && err.denied) setDenied(err.denied);
      else setErrorMsg(getErrorMessage(err, 'SendMessage failed.'));
    } finally {
      if (gen === ctxGenRef.current) {
        setSending(false);
      }
    }
  };

  const handlePeek = async (deleteAfter = false) => {
    const gen = ctxGenRef.current;
    setReceiving(true);
    setDenied(null);
    setErrorMsg(null);
    try {
      const res = await api.get<{ messages: SqsMessageItem[] }>(
        `/api/services/sqs/queues/${encodedName}/messages?delete=${deleteAfter}&maxMessages=10`
      );
      if (gen !== ctxGenRef.current) return;
      setMessages(res.messages);
      addFlash({
        type: 'info',
        content: deleteAfter
          ? `Received and deleted ${res.messages.length} message(s).`
          : `Peeked ${res.messages.length} message(s) (non-destructive).`,
      });
      void loadQueue();
    } catch (err: unknown) {
      if (gen !== ctxGenRef.current) return;
      setMessages([]);
      if (err instanceof ApiError && err.status === 403 && err.denied) setDenied(err.denied);
      else setErrorMsg(getErrorMessage(err, 'ReceiveMessage failed.'));
    } finally {
      if (gen === ctxGenRef.current) {
        setReceiving(false);
      }
    }
  };

  const handleDeleteMsg = async (receiptHandle: string) => {
    const gen = ctxGenRef.current;
    setDenied(null);
    setErrorMsg(null);
    try {
      await api.post(`/api/services/sqs/queues/${encodedName}/messages/delete`, {
        receiptHandle,
      });
      if (gen !== ctxGenRef.current) return;
      setMessages((prev) => prev.filter((m) => m.receiptHandle !== receiptHandle));
      addFlash({ type: 'success', content: 'Deleted message from queue.' });
      void loadQueue();
    } catch (err: unknown) {
      if (gen !== ctxGenRef.current) return;
      if (err instanceof ApiError && err.status === 403 && err.denied) setDenied(err.denied);
      else setErrorMsg(getErrorMessage(err, 'DeleteMessage failed.'));
    }
  };

  const handlePurge = async () => {
    const gen = ctxGenRef.current;
    setBusyAction(true);
    setDenied(null);
    setErrorMsg(null);
    try {
      await api.post(`/api/services/sqs/queues/${encodedName}/purge`);
      if (gen !== ctxGenRef.current) return;
      setMessages([]);
      addFlash({ type: 'success', content: `Purged all messages in ${decodedName}.` });
      void loadQueue();
    } catch (err: unknown) {
      if (gen !== ctxGenRef.current) return;
      if (err instanceof ApiError && err.status === 403 && err.denied) setDenied(err.denied);
      else setErrorMsg(getErrorMessage(err, 'Purge failed.'));
    } finally {
      if (gen === ctxGenRef.current) setBusyAction(false);
    }
  };

  const handleDeleteQueue = async () => {
    const gen = ctxGenRef.current;
    setBusyAction(true);
    setDenied(null);
    setErrorMsg(null);
    try {
      await api.delete(`/api/services/sqs/queues/${encodedName}`);
      if (gen !== ctxGenRef.current) return;
      addFlash({ type: 'success', content: `Deleted queue ${decodedName}.` });
      navigate('/sqs/queues');
    } catch (err: unknown) {
      if (gen !== ctxGenRef.current) return;
      if (err instanceof ApiError && err.status === 403 && err.denied) setDenied(err.denied);
      else setErrorMsg(getErrorMessage(err, 'Delete queue failed.'));
    } finally {
      if (gen === ctxGenRef.current) setBusyAction(false);
    }
  };

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={queue?.queueArn || `Region: ${region}`}
          actions={
            <SpaceBetween direction="horizontal" size="xs">
              <Button
                iconName="refresh"
                ariaLabel="Refresh queue"
                wrapText={false}
                loading={loading}
                onClick={() => {
                  void loadQueue();
                  void loadDlqSources();
                  void loadTags();
                }}
              />
              <Button
                wrapText={false}
                disabled={!queue || busyAction}
                onClick={openEditModal}
              >
                Edit
              </Button>
              <Button wrapText={false} loading={busyAction} onClick={() => void handlePurge()}>
                Purge
              </Button>
              <Button
                wrapText={false}
                loading={busyAction}
                onClick={() => void handleDeleteQueue()}
              >
                Delete
              </Button>
              <Button
                variant="primary"
                wrapText={false}
                onClick={() => setActiveTab('messages')}
              >
                Send and receive messages
              </Button>
            </SpaceBetween>
          }
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="sqs" size={28} />
            <span>{decodedName}</span>
            <Badge color="green">Live</Badge>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="m">
        {denied && <AccessDeniedAlert denied={denied} />}
        {errorMsg && (
          <Alert type="error" header="SQS error" dismissible onDismiss={() => setErrorMsg(null)}>
            {errorMsg}
          </Alert>
        )}

        {loading && !queue ? (
          <Box padding="l" textAlign="center">
            <Spinner /> Loading queue...
          </Box>
        ) : (
          <Tabs
            activeTabId={activeTab}
            onChange={({ detail }) => setActiveTab(detail.activeTabId)}
            tabs={[
              {
                id: 'details',
                label: 'Details',
                content: queue ? (
                  <SpaceBetween size="m">
                    <Container
                      header={
                        <Header
                          variant="h2"
                          actions={
                            <Button wrapText={false} onClick={openEditModal}>
                              Edit
                            </Button>
                          }
                        >
                          Queue details
                        </Header>
                      }
                    >
                      <KeyValuePairs
                        columns={2}
                        items={[
                          { label: 'Name', value: queue.queueName },
                          { label: 'Type', value: queue.isFifo ? 'FIFO' : 'Standard' },
                          {
                            label: 'URL',
                            value: <code className="sim-sqs-mono-wrap">{queue.queueUrl}</code>,
                          },
                          {
                            label: 'ARN',
                            value: <code className="sim-sqs-mono-wrap">{queue.queueArn}</code>,
                          },
                          {
                            label: 'Messages available',
                            value: String(queue.approximateNumberOfMessages),
                          },
                          {
                            label: 'Messages in flight',
                            value: String(queue.approximateNumberOfMessagesNotVisible),
                          },
                          {
                            label: 'Messages delayed',
                            value: String(queue.approximateNumberOfMessagesDelayed),
                          },
                          {
                            label: 'Created',
                            value: formatCreatedTimestamp(queue.createdTimestamp),
                          },
                          {
                            label: 'Visibility timeout',
                            value: formatDurationSeconds(queue.visibilityTimeout),
                          },
                          {
                            label: 'Message retention period',
                            value: formatDurationSeconds(queue.messageRetentionPeriod),
                          },
                          {
                            label: 'Delivery delay',
                            value: formatDurationSeconds(queue.delaySeconds),
                          },
                          {
                            label: 'Receive message wait time',
                            value: `${currentWaitTime} second${currentWaitTime === 1 ? '' : 's'}${currentWaitTime > 0 ? ' (long polling)' : ' (short polling)'}`,
                          },
                          {
                            label: 'Redrive policy (DLQ)',
                            value: currentRedrive ? (
                              <code className="sim-sqs-mono-wrap">
                                {JSON.stringify(currentRedrive)}
                              </code>
                            ) : queue.redrivePolicy ? (
                              <code className="sim-sqs-mono-wrap">
                                {String(queue.redrivePolicy)}
                              </code>
                            ) : (
                              'Disabled'
                            ),
                          },
                          {
                            label: 'Content-based deduplication',
                            value: queue.isFifo
                              ? queue.contentBasedDeduplication
                                ? 'Enabled'
                                : 'Disabled'
                              : 'Not applicable (Standard queue)',
                          },
                        ]}
                      />
                    </Container>

                    <Alert type="info" header="DLQ redrive limitation">
                      Automated DLQ message redrive (<code>StartMessageMoveTask</code>) is
                      unimplemented in Moto <code>5.2.7</code>. You can inspect dead-letter source
                      queues and manually receive/resend messages via the Messages tab.
                    </Alert>
                  </SpaceBetween>
                ) : (
                  <Container>
                    <Box color="text-body-secondary">Queue details are unavailable.</Box>
                  </Container>
                ),
              },
              {
                id: 'messages',
                label: 'Send and receive messages',
                content: (
                  <SpaceBetween size="m">
                    <Container
                      header={
                        <Header
                          variant="h2"
                          actions={
                            <Button
                              variant="primary"
                              wrapText={false}
                              loading={sending}
                              onClick={() => void handleSend()}
                            >
                              Send message
                            </Button>
                          }
                        >
                          Send message
                        </Header>
                      }
                    >
                      <SpaceBetween size="s">
                        <FormField label="Message body">
                          <Textarea
                            value={msgBody}
                            onChange={({ detail }) => setMsgBody(detail.value)}
                            rows={4}
                          />
                        </FormField>
                        {queue?.isFifo && (
                          <FormField label="Message group ID">
                            <Input
                              value={groupId}
                              onChange={({ detail }) => setGroupId(detail.value)}
                            />
                          </FormField>
                        )}
                      </SpaceBetween>
                    </Container>

                    <Table
                      loading={receiving}
                      header={
                        <Header
                          variant="h2"
                          counter={`(${messages.length})`}
                          actions={
                            <SpaceBetween direction="horizontal" size="xs">
                              <Button
                                wrapText={false}
                                loading={busyAction}
                                onClick={() => void handlePurge()}
                              >
                                Purge queue
                              </Button>
                              <Button
                                wrapText={false}
                                disabled={receiving}
                                onClick={() => void handlePeek(true)}
                              >
                                Receive &amp; delete
                              </Button>
                              <Button
                                variant="primary"
                                wrapText={false}
                                disabled={receiving}
                                onClick={() => void handlePeek(false)}
                              >
                                Poll (Peek) messages
                              </Button>
                            </SpaceBetween>
                          }
                        >
                          Messages
                        </Header>
                      }
                      items={messages}
                      trackBy="messageId"
                      columnDefinitions={[
                        {
                          id: 'id',
                          header: 'Message ID',
                          minWidth: 220,
                          cell: (m) => <code className="sim-sqs-mono-wrap">{m.messageId}</code>,
                        },
                        {
                          id: 'body',
                          header: 'Body',
                          minWidth: 340,
                          cell: (m) => <pre className="sim-sqs-msg-pre">{m.body}</pre>,
                        },
                        {
                          id: 'status',
                          header: 'State',
                          minWidth: 160,
                          cell: (m) => (m.deleted ? 'Deleted' : 'Available (peeked)'),
                        },
                        {
                          id: 'del',
                          header: 'Remove',
                          minWidth: 110,
                          cell: (m) =>
                            !m.deleted && m.receiptHandle ? (
                              <Button
                                wrapText={false}
                                onClick={() => void handleDeleteMsg(m.receiptHandle)}
                              >
                                Delete
                              </Button>
                            ) : (
                              '-'
                            ),
                        },
                      ]}
                      empty={
                        <div className="sim-empty-centered">
                          <strong>No messages polled</strong>
                          <Box color="text-body-secondary">
                            Click &quot;Poll (Peek) messages&quot; to inspect without removing
                            messages.
                          </Box>
                        </div>
                      }
                    />
                  </SpaceBetween>
                ),
              },
              {
                id: 'policy',
                label: 'Access policy',
                content: (
                  <Container
                    header={
                      <Header
                        variant="h2"
                        description="Resource-based IAM policy controlling access to this SQS queue."
                        actions={
                          <SpaceBetween direction="horizontal" size="xs">
                            <Button
                              wrapText={false}
                              disabled={policySaving}
                              onClick={() => {
                                setPolicyError(null);
                                setPolicyDraft(
                                  buildDefaultQueuePolicy(region, accountId, decodedName)
                                );
                              }}
                            >
                              Load default policy
                            </Button>
                            <Button
                              wrapText={false}
                              disabled={policySaving || !policyDraft.trim()}
                              onClick={() => {
                                setPolicyError(null);
                                setPolicyDraft('');
                              }}
                            >
                              Clear policy
                            </Button>
                            <Button
                              variant="primary"
                              wrapText={false}
                              loading={policySaving}
                              disabled={!queue}
                              onClick={() => void handleSavePolicy()}
                            >
                              Save access policy
                            </Button>
                          </SpaceBetween>
                        }
                      >
                        Access policy
                      </Header>
                    }
                  >
                    <SpaceBetween size="s">
                      {policyDenied && <AccessDeniedAlert denied={policyDenied} />}
                      {policyError && (
                        <Alert
                          type="error"
                          header="Access policy error"
                          dismissible
                          onDismiss={() => setPolicyError(null)}
                        >
                          {policyError}
                        </Alert>
                      )}
                      {policyDraft.trim() ? (
                        <JsonPolicyEditor
                          label="Queue access policy (JSON)"
                          value={policyDraft}
                          onChange={(val) => setPolicyDraft(val)}
                          readOnly={policySaving}
                          height="340px"
                        />
                      ) : (
                        <Alert type="info" header="No custom access policy attached">
                          This queue currently uses default account-only permissions. Click{' '}
                          <strong>Load default policy</strong> to draft a custom JSON access
                          policy, or save an empty policy to keep it cleared.
                        </Alert>
                      )}
                    </SpaceBetween>
                  </Container>
                ),
              },
              {
                id: 'dlq-sources',
                label: 'Dead-letter source queues',
                content: (
                  <SpaceBetween size="m">
                    <Alert type="info" header="Manual redrive only">
                      Automated DLQ message redrive (<code>StartMessageMoveTask</code>) is
                      unimplemented in Moto <code>5.2.7</code>. Queues configured with a redrive
                      policy targeting <code>{decodedName}</code> appear below.
                    </Alert>
                    {dlqDenied && <AccessDeniedAlert denied={dlqDenied} />}
                    {dlqError && (
                      <Alert
                        type="error"
                        header="Failed to load dead-letter source queues"
                        dismissible
                        onDismiss={() => setDlqError(null)}
                      >
                        {dlqError}
                      </Alert>
                    )}
                    <Table
                      loading={dlqStatus === 'loading'}
                      loadingText="Loading dead-letter source queues..."
                      trackBy="queueUrl"
                      header={
                        <Header
                          variant="h2"
                          counter={dlqStatus === 'loaded' ? `(${dlqSources.length})` : undefined}
                          actions={
                            <Button
                              iconName="refresh"
                              ariaLabel="Refresh dead-letter source queues"
                              wrapText={false}
                              loading={dlqStatus === 'loading'}
                              onClick={() => void loadDlqSources()}
                            />
                          }
                        >
                          Dead-letter source queues
                        </Header>
                      }
                      items={dlqSources}
                      columnDefinitions={[
                        {
                          id: 'name',
                          header: 'Source queue name',
                          minWidth: 220,
                          cell: (src) => (
                            <button
                              type="button"
                              className="sim-underlined-link"
                              onClick={() =>
                                navigate(`/sqs/queues/${encodeURIComponent(src.queueName)}`)
                              }
                            >
                              {src.queueName}
                            </button>
                          ),
                        },
                        {
                          id: 'url',
                          header: 'Queue URL',
                          minWidth: 340,
                          cell: (src) => (
                            <code className="sim-sqs-mono-wrap">{src.queueUrl || '-'}</code>
                          ),
                        },
                        {
                          id: 'arn',
                          header: 'Queue ARN',
                          minWidth: 280,
                          cell: (src) => (
                            <code className="sim-sqs-mono-wrap">{src.queueArn || '-'}</code>
                          ),
                        },
                      ]}
                      empty={
                        <div className="sim-empty-centered">
                          <strong>
                            {dlqStatus === 'denied'
                              ? 'Permission denied'
                              : dlqStatus === 'error'
                                ? 'Unable to load source queues'
                                : 'No dead-letter source queues'}
                          </strong>
                          <Box color="text-body-secondary">
                            {dlqStatus === 'denied'
                              ? 'Your active principal is not authorized to list dead-letter source queues.'
                              : dlqStatus === 'error'
                                ? 'Retry once the backend endpoint responds.'
                                : 'No queues currently send failed messages to this queue.'}
                          </Box>
                        </div>
                      }
                    />
                  </SpaceBetween>
                ),
              },
              {
                id: 'tags',
                label: tagsStatus === 'loaded' ? `Tags (${tags.length})` : 'Tags',
                content: (
                  <Container
                    header={
                      <Header
                        variant="h2"
                        description="Key-value labels attached to this SQS queue."
                        actions={
                          <SpaceBetween direction="horizontal" size="xs">
                            <Button
                              iconName="refresh"
                              ariaLabel="Refresh tags"
                              wrapText={false}
                              loading={tagsStatus === 'loading'}
                              onClick={() => void loadTags()}
                            />
                            <Button
                              wrapText={false}
                              disabled={tagsStatus !== 'loaded' || tagsSaving || tags.length >= MAX_SQS_TAGS}
                              onClick={() => setTags((prev) => [...prev, { Key: '', Value: '' }])}
                            >
                              Add tag
                            </Button>
                            <Button
                              variant="primary"
                              wrapText={false}
                              loading={tagsSaving}
                              disabled={tagsStatus !== 'loaded'}
                              onClick={() => void handleSaveTags()}
                            >
                              Save tags
                            </Button>
                          </SpaceBetween>
                        }
                      >
                        Tags
                      </Header>
                    }
                  >
                    <SpaceBetween size="s">
                      {tagsDenied && <AccessDeniedAlert denied={tagsDenied} />}
                      {tagsError && (
                        <Alert
                          type="error"
                          header="Tag error"
                          dismissible
                          onDismiss={() => setTagsError(null)}
                        >
                          {tagsError}
                        </Alert>
                      )}
                      {tagsStatus === 'loading' ? (
                        <Box padding="m" textAlign="center">
                          <Spinner /> Loading tags...
                        </Box>
                      ) : tagsStatus !== 'loaded' ? (
                        <Alert type="warning" header="Tag editor locked (fail-closed)">
                          Existing tags could not be verified. Saving is disabled so existing tags
                          cannot be accidentally overwritten.
                        </Alert>
                      ) : tags.length === 0 ? (
                        <Box color="text-body-secondary">
                          No tags attached to this queue. Click <strong>Add tag</strong> to create
                          one.
                        </Box>
                      ) : (
                        tags.map((tag, idx) => (
                          <div key={`sqs-tag-${idx}`} className="sim-sqs-tag-row">
                            <Input
                              value={tag.Key}
                              disabled={tagsSaving}
                              placeholder="Key"
                              ariaLabel={`Tag key ${idx + 1}`}
                              onChange={({ detail }) =>
                                setTags((prev) =>
                                  prev.map((item, i) =>
                                    i === idx ? { ...item, Key: detail.value } : item
                                  )
                                )
                              }
                            />
                            <Input
                              value={tag.Value}
                              disabled={tagsSaving}
                              placeholder="Value"
                              ariaLabel={`Tag value ${idx + 1}`}
                              onChange={({ detail }) =>
                                setTags((prev) =>
                                  prev.map((item, i) =>
                                    i === idx ? { ...item, Value: detail.value } : item
                                  )
                                )
                              }
                            />
                            <Button
                              wrapText={false}
                              disabled={tagsSaving}
                              onClick={() => setTags((prev) => prev.filter((_, i) => i !== idx))}
                            >
                              Remove
                            </Button>
                          </div>
                        ))
                      )}
                    </SpaceBetween>
                  </Container>
                ),
              },
            ]}
          />
        )}
      </SpaceBetween>

      <Modal
        visible={editOpen}
        size="large"
        onDismiss={() => {
          if (!editSaving) setEditOpen(false);
        }}
        header={`Edit ${decodedName}`}
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button
                wrapText={false}
                disabled={editSaving}
                onClick={() => setEditOpen(false)}
              >
                Cancel
              </Button>
              <Button
                variant="primary"
                wrapText={false}
                loading={editSaving}
                disabled={editValidation.hasError}
                onClick={() => void handleSaveEdit()}
              >
                Save changes
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="m">
          {editDenied && <AccessDeniedAlert denied={editDenied} />}
          {editError && (
            <Alert
              type="error"
              header="Failed to update queue"
              dismissible
              onDismiss={() => setEditError(null)}
            >
              {editError}
            </Alert>
          )}
          <ColumnLayout columns={2}>
            <FormField
              label="Visibility timeout (seconds)"
              constraintText="Range: 0 to 43,200 seconds."
              errorText={editValidation.vtErr}
            >
              <Input
                type="number"
                value={editVisibility}
                disabled={editSaving}
                onChange={({ detail }) => setEditVisibility(detail.value)}
              />
            </FormField>
            <FormField
              label="Message retention period (seconds)"
              constraintText="Range: 60 to 1,209,600 seconds (14 days)."
              errorText={editValidation.retErr}
            >
              <Input
                type="number"
                value={editRetention}
                disabled={editSaving}
                onChange={({ detail }) => setEditRetention(detail.value)}
              />
            </FormField>
            <FormField
              label="Delivery delay (seconds)"
              constraintText="Range: 0 to 900 seconds."
              errorText={editValidation.delErr}
            >
              <Input
                type="number"
                value={editDelay}
                disabled={editSaving}
                onChange={({ detail }) => setEditDelay(detail.value)}
              />
            </FormField>
            <FormField
              label="Receive message wait time (seconds)"
              constraintText="Range: 0 to 20 seconds (long polling)."
              errorText={editValidation.wtErr}
            >
              <Input
                type="number"
                value={editWaitTime}
                disabled={editSaving}
                onChange={({ detail }) => setEditWaitTime(detail.value)}
              />
            </FormField>
          </ColumnLayout>

          <FormField
            label="Dead-letter queue ARN (optional)"
            description="Leave blank to disable the redrive policy."
            errorText={editValidation.dlqErr}
          >
            <Input
              value={editDlqArn}
              disabled={editSaving}
              placeholder={`arn:aws:sqs:${region}:${accountId}:my-dlq${queue?.isFifo ? '.fifo' : ''}`}
              onChange={({ detail }) => setEditDlqArn(detail.value)}
            />
          </FormField>

          {editDlqArn.trim() && (
            <FormField
              label="Maximum receives"
              constraintText="Range: 1 to 1,000."
              errorText={editValidation.mrErr}
            >
              <Input
                type="number"
                value={editMaxReceive}
                disabled={editSaving}
                onChange={({ detail }) => setEditMaxReceive(detail.value)}
              />
            </FormField>
          )}
        </SpaceBetween>
      </Modal>
    </ContentLayout>
  );
}
