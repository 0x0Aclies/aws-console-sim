import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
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
import Select from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Spinner from '@cloudscape-design/components/spinner';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table from '@cloudscape-design/components/table';
import Tabs from '@cloudscape-design/components/tabs';
import Textarea from '@cloudscape-design/components/textarea';
import Toggle from '@cloudscape-design/components/toggle';
import { useNavigate, useParams, useSearchParams } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type {
  AccessDeniedDetail,
  SnsSubscriptionAttributesResponse,
  SnsSubscriptionItem,
  SnsTagItem,
  SnsTopicDetail,
  SqsQueueItem,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import JsonPolicyEditor from '../../components/JsonPolicyEditor';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';
import {
  MAX_SNS_TAGS,
  SNS_PROTOCOLS,
  buildDefaultFilterPolicy,
  buildDefaultTopicPolicy,
  deriveSubscriptionStatus,
  getErrorMessage,
  normalizeSnsTags,
  parseJsonObjectString,
  prettyJson,
  validateSnsTags,
} from './snsUtils';

type LoadStatus = 'idle' | 'loading' | 'loaded' | 'denied' | 'error';

interface PublishPayload {
  message: string;
  subject?: string;
  messageGroupId?: string;
}

interface UpdateTopicPayload {
  displayName?: string;
  kmsMasterKeyId?: string | null;
  policy?: string | null;
  deliveryPolicy?: string | null;
}

export default function SnsDetailPage() {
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
  const topicReqRef = useRef(0);
  const tagsReqRef = useRef(0);
  const attrReqRef = useRef(0);

  const [topic, setTopic] = useState<SnsTopicDetail | null>(null);
  const [queues, setQueues] = useState<SqsQueueItem[]>([]);
  const [selectedSubs, setSelectedSubs] = useState<SnsSubscriptionItem[]>([]);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [busyAction, setBusyAction] = useState(false);

  const initialTab = searchParams.get('tab');
  const [activeTab, setActiveTab] = useState(
    initialTab === 'publish' || initialTab === 'tags' ? initialTab : 'subscriptions'
  );

  // Edit topic modal state
  const [editOpen, setEditOpen] = useState(false);
  const [editDisplayName, setEditDisplayName] = useState('');
  const [editKmsKeyId, setEditKmsKeyId] = useState('');
  const [editPolicyJson, setEditPolicyJson] = useState('');
  const [editDeliveryPolicyJson, setEditDeliveryPolicyJson] = useState('');
  const [editSaving, setEditSaving] = useState(false);
  const [editDenied, setEditDenied] = useState<AccessDeniedDetail | null>(null);
  const [editError, setEditError] = useState<string | null>(null);

  // Tags tab state (fail-closed)
  const [tags, setTags] = useState<SnsTagItem[]>([]);
  const [tagsStatus, setTagsStatus] = useState<LoadStatus>('idle');
  const [tagsDenied, setTagsDenied] = useState<AccessDeniedDetail | null>(null);
  const [tagsError, setTagsError] = useState<string | null>(null);
  const [tagsSaving, setTagsSaving] = useState(false);

  // Create subscription modal
  const [subOpen, setSubOpen] = useState(false);
  const [protocol, setProtocol] = useState('sqs');
  const [endpoint, setEndpoint] = useState('');
  const [subscribing, setSubscribing] = useState(false);
  const [subDenied, setSubDenied] = useState<AccessDeniedDetail | null>(null);
  const [subError, setSubError] = useState<string | null>(null);

  // Edit subscription attributes modal
  const [attrTarget, setAttrTarget] = useState<SnsSubscriptionItem | null>(null);
  const [attrLoading, setAttrLoading] = useState(false);
  const [attrLoaded, setAttrLoaded] = useState(false);
  const [attrSaving, setAttrSaving] = useState(false);
  const [filterPolicyJson, setFilterPolicyJson] = useState('');
  const [rawDelivery, setRawDelivery] = useState(false);
  const [attrDenied, setAttrDenied] = useState<AccessDeniedDetail | null>(null);
  const [attrError, setAttrError] = useState<string | null>(null);

  // Publish state
  const [subject, setSubject] = useState('');
  const [message, setMessage] = useState('{"alert": "Hello from SNS"}');
  const [groupId, setGroupId] = useState('default');
  const [publishing, setPublishing] = useState(false);
  const [lastMsgId, setLastMsgId] = useState<string | null>(null);

  const encodedName = encodeURIComponent(decodedName);

  const loadTopic = useCallback(async () => {
    const gen = ctxGenRef.current;
    const reqId = ++topicReqRef.current;
    setLoading(true);
    setDenied(null);
    setErrorMsg(null);
    try {
      const data = await api.get<SnsTopicDetail>(`/api/services/sns/topics/${encodedName}`);
      if (gen !== ctxGenRef.current || reqId !== topicReqRef.current) return;
      setTopic(data);
      setSelectedSubs([]);
    } catch (err: unknown) {
      if (gen !== ctxGenRef.current || reqId !== topicReqRef.current) return;
      setTopic(null);
      setSelectedSubs([]);
      if (err instanceof ApiError && err.status === 403 && err.denied) {
        setDenied(err.denied);
      } else {
        setErrorMsg(getErrorMessage(err, 'Failed to load topic details.'));
      }
    } finally {
      if (gen === ctxGenRef.current && reqId === topicReqRef.current) {
        setLoading(false);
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
      const res = await api.get<unknown>(`/api/services/sns/topics/${encodedName}/tags`);
      if (gen !== ctxGenRef.current || reqId !== tagsReqRef.current) return;
      setTags(normalizeSnsTags(res));
      setTagsStatus('loaded');
    } catch (err: unknown) {
      if (gen !== ctxGenRef.current || reqId !== tagsReqRef.current) return;
      setTags([]);
      if (err instanceof ApiError && err.status === 403) {
        setTagsStatus('denied');
        if (err.denied) setTagsDenied(err.denied);
        else setTagsError(getErrorMessage(err, 'Access denied loading topic tags.'));
      } else {
        setTagsStatus('error');
        setTagsError(getErrorMessage(err, 'Failed to load topic tags.'));
      }
    }
  }, [encodedName]);

  const loadQueues = useCallback(async () => {
    const gen = ctxGenRef.current;
    try {
      const res = await api.get<{ queues: SqsQueueItem[] }>('/api/services/sqs/queues');
      if (gen !== ctxGenRef.current) return;
      setQueues(Array.isArray(res.queues) ? res.queues : []);
    } catch {
      if (gen !== ctxGenRef.current) return;
      setQueues([]);
    }
  }, []);

  useEffect(() => {
    ctxGenRef.current += 1;
    topicReqRef.current += 1;
    tagsReqRef.current += 1;
    attrReqRef.current += 1;

    setTopic(null);
    setQueues([]);
    setSelectedSubs([]);
    setDenied(null);
    setErrorMsg(null);
    setEditOpen(false);
    setEditDenied(null);
    setEditError(null);
    setSubOpen(false);
    setSubDenied(null);
    setSubError(null);
    setAttrTarget(null);
    setAttrLoaded(false);
    setAttrDenied(null);
    setAttrError(null);
    setTags([]);
    setTagsStatus('idle');
    setTagsDenied(null);
    setTagsError(null);
    setLastMsgId(null);

    void loadTopic();
    void loadTags();
    void loadQueues();
  }, [decodedName, region, activePrincipal.arn, refreshNonce, loadTopic, loadTags, loadQueues]);

  const openEditModal = () => {
    if (!topic) return;
    setEditDisplayName(topic.displayName || topic.attributes?.DisplayName || '');
    setEditKmsKeyId(topic.kmsMasterKeyId || topic.attributes?.KmsMasterKeyId || '');
    const rawPol = topic.policy || topic.attributes?.Policy || '';
    const rawDel = topic.deliveryPolicy || topic.attributes?.DeliveryPolicy || '';
    setEditPolicyJson(rawPol ? prettyJson(rawPol) : '');
    setEditDeliveryPolicyJson(rawDel ? prettyJson(rawDel) : '');
    setEditDenied(null);
    setEditError(null);
    setEditOpen(true);
  };

  const handleSaveTopicEdit = async () => {
    const trimmedPolicy = editPolicyJson.trim();
    const trimmedDelivery = editDeliveryPolicyJson.trim();

    let policyPayload = '';
    if (trimmedPolicy) {
      const checked = parseJsonObjectString(trimmedPolicy);
      if (checked.error || !checked.formatted) {
        setEditError(`Access policy: ${checked.error || 'Invalid JSON object.'}`);
        return;
      }
      policyPayload = checked.formatted;
    }

    let deliveryPayload = '';
    if (trimmedDelivery) {
      const checked = parseJsonObjectString(trimmedDelivery);
      if (checked.error || !checked.formatted) {
        setEditError(`Delivery policy: ${checked.error || 'Invalid JSON object.'}`);
        return;
      }
      deliveryPayload = checked.formatted;
    }

    const gen = ctxGenRef.current;
    setEditSaving(true);
    setEditDenied(null);
    setEditError(null);

    try {
      const payload: UpdateTopicPayload = {
        displayName: editDisplayName.trim(),
        kmsMasterKeyId: editKmsKeyId.trim(),
        policy: policyPayload,
        deliveryPolicy: deliveryPayload,
      };
      await api.put(`/api/services/sns/topics/${encodedName}`, payload);
      if (gen !== ctxGenRef.current) return;
      setEditOpen(false);
      addFlash({
        type: 'success',
        header: 'Topic updated',
        content: `Updated settings for ${decodedName}.`,
      });
      void loadTopic();
    } catch (err: unknown) {
      if (gen !== ctxGenRef.current) return;
      if (err instanceof ApiError && err.status === 403 && err.denied) {
        setEditDenied(err.denied);
      } else {
        setEditError(getErrorMessage(err, 'Failed to update topic attributes.'));
      }
    } finally {
      if (gen === ctxGenRef.current) {
        setEditSaving(false);
      }
    }
  };

  const handleSaveTags = async () => {
    if (tagsStatus !== 'loaded') return;
    const checked = validateSnsTags(tags);
    if (!checked.valid) {
      setTagsError(checked.error || 'Invalid tags.');
      return;
    }
    const gen = ctxGenRef.current;
    setTagsSaving(true);
    setTagsDenied(null);
    setTagsError(null);
    try {
      await api.put(`/api/services/sns/topics/${encodedName}/tags`, {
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

  const handleSubscribe = async () => {
    if (!endpoint.trim()) {
      setSubError('Endpoint is required.');
      return;
    }
    const gen = ctxGenRef.current;
    setSubscribing(true);
    setSubDenied(null);
    setSubError(null);
    try {
      await api.post(`/api/services/sns/topics/${encodedName}/subscriptions`, {
        protocol,
        endpoint: endpoint.trim(),
      });
      if (gen !== ctxGenRef.current) return;
      setSubOpen(false);
      setEndpoint('');
      addFlash({
        type: 'success',
        header: 'Subscription created',
        content: `Subscribed ${protocol} endpoint to ${decodedName}.`,
      });
      void loadTopic();
    } catch (err: unknown) {
      if (gen !== ctxGenRef.current) return;
      if (err instanceof ApiError && err.status === 403 && err.denied) {
        setSubDenied(err.denied);
      } else {
        setSubError(getErrorMessage(err, 'Subscribe failed.'));
      }
    } finally {
      if (gen === ctxGenRef.current) {
        setSubscribing(false);
      }
    }
  };

  const openAttrModal = async (sub: SnsSubscriptionItem) => {
    setAttrTarget(sub);
    setAttrLoading(true);
    setAttrLoaded(false);
    setAttrDenied(null);
    setAttrError(null);
    setFilterPolicyJson('');
    setRawDelivery(false);

    const gen = ctxGenRef.current;
    const reqId = ++attrReqRef.current;
    try {
      const res = await api.get<SnsSubscriptionAttributesResponse>(
        `/api/services/sns/subscriptions/attributes?subscriptionArn=${encodeURIComponent(sub.subscriptionArn)}`
      );
      if (gen !== ctxGenRef.current || reqId !== attrReqRef.current) return;
      const attrs = res.attributes || {};
      const rawFp =
        typeof res.filterPolicy === 'string' && res.filterPolicy.trim()
          ? res.filterPolicy
          : attrs.FilterPolicy || '';
      setFilterPolicyJson(rawFp ? prettyJson(rawFp) : '');
      setRawDelivery(
        typeof res.rawMessageDelivery === 'boolean'
          ? res.rawMessageDelivery
          : attrs.RawMessageDelivery === 'true'
      );
      setAttrLoaded(true);
    } catch (err: unknown) {
      if (gen !== ctxGenRef.current || reqId !== attrReqRef.current) return;
      if (err instanceof ApiError && err.status === 403 && err.denied) {
        setAttrDenied(err.denied);
      } else {
        setAttrError(getErrorMessage(err, 'Failed to load subscription attributes.'));
      }
    } finally {
      if (gen === ctxGenRef.current && reqId === attrReqRef.current) {
        setAttrLoading(false);
      }
    }
  };

  const handleSaveSubscriptionAttributes = async () => {
    if (!attrTarget || !attrLoaded) return;
    const trimmedFilter = filterPolicyJson.trim();
    let filterPayload = '';
    if (trimmedFilter) {
      const checked = parseJsonObjectString(trimmedFilter);
      if (checked.error || !checked.formatted) {
        setAttrError(checked.error || 'Filter policy must be a valid JSON object.');
        return;
      }
      filterPayload = checked.formatted;
    }

    const gen = ctxGenRef.current;
    setAttrSaving(true);
    setAttrDenied(null);
    setAttrError(null);
    try {
      await api.put('/api/services/sns/subscriptions/attributes', {
        subscriptionArn: attrTarget.subscriptionArn,
        filterPolicy: filterPayload,
        rawMessageDelivery: rawDelivery,
      });
      if (gen !== ctxGenRef.current) return;
      setAttrTarget(null);
      addFlash({
        type: 'success',
        header: 'Subscription updated',
        content: `Updated attributes for subscription ${attrTarget.subscriptionArn}.`,
      });
      void loadTopic();
    } catch (err: unknown) {
      if (gen !== ctxGenRef.current) return;
      if (err instanceof ApiError && err.status === 403 && err.denied) {
        setAttrDenied(err.denied);
      } else {
        setAttrError(getErrorMessage(err, 'Failed to update subscription attributes.'));
      }
    } finally {
      if (gen === ctxGenRef.current) {
        setAttrSaving(false);
      }
    }
  };

  const handleUnsubscribe = async () => {
    if (selectedSubs.length === 0) return;
    const gen = ctxGenRef.current;
    setBusyAction(true);
    setDenied(null);
    setErrorMsg(null);
    try {
      for (const s of selectedSubs) {
        try {
          await api.post('/api/services/sns/subscriptions/unsubscribe', {
            subscriptionArn: s.subscriptionArn,
          });
          if (gen !== ctxGenRef.current) return;
          addFlash({ type: 'success', content: `Unsubscribed ${s.endpoint}.` });
        } catch (err: unknown) {
          if (gen !== ctxGenRef.current) return;
          if (err instanceof ApiError && err.status === 403 && err.denied) {
            setDenied(err.denied);
            break;
          }
          setErrorMsg(getErrorMessage(err, 'Unsubscribe failed.'));
        }
      }
      if (gen !== ctxGenRef.current) return;
      void loadTopic();
    } finally {
      if (gen === ctxGenRef.current) setBusyAction(false);
    }
  };

  const handlePublish = async () => {
    if (!message.trim()) {
      setErrorMsg('Message body cannot be empty.');
      return;
    }
    const gen = ctxGenRef.current;
    setPublishing(true);
    setDenied(null);
    setErrorMsg(null);
    setLastMsgId(null);
    try {
      const body: PublishPayload = { message };
      if (subject.trim()) body.subject = subject.trim();
      if (topic?.isFifo) body.messageGroupId = groupId.trim() || 'default';
      const res = await api.post<{ messageId: string }>(
        `/api/services/sns/topics/${encodedName}/publish`,
        body
      );
      if (gen !== ctxGenRef.current) return;
      setLastMsgId(res.messageId);
      const hasSimSub = Boolean(
        topic?.subscriptions.some((s) => s.protocol === 'email' || s.protocol === 'email-json' || s.protocol === 'sms')
      );
      addFlash({
        type: 'success',
        header: 'Message published',
        content: `Published to ${decodedName} (MessageId: ${res.messageId}). Dispatched to ${topic?.subscriptions.length || 0} subscription(s).${hasSimSub ? ' Email/SMS subscriptions are simulated only and are not externally delivered.' : ''}`,
      });
    } catch (err: unknown) {
      if (gen !== ctxGenRef.current) return;
      if (err instanceof ApiError && err.status === 403 && err.denied) setDenied(err.denied);
      else setErrorMsg(getErrorMessage(err, 'Publish failed.'));
    } finally {
      if (gen === ctxGenRef.current) {
        setPublishing(false);
      }
    }
  };

  const handleDeleteTopic = async () => {
    const gen = ctxGenRef.current;
    setBusyAction(true);
    setDenied(null);
    setErrorMsg(null);
    try {
      await api.delete(`/api/services/sns/topics/${encodedName}`);
      if (gen !== ctxGenRef.current) return;
      addFlash({ type: 'success', content: `Deleted topic ${decodedName}.` });
      navigate('/sns/topics');
    } catch (err: unknown) {
      if (gen !== ctxGenRef.current) return;
      if (err instanceof ApiError && err.status === 403 && err.denied) setDenied(err.denied);
      else setErrorMsg(getErrorMessage(err, 'Delete topic failed.'));
    } finally {
      if (gen === ctxGenRef.current) setBusyAction(false);
    }
  };

  const queueOptions = useMemo(
    () =>
      queues.map((q) => ({
        label: q.queueName,
        value: q.queueArn,
        description: q.queueArn,
      })),
    [queues]
  );

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={topic?.topicArn || `Region: ${region}`}
          actions={
            <SpaceBetween direction="horizontal" size="xs">
              <Button
                iconName="refresh"
                ariaLabel="Refresh topic"
                wrapText={false}
                loading={loading}
                onClick={() => {
                  void loadTopic();
                  void loadTags();
                }}
              />
              <Button wrapText={false} disabled={!topic || busyAction} onClick={openEditModal}>
                Edit
              </Button>
              <Button
                wrapText={false}
                loading={busyAction}
                onClick={() => void handleDeleteTopic()}
              >
                Delete
              </Button>
              <Button
                variant="primary"
                wrapText={false}
                onClick={() => setActiveTab('publish')}
              >
                Publish message
              </Button>
            </SpaceBetween>
          }
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="sns" size={28} />
            <span>{decodedName}</span>
            <Badge color="green">Live</Badge>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="m">
        {denied && <AccessDeniedAlert denied={denied} />}
        {errorMsg && (
          <Alert type="error" header="SNS error" dismissible onDismiss={() => setErrorMsg(null)}>
            {errorMsg}
          </Alert>
        )}

        {loading && !topic ? (
          <Box padding="l" textAlign="center">
            <Spinner /> Loading topic...
          </Box>
        ) : topic ? (
          <>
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
                  Details
                </Header>
              }
            >
              <KeyValuePairs
                columns={3}
                items={[
                  { label: 'Name', value: topic.topicName },
                  { label: 'Type', value: topic.isFifo ? 'FIFO' : 'Standard' },
                  { label: 'Display name', value: topic.displayName || '-' },
                  {
                    label: 'ARN',
                    value: <code className="sim-sns-mono-wrap">{topic.topicArn}</code>,
                  },
                  {
                    label: 'KMS key ID',
                    value:
                      topic.kmsMasterKeyId || topic.attributes?.KmsMasterKeyId || 'Disabled',
                  },
                  { label: 'Subscriptions', value: String(topic.subscriptions.length) },
                ]}
              />
            </Container>

            <Tabs
              activeTabId={activeTab}
              onChange={({ detail }) => setActiveTab(detail.activeTabId)}
              tabs={[
                {
                  id: 'subscriptions',
                  label: `Subscriptions (${topic.subscriptions.length})`,
                  content: (
                    <Table
                      wrapLines
                      selectionType="multi"
                      selectedItems={selectedSubs}
                      onSelectionChange={({ detail }) => setSelectedSubs(detail.selectedItems)}
                      trackBy="subscriptionArn"
                      header={
                        <Header
                          variant="h2"
                          actions={
                            <SpaceBetween direction="horizontal" size="xs">
                              <Button
                                wrapText={false}
                                disabled={
                                  selectedSubs.length !== 1 ||
                                  !selectedSubs[0].subscriptionArn.startsWith('arn:aws:sns:')
                                }
                                onClick={() => selectedSubs[0] && void openAttrModal(selectedSubs[0])}
                              >
                                Edit attributes
                              </Button>
                              <Button
                                wrapText={false}
                                loading={busyAction}
                                disabled={selectedSubs.length === 0}
                                onClick={() => void handleUnsubscribe()}
                              >
                                Delete (Unsubscribe)
                              </Button>
                              <Button
                                variant="primary"
                                wrapText={false}
                                onClick={() => {
                                  setSubDenied(null);
                                  setSubError(null);
                                  setSubOpen(true);
                                }}
                              >
                                Create subscription
                              </Button>
                            </SpaceBetween>
                          }
                        >
                          Subscriptions
                        </Header>
                      }
                      items={topic.subscriptions}
                      columnDefinitions={[
                        {
                          id: 'arn',
                          header: 'ID / ARN',
                          minWidth: 215,
                          width: 235,
                          cell: (s) => (
                            <code
                              className="sim-arn-ellipsis"
                              style={{ maxWidth: 185 }}
                              title={s.subscriptionArn}
                            >
                              {s.subscriptionArn}
                            </code>
                          ),
                        },
                        {
                          id: 'protocol',
                          header: 'Protocol',
                          minWidth: 120,
                          width: 135,
                          cell: (s) =>
                            s.protocol === 'email' ||
                            s.protocol === 'email-json' ||
                            s.protocol === 'sms'
                              ? `${s.protocol} (simulated)`
                              : s.protocol,
                        },
                        {
                          id: 'status',
                          header: 'Status',
                          minWidth: 130,
                          width: 145,
                          cell: (s) => {
                            const status = deriveSubscriptionStatus(s);
                            return (
                              <StatusIndicator
                                type={
                                  status === 'Confirmed'
                                    ? 'success'
                                    : status === 'Pending confirmation'
                                      ? 'pending'
                                      : 'stopped'
                                }
                              >
                                {status}
                              </StatusIndicator>
                            );
                          },
                        },
                        {
                          id: 'endpoint',
                          header: 'Endpoint',
                          minWidth: 215,
                          width: 240,
                          cell: (s) => (
                            <code
                              className="sim-arn-ellipsis"
                              style={{ maxWidth: 185 }}
                              title={s.endpoint}
                            >
                              {s.endpoint}
                            </code>
                          ),
                        },
                        {
                          id: 'edit',
                          header: 'Attributes',
                          minWidth: 165,
                          width: 165,
                          cell: (s) => (
                            <Button
                              wrapText={false}
                              disabled={!s.subscriptionArn.startsWith('arn:aws:sns:')}
                              onClick={() => void openAttrModal(s)}
                            >
                              Edit attributes
                            </Button>
                          ),
                        },
                      ]}
                      empty={
                        <div className="sim-empty-centered">
                          <strong>No subscriptions</strong>
                          <Box color="text-body-secondary">
                            Subscribe an SQS queue (live delivery) or email/SMS endpoint (simulated
                            only — no external messages are sent).
                          </Box>
                          <Button
                            variant="primary"
                            wrapText={false}
                            onClick={() => {
                              setSubDenied(null);
                              setSubError(null);
                              setSubOpen(true);
                            }}
                          >
                            Create subscription
                          </Button>
                        </div>
                      }
                    />
                  ),
                },
                {
                  id: 'publish',
                  label: 'Publish message',
                  content: (
                    <Container
                      header={
                        <Header
                          variant="h2"
                          actions={
                            <Button
                              variant="primary"
                              wrapText={false}
                              loading={publishing}
                              onClick={() => void handlePublish()}
                            >
                              Publish message
                            </Button>
                          }
                        >
                          Publish message to topic
                        </Header>
                      }
                    >
                      <SpaceBetween size="m">
                        {lastMsgId && (
                          <Alert type="success" header="Fan-out published">
                            MessageId: <code>{lastMsgId}</code> dispatched to{' '}
                            <strong>{topic.subscriptions.length}</strong> subscription(s).
                            {topic.subscriptions.some((s) => s.protocol === 'sqs') && (
                              <> Check your subscribed SQS queue&apos;s Messages tab to verify delivery.</>
                            )}
                            {topic.subscriptions.some(
                              (s) =>
                                s.protocol === 'email' ||
                                s.protocol === 'email-json' ||
                                s.protocol === 'sms'
                            ) && (
                              <> Email/SMS subscriptions are simulated only — no external messages are sent.</>
                            )}
                          </Alert>
                        )}
                        <FormField label="Subject (optional)">
                          <Input
                            value={subject}
                            onChange={({ detail }) => setSubject(detail.value)}
                            placeholder="Notification subject"
                          />
                        </FormField>
                        <FormField label="Message body">
                          <Textarea
                            value={message}
                            onChange={({ detail }) => setMessage(detail.value)}
                            rows={6}
                          />
                        </FormField>
                        {topic.isFifo && (
                          <FormField label="Message group ID">
                            <Input
                              value={groupId}
                              onChange={({ detail }) => setGroupId(detail.value)}
                            />
                          </FormField>
                        )}
                      </SpaceBetween>
                    </Container>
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
                          description="Key-value labels attached to this SNS topic."
                          actions={
                            <SpaceBetween direction="horizontal" size="xs">
                              <Button
                                iconName="refresh"
                                ariaLabel="Refresh topic tags"
                                wrapText={false}
                                loading={tagsStatus === 'loading'}
                                onClick={() => void loadTags()}
                              />
                              <Button
                                wrapText={false}
                                disabled={
                                  tagsStatus !== 'loaded' ||
                                  tagsSaving ||
                                  tags.length >= MAX_SNS_TAGS
                                }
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
                            No tags attached to this topic. Click <strong>Add tag</strong> to create
                            one.
                          </Box>
                        ) : (
                          tags.map((tag, idx) => (
                            <div key={`sns-tag-${idx}`} className="sim-sns-tag-row">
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
          </>
        ) : null}
      </SpaceBetween>

      {/* Edit topic modal */}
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
                onClick={() => void handleSaveTopicEdit()}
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
              header="Failed to update topic"
              dismissible
              onDismiss={() => setEditError(null)}
            >
              {editError}
            </Alert>
          )}
          <FormField label="Display name">
            <Input
              value={editDisplayName}
              disabled={editSaving}
              placeholder="My Topic"
              onChange={({ detail }) => setEditDisplayName(detail.value)}
            />
          </FormField>
          <FormField
            label="KMS key ID"
            description="Leave blank to disable SSE-KMS or enter a key ID/alias (e.g. alias/aws/sns)."
          >
            <Input
              value={editKmsKeyId}
              disabled={editSaving}
              placeholder="alias/aws/sns"
              onChange={({ detail }) => setEditKmsKeyId(detail.value)}
            />
          </FormField>
          <SpaceBetween size="xs">
            <SpaceBetween direction="horizontal" size="xs">
              <Button
                wrapText={false}
                disabled={editSaving}
                onClick={() =>
                  setEditPolicyJson(buildDefaultTopicPolicy(region, accountId, decodedName))
                }
              >
                Load default access policy
              </Button>
              <Button
                wrapText={false}
                disabled={editSaving || !editPolicyJson.trim()}
                onClick={() => setEditPolicyJson('')}
              >
                Clear access policy
              </Button>
            </SpaceBetween>
            {editPolicyJson.trim() ? (
              <JsonPolicyEditor
                label="Access policy (JSON)"
                value={editPolicyJson}
                onChange={setEditPolicyJson}
                readOnly={editSaving}
                height="200px"
              />
            ) : (
              <Alert type="info">Access policy is empty (default topic permissions).</Alert>
            )}
          </SpaceBetween>
          <SpaceBetween size="xs">
            <SpaceBetween direction="horizontal" size="xs">
              <Button
                wrapText={false}
                disabled={editSaving}
                onClick={() =>
                  setEditDeliveryPolicyJson(
                    JSON.stringify(
                      {
                        http: {
                          defaultHealthyRetryPolicy: {
                            minDelayTarget: 20,
                            maxDelayTarget: 20,
                            numRetries: 3,
                            numMaxDelayRetries: 0,
                            numNoDelayRetries: 0,
                            numMinDelayRetries: 0,
                            backoffFunction: 'linear',
                          },
                          disableSubscriptionOverrides: false,
                        },
                      },
                      null,
                      2
                    )
                  )
                }
              >
                Load default delivery policy
              </Button>
              <Button
                wrapText={false}
                disabled={editSaving || !editDeliveryPolicyJson.trim()}
                onClick={() => setEditDeliveryPolicyJson('')}
              >
                Clear delivery policy
              </Button>
            </SpaceBetween>
            {editDeliveryPolicyJson.trim() ? (
              <JsonPolicyEditor
                label="Delivery policy (JSON)"
                value={editDeliveryPolicyJson}
                onChange={setEditDeliveryPolicyJson}
                readOnly={editSaving}
                height="200px"
              />
            ) : (
              <Alert type="info">Delivery policy is empty (default retry behavior).</Alert>
            )}
          </SpaceBetween>
        </SpaceBetween>
      </Modal>

      {/* Create subscription modal */}
      <Modal
        visible={subOpen}
        onDismiss={() => {
          if (!subscribing) setSubOpen(false);
        }}
        header="Create subscription"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button
                wrapText={false}
                disabled={subscribing}
                onClick={() => setSubOpen(false)}
              >
                Cancel
              </Button>
              <Button
                variant="primary"
                wrapText={false}
                loading={subscribing}
                onClick={() => void handleSubscribe()}
              >
                Create subscription
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="m">
          {subDenied && <AccessDeniedAlert denied={subDenied} />}
          {subError && (
            <Alert
              type="error"
              header="Could not create subscription"
              dismissible
              onDismiss={() => setSubError(null)}
            >
              {subError}
            </Alert>
          )}
          <FormField label="Protocol">
            <Select
              selectedOption={SNS_PROTOCOLS.find((p) => p.value === protocol) || SNS_PROTOCOLS[0]}
              disabled={subscribing}
              onChange={({ detail }) => {
                setProtocol(detail.selectedOption.value || 'sqs');
                setEndpoint('');
              }}
              options={SNS_PROTOCOLS}
            />
          </FormField>
          {(protocol === 'email' || protocol === 'email-json' || protocol === 'sms') && (
            <Alert type="info">
              {protocol.toUpperCase()} subscriptions are simulated inside this local sandbox and
              are not externally delivered.
            </Alert>
          )}
          <FormField label="Endpoint">
            {protocol === 'sqs' && queueOptions.length > 0 ? (
              <SpaceBetween size="xs">
                <Select
                  placeholder="Select an SQS queue"
                  selectedOption={queueOptions.find((o) => o.value === endpoint) || null}
                  disabled={subscribing}
                  onChange={({ detail }) => setEndpoint(detail.selectedOption.value || '')}
                  options={queueOptions}
                />
                <Input
                  value={endpoint}
                  disabled={subscribing}
                  onChange={({ detail }) => setEndpoint(detail.value)}
                  placeholder={`arn:aws:sqs:${region}:${accountId}:my-queue`}
                />
              </SpaceBetween>
            ) : (
              <Input
                value={endpoint}
                disabled={subscribing}
                onChange={({ detail }) => setEndpoint(detail.value)}
                placeholder={
                  protocol === 'email' || protocol === 'email-json'
                    ? 'test@example.com'
                    : protocol === 'sms'
                      ? '+15555550100'
                      : `arn:aws:sqs:${region}:${accountId}:my-queue`
                }
              />
            )}
          </FormField>
        </SpaceBetween>
      </Modal>

      {/* Edit subscription attributes modal */}
      <Modal
        visible={Boolean(attrTarget)}
        size="large"
        onDismiss={() => {
          if (!attrSaving) setAttrTarget(null);
        }}
        header="Edit subscription attributes"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button
                wrapText={false}
                disabled={attrSaving}
                onClick={() => setAttrTarget(null)}
              >
                Cancel
              </Button>
              <Button
                variant="primary"
                wrapText={false}
                loading={attrSaving}
                disabled={!attrLoaded || attrLoading}
                onClick={() => void handleSaveSubscriptionAttributes()}
              >
                Save changes
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="m">
          {attrTarget && (
            <Box fontSize="body-s" color="text-body-secondary">
              <code className="sim-sns-mono-wrap">{attrTarget.subscriptionArn}</code>
            </Box>
          )}
          {attrDenied && <AccessDeniedAlert denied={attrDenied} />}
          {attrError && (
            <Alert
              type="error"
              header="Subscription attribute error"
              dismissible
              onDismiss={() => setAttrError(null)}
            >
              {attrError}
            </Alert>
          )}
          {attrLoading ? (
            <Box padding="l" textAlign="center">
              <Spinner /> Loading subscription attributes...
            </Box>
          ) : !attrLoaded ? (
            <Alert type="warning" header="Attributes unavailable">
              Could not load current attributes. Saving is disabled so existing settings are not
              overwritten.
            </Alert>
          ) : (
            <>
              <Toggle
                checked={rawDelivery}
                disabled={attrSaving}
                onChange={({ detail }) => setRawDelivery(detail.checked)}
              >
                Enable raw message delivery
              </Toggle>

              <SpaceBetween size="xs">
                <SpaceBetween direction="horizontal" size="xs">
                  <Button
                    wrapText={false}
                    disabled={attrSaving}
                    onClick={() => {
                      setAttrError(null);
                      setFilterPolicyJson(buildDefaultFilterPolicy());
                    }}
                  >
                    Load sample filter policy
                  </Button>
                  <Button
                    wrapText={false}
                    disabled={attrSaving || !filterPolicyJson.trim()}
                    onClick={() => {
                      setAttrError(null);
                      setFilterPolicyJson('');
                    }}
                  >
                    Clear filter policy
                  </Button>
                </SpaceBetween>
                {filterPolicyJson.trim() ? (
                  <JsonPolicyEditor
                    label="Subscription filter policy (JSON)"
                    value={filterPolicyJson}
                    onChange={setFilterPolicyJson}
                    readOnly={attrSaving}
                    height="240px"
                  />
                ) : (
                  <Alert type="info">
                    No filter policy configured. All messages published to this topic are delivered
                    to this subscription.
                  </Alert>
                )}
              </SpaceBetween>
            </>
          )}
        </SpaceBetween>
      </Modal>
    </ContentLayout>
  );
}
