import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import ButtonDropdown from '@cloudscape-design/components/button-dropdown';
import ContentLayout from '@cloudscape-design/components/content-layout';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import Modal from '@cloudscape-design/components/modal';
import Select from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Spinner from '@cloudscape-design/components/spinner';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table from '@cloudscape-design/components/table';
import TextFilter from '@cloudscape-design/components/text-filter';
import Toggle from '@cloudscape-design/components/toggle';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type {
  AccessDeniedDetail,
  SnsSubscriptionAttributesResponse,
  SnsSubscriptionItem,
  SnsTopicSummary,
  SqsQueueItem,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import JsonPolicyEditor from '../../components/JsonPolicyEditor';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';
import {
  SNS_PROTOCOLS,
  buildDefaultFilterPolicy,
  deriveSubscriptionStatus,
  getErrorMessage,
  parseJsonObjectString,
  prettyJson,
  topicNameFromArn,
} from './snsUtils';

export default function SnsSubscriptionsPage() {
  const { region, accountId, activePrincipal, addFlash, refreshNonce } = useConsole();
  const navigate = useNavigate();

  const ctxGenRef = useRef(0);
  const listReqRef = useRef(0);
  const attrReqRef = useRef(0);

  const [subscriptions, setSubscriptions] = useState<SnsSubscriptionItem[]>([]);
  const [topics, setTopics] = useState<SnsTopicSummary[]>([]);
  const [queues, setQueues] = useState<SqsQueueItem[]>([]);
  const [selected, setSelected] = useState<SnsSubscriptionItem[]>([]);
  const [filter, setFilter] = useState('');
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  // Create subscription modal state
  const [createOpen, setCreateOpen] = useState(false);
  const [topicName, setTopicName] = useState('');
  const [protocol, setProtocol] = useState('sqs');
  const [endpoint, setEndpoint] = useState('');
  const [creating, setCreating] = useState(false);
  const [createDenied, setCreateDenied] = useState<AccessDeniedDetail | null>(null);
  const [createError, setCreateError] = useState<string | null>(null);

  // Edit subscription attributes modal state
  const [editTarget, setEditTarget] = useState<SnsSubscriptionItem | null>(null);
  const [attrLoading, setAttrLoading] = useState(false);
  const [attrSaving, setAttrSaving] = useState(false);
  const [attrLoaded, setAttrLoaded] = useState(false);
  const [filterPolicyJson, setFilterPolicyJson] = useState('');
  const [rawDelivery, setRawDelivery] = useState(false);
  const [attrDenied, setAttrDenied] = useState<AccessDeniedDetail | null>(null);
  const [attrError, setAttrError] = useState<string | null>(null);

  const loadSubscriptions = useCallback(async () => {
    const gen = ctxGenRef.current;
    const reqId = ++listReqRef.current;
    setLoading(true);
    setDenied(null);
    setErrorMsg(null);
    try {
      const res = await api.get<{ subscriptions: SnsSubscriptionItem[] }>(
        '/api/services/sns/subscriptions'
      );
      if (gen !== ctxGenRef.current || reqId !== listReqRef.current) return;
      const list = Array.isArray(res.subscriptions) ? res.subscriptions : [];
      setSubscriptions(list);
      setSelected((prev) =>
        prev.filter((item) =>
          list.some((s) => s.subscriptionArn === item.subscriptionArn)
        )
      );
    } catch (err: unknown) {
      if (gen !== ctxGenRef.current || reqId !== listReqRef.current) return;
      setSubscriptions([]);
      setSelected([]);
      if (err instanceof ApiError && err.status === 403 && err.denied) {
        setDenied(err.denied);
      } else {
        setErrorMsg(getErrorMessage(err, 'Failed to load subscriptions.'));
      }
    } finally {
      if (gen === ctxGenRef.current && reqId === listReqRef.current) {
        setLoading(false);
      }
    }
  }, []);

  const loadPickers = useCallback(async () => {
    const gen = ctxGenRef.current;
    const [topicsRes, queuesRes] = await Promise.allSettled([
      api.get<{ topics: SnsTopicSummary[] }>('/api/services/sns/topics'),
      api.get<{ queues: SqsQueueItem[] }>('/api/services/sqs/queues'),
    ]);
    if (gen !== ctxGenRef.current) return;
    if (topicsRes.status === 'fulfilled' && Array.isArray(topicsRes.value.topics)) {
      setTopics(topicsRes.value.topics);
    } else {
      setTopics([]);
    }
    if (queuesRes.status === 'fulfilled' && Array.isArray(queuesRes.value.queues)) {
      setQueues(queuesRes.value.queues);
    } else {
      setQueues([]);
    }
  }, []);

  useEffect(() => {
    ctxGenRef.current += 1;
    listReqRef.current += 1;
    attrReqRef.current += 1;
    setSubscriptions([]);
    setTopics([]);
    setQueues([]);
    setSelected([]);
    setDenied(null);
    setErrorMsg(null);
    setCreateOpen(false);
    setCreateDenied(null);
    setCreateError(null);
    setEditTarget(null);
    setAttrLoaded(false);
    setAttrDenied(null);
    setAttrError(null);
    void loadSubscriptions();
    void loadPickers();
  }, [region, activePrincipal.arn, refreshNonce, loadSubscriptions, loadPickers]);

  const openEditModal = async (sub: SnsSubscriptionItem) => {
    setEditTarget(sub);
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

  const handleSaveAttributes = async () => {
    if (!editTarget || !attrLoaded) return;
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
        subscriptionArn: editTarget.subscriptionArn,
        filterPolicy: filterPayload,
        rawMessageDelivery: rawDelivery,
      });
      if (gen !== ctxGenRef.current) return;
      setEditTarget(null);
      addFlash({
        type: 'success',
        header: 'Subscription updated',
        content: `Updated attributes for subscription ${editTarget.subscriptionArn}.`,
      });
      void loadSubscriptions();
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

  const handleCreate = async () => {
    if (!topicName.trim()) {
      setCreateError('Select or enter a topic name.');
      return;
    }
    if (!endpoint.trim()) {
      setCreateError('Endpoint is required.');
      return;
    }

    const gen = ctxGenRef.current;
    setCreating(true);
    setCreateDenied(null);
    setCreateError(null);
    try {
      await api.post(
        `/api/services/sns/topics/${encodeURIComponent(topicName.trim())}/subscriptions`,
        {
          protocol,
          endpoint: endpoint.trim(),
        }
      );
      if (gen !== ctxGenRef.current) return;
      setCreateOpen(false);
      setEndpoint('');
      addFlash({
        type: 'success',
        header: 'Subscription created',
        content: `Subscribed ${protocol} endpoint to ${topicName.trim()}.`,
      });
      void loadSubscriptions();
    } catch (err: unknown) {
      if (gen !== ctxGenRef.current) return;
      if (err instanceof ApiError && err.status === 403 && err.denied) {
        setCreateDenied(err.denied);
      } else {
        setCreateError(getErrorMessage(err, 'Failed to create subscription.'));
      }
    } finally {
      if (gen === ctxGenRef.current) {
        setCreating(false);
      }
    }
  };

  const handleUnsubscribe = async (targets: SnsSubscriptionItem[]) => {
    if (targets.length === 0) return;
    const gen = ctxGenRef.current;
    setBusy(true);
    setDenied(null);
    setErrorMsg(null);
    try {
      for (const s of targets) {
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
          setErrorMsg(getErrorMessage(err, `Failed to unsubscribe ${s.endpoint}.`));
        }
      }
      if (gen !== ctxGenRef.current) return;
      setSelected([]);
      void loadSubscriptions();
    } finally {
      if (gen === ctxGenRef.current) setBusy(false);
    }
  };

  const filtered = useMemo(() => {
    const q = filter.trim().toLowerCase();
    if (!q) return subscriptions;
    return subscriptions.filter(
      (s) =>
        s.subscriptionArn.toLowerCase().includes(q) ||
        s.topicArn.toLowerCase().includes(q) ||
        s.protocol.toLowerCase().includes(q) ||
        s.endpoint.toLowerCase().includes(q)
    );
  }, [subscriptions, filter]);

  const topicOptions = useMemo(
    () =>
      topics.map((t) => ({
        label: t.topicName,
        value: t.topicName,
        description: t.topicArn,
      })),
    [topics]
  );

  const queueOptions = useMemo(
    () =>
      queues.map((q) => ({
        label: q.queueName,
        value: q.queueArn,
        description: q.queueArn,
      })),
    [queues]
  );

  const canEditSelected =
    selected.length === 1 &&
    selected[0].subscriptionArn.startsWith('arn:aws:sns:');

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Global view of all SNS topic subscriptions, filter policies, and delivery settings.`}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="sns" size={28} />
            <span>Subscriptions</span>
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

        <Table
          wrapLines
          selectionType="multi"
          selectedItems={selected}
          onSelectionChange={({ detail }) => setSelected(detail.selectedItems)}
          trackBy="subscriptionArn"
          loading={loading}
          loadingText="Loading subscriptions..."
          header={
            <Header
              variant="h2"
              counter={
                selected.length > 0
                  ? `(${selected.length}/${subscriptions.length})`
                  : `(${subscriptions.length})`
              }
              actions={
                <SpaceBetween direction="horizontal" size="xs">
                  <Button
                    iconName="refresh"
                    ariaLabel="Refresh subscriptions"
                    wrapText={false}
                    loading={loading}
                    onClick={() => void loadSubscriptions()}
                  />
                  <Button
                    wrapText={false}
                    disabled={!canEditSelected || busy}
                    onClick={() => selected[0] && void openEditModal(selected[0])}
                  >
                    Edit
                  </Button>
                  <Button
                    wrapText={false}
                    loading={busy}
                    disabled={selected.length === 0}
                    onClick={() => void handleUnsubscribe(selected)}
                  >
                    Delete
                  </Button>
                  <Button
                    variant="primary"
                    wrapText={false}
                    onClick={() => {
                      setCreateDenied(null);
                      setCreateError(null);
                      setTopicName(topics[0]?.topicName || '');
                      setCreateOpen(true);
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
          filter={
            <TextFilter
              filteringText={filter}
              onChange={({ detail }) => setFilter(detail.filteringText)}
              filteringPlaceholder="Search subscriptions by topic, protocol, endpoint, or ARN"
            />
          }
          items={filtered}
          columnDefinitions={[
            {
              id: 'arn',
              header: 'ID / ARN',
              minWidth: 190,
              width: 215,
              cell: (s) => (
                <code
                  className="sim-arn-ellipsis"
                  style={{ maxWidth: 155 }}
                  title={s.subscriptionArn}
                >
                  {s.subscriptionArn}
                </code>
              ),
            },
            {
              id: 'endpoint',
              header: 'Endpoint',
              minWidth: 190,
              width: 215,
              cell: (s) => (
                <code
                  className="sim-arn-ellipsis"
                  style={{ maxWidth: 155 }}
                  title={s.endpoint}
                >
                  {s.endpoint}
                </code>
              ),
            },
            {
              id: 'status',
              header: 'Status',
              minWidth: 125,
              width: 140,
              cell: (s) => {
                const status = deriveSubscriptionStatus(s);
                const type =
                  status === 'Confirmed'
                    ? 'success'
                    : status === 'Pending confirmation'
                      ? 'pending'
                      : 'stopped';
                return <StatusIndicator type={type}>{status}</StatusIndicator>;
              },
            },
            {
              id: 'protocol',
              header: 'Protocol',
              minWidth: 115,
              width: 130,
              cell: (s) =>
                s.protocol === 'email' || s.protocol === 'email-json' || s.protocol === 'sms'
                  ? `${s.protocol} (simulated)`
                  : s.protocol,
            },
            {
              id: 'topic',
              header: 'Topic',
              minWidth: 135,
              width: 155,
              cell: (s) => {
                const tName = topicNameFromArn(s.topicArn);
                return tName !== '-' ? (
                  <button
                    type="button"
                    className="sim-underlined-link"
                    style={{
                      maxWidth: 115,
                      overflow: 'hidden',
                      textOverflow: 'ellipsis',
                      whiteSpace: 'nowrap',
                      display: 'inline-block',
                    }}
                    title={tName}
                    onClick={() => navigate(`/sns/topics/${encodeURIComponent(tName)}`)}
                  >
                    {tName}
                  </button>
                ) : (
                  '-'
                );
              },
            },
            {
              id: 'actions',
              header: 'Actions',
              minWidth: 130,
              width: 140,
              cell: (s) => (
                <SpaceBetween direction="horizontal" size="xxs">
                  <Button
                    wrapText={false}
                    disabled={!s.subscriptionArn.startsWith('arn:aws:sns:') || busy}
                    onClick={() => void openEditModal(s)}
                  >
                    Edit
                  </Button>
                  <ButtonDropdown
                    variant="icon"
                    expandToViewport
                    ariaLabel={`More actions for ${s.endpoint}`}
                    disabled={busy}
                    items={[
                      {
                        id: 'unsubscribe',
                        text: 'Unsubscribe',
                      },
                    ]}
                    onItemClick={({ detail }) => {
                      if (detail.id === 'unsubscribe') void handleUnsubscribe([s]);
                    }}
                  />
                </SpaceBetween>
              ),
            },
          ]}
          empty={
            <div className="sim-empty-centered">
              <strong>No subscriptions</strong>
              <Box color="text-body-secondary">
                Create a subscription to fan out topic messages to SQS queues or simulated
                endpoints.
              </Box>
              <Button
                variant="primary"
                wrapText={false}
                onClick={() => {
                  setCreateDenied(null);
                  setCreateError(null);
                  setTopicName(topics[0]?.topicName || '');
                  setCreateOpen(true);
                }}
              >
                Create subscription
              </Button>
            </div>
          }
        />
      </SpaceBetween>

      <Modal
        visible={createOpen}
        onDismiss={() => {
          if (!creating) setCreateOpen(false);
        }}
        header="Create subscription"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button
                wrapText={false}
                disabled={creating}
                onClick={() => setCreateOpen(false)}
              >
                Cancel
              </Button>
              <Button
                variant="primary"
                wrapText={false}
                loading={creating}
                onClick={() => void handleCreate()}
              >
                Create subscription
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="m">
          {createDenied && <AccessDeniedAlert denied={createDenied} />}
          {createError && (
            <Alert
              type="error"
              header="Could not create subscription"
              dismissible
              onDismiss={() => setCreateError(null)}
            >
              {createError}
            </Alert>
          )}
          <FormField label="Topic">
            {topicOptions.length > 0 ? (
              <Select
                placeholder="Select a topic"
                selectedOption={topicOptions.find((o) => o.value === topicName) || null}
                disabled={creating}
                onChange={({ detail }) => setTopicName(detail.selectedOption.value || '')}
                options={topicOptions}
              />
            ) : (
              <Input
                value={topicName}
                disabled={creating}
                placeholder="my-topic"
                onChange={({ detail }) => setTopicName(detail.value)}
              />
            )}
          </FormField>
          <FormField label="Protocol">
            <Select
              selectedOption={
                SNS_PROTOCOLS.find((p) => p.value === protocol) || SNS_PROTOCOLS[0]
              }
              disabled={creating}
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
                  disabled={creating}
                  onChange={({ detail }) => setEndpoint(detail.selectedOption.value || '')}
                  options={queueOptions}
                />
                <Input
                  value={endpoint}
                  disabled={creating}
                  onChange={({ detail }) => setEndpoint(detail.value)}
                  placeholder={`arn:aws:sqs:${region}:${accountId}:my-queue`}
                />
              </SpaceBetween>
            ) : (
              <Input
                value={endpoint}
                disabled={creating}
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

      <Modal
        visible={Boolean(editTarget)}
        size="large"
        onDismiss={() => {
          if (!attrSaving) setEditTarget(null);
        }}
        header="Edit subscription attributes"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button
                wrapText={false}
                disabled={attrSaving}
                onClick={() => setEditTarget(null)}
              >
                Cancel
              </Button>
              <Button
                variant="primary"
                wrapText={false}
                loading={attrSaving}
                disabled={!attrLoaded || attrLoading}
                onClick={() => void handleSaveAttributes()}
              >
                Save changes
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="m">
          {editTarget && (
            <Box fontSize="body-s" color="text-body-secondary">
              <code className="sim-sns-mono-wrap">{editTarget.subscriptionArn}</code>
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
                    No filter policy configured. All messages published to the topic are delivered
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
