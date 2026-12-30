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
import Modal from '@cloudscape-design/components/modal';
import Select, { type SelectProps } from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table from '@cloudscape-design/components/table';
import Tabs from '@cloudscape-design/components/tabs';
import TextFilter from '@cloudscape-design/components/text-filter';
import { api } from '../../api/client';
import type {
  AccessDeniedDetail,
  RdsEventItem,
  RdsEventSubscriptionItem,
  SnsTopicSummary,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';
import { fmtDate, getErrorMessage, isForbidden, rdsStatusType } from './rdsUtils';

const DURATION_OPTIONS: SelectProps.Option[] = [
  { label: 'Last 1 hour (60 min)', value: '60' },
  { label: 'Last 6 hours (360 min)', value: '360' },
  { label: 'Last 24 hours (1440 min)', value: '1440' },
  { label: 'Last 7 days (10080 min)', value: '10080' },
];

const SOURCE_TYPE_OPTIONS: SelectProps.Option[] = [
  { label: 'All source types', value: '' },
  { label: 'db-instance', value: 'db-instance' },
  { label: 'db-cluster', value: 'db-cluster' },
  { label: 'db-snapshot', value: 'db-snapshot' },
  { label: 'db-parameter-group', value: 'db-parameter-group' },
  { label: 'db-security-group', value: 'db-security-group' },
];

const SUB_SOURCE_TYPES: SelectProps.Option[] = [
  { label: 'db-instance', value: 'db-instance' },
  { label: 'db-cluster', value: 'db-cluster' },
  { label: 'db-snapshot', value: 'db-snapshot' },
  { label: 'db-parameter-group', value: 'db-parameter-group' },
];

export default function RdsEventsPage() {
  const { region, activePrincipal, refreshNonce, bumpRefresh, addFlash } = useConsole();

  const ctxGenRef = useRef(0);
  const [activeTab, setActiveTab] = useState('events');

  // Events state
  const [events, setEvents] = useState<RdsEventItem[]>([]);
  const [duration, setDuration] = useState('1440');
  const [sourceTypeFilter, setSourceTypeFilter] = useState('');
  const [eventFilter, setEventFilter] = useState('');
  const [eventsLoading, setEventsLoading] = useState(false);
  const [eventsDenied, setEventsDenied] = useState<AccessDeniedDetail | null>(null);
  const [eventsError, setEventsError] = useState<string | null>(null);

  // Subscriptions state
  const [subscriptions, setSubscriptions] = useState<RdsEventSubscriptionItem[]>([]);
  const [selectedSubs, setSelectedSubs] = useState<RdsEventSubscriptionItem[]>([]);
  const [subFilter, setSubFilter] = useState('');
  const [subsLoading, setSubsLoading] = useState(false);
  const [subsDenied, setSubsDenied] = useState<AccessDeniedDetail | null>(null);
  const [subsError, setSubsError] = useState<string | null>(null);

  // Create subscription modal
  const [createOpen, setCreateOpen] = useState(false);
  const [subName, setSubName] = useState('');
  const [subSourceType, setSubSourceType] = useState('db-instance');
  const [subCategories, setSubCategories] = useState('');
  const [snsTopics, setSnsTopics] = useState<SnsTopicSummary[]>([]);
  const [snsTopicArn, setSnsTopicArn] = useState('');
  const [manualTopicMode, setManualTopicMode] = useState(false);
  const [topicsNote, setTopicsNote] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
  const [createError, setCreateError] = useState<string | null>(null);

  // Delete subscription modal
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [deleting, setDeleting] = useState(false);

  const loadEvents = useCallback(
    async (dur: string, srcType: string) => {
      const gen = ctxGenRef.current;
      setEventsLoading(true);
      setEventsDenied(null);
      setEventsError(null);
      try {
        const qs = new URLSearchParams({ duration: dur });
        if (srcType) qs.set('sourceType', srcType);
        const res = await api.get<{ events: RdsEventItem[] }>(
          `/api/services/rds/events?${qs.toString()}`
        );
        if (gen !== ctxGenRef.current) return;
        setEvents(res.events ?? []);
      } catch (err: unknown) {
        if (gen !== ctxGenRef.current) return;
        setEvents([]);
        if (isForbidden(err) && err.denied) {
          setEventsDenied(err.denied);
        } else {
          setEventsError(getErrorMessage(err, 'Failed to load RDS events.'));
        }
      } finally {
        if (gen === ctxGenRef.current) setEventsLoading(false);
      }
    },
    []
  );

  const loadSubscriptions = useCallback(async () => {
    const gen = ctxGenRef.current;
    setSubsLoading(true);
    setSubsDenied(null);
    setSubsError(null);
    try {
      const res = await api.get<{ subscriptions: RdsEventSubscriptionItem[] }>(
        '/api/services/rds/event-subscriptions'
      );
      if (gen !== ctxGenRef.current) return;
      const list = res.subscriptions ?? [];
      setSubscriptions(list);
      setSelectedSubs((prev) =>
        prev
          .map((p) => list.find((s) => s.subscriptionName === p.subscriptionName))
          .filter((s): s is RdsEventSubscriptionItem => Boolean(s))
      );
    } catch (err: unknown) {
      if (gen !== ctxGenRef.current) return;
      setSubscriptions([]);
      if (isForbidden(err) && err.denied) {
        setSubsDenied(err.denied);
      } else {
        setSubsError(getErrorMessage(err, 'Failed to load event subscriptions.'));
      }
    } finally {
      if (gen === ctxGenRef.current) setSubsLoading(false);
    }
  }, []);

  const loadTopics = useCallback(async () => {
    const gen = ctxGenRef.current;
    setTopicsNote(null);
    try {
      const res = await api.get<{ topics: SnsTopicSummary[] }>('/api/services/sns/topics');
      if (gen !== ctxGenRef.current) return;
      const list = res.topics ?? [];
      setSnsTopics(list);
      if (list.length === 0) setManualTopicMode(true);
    } catch (err: unknown) {
      if (gen !== ctxGenRef.current) return;
      setSnsTopics([]);
      setManualTopicMode(true);
      setTopicsNote(
        isForbidden(err)
          ? 'Could not list SNS topics (access denied). Enter a topic ARN manually.'
          : 'Could not list SNS topics. Enter a topic ARN manually.'
      );
    }
  }, []);

  useEffect(() => {
    ctxGenRef.current += 1;
    setEvents([]);
    setSubscriptions([]);
    setSelectedSubs([]);
    setEventsDenied(null);
    setEventsError(null);
    setSubsDenied(null);
    setSubsError(null);
    setCreateOpen(false);
    setDeleteOpen(false);
    setCreateError(null);
    setManualTopicMode(false);
    setTopicsNote(null);
    void loadEvents(duration, sourceTypeFilter);
    void loadSubscriptions();
    return () => {
      ctxGenRef.current += 1;
    };
  }, [region, activePrincipal.arn, refreshNonce, duration, sourceTypeFilter, loadEvents, loadSubscriptions]);

  const openCreateModal = () => {
    setCreateError(null);
    setSubName('');
    setSnsTopicArn('');
    setSubCategories('');
    setSubSourceType('db-instance');
    setManualTopicMode(false);
    setCreateOpen(true);
    void loadTopics();
  };

  const handleCreateSubscription = async () => {
    setCreateError(null);
    if (!subName.trim() || !snsTopicArn.trim()) {
      setCreateError('Subscription name and SNS topic ARN are required.');
      return;
    }
    const categories = subCategories
      .split(',')
      .map((c) => c.trim())
      .filter(Boolean);

    const gen = ctxGenRef.current;
    setCreating(true);
    try {
      const payload: Record<string, unknown> = {
        subscriptionName: subName.trim(),
        snsTopicArn: snsTopicArn.trim(),
        sourceType: subSourceType,
      };
      if (categories.length > 0) {
        payload.eventCategories = categories;
      }
      await api.post('/api/services/rds/event-subscriptions', payload);
      if (gen !== ctxGenRef.current) return;
      addFlash({
        type: 'success',
        content: `Created event subscription ${subName.trim()}.`,
      });
      setCreateOpen(false);
      bumpRefresh();
    } catch (err: unknown) {
      if (gen !== ctxGenRef.current) return;
      if (isForbidden(err) && err.denied) {
        setCreateOpen(false);
        setSubsDenied(err.denied);
      } else {
        setCreateError(getErrorMessage(err, 'Failed to create event subscription.'));
      }
    } finally {
      if (gen === ctxGenRef.current) setCreating(false);
    }
  };

  const handleDeleteSubscriptions = async () => {
    if (selectedSubs.length === 0) return;
    const gen = ctxGenRef.current;
    setDeleting(true);
    setSubsError(null);
    setSubsDenied(null);
    let deleted = 0;
    try {
      for (const s of selectedSubs) {
        await api.delete(
          `/api/services/rds/event-subscriptions/${encodeURIComponent(s.subscriptionName)}`
        );
        deleted += 1;
      }
      if (gen !== ctxGenRef.current) return;
      addFlash({
        type: 'success',
        content: `Deleted ${deleted} event subscription${deleted === 1 ? '' : 's'}.`,
      });
      setDeleteOpen(false);
      setSelectedSubs([]);
      bumpRefresh();
    } catch (err: unknown) {
      if (gen !== ctxGenRef.current) return;
      setDeleteOpen(false);
      if (isForbidden(err) && err.denied) {
        setSubsDenied(err.denied);
      } else {
        setSubsError(getErrorMessage(err, 'Failed to delete event subscription.'));
      }
      if (deleted > 0) bumpRefresh();
    } finally {
      if (gen === ctxGenRef.current) setDeleting(false);
    }
  };

  const filteredEvents = useMemo(() => {
    const q = eventFilter.trim().toLowerCase();
    if (!q) return events;
    return events.filter(
      (ev) =>
        ev.sourceIdentifier.toLowerCase().includes(q) ||
        ev.sourceType.toLowerCase().includes(q) ||
        ev.message.toLowerCase().includes(q)
    );
  }, [events, eventFilter]);

  const filteredSubs = useMemo(() => {
    const q = subFilter.trim().toLowerCase();
    if (!q) return subscriptions;
    return subscriptions.filter(
      (s) =>
        s.subscriptionName.toLowerCase().includes(q) ||
        s.snsTopicArn.toLowerCase().includes(q) ||
        (s.sourceType ?? '').toLowerCase().includes(q)
    );
  }, [subscriptions, subFilter]);

  const topicOptions: SelectProps.Option[] = useMemo(
    () =>
      snsTopics.map((t) => ({
        label: t.topicName,
        value: t.topicArn,
        description: t.topicArn,
      })),
    [snsTopics]
  );

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Inspect RDS lifecycle events and manage SNS event subscriptions.`}
          actions={
            <SpaceBetween direction="horizontal" size="xs">
              <Button
                wrapText={false}
                loading={eventsLoading || subsLoading}
                onClick={() => {
                  void loadEvents(duration, sourceTypeFilter);
                  void loadSubscriptions();
                }}
              >
                Refresh
              </Button>
              <Button variant="primary" wrapText={false} onClick={openCreateModal}>
                Create event subscription
              </Button>
            </SpaceBetween>
          }
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="rds" size={26} />
            <span>Events &amp; subscriptions</span>
            <Badge color="blue">Modeled</Badge>
          </span>
        </Header>
      }
    >
      <Tabs
        activeTabId={activeTab}
        onChange={({ detail }) => setActiveTab(detail.activeTabId)}
        tabs={[
          {
            id: 'events',
            label: `Events (${events.length})`,
            content: (
              <SpaceBetween size="m">
                {eventsDenied && <AccessDeniedAlert denied={eventsDenied} />}
                {eventsError && (
                  <Alert
                    type="error"
                    header="Events error"
                    dismissible
                    onDismiss={() => setEventsError(null)}
                  >
                    {eventsError}
                  </Alert>
                )}

                <Container>
                  <SpaceBetween direction="horizontal" size="m">
                    <FormField label="Duration">
                      <Select
                        selectedOption={
                          DURATION_OPTIONS.find((o) => o.value === duration) || DURATION_OPTIONS[2]
                        }
                        onChange={({ detail }) => {
                          if (detail.selectedOption.value) {
                            setDuration(detail.selectedOption.value);
                          }
                        }}
                        options={DURATION_OPTIONS}
                      />
                    </FormField>
                    <FormField label="Source type">
                      <Select
                        selectedOption={
                          SOURCE_TYPE_OPTIONS.find((o) => o.value === sourceTypeFilter) ||
                          SOURCE_TYPE_OPTIONS[0]
                        }
                        onChange={({ detail }) => {
                          setSourceTypeFilter(detail.selectedOption.value ?? '');
                        }}
                        options={SOURCE_TYPE_OPTIONS}
                      />
                    </FormField>
                  </SpaceBetween>
                </Container>

                <Table
                  loading={eventsLoading}
                  loadingText="Loading RDS events..."
                  items={filteredEvents}
                  trackBy={(item) =>
                    `${item.sourceIdentifier}-${item.date ?? ''}-${item.message}`
                  }
                  filter={
                    <TextFilter
                      filteringText={eventFilter}
                      onChange={({ detail }) => setEventFilter(detail.filteringText)}
                      filteringPlaceholder="Filter events by source or message"
                    />
                  }
                  empty={
                    <Box textAlign="center" padding="l" color="text-body-secondary">
                      No RDS events matched the current filters in {region}.
                    </Box>
                  }
                  columnDefinitions={[
                    {
                      id: 'time',
                      header: 'Time',
                      minWidth: 170,
                      cell: (ev) => (
                        <span className="sim-rds-nowrap">{fmtDate(ev.date)}</span>
                      ),
                    },
                    {
                      id: 'source',
                      header: 'Source',
                      minWidth: 170,
                      cell: (ev) => <code>{ev.sourceIdentifier || '—'}</code>,
                    },
                    {
                      id: 'type',
                      header: 'Source type',
                      minWidth: 130,
                      cell: (ev) => (
                        <span className="sim-rds-nowrap">{ev.sourceType || '—'}</span>
                      ),
                    },
                    {
                      id: 'categories',
                      header: 'Categories',
                      minWidth: 150,
                      cell: (ev) =>
                        ev.eventCategories?.length > 0 ? ev.eventCategories.join(', ') : '—',
                    },
                    {
                      id: 'message',
                      header: 'Message',
                      minWidth: 280,
                      cell: (ev) => ev.message || '—',
                    },
                  ]}
                />
              </SpaceBetween>
            ),
          },
          {
            id: 'subscriptions',
            label: `Event subscriptions (${subscriptions.length})`,
            content: (
              <SpaceBetween size="m">
                {subsDenied && <AccessDeniedAlert denied={subsDenied} />}
                {subsError && (
                  <Alert
                    type="error"
                    header="Event subscriptions error"
                    dismissible
                    onDismiss={() => setSubsError(null)}
                  >
                    {subsError}
                  </Alert>
                )}

                <Table
                  loading={subsLoading}
                  loadingText="Loading event subscriptions..."
                  selectionType="multi"
                  selectedItems={selectedSubs}
                  onSelectionChange={({ detail }) => setSelectedSubs(detail.selectedItems)}
                  trackBy="subscriptionName"
                  items={filteredSubs}
                  header={
                    <Header
                      variant="h2"
                      counter={`(${subscriptions.length})`}
                      actions={
                        <SpaceBetween direction="horizontal" size="xs">
                          <Button
                            wrapText={false}
                            disabled={selectedSubs.length === 0}
                            onClick={() => setDeleteOpen(true)}
                          >
                            Delete ({selectedSubs.length})
                          </Button>
                          <Button variant="primary" wrapText={false} onClick={openCreateModal}>
                            Create event subscription
                          </Button>
                        </SpaceBetween>
                      }
                    >
                      Event subscriptions
                    </Header>
                  }
                  filter={
                    <TextFilter
                      filteringText={subFilter}
                      onChange={({ detail }) => setSubFilter(detail.filteringText)}
                      filteringPlaceholder="Filter subscriptions"
                    />
                  }
                  empty={
                    <Box textAlign="center" padding="l">
                      <SpaceBetween size="s">
                        <b>No event subscriptions in {region}</b>
                        <Button variant="primary" wrapText={false} onClick={openCreateModal}>
                          Create event subscription
                        </Button>
                      </SpaceBetween>
                    </Box>
                  }
                  columnDefinitions={[
                    {
                      id: 'name',
                      header: 'Name',
                      minWidth: 190,
                      cell: (s) => <code>{s.subscriptionName}</code>,
                    },
                    {
                      id: 'sourceType',
                      header: 'Source type',
                      minWidth: 140,
                      cell: (s) => <span className="sim-rds-nowrap">{s.sourceType || 'all'}</span>,
                    },
                    {
                      id: 'target',
                      header: 'SNS topic ARN',
                      minWidth: 260,
                      cell: (s) => <code>{s.snsTopicArn}</code>,
                    },
                    {
                      id: 'categories',
                      header: 'Event categories',
                      minWidth: 160,
                      cell: (s) =>
                        s.eventCategories?.length > 0 ? s.eventCategories.join(', ') : 'all',
                    },
                    {
                      id: 'status',
                      header: 'Status',
                      minWidth: 120,
                      cell: (s) => (
                        <span className="sim-rds-nowrap">
                          <StatusIndicator type={rdsStatusType(s.status)}>
                            {s.status || (s.enabled ? 'active' : 'inactive')}
                          </StatusIndicator>
                        </span>
                      ),
                    },
                    {
                      id: 'actions',
                      header: 'Actions',
                      minWidth: 110,
                      cell: (s) => (
                        <div className="sim-rds-action-cell">
                          <Button
                            wrapText={false}
                            onClick={() => {
                              setSelectedSubs([s]);
                              setDeleteOpen(true);
                            }}
                          >
                            Delete
                          </Button>
                        </div>
                      ),
                    },
                  ]}
                />
              </SpaceBetween>
            ),
          },
        ]}
      />

      <Modal
        visible={createOpen}
        onDismiss={() => setCreateOpen(false)}
        header="Create event subscription"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button wrapText={false} disabled={creating} onClick={() => setCreateOpen(false)}>
                Cancel
              </Button>
              <Button
                variant="primary"
                wrapText={false}
                loading={creating}
                onClick={() => void handleCreateSubscription()}
              >
                Create
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="m">
          {createError && (
            <Alert
              type="error"
              dismissible
              onDismiss={() => setCreateError(null)}
            >
              {createError}
            </Alert>
          )}
          {topicsNote && <Alert type="info">{topicsNote}</Alert>}

          <FormField label="Subscription name">
            <Input
              value={subName}
              disabled={creating}
              placeholder="db-alerts-sub"
              onChange={({ detail }) => setSubName(detail.value)}
            />
          </FormField>

          {!manualTopicMode && snsTopics.length > 0 ? (
            <FormField
              label="Target SNS topic"
              secondaryControl={
                <Button
                  wrapText={false}
                  disabled={creating}
                  onClick={() => setManualTopicMode(true)}
                >
                  Enter ARN manually
                </Button>
              }
            >
              <Select
                disabled={creating}
                filteringType="auto"
                selectedOption={topicOptions.find((o) => o.value === snsTopicArn) || null}
                onChange={({ detail }) => {
                  if (detail.selectedOption.value) setSnsTopicArn(detail.selectedOption.value);
                }}
                options={topicOptions}
                placeholder="Select an SNS topic"
              />
            </FormField>
          ) : (
            <FormField
              label="Target SNS topic ARN"
              secondaryControl={
                snsTopics.length > 0 ? (
                  <Button
                    wrapText={false}
                    disabled={creating}
                    onClick={() => setManualTopicMode(false)}
                  >
                    Choose from list
                  </Button>
                ) : undefined
              }
            >
              <Input
                value={snsTopicArn}
                disabled={creating}
                placeholder={`arn:aws:sns:${region}:123456789012:rds-alerts`}
                onChange={({ detail }) => setSnsTopicArn(detail.value)}
              />
            </FormField>
          )}

          <FormField label="Source type">
            <Select
              disabled={creating}
              selectedOption={
                SUB_SOURCE_TYPES.find((o) => o.value === subSourceType) || SUB_SOURCE_TYPES[0]
              }
              onChange={({ detail }) => {
                if (detail.selectedOption.value) setSubSourceType(detail.selectedOption.value);
              }}
              options={SUB_SOURCE_TYPES}
            />
          </FormField>

          <FormField
            label="Event categories - optional"
            description="Comma-separated list (e.g. availability, backup, failover). Leave blank for all categories."
          >
            <Input
              value={subCategories}
              disabled={creating}
              placeholder="availability, backup"
              onChange={({ detail }) => setSubCategories(detail.value)}
            />
          </FormField>
        </SpaceBetween>
      </Modal>

      <Modal
        visible={deleteOpen}
        onDismiss={() => setDeleteOpen(false)}
        header="Delete event subscription(s)"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button wrapText={false} onClick={() => setDeleteOpen(false)}>
                Cancel
              </Button>
              <Button
                variant="primary"
                wrapText={false}
                loading={deleting}
                onClick={() => void handleDeleteSubscriptions()}
              >
                Delete
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <Box>
          Delete{' '}
          <strong>{selectedSubs.map((s) => s.subscriptionName).join(', ')}</strong>?
        </Box>
      </Modal>
    </ContentLayout>
  );
}
