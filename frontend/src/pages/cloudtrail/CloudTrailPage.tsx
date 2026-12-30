import { useEffect, useState } from 'react';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import Header from '@cloudscape-design/components/header';
import KeyValuePairs from '@cloudscape-design/components/key-value-pairs';
import Select from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table from '@cloudscape-design/components/table';
import Tabs from '@cloudscape-design/components/tabs';
import TextFilter from '@cloudscape-design/components/text-filter';
import { api } from '../../api/client';
import type { CloudTrailEvent, CloudTrailStats } from '../../api/types';
import { useConsole } from '../../state/ConsoleContext';
import ServiceIcon from '../../components/ServiceIcon';

export default function CloudTrailPage() {
  const { refreshNonce, addFlash, setSplitPanelOpen, setSplitPanelTab } = useConsole();
  const [events, setEvents] = useState<CloudTrailEvent[]>([]);
  const [stats, setStats] = useState<CloudTrailStats | null>(null);
  const [selected, setSelected] = useState<CloudTrailEvent[]>([]);
  const [search, setSearch] = useState('');
  const [decisionFilter, setDecisionFilter] = useState('');
  const [sourceFilter, setSourceFilter] = useState('');

  const load = async () => {
    const params = new URLSearchParams({ limit: '150' });
    if (search.trim()) params.set('search', search.trim());
    if (decisionFilter) params.set('decision', decisionFilter);
    if (sourceFilter) params.set('requestSource', sourceFilter);
    try {
      const res = await api.get<{ events: CloudTrailEvent[]; stats: CloudTrailStats }>(
        `/api/services/cloudtrail/events?${params.toString()}`
      );
      setEvents(res.events);
      setStats(res.stats);
      setSelected((prev) =>
        prev
          .map((item) => res.events.find((e) => e.eventId === item.eventId))
          .filter((e): e is CloudTrailEvent => Boolean(e))
      );
    } catch (e: any) {
      addFlash({
        type: 'error',
        header: 'Failed to load CloudTrail events',
        content: e?.message || 'Could not fetch event history.',
      });
    }
  };

  useEffect(() => {
    load();
  }, [decisionFilter, sourceFilter, refreshNonce]);

  const activeEvent = selected[0] || null;

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={
            stats
              ? `Total: ${stats.totalEvents} • Allowed: ${stats.allowedEvents} • Denied: ${stats.deniedEvents}`
              : 'Audit log across Console UI and external AWS CLI / CloudShell calls.'
          }
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="cloudtrail" size={28} />
            <span>Event history</span>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="m">
        <Table
          selectionType="multi"
          selectedItems={selected}
          onSelectionChange={({ detail }) => setSelected(detail.selectedItems)}
          trackBy="eventId"
          header={
            <Header
              variant="h2"
              counter={selected.length ? `(${selected.length}/${events.length})` : `(${events.length})`}
              actions={
                <SpaceBetween direction="horizontal" size="xs">
                  <Button iconName="refresh" ariaLabel="Refresh events" onClick={load} />
                  <Button
                    disabled={!activeEvent?.traceId}
                    onClick={() => {
                      setSplitPanelTab('trace');
                      setSplitPanelOpen(true);
                    }}
                  >
                    Open IAM Trace
                  </Button>
                </SpaceBetween>
              }
            >
              Event history
            </Header>
          }
          filter={
            <SpaceBetween direction="horizontal" size="s">
              <TextFilter
                filteringText={search}
                onChange={({ detail }) => setSearch(detail.filteringText)}
                filteringPlaceholder="Search event name, principal, resource..."
              />
              <Select
                selectedOption={{
                  label: decisionFilter || 'All decisions',
                  value: decisionFilter,
                }}
                onChange={({ detail }) => setDecisionFilter(detail.selectedOption.value || '')}
                options={[
                  { label: 'All decisions', value: '' },
                  { label: 'ALLOWED', value: 'ALLOWED' },
                  { label: 'EXPLICIT_DENY', value: 'EXPLICIT_DENY' },
                  { label: 'IMPLICIT_DENY', value: 'IMPLICIT_DENY' },
                ]}
              />
              <Select
                selectedOption={{
                  label: sourceFilter || 'All sources',
                  value: sourceFilter,
                }}
                onChange={({ detail }) => setSourceFilter(detail.selectedOption.value || '')}
                options={[
                  { label: 'All sources', value: '' },
                  { label: 'console', value: 'console' },
                  { label: 'cli', value: 'cli' },
                ]}
              />
              <Button onClick={load}>Filter</Button>
            </SpaceBetween>
          }
          items={events}
          columnDefinitions={[
            {
              id: 'name',
              header: 'Event name',
              cell: (e) => (
                <button
                  type="button"
                  className="sim-underlined-link"
                  onClick={(ev) => {
                    ev.stopPropagation();
                    setSelected([e]);
                  }}
                >
                  {e.eventName}
                </button>
              ),
            },
            { id: 'time', header: 'Event time', cell: (e) => e.eventTime },
            { id: 'source', header: 'Event source', cell: (e) => e.eventSource },
            { id: 'user', header: 'User name', cell: (e) => e.principalName },
            { id: 'via', header: 'Via', cell: (e) => e.requestSource },
            {
              id: 'decision',
              header: 'Decision',
              cell: (e) => (
                <StatusIndicator
                  type={
                    e.decision === 'ALLOWED'
                      ? 'success'
                      : e.decision === 'EXPLICIT_DENY'
                      ? 'error'
                      : 'warning'
                  }
                >
                  {e.decision}
                </StatusIndicator>
              ),
            },
            { id: 'err', header: 'Error code', cell: (e) => e.errorCode || '-' },
            { id: 'region', header: 'AWS region', cell: (e) => e.awsRegion },
          ]}
          empty="No CloudTrail events recorded yet."
        />

        {activeEvent && (
          <Container
            header={
              <Header
                variant="h2"
                description={`${activeEvent.eventSource} • ${activeEvent.eventTime}`}
              >
                {activeEvent.eventName}
              </Header>
            }
          >
            <Tabs
              tabs={[
                {
                  id: 'summary',
                  label: 'Event summary',
                  content: (
                    <KeyValuePairs
                      columns={3}
                      items={[
                        { label: 'Event ID', value: <code>{activeEvent.eventId}</code> },
                        { label: 'Event name', value: activeEvent.eventName },
                        { label: 'Event source', value: activeEvent.eventSource },
                        { label: 'Principal ARN', value: <code>{activeEvent.principalArn}</code> },
                        { label: 'Resource ARN', value: <code>{activeEvent.resourceArn || '-'}</code> },
                        {
                          label: 'Decision',
                          value: (
                            <StatusIndicator
                              type={
                                activeEvent.decision === 'ALLOWED'
                                  ? 'success'
                                  : activeEvent.decision === 'EXPLICIT_DENY'
                                  ? 'error'
                                  : 'warning'
                              }
                            >
                              {activeEvent.decision}
                            </StatusIndicator>
                          ),
                        },
                        { label: 'Error code', value: activeEvent.errorCode || '-' },
                        { label: 'Trace ID', value: <code>{activeEvent.traceId || 'n/a'}</code> },
                        { label: 'Region', value: activeEvent.awsRegion },
                      ]}
                    />
                  ),
                },
                {
                  id: 'json',
                  label: 'Event record (JSON)',
                  content: (
                    <Box>
                      <pre className="sim-log-pre">
                        {JSON.stringify(activeEvent.rawEvent, null, 2)}
                      </pre>
                    </Box>
                  ),
                },
              ]}
            />
          </Container>
        )}
      </SpaceBetween>
    </ContentLayout>
  );
}
