import { useEffect, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import ContentLayout from '@cloudscape-design/components/content-layout';
import Header from '@cloudscape-design/components/header';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Table from '@cloudscape-design/components/table';
import TextFilter from '@cloudscape-design/components/text-filter';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type { AccessDeniedDetail, SnsTopicSummary } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';

function getErrorMessage(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message) return err.message;
  return fallback;
}

export default function SnsTopicsPage() {
  const { region, activePrincipal, addFlash, refreshNonce } = useConsole();
  const navigate = useNavigate();
  const [topics, setTopics] = useState<SnsTopicSummary[]>([]);
  const [selected, setSelected] = useState<SnsTopicSummary[]>([]);
  const [filter, setFilter] = useState('');
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const ctxGenRef = useRef(0);
  const reqIdRef = useRef(0);

  const load = async () => {
    const gen = ctxGenRef.current;
    const reqId = ++reqIdRef.current;
    setLoading(true);
    setDenied(null);
    setErrorMsg(null);
    try {
      const res = await api.get<{ topics: SnsTopicSummary[] }>('/api/services/sns/topics');
      if (gen !== ctxGenRef.current || reqId !== reqIdRef.current) return;
      setTopics(res.topics);
      setSelected((prev) => prev.filter((item) => res.topics.some((t) => t.topicName === item.topicName)));
    } catch (e: unknown) {
      if (gen !== ctxGenRef.current || reqId !== reqIdRef.current) return;
      setTopics([]);
      setSelected([]);
      if (e instanceof ApiError && e.status === 403 && e.denied) setDenied(e.denied);
      else setErrorMsg(getErrorMessage(e, 'Failed to load topics.'));
    } finally {
      if (gen === ctxGenRef.current && reqId === reqIdRef.current) {
        setLoading(false);
      }
    }
  };

  useEffect(() => {
    ctxGenRef.current += 1;
    setTopics([]);
    setSelected([]);
    setDenied(null);
    setErrorMsg(null);
    void load();
  }, [region, activePrincipal.arn, refreshNonce]);

  const handleDelete = async () => {
    if (selected.length === 0) return;
    const gen = ctxGenRef.current;
    setBusy(true);
    setDenied(null);
    setErrorMsg(null);
    try {
      for (const t of selected) {
        try {
          await api.delete(`/api/services/sns/topics/${encodeURIComponent(t.topicName)}`);
          if (gen !== ctxGenRef.current) return;
          addFlash({ type: 'success', content: `Deleted topic ${t.topicName}.` });
        } catch (e: unknown) {
          if (gen !== ctxGenRef.current) return;
          if (e instanceof ApiError && e.status === 403 && e.denied) {
            setDenied(e.denied);
            break;
          }
          setErrorMsg(getErrorMessage(e, `Failed to delete ${t.topicName}.`));
        }
      }
      if (gen !== ctxGenRef.current) return;
      setSelected([]);
      void load();
    } finally {
      if (gen === ctxGenRef.current) setBusy(false);
    }
  };

  const filtered = topics.filter((t) => {
    const q = filter.trim().toLowerCase();
    if (!q) return true;
    return t.topicName.toLowerCase().includes(q) || t.topicArn.toLowerCase().includes(q);
  });

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Live Moto-backed pub/sub topics with SQS fan-out.`}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="sns" size={28} />
            <span>Topics</span>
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
          selectionType="multi"
          selectedItems={selected}
          onSelectionChange={({ detail }) => setSelected(detail.selectedItems)}
          trackBy="topicArn"
          loading={loading}
          loadingText="Loading topics..."
          header={
            <Header
              variant="h2"
              counter={selected.length > 0 ? `(${selected.length}/${topics.length})` : `(${topics.length})`}
              actions={
                <SpaceBetween direction="horizontal" size="xs">
                  <Button
                    iconName="refresh"
                    ariaLabel="Refresh topics"
                    wrapText={false}
                    loading={loading}
                    onClick={() => void load()}
                  />
                  <Button
                    wrapText={false}
                    loading={busy}
                    disabled={selected.length === 0}
                    onClick={() => void handleDelete()}
                  >
                    Delete
                  </Button>
                  <Button
                    wrapText={false}
                    disabled={selected.length !== 1 || busy}
                    onClick={() =>
                      selected[0] &&
                      navigate(`/sns/topics/${encodeURIComponent(selected[0].topicName)}?tab=publish`)
                    }
                  >
                    Publish message
                  </Button>
                  <Button
                    variant="primary"
                    wrapText={false}
                    onClick={() => navigate('/sns/topics/create')}
                  >
                    Create topic
                  </Button>
                </SpaceBetween>
              }
            >
              Topics
            </Header>
          }
          filter={
            <TextFilter
              filteringText={filter}
              onChange={({ detail }) => setFilter(detail.filteringText)}
              filteringPlaceholder="Search topics"
            />
          }
          items={filtered}
          columnDefinitions={[
            {
              id: 'name',
              header: 'Name',
              minWidth: 220,
              cell: (t) => (
                <button
                  type="button"
                  className="sim-underlined-link"
                  onClick={() => navigate(`/sns/topics/${encodeURIComponent(t.topicName)}`)}
                >
                  {t.topicName}
                </button>
              ),
            },
            { id: 'type', header: 'Type', minWidth: 110, cell: (t) => (t.isFifo ? 'FIFO' : 'Standard') },
            { id: 'arn', header: 'ARN', minWidth: 380, cell: (t) => <code className="sim-sns-mono-wrap">{t.topicArn}</code> },
            { id: 'subs', header: 'Subscriptions', minWidth: 140, cell: (t) => (t.subscriptionCount != null ? String(t.subscriptionCount) : '-') },
          ]}
          empty={
            <div className="sim-empty-centered">
              <strong>No topics</strong>
              <Box color="text-body-secondary">To get started, create a topic.</Box>
              <Button
                variant="primary"
                wrapText={false}
                onClick={() => navigate('/sns/topics/create')}
              >
                Create topic
              </Button>
            </div>
          }
        />
      </SpaceBetween>
    </ContentLayout>
  );
}
