import { useEffect, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import ButtonDropdown from '@cloudscape-design/components/button-dropdown';
import ContentLayout from '@cloudscape-design/components/content-layout';
import Header from '@cloudscape-design/components/header';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Table from '@cloudscape-design/components/table';
import TextFilter from '@cloudscape-design/components/text-filter';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type { AccessDeniedDetail, SqsQueueItem } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';

function getErrorMessage(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message) return err.message;
  return fallback;
}

function formatDlq(q: SqsQueueItem): string {
  if (!q.redrivePolicy) return '-';
  if (typeof q.redrivePolicy === 'string') return q.redrivePolicy;
  const arn = q.redrivePolicy.deadLetterTargetArn || '';
  return arn ? arn.split(':').pop() || arn : '-';
}

function formatCreated(ts: string | null): string {
  if (!ts) return '-';
  const n = Number(ts);
  if (!Number.isNaN(n) && n > 1000000) {
    return new Date(n * 1000).toISOString().replace('T', ' ').slice(0, 19) + 'Z';
  }
  return ts;
}

export default function SqsQueuesPage() {
  const { region, activePrincipal, addFlash, refreshNonce } = useConsole();
  const navigate = useNavigate();
  const [queues, setQueues] = useState<SqsQueueItem[]>([]);
  const [selected, setSelected] = useState<SqsQueueItem[]>([]);
  const [prefix, setPrefix] = useState('');
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const isFirstPrefixEffect = useRef(true);
  const ctxGenRef = useRef(0);
  const reqIdRef = useRef(0);

  const load = async (searchPrefix = prefix) => {
    const gen = ctxGenRef.current;
    const reqId = ++reqIdRef.current;
    setLoading(true);
    setDenied(null);
    setErrorMsg(null);
    try {
      const qs = searchPrefix.trim() ? `?prefix=${encodeURIComponent(searchPrefix.trim())}` : '';
      const res = await api.get<{ queues: SqsQueueItem[] }>(`/api/services/sqs/queues${qs}`);
      if (gen !== ctxGenRef.current || reqId !== reqIdRef.current) return;
      setQueues(res.queues);
      setSelected((prev) => prev.filter((item) => res.queues.some((q) => q.queueName === item.queueName)));
    } catch (e: unknown) {
      if (gen !== ctxGenRef.current || reqId !== reqIdRef.current) return;
      setQueues([]);
      setSelected([]);
      if (e instanceof ApiError && e.status === 403 && e.denied) setDenied(e.denied);
      else setErrorMsg(getErrorMessage(e, 'Failed to load queues.'));
    } finally {
      if (gen === ctxGenRef.current && reqId === reqIdRef.current) {
        setLoading(false);
      }
    }
  };

  useEffect(() => {
    ctxGenRef.current += 1;
    setQueues([]);
    setSelected([]);
    setDenied(null);
    setErrorMsg(null);
    void load(prefix);
  }, [region, activePrincipal.arn, refreshNonce]);

  useEffect(() => {
    if (isFirstPrefixEffect.current) {
      isFirstPrefixEffect.current = false;
      return;
    }
    const timer = window.setTimeout(() => {
      void load(prefix);
    }, 200);
    return () => window.clearTimeout(timer);
  }, [prefix]);

  const handleDelete = async () => {
    if (selected.length === 0) return;
    const gen = ctxGenRef.current;
    setBusy(true);
    setDenied(null);
    setErrorMsg(null);
    try {
      for (const q of selected) {
        try {
          await api.delete(`/api/services/sqs/queues/${encodeURIComponent(q.queueName)}`);
          if (gen !== ctxGenRef.current) return;
          addFlash({ type: 'success', content: `Deleted queue ${q.queueName}.` });
        } catch (e: unknown) {
          if (gen !== ctxGenRef.current) return;
          if (e instanceof ApiError && e.status === 403 && e.denied) {
            setDenied(e.denied);
            break;
          }
          setErrorMsg(getErrorMessage(e, `Failed to delete ${q.queueName}.`));
        }
      }
      if (gen !== ctxGenRef.current) return;
      setSelected([]);
      void load(prefix);
    } finally {
      if (gen === ctxGenRef.current) setBusy(false);
    }
  };

  const handlePurge = async () => {
    if (selected.length !== 1) return;
    const q = selected[0];
    const gen = ctxGenRef.current;
    setBusy(true);
    setDenied(null);
    setErrorMsg(null);
    try {
      await api.post(`/api/services/sqs/queues/${encodeURIComponent(q.queueName)}/purge`);
      if (gen !== ctxGenRef.current) return;
      addFlash({ type: 'success', content: `Purged queue ${q.queueName}.` });
      void load(prefix);
    } catch (e: unknown) {
      if (gen !== ctxGenRef.current) return;
      if (e instanceof ApiError && e.status === 403 && e.denied) setDenied(e.denied);
      else setErrorMsg(getErrorMessage(e, 'Purge failed.'));
    } finally {
      if (gen === ctxGenRef.current) setBusy(false);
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
            <span>Queues</span>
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

        <Table
          wrapLines
          selectionType="multi"
          selectedItems={selected}
          onSelectionChange={({ detail }) => setSelected(detail.selectedItems)}
          trackBy="queueName"
          loading={loading}
          loadingText="Loading queues..."
          header={
            <Header
              variant="h2"
              counter={selected.length > 0 ? `(${selected.length}/${queues.length})` : `(${queues.length})`}
              actions={
                <SpaceBetween direction="horizontal" size="xs">
                  <Button
                    iconName="refresh"
                    ariaLabel="Refresh queues"
                    wrapText={false}
                    loading={loading}
                    onClick={() => void load(prefix)}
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
                      navigate(`/sqs/queues/${encodeURIComponent(selected[0].queueName)}?tab=messages`)
                    }
                  >
                    Send and receive messages
                  </Button>
                  <ButtonDropdown
                    disabled={selected.length !== 1 || busy}
                    items={[{ id: 'purge', text: 'Purge' }]}
                    onItemClick={({ detail }) => {
                      if (detail.id === 'purge') void handlePurge();
                    }}
                  >
                    Actions
                  </ButtonDropdown>
                  <Button
                    variant="primary"
                    wrapText={false}
                    onClick={() => navigate('/sqs/queues/create')}
                  >
                    Create queue
                  </Button>
                </SpaceBetween>
              }
            >
              Queues
            </Header>
          }
          filter={
            <TextFilter
              filteringText={prefix}
              onChange={({ detail }) => setPrefix(detail.filteringText)}
              filteringPlaceholder="Search queues by prefix"
            />
          }
          items={queues}
          columnDefinitions={[
            {
              id: 'name',
              header: 'Name',
              minWidth: 170,
              width: 200,
              cell: (q) => (
                <button
                  type="button"
                  className="sim-underlined-link"
                  style={{
                    maxWidth: 155,
                    overflow: 'hidden',
                    textOverflow: 'ellipsis',
                    whiteSpace: 'nowrap',
                    display: 'inline-block',
                  }}
                  title={q.queueName}
                  onClick={() => navigate(`/sqs/queues/${encodeURIComponent(q.queueName)}`)}
                >
                  {q.queueName}
                </button>
              ),
            },
            { id: 'type', header: 'Type', minWidth: 85, width: 95, cell: (q) => (q.isFifo ? 'FIFO' : 'Standard') },
            { id: 'created', header: 'Created', minWidth: 145, width: 165, cell: (q) => formatCreated(q.createdTimestamp) },
            { id: 'avail', header: 'Messages available', minWidth: 110, width: 125, cell: (q) => (q.approximateNumberOfMessages != null ? String(q.approximateNumberOfMessages) : '-') },
            { id: 'inflight', header: 'Messages in flight', minWidth: 110, width: 125, cell: (q) => (q.approximateNumberOfMessagesNotVisible != null ? String(q.approximateNumberOfMessagesNotVisible) : '-') },
            { id: 'vt', header: 'Visibility timeout', minWidth: 105, width: 120, cell: (q) => (q.visibilityTimeout != null ? `${q.visibilityTimeout}s` : '-') },
            {
              id: 'dlq',
              header: 'DLQ',
              minWidth: 120,
              width: 150,
              cell: (q) => {
                const dlq = formatDlq(q);
                return (
                  <span
                    className="sim-arn-ellipsis"
                    style={{ maxWidth: 115, fontSize: 'inherit' }}
                    title={dlq}
                  >
                    {dlq}
                  </span>
                );
              },
            },
          ]}
          empty={
            <div className="sim-empty-centered">
              <strong>No queues</strong>
              <Box color="text-body-secondary">You do not have any SQS queues in {region}.</Box>
              <Button
                variant="primary"
                wrapText={false}
                onClick={() => navigate('/sqs/queues/create')}
              >
                Create queue
              </Button>
            </div>
          }
        />
      </SpaceBetween>
    </ContentLayout>
  );
}
