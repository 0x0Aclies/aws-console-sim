import { useCallback, useEffect, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Spinner from '@cloudscape-design/components/spinner';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type {
  AccessDeniedDetail,
  SnsPlatformApplicationItem,
  SnsSubscriptionItem,
  SnsTopicSummary,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';
import { getErrorMessage } from './snsUtils';

type TileStatus = 'idle' | 'loading' | 'loaded' | 'denied' | 'error';

interface OverviewMetric {
  count: number | null;
  status: TileStatus;
  error: string | null;
}

const INITIAL_METRIC: OverviewMetric = {
  count: null,
  status: 'idle',
  error: null,
};

export default function SnsDashboardPage() {
  const navigate = useNavigate();
  const { region, activePrincipal, refreshNonce } = useConsole();

  const ctxGenRef = useRef(0);
  const reqIdRef = useRef(0);

  const [quickTopicName, setQuickTopicName] = useState('');
  const [topicsMetric, setTopicsMetric] = useState<OverviewMetric>(INITIAL_METRIC);
  const [subsMetric, setSubsMetric] = useState<OverviewMetric>(INITIAL_METRIC);
  const [appsMetric, setAppsMetric] = useState<OverviewMetric>(INITIAL_METRIC);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [loading, setLoading] = useState(false);

  const loadOverview = useCallback(async () => {
    const gen = ctxGenRef.current;
    const reqId = ++reqIdRef.current;
    setLoading(true);
    setDenied(null);
    setTopicsMetric({ count: null, status: 'loading', error: null });
    setSubsMetric({ count: null, status: 'loading', error: null });
    setAppsMetric({ count: null, status: 'loading', error: null });

    const [topicsRes, subsRes, appsRes] = await Promise.allSettled([
      api.get<{ topics: SnsTopicSummary[] }>('/api/services/sns/topics'),
      api.get<{ subscriptions: SnsSubscriptionItem[] }>('/api/services/sns/subscriptions'),
      api.get<{ platformApplications: SnsPlatformApplicationItem[] }>(
        '/api/services/sns/platform-applications'
      ),
    ]);

    if (gen !== ctxGenRef.current || reqId !== reqIdRef.current) return;

    let firstDenied: AccessDeniedDetail | null = null;

    if (topicsRes.status === 'fulfilled') {
      setTopicsMetric({
        count: Array.isArray(topicsRes.value.topics) ? topicsRes.value.topics.length : 0,
        status: 'loaded',
        error: null,
      });
    } else {
      const err: unknown = topicsRes.reason;
      if (err instanceof ApiError && err.status === 403) {
        if (err.denied && !firstDenied) firstDenied = err.denied;
        setTopicsMetric({ count: null, status: 'denied', error: 'Permission denied' });
      } else {
        setTopicsMetric({
          count: null,
          status: 'error',
          error: getErrorMessage(err, 'Failed to load topics'),
        });
      }
    }

    if (subsRes.status === 'fulfilled') {
      setSubsMetric({
        count: Array.isArray(subsRes.value.subscriptions)
          ? subsRes.value.subscriptions.length
          : 0,
        status: 'loaded',
        error: null,
      });
    } else {
      const err: unknown = subsRes.reason;
      if (err instanceof ApiError && err.status === 403) {
        if (err.denied && !firstDenied) firstDenied = err.denied;
        setSubsMetric({ count: null, status: 'denied', error: 'Permission denied' });
      } else {
        setSubsMetric({
          count: null,
          status: 'error',
          error: getErrorMessage(err, 'Failed to load subscriptions'),
        });
      }
    }

    if (appsRes.status === 'fulfilled') {
      setAppsMetric({
        count: Array.isArray(appsRes.value.platformApplications)
          ? appsRes.value.platformApplications.length
          : 0,
        status: 'loaded',
        error: null,
      });
    } else {
      const err: unknown = appsRes.reason;
      if (err instanceof ApiError && err.status === 403) {
        if (err.denied && !firstDenied) firstDenied = err.denied;
        setAppsMetric({ count: null, status: 'denied', error: 'Permission denied' });
      } else {
        setAppsMetric({
          count: null,
          status: 'error',
          error: getErrorMessage(err, 'Failed to load platform applications'),
        });
      }
    }

    setDenied(firstDenied);
    setLoading(false);
  }, []);

  useEffect(() => {
    ctxGenRef.current += 1;
    setTopicsMetric(INITIAL_METRIC);
    setSubsMetric(INITIAL_METRIC);
    setAppsMetric(INITIAL_METRIC);
    setDenied(null);
    void loadOverview();
  }, [region, activePrincipal.arn, refreshNonce, loadOverview]);

  const handleNextStep = () => {
    const trimmed = quickTopicName.trim();
    if (trimmed) {
      navigate(`/sns/topics/create?name=${encodeURIComponent(trimmed)}`);
    } else {
      navigate('/sns/topics/create');
    }
  };

  const renderSublabel = (metric: OverviewMetric, defaultText: string) => {
    if (metric.status === 'loading') return 'Loading...';
    if (metric.status === 'denied') return 'Permission denied';
    if (metric.status === 'error') return metric.error || 'Unavailable';
    return defaultText;
  };

  const nonDeniedErrors = [
    topicsMetric.status === 'error' ? `Topics: ${topicsMetric.error}` : null,
    subsMetric.status === 'error' ? `Subscriptions: ${subsMetric.error}` : null,
    appsMetric.status === 'error' ? `Platform applications: ${appsMetric.error}` : null,
  ].filter((item): item is string => Boolean(item));

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Fully managed pub/sub messaging for microservices, distributed systems, and mobile push notifications.`}
          actions={
            <SpaceBetween direction="horizontal" size="xs">
              <Button
                iconName="refresh"
                ariaLabel="Refresh SNS overview"
                wrapText={false}
                loading={loading}
                onClick={() => void loadOverview()}
              />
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
          <span className="sim-service-heading">
            <ServiceIcon serviceId="sns" size={28} />
            <span>Amazon Simple Notification Service</span>
            <Badge color="green">Live</Badge>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="l">
        {denied && <AccessDeniedAlert denied={denied} />}
        {nonDeniedErrors.length > 0 && (
          <Alert type="warning" header="Some overview metrics could not be loaded">
            <SpaceBetween size="xxs">
              {nonDeniedErrors.map((msg) => (
                <div key={msg}>{msg}</div>
              ))}
            </SpaceBetween>
          </Alert>
        )}

        <div className="sim-sns-hero-grid">
          <div className="sim-sns-hero-card">
            <SpaceBetween size="xs">
              <span className="sim-sns-hero-eyebrow">Application Integration</span>
              <h2 className="sim-sns-hero-title">
                Send messages from publishers to subscribers reliably at scale
              </h2>
              <p className="sim-sns-hero-desc">
                Create Standard or FIFO topics in this Moto-backed local sandbox, fan out events
                to Amazon SQS queues, configure subscription filter policies and raw message
                delivery, and manage mobile push platform applications.
              </p>
            </SpaceBetween>
            <SpaceBetween direction="horizontal" size="xs">
              <Button wrapText={false} onClick={() => navigate('/sns/topics')}>
                View topics
              </Button>
              <Button wrapText={false} onClick={() => navigate('/sns/subscriptions')}>
                Manage subscriptions
              </Button>
              <Button
                wrapText={false}
                onClick={() => navigate('/sns/mobile/push-notifications')}
              >
                Push notifications
              </Button>
            </SpaceBetween>
          </div>

          <Container
            header={
              <Header
                variant="h2"
                description="Start a new Standard or FIFO topic with an optional name prefill."
              >
                Create topic
              </Header>
            }
          >
            <form
              onSubmit={(e) => {
                e.preventDefault();
                handleNextStep();
              }}
            >
              <SpaceBetween size="m">
                <FormField
                  label="Topic name"
                  description="You can choose Standard or FIFO, KMS encryption, access policy, and tags on the next step."
                >
                  <Input
                    value={quickTopicName}
                    placeholder="order-notifications"
                    onChange={({ detail }) => setQuickTopicName(detail.value)}
                  />
                </FormField>
                <Box>
                  <Button variant="primary" formAction="submit" wrapText={false}>
                    Next step
                  </Button>
                </Box>
              </SpaceBetween>
            </form>
          </Container>
        </div>

        <Container
          header={
            <Header
              variant="h2"
              description={`Live resource counts in ${region}. Tiles fail closed when your active principal lacks list permissions.`}
            >
              Service overview
            </Header>
          }
        >
          <div className="sim-sns-overview-grid">
            <button
              type="button"
              className="sim-sns-stat-tile"
              disabled={topicsMetric.status === 'denied'}
              onClick={() => navigate('/sns/topics')}
            >
              <span className="sim-sns-stat-label">Topics</span>
              <span className="sim-sns-stat-num">
                {topicsMetric.status === 'loading' ? (
                  <Spinner />
                ) : topicsMetric.count === null ? (
                  '—'
                ) : (
                  topicsMetric.count
                )}
              </span>
              <span
                className={`sim-sns-stat-sub${topicsMetric.status === 'denied' ? ' is-denied' : ''}`}
              >
                {renderSublabel(topicsMetric, 'Manage Standard and FIFO topics')}
              </span>
            </button>

            <button
              type="button"
              className="sim-sns-stat-tile"
              disabled={subsMetric.status === 'denied'}
              onClick={() => navigate('/sns/subscriptions')}
            >
              <span className="sim-sns-stat-label">Subscriptions</span>
              <span className="sim-sns-stat-num">
                {subsMetric.status === 'loading' ? (
                  <Spinner />
                ) : subsMetric.count === null ? (
                  '—'
                ) : (
                  subsMetric.count
                )}
              </span>
              <span
                className={`sim-sns-stat-sub${subsMetric.status === 'denied' ? ' is-denied' : ''}`}
              >
                {renderSublabel(subsMetric, 'Inspect endpoints & filter policies')}
              </span>
            </button>

            <button
              type="button"
              className="sim-sns-stat-tile"
              disabled={appsMetric.status === 'denied'}
              onClick={() => navigate('/sns/mobile/push-notifications')}
            >
              <span className="sim-sns-stat-label">Platform applications</span>
              <span className="sim-sns-stat-num">
                {appsMetric.status === 'loading' ? (
                  <Spinner />
                ) : appsMetric.count === null ? (
                  '—'
                ) : (
                  appsMetric.count
                )}
              </span>
              <span
                className={`sim-sns-stat-sub${appsMetric.status === 'denied' ? ' is-denied' : ''}`}
              >
                {renderSublabel(appsMetric, 'Mobile push notification apps')}
              </span>
            </button>
          </div>
        </Container>

        <Container header={<Header variant="h2">Quick navigation</Header>}>
          <div className="sim-sns-quick-links">
            <div className="sim-sns-quick-link-card">
              <Box fontWeight="bold">Topics</Box>
              <Box fontSize="body-s" color="text-body-secondary">
                Create, edit access and delivery policies, tag, publish, and fan out messages.
              </Box>
              <Box>
                <Button variant="inline-link" onClick={() => navigate('/sns/topics')}>
                  Open Topics
                </Button>
              </Box>
            </div>
            <div className="sim-sns-quick-link-card">
              <Box fontWeight="bold">Subscriptions</Box>
              <Box fontSize="body-s" color="text-body-secondary">
                Browse all subscriptions, configure filter policies and raw message delivery, or
                unsubscribe.
              </Box>
              <Box>
                <Button variant="inline-link" onClick={() => navigate('/sns/subscriptions')}>
                  Open Subscriptions
                </Button>
              </Box>
            </div>
            <div className="sim-sns-quick-link-card">
              <Box fontWeight="bold">Push notifications</Box>
              <Box fontSize="body-s" color="text-body-secondary">
                Register and remove synthetic mobile push platform applications (GCM/FCM, APNS,
                ADM, WNS).
              </Box>
              <Box>
                <Button
                  variant="inline-link"
                  onClick={() => navigate('/sns/mobile/push-notifications')}
                >
                  Open Push notifications
                </Button>
              </Box>
            </div>
          </div>
        </Container>
      </SpaceBetween>
    </ContentLayout>
  );
}
