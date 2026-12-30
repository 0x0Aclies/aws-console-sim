import { useCallback, useEffect, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import Header from '@cloudscape-design/components/header';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Spinner from '@cloudscape-design/components/spinner';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type {
  AccessDeniedDetail,
  DynamoBackupsResponse,
  DynamoTableItem,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';
import { getErrorMessage } from './dynamodbUtils';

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

export default function DynamoDbDashboardPage() {
  const navigate = useNavigate();
  const { region, activePrincipal, refreshNonce } = useConsole();

  const ctxGenRef = useRef(0);
  const reqIdRef = useRef(0);

  const [tablesMetric, setTablesMetric] = useState<OverviewMetric>(INITIAL_METRIC);
  const [backupsMetric, setBackupsMetric] = useState<OverviewMetric>(INITIAL_METRIC);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [loading, setLoading] = useState(false);

  const loadOverview = useCallback(async () => {
    const gen = ctxGenRef.current;
    const reqId = ++reqIdRef.current;
    setLoading(true);
    setDenied(null);
    setTablesMetric({ count: null, status: 'loading', error: null });
    setBackupsMetric({ count: null, status: 'loading', error: null });

    const [tablesRes, backupsRes] = await Promise.allSettled([
      api.get<{ tables: DynamoTableItem[] }>('/api/services/dynamodb/tables'),
      api.get<DynamoBackupsResponse>('/api/services/dynamodb/backups'),
    ]);

    if (gen !== ctxGenRef.current || reqId !== reqIdRef.current) return;

    let firstDenied: AccessDeniedDetail | null = null;

    if (tablesRes.status === 'fulfilled') {
      const list = Array.isArray(tablesRes.value.tables) ? tablesRes.value.tables : [];
      setTablesMetric({ count: list.length, status: 'loaded', error: null });
    } else {
      const err: unknown = tablesRes.reason;
      if (err instanceof ApiError && err.status === 403) {
        if (err.denied && !firstDenied) firstDenied = err.denied;
        setTablesMetric({ count: null, status: 'denied', error: 'Permission denied' });
      } else {
        setTablesMetric({
          count: null,
          status: 'error',
          error: getErrorMessage(err, 'Failed to load tables'),
        });
      }
    }

    if (backupsRes.status === 'fulfilled') {
      const list = Array.isArray(backupsRes.value.backups) ? backupsRes.value.backups : [];
      setBackupsMetric({ count: list.length, status: 'loaded', error: null });
    } else {
      const err: unknown = backupsRes.reason;
      if (err instanceof ApiError && err.status === 403) {
        if (err.denied && !firstDenied) firstDenied = err.denied;
        setBackupsMetric({ count: null, status: 'denied', error: 'Permission denied' });
      } else {
        setBackupsMetric({
          count: null,
          status: 'error',
          error: getErrorMessage(err, 'Failed to load backups'),
        });
      }
    }

    setDenied(firstDenied);
    setLoading(false);
  }, []);

  useEffect(() => {
    ctxGenRef.current += 1;
    setTablesMetric(INITIAL_METRIC);
    setBackupsMetric(INITIAL_METRIC);
    setDenied(null);
    void loadOverview();
  }, [region, activePrincipal.arn, refreshNonce, loadOverview]);

  const renderMetricSub = (metric: OverviewMetric, fallback: string) => {
    if (metric.status === 'loading') return 'Loading...';
    if (metric.status === 'denied') return 'Permission denied';
    if (metric.status === 'error') return metric.error || 'Unavailable';
    return fallback;
  };

  const nonDeniedErrors = [
    tablesMetric.status === 'error' ? `Tables: ${tablesMetric.error}` : null,
    backupsMetric.status === 'error' ? `Backups: ${backupsMetric.error}` : null,
  ].filter((msg): msg is string => Boolean(msg));

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Serverless NoSQL database for fast, predictable key-value and document workloads.`}
          actions={
            <SpaceBetween direction="horizontal" size="xs">
              <Button
                iconName="refresh"
                ariaLabel="Refresh DynamoDB overview"
                wrapText={false}
                loading={loading}
                onClick={() => void loadOverview()}
              />
              <Button
                variant="primary"
                wrapText={false}
                onClick={() => navigate('/dynamodb/tables/create')}
              >
                Create table
              </Button>
            </SpaceBetween>
          }
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="dynamodb" size={28} />
            <span>Amazon DynamoDB</span>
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

        <div className="sim-ddb-hero-grid">
          <div className="sim-ddb-hero-card">
            <SpaceBetween size="xs">
              <span className="sim-ddb-hero-eyebrow">Database</span>
              <h2 className="sim-ddb-hero-title">
                Build serverless applications with single-digit millisecond performance
              </h2>
              <p className="sim-ddb-hero-desc">
                Create and manage DynamoDB tables backed locally by Moto, configure billing modes,
                global secondary indexes, streams, TTL, PITR, resource-based policies, and run
                PartiQL queries directly in the console.
              </p>
            </SpaceBetween>
            <SpaceBetween direction="horizontal" size="xs">
              <Button
                variant="primary"
                wrapText={false}
                onClick={() => navigate('/dynamodb/tables/create')}
              >
                Create table
              </Button>
              <Button wrapText={false} onClick={() => navigate('/dynamodb/items')}>
                Explore items
              </Button>
              <Button wrapText={false} onClick={() => navigate('/dynamodb/partiql')}>
                PartiQL editor
              </Button>
              <Button wrapText={false} onClick={() => navigate('/dynamodb/backups')}>
                Backups
              </Button>
            </SpaceBetween>
          </div>

          <Container header={<Header variant="h2">Get started</Header>}>
            <SpaceBetween size="s">
              <Box variant="p" color="text-body-secondary">
                Launch a new table with partition/sort keys, optional GSIs, and resource tags, or
                jump directly to your existing data.
              </Box>
              <SpaceBetween direction="vertical" size="xs">
                <Button
                  fullWidth
                  wrapText={false}
                  onClick={() => navigate('/dynamodb/tables')}
                >
                  View tables
                </Button>
                <Button
                  fullWidth
                  wrapText={false}
                  onClick={() => navigate('/dynamodb/partiql')}
                >
                  Open PartiQL editor
                </Button>
                <Button
                  fullWidth
                  wrapText={false}
                  onClick={() => navigate('/dynamodb/backups')}
                >
                  Manage on-demand backups
                </Button>
              </SpaceBetween>
            </SpaceBetween>
          </Container>
        </div>

        <Container
          header={
            <Header
              variant="h2"
              description={`Resource summary in ${region}. Counts fail closed if IAM denies list access.`}
            >
              Service overview
            </Header>
          }
        >
          <div className="sim-ddb-overview-grid">
            <button
              type="button"
              className="sim-ddb-stat-tile"
              onClick={() => navigate('/dynamodb/tables')}
            >
              <span className="sim-ddb-stat-label">Tables</span>
              <span className="sim-ddb-stat-num">
                {tablesMetric.status === 'loading' ? (
                  <Spinner />
                ) : tablesMetric.count !== null ? (
                  String(tablesMetric.count)
                ) : (
                  '—'
                )}
              </span>
              <span
                className={`sim-ddb-stat-sub${tablesMetric.status === 'denied' ? ' is-denied' : ''}`}
              >
                {renderMetricSub(tablesMetric, `Tables in ${region}`)}
              </span>
            </button>

            <button
              type="button"
              className="sim-ddb-stat-tile"
              onClick={() => navigate('/dynamodb/backups')}
            >
              <span className="sim-ddb-stat-label">Backups</span>
              <span className="sim-ddb-stat-num">
                {backupsMetric.status === 'loading' ? (
                  <Spinner />
                ) : backupsMetric.count !== null ? (
                  String(backupsMetric.count)
                ) : (
                  '—'
                )}
              </span>
              <span
                className={`sim-ddb-stat-sub${backupsMetric.status === 'denied' ? ' is-denied' : ''}`}
              >
                {renderMetricSub(backupsMetric, `On-demand backups in ${region}`)}
              </span>
            </button>
          </div>
        </Container>

        <Container header={<Header variant="h2">Explore DynamoDB capabilities</Header>}>
          <SpaceBetween size="m">
            <div className="sim-ddb-quick-links">
              <div className="sim-ddb-quick-link-card">
                <Box fontWeight="bold">Tables &amp; indexes</Box>
                <Box variant="small" color="text-body-secondary">
                  Create tables, manage provisioned or on-demand capacity, streams, GSIs, TTL, and
                  resource-based IAM policies.
                </Box>
                <Button
                  variant="inline-link"
                  wrapText={false}
                  onClick={() => navigate('/dynamodb/tables')}
                >
                  Open tables
                </Button>
              </div>

              <div className="sim-ddb-quick-link-card">
                <Box fontWeight="bold">Explore items &amp; PartiQL</Box>
                <Box variant="small" color="text-body-secondary">
                  Scan or query items across tables, edit JSON records, or execute PartiQL
                  statements with table and JSON result views.
                </Box>
                <SpaceBetween direction="horizontal" size="s">
                  <Button
                    variant="inline-link"
                    wrapText={false}
                    onClick={() => navigate('/dynamodb/items')}
                  >
                    Explore items
                  </Button>
                  <Button
                    variant="inline-link"
                    wrapText={false}
                    onClick={() => navigate('/dynamodb/partiql')}
                  >
                    PartiQL editor
                  </Button>
                </SpaceBetween>
              </div>

              <div className="sim-ddb-quick-link-card">
                <Box fontWeight="bold">Backups &amp; recovery</Box>
                <Box variant="small" color="text-body-secondary">
                  Create on-demand backups, restore backups to new tables, and toggle point-in-time
                  recovery (PITR) per table.
                </Box>
                <Button
                  variant="inline-link"
                  wrapText={false}
                  onClick={() => navigate('/dynamodb/backups')}
                >
                  View backups
                </Button>
              </div>
            </div>

            <div className="sim-ddb-note-box">
              <strong>Local simulation note:</strong> Global tables, S3 import/export, and DAX
              clusters are not simulated in Moto <code>5.2.7</code>.
            </div>
          </SpaceBetween>
        </Container>
      </SpaceBetween>
    </ContentLayout>
  );
}
