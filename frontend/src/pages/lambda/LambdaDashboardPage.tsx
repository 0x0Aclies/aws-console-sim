import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import Header from '@cloudscape-design/components/header';
import ProgressBar from '@cloudscape-design/components/progress-bar';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Spinner from '@cloudscape-design/components/spinner';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table from '@cloudscape-design/components/table';
import { useNavigate } from 'react-router-dom';
import { api } from '../../api/client';
import type {
  AccessDeniedDetail,
  LambdaDashboardResponse,
  LambdaInvocationItem,
  LambdaRuntimeCount,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import { RuntimeLogo } from '../../components/BrandLogos';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';
import {
  formatCodeSize,
  formatTimestamp,
  getErrorMessage,
  isAccessDeniedError,
  normalizeRuntimes,
} from './lambdaUtils';

interface SummaryTileProps {
  label: string;
  value: string | number;
  sublabel?: string;
  tone?: 'default' | 'ok' | 'alarm';
  onClick?: () => void;
}

function SummaryTile({ label, value, sublabel, tone = 'default', onClick }: SummaryTileProps) {
  const numClass =
    tone === 'alarm'
      ? 'sim-kpi-tile-num is-alarm'
      : tone === 'ok'
        ? 'sim-kpi-tile-num is-ok'
        : 'sim-kpi-tile-num';

  return (
    <button
      type="button"
      className="sim-kpi-tile"
      onClick={onClick}
      disabled={!onClick}
      style={!onClick ? { cursor: 'default' } : undefined}
    >
      <Box fontSize="body-s" color="text-body-secondary">
        {label}
      </Box>
      <span className={numClass}>{value}</span>
      {sublabel && (
        <Box fontSize="body-s" color="text-body-secondary">
          {sublabel}
        </Box>
      )}
    </button>
  );
}

export default function LambdaDashboardPage() {
  const navigate = useNavigate();
  const { region, activePrincipal, refreshNonce } = useConsole();

  const [dashboard, setDashboard] = useState<LambdaDashboardResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);

  const reqRef = useRef(0);

  // Clear state cleanly on region or principal switch
  useEffect(() => {
    reqRef.current += 1;
    setDashboard(null);
    setDenied(null);
    setLoadError(null);
    setLoading(false);
  }, [region, activePrincipal.arn]);

  const loadDashboard = useCallback(async () => {
    const reqId = ++reqRef.current;
    setLoading(true);
    setDenied(null);
    setLoadError(null);
    try {
      const data = await api.get<LambdaDashboardResponse>('/api/services/lambda/dashboard');
      if (reqId !== reqRef.current) return;
      setDashboard(data);
    } catch (e: unknown) {
      if (reqId !== reqRef.current) return;
      setDashboard(null);
      if (isAccessDeniedError(e) && e.denied) {
        setDenied(e.denied);
      } else {
        setLoadError(getErrorMessage(e, 'Failed to load Lambda dashboard.'));
      }
    } finally {
      if (reqId === reqRef.current) {
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    void loadDashboard();
  }, [loadDashboard, region, activePrincipal.arn, refreshNonce]);

  const runtimeRows: LambdaRuntimeCount[] = useMemo(
    () => normalizeRuntimes(dashboard?.runtimes),
    [dashboard]
  );

  const totalFunctions = dashboard?.functionCount ?? 0;
  const totalInvocations = dashboard?.totalInvocations ?? 0;
  const errorInvocations = dashboard?.errorInvocations ?? 0;
  const recentInvocations: LambdaInvocationItem[] = dashboard?.recentInvocations ?? [];

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Overview of serverless functions, layers, event source mappings, and simulated invocations in ${region}.`}
          actions={
            <SpaceBetween direction="horizontal" size="xs">
              <Button iconName="refresh" loading={loading} onClick={() => void loadDashboard()}>
                Refresh
              </Button>
              <Button variant="primary" onClick={() => navigate('/lambda/functions/create')}>
                Create function
              </Button>
            </SpaceBetween>
          }
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="lambda" size={28} />
            <span>Dashboard</span>
            <Badge color="blue">Modeled</Badge>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="m">
        {denied && <AccessDeniedAlert denied={denied} />}
        {loadError && (
          <Alert type="error" header="Failed to load Lambda dashboard">
            {loadError}
          </Alert>
        )}

        {loading && !dashboard ? (
          <Container>
            <Box padding="l" textAlign="center">
              <Spinner /> Loading Lambda dashboard...
            </Box>
          </Container>
        ) : dashboard ? (
          <>
            <Container
              header={
                <Header
                  variant="h2"
                  description="Regional summary metrics backed by Moto metadata and SQLite simulated invocation logs."
                >
                  Lambda resources &amp; activity ({dashboard.region || region})
                </Header>
              }
            >
              <div className="sim-kpi-grid-6">
                <SummaryTile
                  label="Functions"
                  value={dashboard.functionCount}
                  sublabel="View all functions"
                  onClick={() => navigate('/lambda/functions')}
                />
                <SummaryTile
                  label="Total code size"
                  value={formatCodeSize(dashboard.totalCodeBytes)}
                  sublabel="Deployment packages"
                />
                <SummaryTile
                  label="Layers"
                  value={dashboard.layersCount == null ? '—' : dashboard.layersCount}
                  sublabel={dashboard.layersCount == null ? 'Permission denied' : 'Manage layers'}
                  onClick={
                    dashboard.layersCount == null ? undefined : () => navigate('/lambda/layers')
                  }
                />
                <SummaryTile
                  label="Event source mappings"
                  value={
                    dashboard.eventSourceMappingsCount == null
                      ? '—'
                      : dashboard.eventSourceMappingsCount
                  }
                  sublabel={
                    dashboard.eventSourceMappingsCount == null
                      ? 'Permission denied'
                      : 'Manage triggers'
                  }
                  onClick={
                    dashboard.eventSourceMappingsCount == null
                      ? undefined
                      : () => navigate('/lambda/event-source-mappings')
                  }
                />
                <SummaryTile
                  label="Total invocations"
                  value={totalInvocations}
                  sublabel="Simulated executions"
                />
                <SummaryTile
                  label="Errors"
                  value={errorInvocations}
                  tone={errorInvocations > 0 ? 'alarm' : 'ok'}
                  sublabel={
                    totalInvocations > 0
                      ? `${((errorInvocations / totalInvocations) * 100).toFixed(1)}% error rate`
                      : 'No errors recorded'
                  }
                />
              </div>
            </Container>

            <div
              style={{
                display: 'grid',
                gridTemplateColumns: 'repeat(auto-fit, minmax(360px, 1fr))',
                gap: '16px',
                alignItems: 'start',
              }}
            >
              <Table
                trackBy="runtime"
                header={
                  <Header variant="h2" counter={`(${runtimeRows.length})`}>
                    Runtime distribution
                  </Header>
                }
                items={runtimeRows}
                columnDefinitions={[
                  {
                    id: 'runtime',
                    header: 'Runtime',
                    cell: (item) => (
                      <span className="sim-logo-inline">
                        <RuntimeLogo runtime={item.runtime} size={18} />
                        <code>{item.runtime}</code>
                      </span>
                    ),
                  },
                  {
                    id: 'count',
                    header: 'Functions',
                    cell: (item) => item.count,
                  },
                  {
                    id: 'share',
                    header: 'Share',
                    cell: (item) => {
                      const pct =
                        totalFunctions > 0 ? Math.round((item.count / totalFunctions) * 100) : 0;
                      return (
                        <ProgressBar
                          value={pct}
                          ariaLabel={`${item.runtime} share`}
                        />
                      );
                    },
                  },
                ]}
                empty={
                  <Box padding="m" textAlign="center" color="text-body-secondary">
                    No runtimes deployed in {region} yet.
                  </Box>
                }
              />

              <Container
                header={
                  <Header
                    variant="h2"
                    actions={
                      <Button onClick={() => navigate('/lambda/functions')}>View functions</Button>
                    }
                  >
                    Quick actions
                  </Header>
                }
              >
                <SpaceBetween size="s">
                  <Box fontSize="body-s" color="text-body-secondary">
                    Invocations in this simulator run static AST validation without Docker
                    containers and store execution logs and metrics in SQLite.
                  </Box>
                  <div
                    style={{
                      display: 'grid',
                      gridTemplateColumns: 'repeat(auto-fit, minmax(160px, 1fr))',
                      gap: '10px',
                    }}
                  >
                    <Button
                      fullWidth
                      variant="primary"
                      onClick={() => navigate('/lambda/functions/create')}
                    >
                      Create function
                    </Button>
                    <Button fullWidth onClick={() => navigate('/lambda/layers')}>
                      Manage layers
                    </Button>
                    <Button fullWidth onClick={() => navigate('/lambda/event-source-mappings')}>
                      Event source mappings
                    </Button>
                    <Button fullWidth onClick={() => navigate('/iam/roles')}>
                      Execution roles
                    </Button>
                  </div>
                </SpaceBetween>
              </Container>
            </div>

            <Table
              trackBy="requestId"
              header={
                <Header
                  variant="h2"
                  counter={`(${recentInvocations.length})`}
                  description="Most recent simulated Lambda invocations across this region."
                >
                  Recent invocations
                </Header>
              }
              items={recentInvocations}
              columnDefinitions={[
                {
                  id: 'functionName',
                  header: 'Function name',
                  cell: (item) =>
                    item.functionName ? (
                      <button
                        type="button"
                        className="sim-underlined-link"
                        onClick={() =>
                          navigate(`/lambda/functions/${encodeURIComponent(item.functionName!)}`)
                        }
                      >
                        {item.functionName}
                      </button>
                    ) : (
                      '-'
                    ),
                },
                {
                  id: 'requestId',
                  header: 'Request ID',
                  cell: (item) => (
                    <code style={{ overflowWrap: 'anywhere' }}>{item.requestId}</code>
                  ),
                },
                {
                  id: 'status',
                  header: 'Status',
                  cell: (item) => (
                    <StatusIndicator type={item.isError ? 'error' : 'success'}>
                      {item.isError ? 'Error' : `HTTP ${item.statusCode}`}
                    </StatusIndicator>
                  ),
                },
                {
                  id: 'duration',
                  header: 'Duration',
                  cell: (item) => `${item.durationMs} ms`,
                },
                {
                  id: 'timestamp',
                  header: 'Timestamp',
                  cell: (item) => formatTimestamp(item.invokedAt || item.createdAt),
                },
              ]}
              empty={
                <Box padding="m" textAlign="center" color="text-body-secondary">
                  No simulated invocations recorded in {region} yet. Open a function and run a test
                  event to populate metrics.
                </Box>
              }
            />
          </>
        ) : null}
      </SpaceBetween>
    </ContentLayout>
  );
}
