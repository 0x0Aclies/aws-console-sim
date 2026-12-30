import { useCallback, useEffect, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import Header from '@cloudscape-design/components/header';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Spinner from '@cloudscape-design/components/spinner';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table from '@cloudscape-design/components/table';
import { useNavigate } from 'react-router-dom';
import { api } from '../../api/client';
import type { AccessDeniedDetail, CwAlarm, CwOverviewResponse } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';
import { getErrorMessage, isAccessDeniedError } from './cloudwatchUtils';

function renderAlarmState(state: string) {
  if (state === 'OK') return <StatusIndicator type="success">OK</StatusIndicator>;
  if (state === 'ALARM') return <StatusIndicator type="error">ALARM</StatusIndicator>;
  return <StatusIndicator type="warning">INSUFFICIENT_DATA</StatusIndicator>;
}

interface SummaryTileProps {
  label: string;
  value: string | number;
  sublabel: string;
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
      <span className="sim-stat-label">{label}</span>
      <span className={numClass}>{value}</span>
      <span className="sim-stat-sub">{sublabel}</span>
    </button>
  );
}

export default function CloudWatchOverviewPage() {
  const navigate = useNavigate();
  const { region, activePrincipal, refreshNonce } = useConsole();

  const [overview, setOverview] = useState<CwOverviewResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);

  const reqRef = useRef(0);

  // Clear state cleanly on region or principal switch
  useEffect(() => {
    reqRef.current += 1;
    setOverview(null);
    setLoading(false);
    setDenied(null);
    setLoadError(null);
  }, [region, activePrincipal.arn]);

  const loadOverview = useCallback(async () => {
    const reqId = ++reqRef.current;
    setLoading(true);
    setDenied(null);
    setLoadError(null);
    try {
      const data = await api.get<CwOverviewResponse>('/api/services/cloudwatch/overview');
      if (reqId !== reqRef.current) return;
      setOverview(data);
    } catch (e: unknown) {
      if (reqId !== reqRef.current) return;
      setOverview(null);
      if (isAccessDeniedError(e) && e.denied) {
        setDenied(e.denied);
      } else {
        setLoadError(getErrorMessage(e, 'Failed to load CloudWatch overview.'));
      }
    } finally {
      if (reqId === reqRef.current) {
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    void loadOverview();
  }, [loadOverview, region, activePrincipal.arn, refreshNonce]);

  const alarms = overview?.alarms;
  const recentAlarms: CwAlarm[] = overview?.recentAlarms ?? [];

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Live CloudWatch Alarms, Dashboards, Logs, and Metrics backed by Moto with IAM enforcement.`}
          actions={
            <SpaceBetween direction="horizontal" size="xs">
              <Button
                iconName="refresh"
                ariaLabel="Refresh CloudWatch overview"
                loading={loading}
                onClick={() => void loadOverview()}
              />
              <Button
                wrapText={false}
                onClick={() => navigate('/cloudwatch/logs/insights')}
              >
                Logs Insights
              </Button>
              <Button
                variant="primary"
                wrapText={false}
                onClick={() => navigate('/cloudwatch/dashboards?action=create')}
              >
                Create dashboard
              </Button>
            </SpaceBetween>
          }
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="cloudwatch" size={28} />
            <span>CloudWatch overview</span>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="m">
        {denied && <AccessDeniedAlert denied={denied} />}
        {loadError && (
          <Alert type="error" header="Failed to load CloudWatch overview">
            {loadError}
          </Alert>
        )}

        {loading && !overview ? (
          <Container>
            <Box padding="l" textAlign="center">
              <Spinner /> Loading CloudWatch overview...
            </Box>
          </Container>
        ) : overview ? (
          <>
            {/* Alarm state strip */}
            <Container
              header={
                <Header
                  variant="h2"
                  description={`Alarm status summary in ${overview.region || region}`}
                  actions={
                    <Button
                      wrapText={false}
                      onClick={() => navigate('/cloudwatch/alarms')}
                    >
                      View alarms
                    </Button>
                  }
                >
                  Alarms ({alarms?.total ?? 0})
                </Header>
              }
            >
              <div
                style={{
                  display: 'grid',
                  gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))',
                  gap: '12px',
                }}
              >
                <SummaryTile
                  label="In alarm"
                  value={alarms?.alarm ?? 0}
                  tone={(alarms?.alarm ?? 0) > 0 ? 'alarm' : 'default'}
                  sublabel={
                    (alarms?.alarm ?? 0) > 0 ? 'Attention required' : 'No active alarms'
                  }
                  onClick={() => navigate('/cloudwatch/alarms?state=ALARM')}
                />
                <SummaryTile
                  label="OK"
                  value={alarms?.ok ?? 0}
                  tone="ok"
                  sublabel="Within threshold"
                  onClick={() => navigate('/cloudwatch/alarms?state=OK')}
                />
                <SummaryTile
                  label="Insufficient data"
                  value={alarms?.insufficientData ?? 0}
                  sublabel="Awaiting datapoints"
                  onClick={() => navigate('/cloudwatch/alarms?state=INSUFFICIENT_DATA')}
                />
              </div>
            </Container>

            {/* Summary resource tiles */}
            <Container
              header={
                <Header
                  variant="h2"
                  description="Resource counts reflect live IAM permissions for the active principal."
                >
                  Resources overview
                </Header>
              }
            >
              <div
                style={{
                  display: 'grid',
                  gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))',
                  gap: '12px',
                }}
              >
                <SummaryTile
                  label="Dashboards"
                  value={overview.dashboardsCount === null ? '—' : overview.dashboardsCount}
                  sublabel={
                    overview.dashboardsCount === null
                      ? 'Permission denied'
                      : 'Custom visual dashboards'
                  }
                  onClick={
                    overview.dashboardsCount === null
                      ? undefined
                      : () => navigate('/cloudwatch/dashboards')
                  }
                />
                <SummaryTile
                  label="Log groups"
                  value={overview.logGroupsCount === null ? '—' : overview.logGroupsCount}
                  sublabel={
                    overview.logGroupsCount === null
                      ? 'Permission denied'
                      : 'Streams, filters & retention'
                  }
                  onClick={
                    overview.logGroupsCount === null
                      ? undefined
                      : () => navigate('/cloudwatch/logs')
                  }
                />
                <SummaryTile
                  label="Metric namespaces"
                  value={
                    overview.metricNamespacesCount === null
                      ? '—'
                      : overview.metricNamespacesCount
                  }
                  sublabel={
                    overview.metricNamespacesCount === null
                      ? 'Permission denied'
                      : 'Explore published metrics'
                  }
                  onClick={
                    overview.metricNamespacesCount === null
                      ? undefined
                      : () => navigate('/cloudwatch/metrics')
                  }
                />
              </div>
            </Container>

            {/* Quick actions */}
            <Container
              header={
                <Header
                  variant="h2"
                  description="Common monitoring, dashboarding, and log analysis workflows."
                >
                  Quick actions
                </Header>
              }
            >
              <SpaceBetween direction="horizontal" size="xs">
                <Button
                  variant="primary"
                  wrapText={false}
                  onClick={() => navigate('/cloudwatch/dashboards?action=create')}
                >
                  Create dashboard
                </Button>
                <Button
                  wrapText={false}
                  onClick={() => navigate('/cloudwatch/logs/insights')}
                >
                  Logs Insights
                </Button>
                <Button
                  wrapText={false}
                  onClick={() => navigate('/cloudwatch/alarms')}
                >
                  View alarms
                </Button>
                <Button
                  wrapText={false}
                  onClick={() => navigate('/cloudwatch/logs')}
                >
                  Log groups
                </Button>
              </SpaceBetween>
            </Container>

            {/* Recent alarms */}
            <Table
              trackBy="alarmName"
              wrapLines
              header={
                <Header
                  variant="h2"
                  counter={`(${recentAlarms.length})`}
                  actions={
                    <Button
                      wrapText={false}
                      onClick={() => navigate('/cloudwatch/alarms')}
                    >
                      View alarms
                    </Button>
                  }
                >
                  Recent alarms
                </Header>
              }
              items={recentAlarms}
              columnDefinitions={[
                {
                  id: 'name',
                  header: 'Name',
                  cell: (a) => (
                    <button
                      type="button"
                      className="sim-underlined-link"
                      onClick={() => navigate('/cloudwatch/alarms')}
                    >
                      {a.alarmName}
                    </button>
                  ),
                },
                {
                  id: 'state',
                  header: 'State',
                  cell: (a) => renderAlarmState(a.stateValue),
                },
                {
                  id: 'metric',
                  header: 'Namespace / Metric',
                  cell: (a) => (
                    <span>
                      <code>{a.namespace}</code> / <code>{a.metricName}</code>
                    </span>
                  ),
                },
                {
                  id: 'threshold',
                  header: 'Threshold',
                  cell: (a) => `${a.statistic} ${a.comparisonOperator} ${a.threshold}`,
                },
                {
                  id: 'reason',
                  header: 'Reason',
                  cell: (a) => a.stateReason || '—',
                },
              ]}
              empty={
                <div className="sim-empty-centered">
                  <strong>No alarms in {region}</strong>
                  <Box variant="small" color="text-body-secondary">
                    Create a metric alarm to track thresholds and test state transitions.
                  </Box>
                  <Button
                    variant="primary"
                    wrapText={false}
                    onClick={() => navigate('/cloudwatch/alarms')}
                  >
                    View alarms
                  </Button>
                </div>
              }
            />
          </>
        ) : null}
      </SpaceBetween>
    </ContentLayout>
  );
}
