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
import Table from '@cloudscape-design/components/table';
import { useNavigate } from 'react-router-dom';
import { api } from '../../api/client';
import type { AccessDeniedDetail, RdsEventItem, RdsOverviewResponse } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';
import { fmtDate, fmtShortDate, getErrorMessage, isForbidden } from './rdsUtils';

interface OverviewTileProps {
  label: string;
  count: number | null;
  sublabel: string;
  onClick?: () => void;
}

function OverviewTile({ label, count, sublabel, onClick }: OverviewTileProps) {
  const denied = count === null;
  return (
    <button
      type="button"
      className="sim-rds-kpi-tile"
      disabled={denied || !onClick}
      onClick={denied ? undefined : onClick}
    >
      <span className="sim-rds-kpi-label">{label}</span>
      <span className={`sim-rds-kpi-value${denied ? ' is-muted' : ''}`}>
        {denied ? '—' : count}
      </span>
      <span className="sim-rds-kpi-sub">{denied ? 'Permission denied' : sublabel}</span>
    </button>
  );
}

interface SummaryItemProps {
  label: string;
  count: number | null;
  href: string;
  onNavigate: (href: string) => void;
}

function SummaryItem({ label, count, href, onNavigate }: SummaryItemProps) {
  return (
    <div className="sim-rds-summary-item">
      <button
        type="button"
        className="sim-rds-summary-link"
        onClick={() => onNavigate(href)}
      >
        {label}
      </button>
      {count === null ? (
        <Box fontSize="body-s" color="text-body-secondary">
          — Permission denied
        </Box>
      ) : (
        <span className="sim-rds-summary-count">{count}</span>
      )}
    </div>
  );
}

export default function RdsDashboardPage() {
  const navigate = useNavigate();
  const { region, activePrincipal, refreshNonce } = useConsole();

  const [overview, setOverview] = useState<RdsOverviewResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);

  const reqGenRef = useRef(0);

  useEffect(() => {
    reqGenRef.current += 1;
    setOverview(null);
    setLoading(false);
    setDenied(null);
    setLoadError(null);
  }, [region, activePrincipal.arn]);

  const loadOverview = useCallback(async () => {
    const reqId = ++reqGenRef.current;
    setLoading(true);
    setDenied(null);
    setLoadError(null);
    try {
      const data = await api.get<RdsOverviewResponse>('/api/services/rds/overview');
      if (reqId !== reqGenRef.current) return;
      setOverview(data);
    } catch (err: unknown) {
      if (reqId !== reqGenRef.current) return;
      setOverview(null);
      if (isForbidden(err) && err.denied) {
        setDenied(err.denied);
      } else {
        setLoadError(getErrorMessage(err, 'Failed to load Aurora and RDS overview.'));
      }
    } finally {
      if (reqId === reqGenRef.current) {
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    void loadOverview();
  }, [loadOverview, region, activePrincipal.arn, refreshNonce]);

  const recentEvents: RdsEventItem[] = overview?.recentEvents ?? [];

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Managed relational database metadata, Aurora clusters, snapshots, and networking.`}
          actions={
            <SpaceBetween direction="horizontal" size="xs">
              <Button
                iconName="refresh"
                ariaLabel="Refresh Aurora and RDS dashboard"
                loading={loading}
                onClick={() => void loadOverview()}
              />
              <Button
                wrapText={false}
                onClick={() => navigate('/rds/snapshots/create')}
              >
                Take snapshot
              </Button>
              <Button
                variant="primary"
                wrapText={false}
                onClick={() => navigate('/rds/databases/create')}
              >
                Create database
              </Button>
            </SpaceBetween>
          }
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="rds" size={28} />
            <span>Aurora and RDS</span>
            <Badge color="blue">Modeled</Badge>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="m">
        {denied && <AccessDeniedAlert denied={denied} />}
        {loadError && (
          <Alert
            type="error"
            header="Could not load Aurora and RDS overview"
            dismissible
            onDismiss={() => setLoadError(null)}
          >
            {loadError}
          </Alert>
        )}

        <div className="sim-rds-dash-grid">
          {/* Main column */}
          <SpaceBetween size="m">
            <Container
              header={
                <Header
                  variant="h2"
                  description={`Quick actions for resources in ${region}`}
                >
                  Get started
                </Header>
              }
            >
              <div className="sim-rds-quick-links">
                <Button
                  variant="primary"
                  wrapText={false}
                  onClick={() => navigate('/rds/databases/create')}
                >
                  Create database
                </Button>
                <Button
                  wrapText={false}
                  onClick={() => navigate('/rds/snapshots/create')}
                >
                  Take snapshot
                </Button>
                <Button
                  wrapText={false}
                  onClick={() => navigate('/rds/subnet-groups/create')}
                >
                  Create subnet group
                </Button>
                <Button
                  wrapText={false}
                  onClick={() => navigate('/rds/parameter-groups/create')}
                >
                  Create parameter group
                </Button>
              </div>
            </Container>

            {loading && !overview ? (
              <Container>
                <Box padding="l" textAlign="center">
                  <Spinner /> Loading service overview...
                </Box>
              </Container>
            ) : overview ? (
              <>
                <Container
                  header={
                    <Header
                      variant="h2"
                      description="Counts reflect live IAM permissions for the active principal (fail-closed)."
                    >
                      Service overview
                    </Header>
                  }
                >
                  <SpaceBetween size="m">
                    <div className="sim-rds-kpi-row">
                      <OverviewTile
                        label="DB clusters"
                        count={overview.dbClustersCount}
                        sublabel="Aurora cluster metadata"
                        onClick={() => navigate('/rds/databases?tab=clusters')}
                      />
                      <OverviewTile
                        label="DB instances"
                        count={overview.dbInstancesCount}
                        sublabel="PostgreSQL, MySQL, MariaDB"
                        onClick={() => navigate('/rds/databases?tab=instances')}
                      />
                      <OverviewTile
                        label="Snapshots"
                        count={overview.snapshotsCount}
                        sublabel="Manual & copied backups"
                        onClick={() => navigate('/rds/snapshots')}
                      />
                      <OverviewTile
                        label="Recent events"
                        count={overview.recentEventsCount}
                        sublabel="RDS lifecycle notifications"
                        onClick={() => navigate('/rds/events')}
                      />
                    </div>

                    <div className="sim-rds-summary-row">
                      <SummaryItem
                        label="Subnet groups"
                        count={overview.subnetGroupsCount}
                        href="/rds/subnet-groups"
                        onNavigate={(href) => navigate(href)}
                      />
                      <SummaryItem
                        label="Parameter groups"
                        count={overview.parameterGroupsCount}
                        href="/rds/parameter-groups"
                        onNavigate={(href) => navigate(href)}
                      />
                      <SummaryItem
                        label="Proxies"
                        count={overview.proxiesCount}
                        href="/rds/proxies"
                        onNavigate={(href) => navigate(href)}
                      />
                    </div>
                  </SpaceBetween>
                </Container>

                <Container
                  header={
                    <Header
                      variant="h2"
                      counter={`(${recentEvents.length})`}
                      actions={
                        <Button
                          wrapText={false}
                          onClick={() => navigate('/rds/events')}
                        >
                          View all events
                        </Button>
                      }
                    >
                      Recent events
                    </Header>
                  }
                >
                  <Table
                    variant="embedded"
                    wrapLines
                    items={recentEvents}
                    trackBy={(item) =>
                      `${item.sourceIdentifier}-${item.date ?? ''}-${item.message}`
                    }
                    empty={
                      <Box textAlign="center" padding="m" color="text-body-secondary">
                        {overview.recentEventsCount === null
                          ? 'Permission denied for rds:DescribeEvents.'
                          : 'No recent RDS events recorded in this region.'}
                      </Box>
                    }
                    columnDefinitions={[
                      {
                        id: 'source',
                        header: 'Source',
                        minWidth: 115,
                        width: 150,
                        cell: (ev) => (
                          <span
                            title={ev.sourceIdentifier || undefined}
                            style={{
                              display: 'block',
                              maxWidth: 130,
                              overflow: 'hidden',
                              textOverflow: 'ellipsis',
                              whiteSpace: 'nowrap',
                            }}
                          >
                            <code>{ev.sourceIdentifier || '—'}</code>
                          </span>
                        ),
                      },
                      {
                        id: 'type',
                        header: 'Source type',
                        minWidth: 96,
                        width: 112,
                        cell: (ev) => (
                          <span title={ev.sourceType || undefined}>
                            {ev.sourceType || '—'}
                          </span>
                        ),
                      },
                      {
                        id: 'message',
                        header: 'Message',
                        minWidth: 180,
                        cell: (ev) => ev.message || '—',
                      },
                      {
                        id: 'time',
                        header: 'Time',
                        minWidth: 102,
                        width: 110,
                        cell: (ev) => (
                          <span className="sim-rds-nowrap" title={fmtDate(ev.date)}>
                            {fmtShortDate(ev.date)}
                          </span>
                        ),
                      },
                    ]}
                  />
                </Container>
              </>
            ) : null}
          </SpaceBetween>

          {/* Right rail */}
          <SpaceBetween size="m">
            <Container
              header={<Header variant="h2">Explore Aurora &amp; RDS</Header>}
            >
              <div className="sim-rds-explore-list">
                <button
                  type="button"
                  className="sim-rds-explore-link"
                  onClick={() => navigate('/rds/databases')}
                >
                  <span className="sim-rds-explore-title">Databases &amp; Aurora clusters</span>
                  <span className="sim-rds-explore-desc">
                    Manage DB instances, clusters, tags, and modifications.
                  </span>
                </button>
                <button
                  type="button"
                  className="sim-rds-explore-link"
                  onClick={() => navigate('/rds/snapshots')}
                >
                  <span className="sim-rds-explore-title">Snapshots</span>
                  <span className="sim-rds-explore-desc">
                    Take, copy, delete, or restore DB instances from snapshots.
                  </span>
                </button>
                <button
                  type="button"
                  className="sim-rds-explore-link"
                  onClick={() => navigate('/rds/proxies')}
                >
                  <span className="sim-rds-explore-title">RDS Proxies</span>
                  <span className="sim-rds-explore-desc">
                    Configure connection proxy metadata with IAM role ARNs and TLS.
                  </span>
                </button>
                <button
                  type="button"
                  className="sim-rds-explore-link"
                  onClick={() => navigate('/rds/subnet-groups')}
                >
                  <span className="sim-rds-explore-title">Subnet groups</span>
                  <span className="sim-rds-explore-desc">
                    Group VPC subnets across Availability Zones for DB placement.
                  </span>
                </button>
                <button
                  type="button"
                  className="sim-rds-explore-link"
                  onClick={() => navigate('/rds/parameter-groups')}
                >
                  <span className="sim-rds-explore-title">Parameter groups</span>
                  <span className="sim-rds-explore-desc">
                    Create families and tune modeled engine parameters.
                  </span>
                </button>
                <button
                  type="button"
                  className="sim-rds-explore-link"
                  onClick={() => navigate('/rds/events')}
                >
                  <span className="sim-rds-explore-title">Events &amp; subscriptions</span>
                  <span className="sim-rds-explore-desc">
                    Inspect recent events and route alerts to SNS topics.
                  </span>
                </button>
              </div>
            </Container>

            <Container header={<Header variant="h3">Local-mode simulation note</Header>}>
              <div className="sim-rds-note-box">
                <strong>Metadata-only emulation:</strong> All RDS instances, Aurora clusters,
                proxies, snapshots, and parameter groups are state-modeled via Moto with live IAM
                evaluation and CloudTrail auditing. No live database engine process is started.
                Option groups and reserved DB instances are unimplemented in Moto <code>5.2.7</code>{' '}
                and are intentionally omitted.
              </div>
            </Container>
          </SpaceBetween>
        </div>
      </SpaceBetween>
    </ContentLayout>
  );
}
