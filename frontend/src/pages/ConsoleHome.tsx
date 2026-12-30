import React, { useEffect, useMemo, useState } from 'react';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import ButtonDropdown from '@cloudscape-design/components/button-dropdown';
import Checkbox from '@cloudscape-design/components/checkbox';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import Header from '@cloudscape-design/components/header';
import Link from '@cloudscape-design/components/link';
import Modal from '@cloudscape-design/components/modal';
import SpaceBetween from '@cloudscape-design/components/space-between';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import { useNavigate } from 'react-router-dom';
import { api } from '../api/client';
import type { DashboardData } from '../api/types';
import ServiceIcon from '../components/ServiceIcon';
import { SERVICE_CATALOG, type ServiceDef } from '../constants/services';
import { formatAccountId, useConsole } from '../state/ConsoleContext';

const SPOTLIGHT_SERVICE_IDS = [
  'rds',
  'dynamodb',
  'sqs',
  'sns',
  'cloudformation',
  'billing',
];

const MONTHS = ['Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

const SOLUTIONS = [
  {
    id: 'ec2-launch',
    serviceId: 'ec2',
    title: 'Launch an EC2 instance',
    subtitle: 'Virtual servers with launch wizard',
    href: '/ec2/launch',
  },
  {
    id: 's3-bucket',
    serviceId: 's3',
    title: 'Create an S3 bucket',
    subtitle: 'Object storage & Block Public Access',
    href: '/s3/buckets',
  },
  {
    id: 'iam-sim',
    serviceId: 'iam-simulator',
    title: 'Simulate an IAM policy',
    subtitle: 'Trace Allow & Deny evaluation steps',
    href: '/iam/simulator',
  },
  {
    id: 'practice-lab',
    serviceId: 'scenarios',
    title: 'Start a Practice Lab',
    subtitle: 'Guided labs with automated grading',
    href: '/scenarios',
  },
];

type WidgetId = 'recent' | 'solutions' | 'health' | 'resources' | 'cost' | 'upcoming';

const ALL_WIDGETS: { id: WidgetId; label: string; description: string }[] = [
  { id: 'recent', label: 'Recently visited', description: 'Quick list of recently opened services' },
  { id: 'solutions', label: 'Get started', description: 'Common guided workflows in this sandbox' },
  { id: 'health', label: 'AWS Health', description: 'Local health, denials, and audit metrics' },
  { id: 'resources', label: 'IAM & Resource Summary', description: 'Live regional and global resource counts' },
  { id: 'cost', label: 'Cost and usage', description: 'Synthetic zero-billing month summary' },
  { id: 'upcoming', label: 'Featured services', description: 'Quick links to databases, messaging, IaC, and billing' },
];

function DragGripIcon() {
  return (
    <span className="sim-drag-grip" aria-hidden="true" title="Widget handle">
      <svg width="10" height="14" viewBox="0 0 10 14" fill="currentColor">
        <circle cx="2.5" cy="2.5" r="1.1" />
        <circle cx="7.5" cy="2.5" r="1.1" />
        <circle cx="2.5" cy="7" r="1.1" />
        <circle cx="7.5" cy="7" r="1.1" />
        <circle cx="2.5" cy="11.5" r="1.1" />
        <circle cx="7.5" cy="11.5" r="1.1" />
      </svg>
    </span>
  );
}

function WidgetHeader({
  title,
  description,
  widgetId,
  action,
  onHide,
  onReset,
}: {
  title: string;
  description?: string;
  widgetId: WidgetId;
  action?: React.ReactNode;
  onHide: (id: WidgetId) => void;
  onReset: () => void;
}) {
  return (
    <Header
      variant="h2"
      description={description}
      actions={
        <div className="sim-widget-header-actions">
          {action}
          <ButtonDropdown
            variant="icon"
            ariaLabel={`${title} widget options`}
            items={[
              { id: 'hide', text: 'Hide widget' },
              { id: 'reset', text: 'Reset to default layout' },
            ]}
            onItemClick={({ detail }) => {
              if (detail.id === 'hide') onHide(widgetId);
              else if (detail.id === 'reset') onReset();
            }}
          />
        </div>
      }
    >
      <span className="sim-widget-title">
        <DragGripIcon />
        <span>{title}</span>
      </span>
    </Header>
  );
}

export default function ConsoleHome() {
  const {
    region,
    accountId,
    activePrincipal,
    refreshNonce,
    recentlyVisited,
    setServicesMenuOpen,
    addFlash,
  } = useConsole();
  const [data, setData] = useState<DashboardData | null>(null);
  const [widgetsModalOpen, setWidgetsModalOpen] = useState(false);
  const [hiddenWidgets, setHiddenWidgets] = useState<WidgetId[]>(() => {
    try {
      const saved = localStorage.getItem('sim-home-hidden-widgets');
      if (saved) {
        const parsed = JSON.parse(saved);
        if (Array.isArray(parsed)) return parsed;
      }
    } catch {
      // ignore
    }
    return [];
  });
  const navigate = useNavigate();

  useEffect(() => {
    api
      .get<DashboardData>('/api/dashboard')
      .then(setData)
      .catch((e: any) => {
        addFlash({
          type: 'error',
          header: 'Failed to load dashboard',
          content: e?.message || 'Could not load Console Home summary.',
        });
      });
  }, [region, refreshNonce, addFlash]);

  const setHiddenAndPersist = (next: WidgetId[]) => {
    setHiddenWidgets(next);
    if (next.length === 0) {
      localStorage.removeItem('sim-home-hidden-widgets');
    } else {
      localStorage.setItem('sim-home-hidden-widgets', JSON.stringify(next));
    }
  };

  const hideWidget = (id: WidgetId) => {
    if (hiddenWidgets.includes(id)) return;
    setHiddenAndPersist([...hiddenWidgets, id]);
  };

  const toggleWidget = (id: WidgetId, visible: boolean) => {
    if (visible) {
      setHiddenAndPersist(hiddenWidgets.filter((w) => w !== id));
    } else {
      hideWidget(id);
    }
  };

  const resetLayout = () => {
    setHiddenAndPersist([]);
    addFlash({ type: 'info', content: 'Console Home restored to default widget layout.' });
  };

  const isVisible = (id: WidgetId) => !hiddenWidgets.includes(id);

  const recentServices = useMemo(
    () =>
      recentlyVisited
        .map((id) => SERVICE_CATALOG.find((s) => s.id === id))
        .filter((s): s is ServiceDef => Boolean(s))
        .slice(0, 7),
    [recentlyVisited]
  );

  const spotlightServices = useMemo(
    () =>
      SPOTLIGHT_SERVICE_IDS.map((id) => SERVICE_CATALOG.find((s) => s.id === id)).filter(
        (s): s is ServiceDef => Boolean(s)
      ),
    []
  );

  const formattedAccountId = formatAccountId(accountId);
  const deniedCount = data?.cloudtrailStats.deniedEvents ?? 0;
  const totalEvents = data?.cloudtrailStats.totalEvents ?? 0;

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Account ${formattedAccountId} • Active Region: ${region} • Identity: ${activePrincipal.name} (${activePrincipal.type})`}
          actions={
            <SpaceBetween direction="horizontal" size="xs">
              <Button onClick={resetLayout} disabled={hiddenWidgets.length === 0}>
                Reset to default layout
              </Button>
              <Button onClick={() => setWidgetsModalOpen(true)}>+ Add widgets</Button>
              <Button variant="primary" onClick={() => navigate('/scenarios')}>
                Practice Labs
              </Button>
            </SpaceBetween>
          }
        >
          Console Home
        </Header>
      }
    >
      <div className="sim-home-grid-3">
        {/* Col 1: Recently visited (slim vertical list rows) */}
        {isVisible('recent') && (
          <Container
            header={
              <WidgetHeader
                title="Recently visited"
                widgetId="recent"
                action={
                  <Button onClick={() => setServicesMenuOpen(true)}>
                    All services
                  </Button>
                }
                onHide={hideWidget}
                onReset={resetLayout}
              />
            }
          >
            <div className="sim-recent-list">
              {recentServices.map((svc) => (
                <button
                  type="button"
                  key={svc.id}
                  className="sim-recent-row"
                  onClick={() => navigate(svc.href)}
                >
                  <ServiceIcon serviceId={svc.id} category={svc.category} size={20} />
                  <span className="sim-recent-row-label">{svc.name}</span>
                  {svc.global && svc.maturity !== 'preview' && (
                    <span className="sim-recent-row-tag">Global</span>
                  )}
                </button>
              ))}
            </div>
          </Container>
        )}

        {/* Col 2: Get started / Build a solution */}
        {isVisible('solutions') && (
          <Container
            header={
              <WidgetHeader
                title="Get started"
                description="Common workflows in this local sandbox"
                widgetId="solutions"
                onHide={hideWidget}
                onReset={resetLayout}
              />
            }
          >
            <div className="sim-solution-stack">
              {SOLUTIONS.map((sol) => (
                <button
                  type="button"
                  key={sol.id}
                  className="sim-solution-tile"
                  onClick={() => navigate(sol.href)}
                >
                  <ServiceIcon serviceId={sol.serviceId} size={24} />
                  <span className="sim-solution-text">
                    <span className="sim-solution-title">{sol.title}</span>
                    <span className="sim-solution-sub">{sol.subtitle}</span>
                  </span>
                </button>
              ))}
            </div>
          </Container>
        )}

        {/* Col 3: AWS Health */}
        {isVisible('health') && (
          <Container
            header={
              <WidgetHeader
                title="AWS Health"
                description="Local health & audit telemetry"
                widgetId="health"
                action={<Link onFollow={() => navigate('/cloudtrail')}>CloudTrail</Link>}
                onHide={hideWidget}
                onReset={resetLayout}
              />
            }
          >
            <div className="sim-health-grid">
              <div className="sim-health-stat">
                <span className="sim-stat-label">Open issues</span>
                <span className="sim-stat-value">0</span>
                <StatusIndicator type="success">Healthy</StatusIndicator>
              </div>
              <div className="sim-health-stat">
                <span className="sim-stat-label">Access Denied</span>
                <button
                  type="button"
                  className={`sim-stat-link ${deniedCount > 0 ? 'is-alert' : ''}`}
                  onClick={() => navigate('/cloudtrail')}
                >
                  {deniedCount}
                </button>
                <span className="sim-stat-sub">IAM denials</span>
              </div>
              <div className="sim-health-stat">
                <span className="sim-stat-label">CloudTrail events</span>
                <button
                  type="button"
                  className="sim-stat-link"
                  onClick={() => navigate('/cloudtrail')}
                >
                  {totalEvents}
                </button>
                <span className="sim-stat-sub">UI + CLI calls</span>
              </div>
              <div className="sim-health-stat">
                <span className="sim-stat-label">Active Lab</span>
                <div style={{ marginTop: 4 }}>
                  {data?.activeScenario?.scenario ? (
                    <StatusIndicator type="in-progress">
                      <Link onFollow={() => navigate('/scenarios')}>Active</Link>
                    </StatusIndicator>
                  ) : (
                    <StatusIndicator type="info">Sandbox</StatusIndicator>
                  )}
                </div>
                <span className="sim-stat-sub">
                  {data?.activeScenario?.scenario
                    ? data.activeScenario.scenario.title
                    : 'No lab loaded'}
                </span>
              </div>
            </div>
          </Container>
        )}

        {/* Row 2 Col 1: IAM & Resource Summary */}
        {isVisible('resources') && (
          <Container
            header={
              <WidgetHeader
                title="IAM & Resource Summary"
                description={`${region} + Global counts`}
                widgetId="resources"
                onHide={hideWidget}
                onReset={resetLayout}
              />
            }
          >
            <div className="sim-resource-grid-compact-wide">
              <button
                type="button"
                className="sim-resource-item"
                onClick={() => navigate('/iam/users')}
              >
                <span className="sim-resource-label-row">
                  <ServiceIcon serviceId="iam" size={16} />
                  <span>IAM Users</span>
                </span>
                <span className="sim-resource-count">{data?.counts.iamUsers ?? '-'}</span>
                <span className="sim-resource-scope">Global</span>
              </button>

              <button
                type="button"
                className="sim-resource-item"
                onClick={() => navigate('/iam/roles')}
              >
                <span className="sim-resource-label-row">
                  <ServiceIcon serviceId="sts" size={16} />
                  <span>IAM Roles</span>
                </span>
                <span className="sim-resource-count">{data?.counts.iamRoles ?? '-'}</span>
                <span className="sim-resource-scope">Global</span>
              </button>

              <button
                type="button"
                className="sim-resource-item"
                onClick={() => navigate('/s3/buckets')}
              >
                <span className="sim-resource-label-row">
                  <ServiceIcon serviceId="s3" size={16} />
                  <span>S3 Buckets</span>
                </span>
                <span className="sim-resource-count">{data?.counts.s3Buckets ?? '-'}</span>
                <span className="sim-resource-scope">Global</span>
              </button>

              <button
                type="button"
                className="sim-resource-item"
                onClick={() => navigate('/vpc/vpcs')}
              >
                <span className="sim-resource-label-row">
                  <ServiceIcon serviceId="vpc" size={16} />
                  <span>VPCs</span>
                </span>
                <span className="sim-resource-count">{data?.counts.vpcs ?? '-'}</span>
                <span className="sim-resource-scope">{region}</span>
              </button>

              <button
                type="button"
                className="sim-resource-item"
                onClick={() => navigate('/ec2/instances')}
              >
                <span className="sim-resource-label-row">
                  <ServiceIcon serviceId="ec2" size={16} />
                  <span>EC2 Instances</span>
                </span>
                <span className="sim-resource-count">{data?.counts.ec2Instances ?? '-'}</span>
                <span className="sim-resource-scope">{region}</span>
              </button>

              <button
                type="button"
                className="sim-resource-item"
                onClick={() => navigate('/kms')}
              >
                <span className="sim-resource-label-row">
                  <ServiceIcon serviceId="kms" size={16} />
                  <span>KMS Keys</span>
                </span>
                <span className="sim-resource-count">{data?.counts.kmsKeys ?? '-'}</span>
                <span className="sim-resource-scope">{region}</span>
              </button>

              <button
                type="button"
                className="sim-resource-item"
                onClick={() => navigate('/lambda/functions')}
              >
                <span className="sim-resource-label-row">
                  <ServiceIcon serviceId="lambda" size={16} />
                  <span>Lambda</span>
                </span>
                <span className="sim-resource-count">{data?.counts.lambdaFunctions ?? '-'}</span>
                <span className="sim-resource-scope">{region}</span>
              </button>

              <button
                type="button"
                className="sim-resource-item"
                onClick={() => navigate('/dynamodb/tables')}
              >
                <span className="sim-resource-label-row">
                  <ServiceIcon serviceId="dynamodb" size={16} />
                  <span>DynamoDB</span>
                </span>
                <span className="sim-resource-count">{data?.counts.dynamoTables ?? '-'}</span>
                <span className="sim-resource-scope">{region}</span>
              </button>

              <button
                type="button"
                className="sim-resource-item"
                onClick={() => navigate('/apigateway/apis')}
              >
                <span className="sim-resource-label-row">
                  <ServiceIcon serviceId="api-gateway" size={16} />
                  <span>API Gateway</span>
                </span>
                <span className="sim-resource-count">{data?.counts.apiGateways ?? '-'}</span>
                <span className="sim-resource-scope">{region}</span>
              </button>

              <button
                type="button"
                className="sim-resource-item"
                onClick={() => navigate('/sqs/queues')}
              >
                <span className="sim-resource-label-row">
                  <ServiceIcon serviceId="sqs" size={16} />
                  <span>SQS Queues</span>
                </span>
                <span className="sim-resource-count">{data?.counts.sqsQueues ?? '-'}</span>
                <span className="sim-resource-scope">{region}</span>
              </button>

              <button
                type="button"
                className="sim-resource-item"
                onClick={() => navigate('/sns/topics')}
              >
                <span className="sim-resource-label-row">
                  <ServiceIcon serviceId="sns" size={16} />
                  <span>SNS Topics</span>
                </span>
                <span className="sim-resource-count">{data?.counts.snsTopics ?? '-'}</span>
                <span className="sim-resource-scope">{region}</span>
              </button>

              <button
                type="button"
                className="sim-resource-item"
                onClick={() => navigate('/eventbridge/rules')}
              >
                <span className="sim-resource-label-row">
                  <ServiceIcon serviceId="eventbridge" size={16} />
                  <span>Event Rules</span>
                </span>
                <span className="sim-resource-count">{data?.counts.eventRules ?? '-'}</span>
                <span className="sim-resource-scope">{region}</span>
              </button>

              <button
                type="button"
                className="sim-resource-item"
                onClick={() => navigate('/cloudwatch/alarms')}
              >
                <span className="sim-resource-label-row">
                  <ServiceIcon serviceId="cloudwatch" size={16} />
                  <span>CW Alarms</span>
                </span>
                <span className="sim-resource-count">{data?.counts.cwAlarms ?? '-'}</span>
                <span className="sim-resource-scope">{region}</span>
              </button>

              <button
                type="button"
                className="sim-resource-item"
                onClick={() => navigate('/cloudwatch/logs')}
              >
                <span className="sim-resource-label-row">
                  <ServiceIcon serviceId="cloudwatch" size={16} />
                  <span>Log Groups</span>
                </span>
                <span className="sim-resource-count">{data?.counts.logGroups ?? '-'}</span>
                <span className="sim-resource-scope">{region}</span>
              </button>

              <button
                type="button"
                className="sim-resource-item"
                onClick={() => navigate('/secretsmanager')}
              >
                <span className="sim-resource-label-row">
                  <ServiceIcon serviceId="secrets-manager" size={16} />
                  <span>Secrets</span>
                </span>
                <span className="sim-resource-count">{data?.counts.secrets ?? '-'}</span>
                <span className="sim-resource-scope">{region}</span>
              </button>

              <button
                type="button"
                className="sim-resource-item"
                onClick={() => navigate('/ssm/parameters')}
              >
                <span className="sim-resource-label-row">
                  <ServiceIcon serviceId="ssm" size={16} />
                  <span>Parameters</span>
                </span>
                <span className="sim-resource-count">{data?.counts.ssmParameters ?? '-'}</span>
                <span className="sim-resource-scope">{region}</span>
              </button>

              <button
                type="button"
                className="sim-resource-item"
                onClick={() => navigate('/cloudformation/stacks')}
              >
                <span className="sim-resource-label-row">
                  <ServiceIcon serviceId="cloudformation" size={16} />
                  <span>CFN Stacks</span>
                </span>
                <span className="sim-resource-count">{data?.counts.cfnStacks ?? '-'}</span>
                <span className="sim-resource-scope">{region}</span>
              </button>

              <button
                type="button"
                className="sim-resource-item"
                onClick={() => navigate('/route53/hosted-zones')}
              >
                <span className="sim-resource-label-row">
                  <ServiceIcon serviceId="route53" size={16} />
                  <span>Hosted Zones</span>
                </span>
                <span className="sim-resource-count">{data?.counts.hostedZones ?? '-'}</span>
                <span className="sim-resource-scope">Global</span>
              </button>

              <button
                type="button"
                className="sim-resource-item"
                onClick={() => navigate('/rds/databases')}
              >
                <span className="sim-resource-label-row">
                  <ServiceIcon serviceId="rds" size={16} />
                  <span>RDS Instances</span>
                </span>
                <span className="sim-resource-count">{data?.counts.rdsInstances ?? '-'}</span>
                <span className="sim-resource-scope">{region}</span>
              </button>

              <button
                type="button"
                className="sim-resource-item"
                onClick={() => navigate('/ecr/repositories')}
              >
                <span className="sim-resource-label-row">
                  <ServiceIcon serviceId="ecr" size={16} />
                  <span>ECR Repos</span>
                </span>
                <span className="sim-resource-count">{data?.counts.ecrRepos ?? '-'}</span>
                <span className="sim-resource-scope">{region}</span>
              </button>

              <button
                type="button"
                className="sim-resource-item"
                onClick={() => navigate('/ecs/clusters')}
              >
                <span className="sim-resource-label-row">
                  <ServiceIcon serviceId="ecs" size={16} />
                  <span>ECS Clusters</span>
                </span>
                <span className="sim-resource-count">{data?.counts.ecsClusters ?? '-'}</span>
                <span className="sim-resource-scope">{region}</span>
              </button>

              <button
                type="button"
                className="sim-resource-item"
                onClick={() => navigate('/cognito/user-pools')}
              >
                <span className="sim-resource-label-row">
                  <ServiceIcon serviceId="cognito" size={16} />
                  <span>User Pools</span>
                </span>
                <span className="sim-resource-count">{data?.counts.cognitoPools ?? '-'}</span>
                <span className="sim-resource-scope">{region}</span>
              </button>
            </div>
          </Container>
        )}

        {/* Row 2 Col 2: Cost and usage */}
        {isVisible('cost') && (
          <Container
            header={
              <WidgetHeader
                title="Cost and usage"
                description={`Account ${formattedAccountId}`}
                widgetId="cost"
                onHide={hideWidget}
                onReset={resetLayout}
              />
            }
          >
            <div className="sim-cost-layout">
              <div className="sim-cost-metrics">
                <div>
                  <div className="sim-stat-label">Current month</div>
                  <div className="sim-cost-amount">$0.00</div>
                </div>
                <div>
                  <div className="sim-stat-label">Forecasted</div>
                  <div className="sim-cost-forecast">$0.00</div>
                </div>
              </div>

              <div
                className="sim-cost-chart"
                role="img"
                aria-label="Zero cost usage across the last 6 months"
              >
                <div className="sim-cost-chart-grid">
                  {MONTHS.map((m) => (
                    <div key={m} className="sim-cost-col">
                      <div className="sim-cost-bar-track">
                        <div className="sim-cost-bar-zero" />
                      </div>
                      <span className="sim-cost-month">{m}</span>
                    </div>
                  ))}
                </div>
              </div>

              <Box variant="small" color="text-body-secondary">
                Local Simulator • Zero AWS billing • Synthetic sandbox with no real cloud spend.
              </Box>
            </div>
          </Container>
        )}

        {/* Row 2 Col 3: Featured services */}
        {isVisible('upcoming') && (
          <Container
            header={
              <WidgetHeader
                title="Featured services"
                description="Databases, messaging, IaC, and billing"
                widgetId="upcoming"
                action={<Link onFollow={() => setServicesMenuOpen(true)}>All services</Link>}
                onHide={hideWidget}
                onReset={resetLayout}
              />
            }
          >
            <div className="sim-preview-list">
              {spotlightServices.map((svc) => (
                <button
                  type="button"
                  key={svc.id}
                  className="sim-preview-row"
                  onClick={() => navigate(svc.href)}
                >
                  <ServiceIcon serviceId={svc.id} category={svc.category} size={22} />
                  <span className="sim-preview-row-text">
                    <span className="sim-preview-row-name">{svc.name}</span>
                    <span className="sim-preview-row-cat">{svc.category}</span>
                  </span>
                  {svc.global && <span className="sim-global-badge">Global</span>}
                </button>
              ))}
            </div>
          </Container>
        )}
      </div>

      <Modal
        visible={widgetsModalOpen}
        onDismiss={() => setWidgetsModalOpen(false)}
        header="Manage Console Home Widgets"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button onClick={resetLayout}>Show all</Button>
              <Button variant="primary" onClick={() => setWidgetsModalOpen(false)}>
                Done
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="s">
          {ALL_WIDGETS.map((w) => (
            <Checkbox
              key={w.id}
              checked={isVisible(w.id)}
              onChange={({ detail }) => toggleWidget(w.id, detail.checked)}
              description={w.description}
            >
              {w.label}
            </Checkbox>
          ))}
        </SpaceBetween>
      </Modal>
    </ContentLayout>
  );
}
