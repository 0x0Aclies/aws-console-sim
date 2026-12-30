import { useEffect, useRef, useState } from 'react';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import Header from '@cloudscape-design/components/header';
import KeyValuePairs from '@cloudscape-design/components/key-value-pairs';
import SpaceBetween from '@cloudscape-design/components/space-between';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type {
  AutoScalingGroupItem,
  Ec2AmiItem,
  Ec2ElasticIpItem,
  Ec2Instance,
  Ec2LaunchTemplateItem,
  Ec2NetworkInterfaceItem,
  Ec2PlacementGroupItem,
  Ec2SnapshotItem,
  Ec2VolumeItem,
  ElbLoadBalancerItem,
  ElbTargetGroupItem,
  SecurityGroupItem,
} from '../../api/types';
import ServiceIcon from '../../components/ServiceIcon';
import { formatAccountId, useConsole } from '../../state/ConsoleContext';

interface MetricState {
  status: 'loading' | 'ok' | 'denied' | 'error';
  count: number;
  message?: string;
}

const LOADING_METRIC: MetricState = { status: 'loading', count: 0 };

function resolveMetric<T>(
  result: PromiseSettledResult<T>,
  extractor: (val: T) => number
): MetricState {
  if (result.status === 'fulfilled') {
    return { status: 'ok', count: extractor(result.value) };
  }
  const err: unknown = result.reason;
  if (err instanceof ApiError && (err.status === 403 || err.denied)) {
    return { status: 'denied', count: 0, message: err.denied?.message || err.message };
  }
  return {
    status: 'error',
    count: 0,
    message: err instanceof Error ? err.message : 'Error',
  };
}

export default function Ec2DashboardPage() {
  const navigate = useNavigate();
  const { region, accountId, endpointUrl, activePrincipal, refreshNonce } = useConsole();

  const [instancesRunning, setInstancesRunning] = useState<MetricState>(LOADING_METRIC);
  const [instancesTotal, setInstancesTotal] = useState<MetricState>(LOADING_METRIC);
  const [launchTemplates, setLaunchTemplates] = useState<MetricState>(LOADING_METRIC);
  const [amis, setAmis] = useState<MetricState>(LOADING_METRIC);
  const [volumes, setVolumes] = useState<MetricState>(LOADING_METRIC);
  const [snapshots, setSnapshots] = useState<MetricState>(LOADING_METRIC);
  const [keyPairs, setKeyPairs] = useState<MetricState>(LOADING_METRIC);
  const [securityGroups, setSecurityGroups] = useState<MetricState>(LOADING_METRIC);
  const [elasticIps, setElasticIps] = useState<MetricState>(LOADING_METRIC);
  const [placementGroups, setPlacementGroups] = useState<MetricState>(LOADING_METRIC);
  const [networkInterfaces, setNetworkInterfaces] = useState<MetricState>(LOADING_METRIC);
  const [loadBalancers, setLoadBalancers] = useState<MetricState>(LOADING_METRIC);
  const [targetGroups, setTargetGroups] = useState<MetricState>(LOADING_METRIC);
  const [autoScalingGroups, setAutoScalingGroups] = useState<MetricState>(LOADING_METRIC);

  const reqRef = useRef(0);

  const load = async () => {
    const reqId = ++reqRef.current;
    setInstancesRunning(LOADING_METRIC);
    setInstancesTotal(LOADING_METRIC);
    setLaunchTemplates(LOADING_METRIC);
    setAmis(LOADING_METRIC);
    setVolumes(LOADING_METRIC);
    setSnapshots(LOADING_METRIC);
    setKeyPairs(LOADING_METRIC);
    setSecurityGroups(LOADING_METRIC);
    setElasticIps(LOADING_METRIC);
    setPlacementGroups(LOADING_METRIC);
    setNetworkInterfaces(LOADING_METRIC);
    setLoadBalancers(LOADING_METRIC);
    setTargetGroups(LOADING_METRIC);
    setAutoScalingGroups(LOADING_METRIC);

    const [
      instRes,
      ltRes,
      amiRes,
      volRes,
      snapRes,
      kpRes,
      sgRes,
      eipRes,
      pgRes,
      eniRes,
      lbRes,
      tgRes,
      asgRes,
    ] = await Promise.allSettled([
      api.get<{ instances: Ec2Instance[] }>('/api/services/ec2/instances'),
      api.get<{ launchTemplates: Ec2LaunchTemplateItem[] }>('/api/services/ec2/launch-templates'),
      api.get<{ amis: Ec2AmiItem[] }>('/api/services/ec2/amis?includeAws=false'),
      api.get<{ volumes: Ec2VolumeItem[] }>('/api/services/ec2/volumes'),
      api.get<{ snapshots: Ec2SnapshotItem[] }>('/api/services/ec2/snapshots'),
      api.get<{ keyPairs: unknown[] }>('/api/services/ec2/key-pairs'),
      api.get<{ securityGroups: SecurityGroupItem[] }>('/api/services/vpc/security-groups'),
      api.get<{ elasticIps: Ec2ElasticIpItem[] }>('/api/services/ec2/elastic-ips'),
      api.get<{ placementGroups: Ec2PlacementGroupItem[] }>('/api/services/ec2/placement-groups'),
      api.get<{ networkInterfaces: Ec2NetworkInterfaceItem[] }>('/api/services/ec2/network-interfaces'),
      api.get<{ loadBalancers: ElbLoadBalancerItem[] }>('/api/services/elbv2/load-balancers'),
      api.get<{ targetGroups: ElbTargetGroupItem[] }>('/api/services/elbv2/target-groups'),
      api.get<{ groups: AutoScalingGroupItem[] }>('/api/services/autoscaling/groups'),
    ]);

    if (reqId !== reqRef.current) return;

    setInstancesRunning(
      resolveMetric(instRes, (v) =>
        (v.instances || []).filter((i) => i.state === 'running').length
      )
    );
    setInstancesTotal(
      resolveMetric(instRes, (v) =>
        (v.instances || []).filter((i) => i.state !== 'terminated').length
      )
    );
    setLaunchTemplates(resolveMetric(ltRes, (v) => (v.launchTemplates || []).length));
    setAmis(resolveMetric(amiRes, (v) => (v.amis || []).length));
    setVolumes(resolveMetric(volRes, (v) => (v.volumes || []).length));
    setSnapshots(resolveMetric(snapRes, (v) => (v.snapshots || []).length));
    setKeyPairs(resolveMetric(kpRes, (v) => (v.keyPairs || []).length));
    setSecurityGroups(resolveMetric(sgRes, (v) => (v.securityGroups || []).length));
    setElasticIps(resolveMetric(eipRes, (v) => (v.elasticIps || []).length));
    setPlacementGroups(resolveMetric(pgRes, (v) => (v.placementGroups || []).length));
    setNetworkInterfaces(resolveMetric(eniRes, (v) => (v.networkInterfaces || []).length));
    setLoadBalancers(resolveMetric(lbRes, (v) => (v.loadBalancers || []).length));
    setTargetGroups(resolveMetric(tgRes, (v) => (v.targetGroups || []).length));
    setAutoScalingGroups(resolveMetric(asgRes, (v) => (v.groups || []).length));
  };

  useEffect(() => {
    load();
  }, [region, activePrincipal.arn, refreshNonce]);

  const rows: { label: string; metric: MetricState; href: string }[] = [
    { label: 'Instances (running)', metric: instancesRunning, href: '/ec2/instances' },
    { label: 'Instances', metric: instancesTotal, href: '/ec2/instances' },
    { label: 'Launch templates', metric: launchTemplates, href: '/ec2/launch-templates' },
    { label: 'AMIs', metric: amis, href: '/ec2/amis' },
    { label: 'Volumes', metric: volumes, href: '/ec2/volumes' },
    { label: 'Snapshots', metric: snapshots, href: '/ec2/snapshots' },
    { label: 'Key pairs', metric: keyPairs, href: '/ec2/key-pairs' },
    { label: 'Security groups', metric: securityGroups, href: '/vpc/security-groups' },
    { label: 'Elastic IPs', metric: elasticIps, href: '/ec2/elastic-ips' },
    { label: 'Placement groups', metric: placementGroups, href: '/ec2/placement-groups' },
    { label: 'Network interfaces', metric: networkInterfaces, href: '/ec2/network-interfaces' },
    { label: 'Load balancers', metric: loadBalancers, href: '/ec2/load-balancers' },
    { label: 'Target groups', metric: targetGroups, href: '/ec2/target-groups' },
    { label: 'Auto Scaling groups', metric: autoScalingGroups, href: '/ec2/auto-scaling-groups' },
  ];

  const renderValue = (m: MetricState) => {
    if (m.status === 'loading') {
      return <StatusIndicator type="loading">...</StatusIndicator>;
    }
    if (m.status === 'denied') {
      return (
        <button
          type="button"
          className="sim-access-denied-pill"
          title={`${m.message || 'Access denied'} — Click to open Policy Simulator`}
          onClick={() => navigate('/iam/simulator')}
        >
          Access denied
        </button>
      );
    }
    if (m.status === 'error') {
      return (
        <StatusIndicator type="error" iconAriaLabel="Error">
          Error
        </StatusIndicator>
      );
    }
    return <span className="sim-ec2-resource-count">{m.count}</span>;
  };

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Overview of compute resources in this local sandbox region.`}
          actions={<Button iconName="refresh" ariaLabel="Refresh EC2 dashboard" onClick={load} />}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="ec2" size={28} />
            <span>EC2 Dashboard</span>
          </span>
        </Header>
      }
    >
      <div className="sim-ec2-dash-grid">
        {/* Left column (~72%): Resources -> Launch instance -> Service health */}
        <SpaceBetween size="m">
          <Container
            header={
              <Header
                variant="h2"
                description={`You are using the following Amazon EC2 resources in the ${region} region`}
                actions={<Button iconName="refresh" ariaLabel="Refresh resources" onClick={load} />}
              >
                Resources
              </Header>
            }
          >
            <div className="sim-ec2-resources-grid">
              {rows.map((r) => (
                <div key={r.label} className="sim-ec2-resource-row">
                  <button
                    type="button"
                    className="sim-ec2-resource-link"
                    onClick={() => navigate(r.href)}
                  >
                    {r.label}
                  </button>
                  {renderValue(r.metric)}
                </div>
              ))}
            </div>
          </Container>

          <Container
            header={
              <Header
                variant="h2"
                description={`To get started, launch an Amazon EC2 instance in ${region}.`}
              >
                Launch instance
              </Header>
            }
          >
            <SpaceBetween size="s">
              <Box variant="p" color="text-body-secondary">
                Launch a simulated virtual machine in this local sandbox using curated AMI metadata, instance types, VPC subnets, security groups, and SSH key pairs.
              </Box>
              <SpaceBetween direction="horizontal" size="xs">
                <Button variant="primary" onClick={() => navigate('/ec2/launch')}>
                  Launch instance
                </Button>
                <Button onClick={() => navigate('/ec2/instances')}>View instances</Button>
              </SpaceBetween>
            </SpaceBetween>
          </Container>

          <Container
            header={
              <Header variant="h2" description={`Current status for ${region}`}>
                Service health
              </Header>
            }
          >
            <SpaceBetween size="xs">
              <StatusIndicator type="success">
                Local EC2 control plane operating normally
              </StatusIndicator>
              <Box variant="small" color="text-body-secondary">
                Availability zones {region}a, {region}b, and {region}c are modeled locally via Moto. No real AWS cloud compute capacity is provisioned.
              </Box>
            </SpaceBetween>
          </Container>
        </SpaceBetween>

        {/* Right column (~28%): EC2 cost -> Account attributes */}
        <SpaceBetween size="m">
          <Container header={<Header variant="h2">EC2 cost</Header>}>
            <SpaceBetween size="xxs">
              <Box fontSize="display-l" fontWeight="bold">
                $0.00
              </Box>
              <Box variant="small" color="text-body-secondary">
                Local sandbox — simulated resources incur zero AWS charges.
              </Box>
            </SpaceBetween>
          </Container>

          <Container header={<Header variant="h2">Account attributes</Header>}>
            <KeyValuePairs
              columns={1}
              items={[
                { label: 'Account ID', value: <code>{formatAccountId(accountId)}</code> },
                { label: 'Active Region', value: <code>{region}</code> },
                { label: 'Active Principal', value: <code>{activePrincipal.name}</code> },
                {
                  label: 'Endpoint URL',
                  value: (
                    <code style={{ fontSize: 11, wordBreak: 'break-all' }}>{endpointUrl}</code>
                  ),
                },
              ]}
            />
          </Container>
        </SpaceBetween>
      </div>
    </ContentLayout>
  );
}
