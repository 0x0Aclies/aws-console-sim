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
import ServiceIcon from '../../components/ServiceIcon';
import { formatAccountId, useConsole } from '../../state/ConsoleContext';

interface TileState {
  status: 'loading' | 'ok' | 'denied' | 'error';
  count: number;
  message?: string;
}

const LOADING: TileState = { status: 'loading', count: 0 };

function toTile<T>(res: PromiseSettledResult<T>, pick: (v: T) => number): TileState {
  if (res.status === 'fulfilled') return { status: 'ok', count: pick(res.value) };
  const err: unknown = res.reason;
  if (err instanceof ApiError && (err.status === 403 || err.denied)) {
    return { status: 'denied', count: 0, message: err.denied?.message || err.message };
  }
  return {
    status: 'error',
    count: 0,
    message: err instanceof Error ? err.message : 'Error',
  };
}

export default function VpcDashboardPage() {
  const navigate = useNavigate();
  const { region, accountId, endpointUrl, activePrincipal, refreshNonce } = useConsole();

  const [vpcs, setVpcs] = useState<TileState>(LOADING);
  const [subnets, setSubnets] = useState<TileState>(LOADING);
  const [rtbs, setRtbs] = useState<TileState>(LOADING);
  const [igws, setIgws] = useState<TileState>(LOADING);
  const [eigws, setEigws] = useState<TileState>(LOADING);
  const [dhcpOptions, setDhcpOptions] = useState<TileState>(LOADING);
  const [prefixLists, setPrefixLists] = useState<TileState>(LOADING);
  const [natGws, setNatGws] = useState<TileState>(LOADING);
  const [peering, setPeering] = useState<TileState>(LOADING);
  const [endpoints, setEndpoints] = useState<TileState>(LOADING);
  const [endpointServices, setEndpointServices] = useState<TileState>(LOADING);
  const [nacls, setNacls] = useState<TileState>(LOADING);
  const [sgs, setSgs] = useState<TileState>(LOADING);
  const [tgws, setTgws] = useState<TileState>(LOADING);
  const [vpns, setVpns] = useState<TileState>(LOADING);
  const [flowLogs, setFlowLogs] = useState<TileState>(LOADING);

  const reqRef = useRef(0);

  const load = async () => {
    const reqId = ++reqRef.current;
    setVpcs(LOADING);
    setSubnets(LOADING);
    setRtbs(LOADING);
    setIgws(LOADING);
    setEigws(LOADING);
    setDhcpOptions(LOADING);
    setPrefixLists(LOADING);
    setNatGws(LOADING);
    setPeering(LOADING);
    setEndpoints(LOADING);
    setEndpointServices(LOADING);
    setNacls(LOADING);
    setSgs(LOADING);
    setTgws(LOADING);
    setVpns(LOADING);
    setFlowLogs(LOADING);

    const [
      vRes,
      sRes,
      rRes,
      iRes,
      eiRes,
      dRes,
      plRes,
      natRes,
      pcxRes,
      epRes,
      epsRes,
      nRes,
      sgRes,
      tgwRes,
      vpnRes,
      flRes,
    ] = await Promise.allSettled([
      api.get<{ vpcs: unknown[] }>('/api/services/vpc/vpcs'),
      api.get<{ subnets: unknown[] }>('/api/services/vpc/subnets'),
      api.get<{ routeTables: unknown[] }>('/api/services/vpc/route-tables'),
      api.get<{ internetGateways: unknown[] }>('/api/services/vpc/internet-gateways'),
      api.get<{ egressOnlyIgws: unknown[] }>('/api/services/vpc/egress-only-igws'),
      api.get<{ dhcpOptions: unknown[] }>('/api/services/vpc/dhcp-options'),
      api.get<{ prefixLists: unknown[] }>('/api/services/vpc/prefix-lists'),
      api.get<{ natGateways: unknown[] }>('/api/services/vpc/nat-gateways'),
      api.get<{ peeringConnections: unknown[] }>('/api/services/vpc/peering'),
      api.get<{ endpoints: unknown[] }>('/api/services/vpc/endpoints'),
      api.get<{ services: unknown[]; totalCount?: number }>(
        '/api/services/vpc/endpoint-services?maxResults=1'
      ),
      api.get<{ networkAcls: unknown[] }>('/api/services/vpc/network-acls'),
      api.get<{ securityGroups: unknown[] }>('/api/services/vpc/security-groups'),
      api.get<{ transitGateways: unknown[] }>('/api/services/vpc/transit-gateways'),
      api.get<{ vpnConnections: unknown[] }>('/api/services/vpc/vpn-connections'),
      api.get<{ flowLogs: unknown[] }>('/api/services/vpc/flow-logs'),
    ]);

    if (reqId !== reqRef.current) return;

    setVpcs(toTile(vRes, (v) => (v.vpcs || []).length));
    setSubnets(toTile(sRes, (v) => (v.subnets || []).length));
    setRtbs(toTile(rRes, (v) => (v.routeTables || []).length));
    setIgws(toTile(iRes, (v) => (v.internetGateways || []).length));
    setEigws(toTile(eiRes, (v) => (v.egressOnlyIgws || []).length));
    setDhcpOptions(toTile(dRes, (v) => (v.dhcpOptions || []).length));
    setPrefixLists(toTile(plRes, (v) => (v.prefixLists || []).length));
    setNatGws(toTile(natRes, (v) => (v.natGateways || []).length));
    setPeering(toTile(pcxRes, (v) => (v.peeringConnections || []).length));
    setEndpoints(toTile(epRes, (v) => (v.endpoints || []).length));
    setEndpointServices(
      toTile(epsRes, (v) => (typeof v.totalCount === 'number' ? v.totalCount : (v.services || []).length))
    );
    setNacls(toTile(nRes, (v) => (v.networkAcls || []).length));
    setSgs(toTile(sgRes, (v) => (v.securityGroups || []).length));
    setTgws(toTile(tgwRes, (v) => (v.transitGateways || []).length));
    setVpns(toTile(vpnRes, (v) => (v.vpnConnections || []).length));
    setFlowLogs(toTile(flRes, (v) => (v.flowLogs || []).length));
  };

  useEffect(() => {
    load();
  }, [region, activePrincipal.arn, refreshNonce]);

  const tiles: { label: string; href: string; state: TileState }[] = [
    { label: 'VPCs', href: '/vpc/vpcs', state: vpcs },
    { label: 'Subnets', href: '/vpc/subnets', state: subnets },
    { label: 'Route tables', href: '/vpc/route-tables', state: rtbs },
    { label: 'Internet gateways', href: '/vpc/internet-gateways', state: igws },
    { label: 'Egress-only internet gateways', href: '/vpc/egress-only-igws', state: eigws },
    { label: 'DHCP option sets', href: '/vpc/dhcp-options', state: dhcpOptions },
    { label: 'Managed prefix lists', href: '/vpc/prefix-lists', state: prefixLists },
    { label: 'NAT gateways', href: '/vpc/nat-gateways', state: natGws },
    { label: 'Peering connections', href: '/vpc/peering', state: peering },
    { label: 'VPC endpoints', href: '/vpc/endpoints', state: endpoints },
    { label: 'Endpoint services', href: '/vpc/endpoint-services', state: endpointServices },
    { label: 'Network ACLs', href: '/vpc/network-acls', state: nacls },
    { label: 'Security groups', href: '/vpc/security-groups', state: sgs },
    { label: 'Transit gateways', href: '/vpc/transit-gateways', state: tgws },
    { label: 'VPN connections', href: '/vpc/vpn-connections', state: vpns },
    { label: 'Flow logs', href: '/vpc/flow-logs', state: flowLogs },
  ];

  const renderTileValue = (t: TileState) => {
    if (t.status === 'loading') {
      return <StatusIndicator type="loading">...</StatusIndicator>;
    }
    if (t.status === 'denied') {
      return (
        <button
          type="button"
          className="sim-access-denied-pill"
          title={`${t.message || 'Access denied'} — Click to open Policy Simulator`}
          onClick={(e) => {
            e.stopPropagation();
            navigate('/iam/simulator');
          }}
        >
          Access denied
        </button>
      );
    }
    if (t.status === 'error') {
      return (
        <StatusIndicator type="error" iconAriaLabel="Error">
          Error
        </StatusIndicator>
      );
    }
    return <span className="sim-ec2-resource-count">{t.count}</span>;
  };

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Summary of virtual private cloud networking resources.`}
          actions={
            <SpaceBetween direction="horizontal" size="xs">
              <Button iconName="refresh" ariaLabel="Refresh VPC dashboard" onClick={load} />
              <Button onClick={() => navigate('/ec2/launch')}>Launch EC2 instances</Button>
              <Button variant="primary" onClick={() => navigate('/vpc/vpcs/create')}>
                Create VPC
              </Button>
            </SpaceBetween>
          }
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="vpc" size={28} />
            <span>VPC dashboard</span>
          </span>
        </Header>
      }
    >
      <div className="sim-vpc-dash-layout">
        <Container
          header={
            <Header
              variant="h2"
              description={`You are using the following Amazon VPC resources in the ${region} region`}
              actions={<Button iconName="refresh" ariaLabel="Refresh VPC resources" onClick={load} />}
            >
              Resources by region
            </Header>
          }
        >
          <div className="sim-vpc-dash-grid">
            {tiles.map((t) => (
              <div key={t.label} className="sim-ec2-resource-row">
                <button
                  type="button"
                  className="sim-ec2-resource-link"
                  onClick={() => navigate(t.href)}
                >
                  {t.label}
                </button>
                {renderTileValue(t.state)}
              </div>
            ))}
          </div>
        </Container>

        <SpaceBetween size="m">
          <Container
            header={
              <Header variant="h2" description={`Current status for ${region}`}>
                Service health
              </Header>
            }
          >
            <SpaceBetween size="xs">
              <StatusIndicator type="success">
                VPC control plane operational
              </StatusIndicator>
              <Box variant="small" color="text-body-secondary">
                Virtual networking resources are simulated locally via Moto with IAM policy evaluation and CloudTrail audit events.
              </Box>
            </SpaceBetween>
          </Container>

          <Container header={<Header variant="h2">Sandbox attributes</Header>}>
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
