import { useEffect, useRef, useState } from 'react';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import ButtonDropdown from '@cloudscape-design/components/button-dropdown';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import KeyValuePairs from '@cloudscape-design/components/key-value-pairs';
import Modal from '@cloudscape-design/components/modal';
import RadioGroup from '@cloudscape-design/components/radio-group';
import Select from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table from '@cloudscape-design/components/table';
import Tabs from '@cloudscape-design/components/tabs';
import TextFilter from '@cloudscape-design/components/text-filter';
import { useLocation, useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type {
  AccessDeniedDetail,
  Ec2ElasticIpItem,
  IgwItem,
  NaclItem,
  RouteTableItem,
  SecurityGroupItem,
  SubnetItem,
  VpcItem,
  VpcNatGatewayItem,
  VpcPeeringConnectionItem,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';

function getErrorMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

interface DeleteTarget {
  label: string;
  id: string;
  endpoint: string;
  note?: string;
}

export default function VpcPage() {
  const { region, accountId, activePrincipal, addFlash, refreshNonce, bumpRefresh } = useConsole();
  const location = useLocation();
  const navigate = useNavigate();

  const tabFromPath = (() => {
    const seg = location.pathname.split('/')[2] || 'vpcs';
    return [
      'vpcs',
      'subnets',
      'route-tables',
      'internet-gateways',
      'nat-gateways',
      'peering',
      'security-groups',
      'network-acls',
    ].includes(seg)
      ? seg
      : 'vpcs';
  })();

  const [vpcs, setVpcs] = useState<VpcItem[]>([]);
  const [subnets, setSubnets] = useState<SubnetItem[]>([]);
  const [rtbs, setRtbs] = useState<RouteTableItem[]>([]);
  const [igws, setIgws] = useState<IgwItem[]>([]);
  const [natGws, setNatGws] = useState<VpcNatGatewayItem[]>([]);
  const [peerings, setPeerings] = useState<VpcPeeringConnectionItem[]>([]);
  const [eips, setEips] = useState<Ec2ElasticIpItem[]>([]);
  const [sgs, setSgs] = useState<SecurityGroupItem[]>([]);
  const [nacls, setNacls] = useState<NaclItem[]>([]);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [loading, setLoading] = useState(false);
  const [filter, setFilter] = useState('');
  const [vpcFilterId, setVpcFilterId] = useState('');

  // Selection states per resource type
  const [selVpcs, setSelVpcs] = useState<VpcItem[]>([]);
  const [selSubnets, setSelSubnets] = useState<SubnetItem[]>([]);
  const [selRtbs, setSelRtbs] = useState<RouteTableItem[]>([]);
  const [selIgws, setSelIgws] = useState<IgwItem[]>([]);
  const [selNatGws, setSelNatGws] = useState<VpcNatGatewayItem[]>([]);
  const [selPeerings, setSelPeerings] = useState<VpcPeeringConnectionItem[]>([]);
  const [selSgs, setSelSgs] = useState<SecurityGroupItem[]>([]);
  const [selNacls, setSelNacls] = useState<NaclItem[]>([]);

  // Modals
  const [igwAttachModal, setIgwAttachModal] = useState<IgwItem | null>(null);
  const [igwAttachVpcId, setIgwAttachVpcId] = useState('');

  const [routeModal, setRouteModal] = useState<RouteTableItem | null>(null);
  const [routeDest, setRouteDest] = useState('0.0.0.0/0');
  const [routeTarget, setRouteTarget] = useState('');

  const [sgRuleModal, setSgRuleModal] = useState<{
    sg: SecurityGroupItem;
    direction: 'ingress' | 'egress';
  } | null>(null);
  const [sgProto, setSgProto] = useState('tcp');
  const [sgPort, setSgPort] = useState('443');
  const [sgCidr, setSgCidr] = useState('0.0.0.0/0');

  const [naclEntryModal, setNaclEntryModal] = useState<{
    nacl: NaclItem;
    egress: boolean;
  } | null>(null);
  const [entryRuleNumber, setEntryRuleNumber] = useState('110');
  const [entryProtocol, setEntryProtocol] = useState('6');
  const [entryAction, setEntryAction] = useState<'allow' | 'deny'>('allow');
  const [entryCidr, setEntryCidr] = useState('0.0.0.0/0');
  const [entryFromPort, setEntryFromPort] = useState('443');
  const [entryToPort, setEntryToPort] = useState('443');

  const [deleteTarget, setDeleteTarget] = useState<DeleteTarget | null>(null);
  const [auxLoading, setAuxLoading] = useState(false);
  const [saving, setSaving] = useState(false);

  const reqRef = useRef(0);
  const auxReqRef = useRef(0);

  const closeAllAuxModals = () => {
    auxReqRef.current++;
    setAuxLoading(false);
    setIgwAttachModal(null);
    setRouteModal(null);
    setSgRuleModal(null);
    setNaclEntryModal(null);
    setDeleteTarget(null);
  };

  const handleActionError = (e: unknown, fallback: string, closeModal?: () => void) => {
    if (e instanceof ApiError && (e.status === 403 || e.denied)) {
      closeModal?.();
      if (e.denied) setDenied(e.denied);
      else addFlash({ type: 'error', content: e.message || 'Access denied.' });
    } else {
      addFlash({ type: 'error', content: getErrorMessage(e) || fallback });
    }
  };

  const loadAll = async () => {
    const reqId = ++reqRef.current;
    setLoading(true);
    setDenied(null);
    try {
      const [vRes, sRes, rRes, iRes, natRes, pcxRes, eipRes, gRes, nRes] = await Promise.allSettled([
        api.get<{ vpcs: VpcItem[] }>('/api/services/vpc/vpcs'),
        api.get<{ subnets: SubnetItem[] }>('/api/services/vpc/subnets'),
        api.get<{ routeTables: RouteTableItem[] }>('/api/services/vpc/route-tables'),
        api.get<{ internetGateways: IgwItem[] }>('/api/services/vpc/internet-gateways'),
        api.get<{ natGateways: VpcNatGatewayItem[] }>('/api/services/vpc/nat-gateways'),
        api.get<{ peeringConnections: VpcPeeringConnectionItem[] }>('/api/services/vpc/peering'),
        api.get<{ elasticIps: Ec2ElasticIpItem[] }>('/api/services/ec2/elastic-ips'),
        api.get<{ securityGroups: SecurityGroupItem[] }>('/api/services/vpc/security-groups'),
        api.get<{ networkAcls: NaclItem[] }>('/api/services/vpc/network-acls'),
      ]);
      if (reqId !== reqRef.current) return;

      let firstDenied: AccessDeniedDetail | null = null;
      const handleFailure = (reason: unknown, fallback: string) => {
        if (reason instanceof ApiError && (reason.status === 403 || reason.denied)) {
          if (reason.denied) firstDenied = firstDenied || reason.denied;
          else addFlash({ type: 'error', content: reason.message || 'Access denied.' });
        } else {
          addFlash({ type: 'error', content: getErrorMessage(reason) || fallback });
        }
      };

      if (vRes.status === 'fulfilled') {
        const items = vRes.value.vpcs || [];
        setVpcs(items);
        setSelVpcs((prev) =>
          prev.map((x) => items.find((y) => y.vpcId === x.vpcId)).filter((x): x is VpcItem => Boolean(x))
        );
      } else {
        setVpcs([]);
        setSelVpcs([]);
        handleFailure(vRes.reason, 'Failed to load VPCs.');
      }

      if (sRes.status === 'fulfilled') {
        const items = sRes.value.subnets || [];
        setSubnets(items);
        setSelSubnets((prev) =>
          prev
            .map((x) => items.find((y) => y.subnetId === x.subnetId))
            .filter((x): x is SubnetItem => Boolean(x))
        );
      } else {
        setSubnets([]);
        setSelSubnets([]);
        handleFailure(sRes.reason, 'Failed to load subnets.');
      }

      if (rRes.status === 'fulfilled') {
        const items = rRes.value.routeTables || [];
        setRtbs(items);
        setSelRtbs((prev) =>
          prev
            .map((x) => items.find((y) => y.routeTableId === x.routeTableId))
            .filter((x): x is RouteTableItem => Boolean(x))
        );
      } else {
        setRtbs([]);
        setSelRtbs([]);
        handleFailure(rRes.reason, 'Failed to load route tables.');
      }

      if (iRes.status === 'fulfilled') {
        const items = iRes.value.internetGateways || [];
        setIgws(items);
        setSelIgws((prev) =>
          prev
            .map((x) => items.find((y) => y.internetGatewayId === x.internetGatewayId))
            .filter((x): x is IgwItem => Boolean(x))
        );
      } else {
        setIgws([]);
        setSelIgws([]);
        handleFailure(iRes.reason, 'Failed to load internet gateways.');
      }

      if (natRes.status === 'fulfilled') {
        const items = natRes.value.natGateways || [];
        setNatGws(items);
        setSelNatGws((prev) =>
          prev
            .map((x) => items.find((y) => y.natGatewayId === x.natGatewayId))
            .filter((x): x is VpcNatGatewayItem => Boolean(x))
        );
      } else {
        setNatGws([]);
        setSelNatGws([]);
        handleFailure(natRes.reason, 'Failed to load NAT gateways.');
      }

      if (pcxRes.status === 'fulfilled') {
        const items = pcxRes.value.peeringConnections || [];
        setPeerings(items);
        setSelPeerings((prev) =>
          prev
            .map((x) => items.find((y) => y.vpcPeeringConnectionId === x.vpcPeeringConnectionId))
            .filter((x): x is VpcPeeringConnectionItem => Boolean(x))
        );
      } else {
        setPeerings([]);
        setSelPeerings([]);
        handleFailure(pcxRes.reason, 'Failed to load peering connections.');
      }

      if (eipRes.status === 'fulfilled') {
        setEips(eipRes.value.elasticIps || []);
      } else {
        setEips([]);
        handleFailure(eipRes.reason, 'Failed to load Elastic IPs.');
      }

      if (gRes.status === 'fulfilled') {
        const items = gRes.value.securityGroups || [];
        setSgs(items);
        setSelSgs((prev) =>
          prev
            .map((x) => items.find((y) => y.groupId === x.groupId))
            .filter((x): x is SecurityGroupItem => Boolean(x))
        );
      } else {
        setSgs([]);
        setSelSgs([]);
        handleFailure(gRes.reason, 'Failed to load security groups.');
      }

      if (nRes.status === 'fulfilled') {
        const items = nRes.value.networkAcls || [];
        setNacls(items);
        setSelNacls((prev) =>
          prev
            .map((x) => items.find((y) => y.networkAclId === x.networkAclId))
            .filter((x): x is NaclItem => Boolean(x))
        );
      } else {
        setNacls([]);
        setSelNacls([]);
        handleFailure(nRes.reason, 'Failed to load network ACLs.');
      }

      if (firstDenied) setDenied(firstDenied);
    } finally {
      if (reqId === reqRef.current) setLoading(false);
    }
  };

  useEffect(() => {
    setDenied(null);
    setVpcFilterId('');
    closeAllAuxModals();
    setVpcs([]);
    setSubnets([]);
    setRtbs([]);
    setIgws([]);
    setNatGws([]);
    setPeerings([]);
    setEips([]);
    setSgs([]);
    setNacls([]);
    setSelVpcs([]);
    setSelSubnets([]);
    setSelRtbs([]);
    setSelIgws([]);
    setSelNatGws([]);
    setSelPeerings([]);
    setSelSgs([]);
    setSelNacls([]);
  }, [region, activePrincipal.arn]);

  useEffect(() => {
    loadAll();
  }, [region, activePrincipal.arn, refreshNonce]);

  const loadVpcsForModal = async (onLoaded: (list: VpcItem[]) => void) => {
    const reqId = ++auxReqRef.current;
    setAuxLoading(true);
    try {
      const res = await api.get<{ vpcs: VpcItem[] }>('/api/services/vpc/vpcs');
      if (reqId !== auxReqRef.current) return;
      const list = res.vpcs || [];
      setVpcs(list);
      onLoaded(list);
    } catch (e: unknown) {
      if (reqId !== auxReqRef.current) return;
      handleActionError(e, 'Failed to load VPCs.', closeAllAuxModals);
    } finally {
      if (reqId === auxReqRef.current) setAuxLoading(false);
    }
  };

  const q = filter.trim().toLowerCase();
  const match = (...vals: (string | undefined)[]) =>
    !q || vals.some((v) => (v || '').toLowerCase().includes(q));
  const matchVpc = (id: string) => !vpcFilterId || id === vpcFilterId;

  const vpcFilterControl = (
    <div className="sim-vpc-filter-bar">
      <div style={{ flex: 1, minWidth: 220 }}>
        <TextFilter
          filteringText={filter}
          onChange={({ detail }) => setFilter(detail.filteringText)}
          filteringPlaceholder="Filter resources"
        />
      </div>
      <div className="sim-vpc-filter-select">
        <Select
          selectedOption={
            vpcFilterId
              ? {
                  label: (() => {
                    const found = vpcs.find((v) => v.vpcId === vpcFilterId);
                    return found ? `${found.name || found.vpcId} (${found.vpcId})` : vpcFilterId;
                  })(),
                  value: vpcFilterId,
                }
              : { label: 'Filter by VPC: All VPCs', value: '' }
          }
          onChange={({ detail }) => setVpcFilterId(detail.selectedOption.value || '')}
          options={[
            { label: 'Filter by VPC: All VPCs', value: '' },
            ...vpcs.map((v) => ({
              label: `${v.name || v.vpcId} (${v.cidrBlock})`,
              value: v.vpcId,
              description: v.vpcId,
            })),
          ]}
        />
      </div>
    </div>
  );

  const activeVpc = selVpcs[0] || null;
  const activeSubnet = selSubnets[0] || null;
  const activeRtb = selRtbs[0] || null;
  const activeIgw = selIgws[0] || null;
  const activeNatGw = selNatGws[0] || null;
  const activePeering = selPeerings[0] || null;
  const activeSg = selSgs[0] || null;
  const activeNacl = selNacls[0] || null;

  const openRouteModalFor = (r: RouteTableItem) => {
    const matchingIgw = igws.find((i) => i.attachments.some((a) => a.vpcId === r.vpcId));
    setRouteDest('0.0.0.0/0');
    setRouteTarget(matchingIgw?.internetGatewayId || '');
    setRouteModal(r);
  };

  const openIgwAttachModal = (igw: IgwItem) => {
    setIgwAttachVpcId(vpcs[0]?.vpcId || '');
    setIgwAttachModal(igw);
    loadVpcsForModal((list) => {
      if (list.length > 0) setIgwAttachVpcId((prev) => prev || list[0].vpcId);
    });
  };

  const executeDelete = async () => {
    if (!deleteTarget) return;
    setSaving(true);
    setDenied(null);
    try {
      await api.delete(deleteTarget.endpoint);
      addFlash({
        type: 'success',
        content: `Deleted ${deleteTarget.label} ${deleteTarget.id}.`,
      });
      setDeleteTarget(null);
      await loadAll();
    } catch (e: unknown) {
      handleActionError(e, `Failed to delete ${deleteTarget.label}.`, () => setDeleteTarget(null));
    } finally {
      setSaving(false);
    }
  };

  const titleByTab: Record<string, string> = {
    vpcs: 'Your VPCs',
    subnets: 'Subnets',
    'route-tables': 'Route tables',
    'internet-gateways': 'Internet gateways',
    'nat-gateways': 'NAT gateways',
    peering: 'Peering connections',
    'security-groups': 'Security groups',
    'network-acls': 'Network ACLs',
  };

  const renderNaclEntriesTable = (nacl: NaclItem, egress: boolean) => {
    const rows = nacl.entries
      .filter((e) => Boolean(e.Egress) === egress)
      .sort((a, b) => a.RuleNumber - b.RuleNumber);
    return (
      <Table
        trackBy="RuleNumber"
        header={
          <Header
            variant="h3"
            counter={`(${rows.length})`}
            actions={
              <Button
                variant="primary"
                onClick={() => {
                  setEntryRuleNumber('110');
                  setEntryProtocol('6');
                  setEntryAction('allow');
                  setEntryCidr('0.0.0.0/0');
                  setEntryFromPort('443');
                  setEntryToPort('443');
                  setNaclEntryModal({ nacl, egress });
                }}
              >
                Add {egress ? 'outbound' : 'inbound'} rule
              </Button>
            }
          >
            {egress ? 'Outbound rules' : 'Inbound rules'}
          </Header>
        }
        items={rows}
        columnDefinitions={[
          { id: 'num', header: 'Rule number', cell: (e) => e.RuleNumber },
          { id: 'proto', header: 'Protocol', cell: (e) => e.Protocol },
          {
            id: 'ports',
            header: 'Port range',
            cell: (e) =>
              e.PortRange
                ? e.PortRange.From === e.PortRange.To
                  ? String(e.PortRange.From)
                  : `${e.PortRange.From}-${e.PortRange.To}`
                : 'All',
          },
          { id: 'cidr', header: 'CIDR', cell: (e) => <code>{e.CidrBlock || '-'}</code> },
          { id: 'act', header: 'Allow / Deny', cell: (e) => e.RuleAction.toUpperCase() },
          {
            id: 'remove',
            header: 'Action',
            cell: (e) =>
              e.RuleNumber !== 32767 ? (
                <Button
                  onClick={async () => {
                    setDenied(null);
                    try {
                      await api.delete(
                        `/api/services/vpc/network-acls/${encodeURIComponent(
                          nacl.networkAclId
                        )}/entries?ruleNumber=${e.RuleNumber}&egress=${egress ? 'true' : 'false'}`
                      );
                      addFlash({
                        type: 'success',
                        content: `Deleted ${egress ? 'outbound' : 'inbound'} rule #${e.RuleNumber}.`,
                      });
                      await loadAll();
                    } catch (err: unknown) {
                      handleActionError(err, 'Failed to delete Network ACL entry.');
                    }
                  }}
                >
                  Delete
                </Button>
              ) : (
                '-'
              ),
          },
        ]}
        empty={`No ${egress ? 'outbound' : 'inbound'} rules.`}
      />
    );
  };

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Structural VPC simulation (route tables, IGWs, Security Groups, NACLs).`}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="vpc" size={28} />
            <span>{titleByTab[tabFromPath] || 'VPC'}</span>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="m">
        {denied && <AccessDeniedAlert denied={denied} />}
        <Tabs
          activeTabId={tabFromPath}
          onChange={({ detail }) => {
            setFilter('');
            navigate(`/vpc/${detail.activeTabId}`);
          }}
          tabs={[
            {
              id: 'vpcs',
              label: `Your VPCs (${vpcs.length})`,
              content: (
                <SpaceBetween size="m">
                  <Table
                    selectionType="multi"
                    selectedItems={selVpcs}
                    onSelectionChange={({ detail }) => setSelVpcs(detail.selectedItems)}
                    trackBy="vpcId"
                    loading={loading}
                    loadingText="Loading VPCs..."
                    header={
                      <Header
                        variant="h2"
                        counter={selVpcs.length ? `(${selVpcs.length}/${vpcs.length})` : `(${vpcs.length})`}
                        actions={
                          <SpaceBetween direction="horizontal" size="xs">
                            <Button iconName="refresh" ariaLabel="Refresh VPCs" onClick={loadAll} />
                            <ButtonDropdown
                              disabled={!activeVpc}
                              items={[
                                { id: 'details', text: 'View details' },
                                { id: 'delete', text: 'Delete VPC' },
                              ]}
                              onItemClick={({ detail }) => {
                                if (!activeVpc) return;
                                if (detail.id === 'details') {
                                  document
                                    .getElementById('vpc-details-panel')
                                    ?.scrollIntoView({ behavior: 'smooth' });
                                } else if (detail.id === 'delete') {
                                  setDeleteTarget({
                                    label: 'VPC',
                                    id: activeVpc.vpcId,
                                    endpoint: `/api/services/vpc/vpcs/${encodeURIComponent(activeVpc.vpcId)}`,
                                    note: activeVpc.isDefault
                                      ? 'This is the default VPC; deletion may be rejected if dependencies remain.'
                                      : 'Remove attached subnets, IGWs, or other dependencies before deleting.',
                                  });
                                }
                              }}
                            >
                              Actions
                            </ButtonDropdown>
                            <Button variant="primary" onClick={() => navigate('/vpc/vpcs/create')}>
                              Create VPC
                            </Button>
                          </SpaceBetween>
                        }
                      >
                        Your VPCs
                      </Header>
                    }
                    filter={
                      <TextFilter
                        filteringText={filter}
                        onChange={({ detail }) => setFilter(detail.filteringText)}
                        filteringPlaceholder="Filter VPCs"
                      />
                    }
                    items={vpcs.filter((v) => match(v.name, v.vpcId, v.cidrBlock, v.state))}
                    columnDefinitions={[
                      { id: 'name', header: 'Name', cell: (v) => v.name || '-' },
                      {
                        id: 'id',
                        header: 'VPC ID',
                        cell: (v) => (
                          <button
                            type="button"
                            className="sim-underlined-link"
                            onClick={(e) => {
                              e.stopPropagation();
                              setSelVpcs([v]);
                            }}
                          >
                            <code>{v.vpcId}</code>
                          </button>
                        ),
                      },
                      {
                        id: 'state',
                        header: 'State',
                        cell: (v) => (
                          <StatusIndicator type={v.state === 'available' ? 'success' : 'in-progress'}>
                            {v.state}
                          </StatusIndicator>
                        ),
                      },
                      { id: 'cidr', header: 'IPv4 CIDR', cell: (v) => v.cidrBlock },
                      { id: 'def', header: 'Default VPC', cell: (v) => (v.isDefault ? 'Yes' : 'No') },
                    ]}
                    empty="No VPCs in this region."
                  />

                  {activeVpc && (
                    <div id="vpc-details-panel">
                      <Container header={<Header variant="h2">{activeVpc.vpcId}</Header>}>
                        <Tabs
                          tabs={[
                            {
                              id: 'details',
                              label: 'Details',
                              content: (
                                <KeyValuePairs
                                  columns={3}
                                  items={[
                                    { label: 'VPC ID', value: <code>{activeVpc.vpcId}</code> },
                                    { label: 'Name', value: activeVpc.name || '-' },
                                    { label: 'State', value: <StatusIndicator type="success">{activeVpc.state}</StatusIndicator> },
                                    { label: 'IPv4 CIDR', value: activeVpc.cidrBlock },
                                    { label: 'Default VPC', value: activeVpc.isDefault ? 'Yes' : 'No' },
                                    { label: 'Owner ID', value: accountId },
                                  ]}
                                />
                              ),
                            },
                            {
                              id: 'subnets',
                              label: `Subnets (${subnets.filter((s) => s.vpcId === activeVpc.vpcId).length})`,
                              content: (
                                <Table
                                  trackBy="subnetId"
                                  items={subnets.filter((s) => s.vpcId === activeVpc.vpcId)}
                                  columnDefinitions={[
                                    { id: 'id', header: 'Subnet ID', cell: (s) => <code>{s.subnetId}</code> },
                                    { id: 'cidr', header: 'CIDR', cell: (s) => s.cidrBlock },
                                    { id: 'az', header: 'AZ', cell: (s) => s.availabilityZone },
                                    { id: 'ips', header: 'Available IPs', cell: (s) => s.availableIpAddressCount },
                                  ]}
                                  empty="No subnets in this VPC."
                                />
                              ),
                            },
                            {
                              id: 'tags',
                              label: 'Tags',
                              content: (
                                <Table
                                  trackBy="Key"
                                  items={
                                    activeVpc.tags && activeVpc.tags.length > 0
                                      ? activeVpc.tags
                                      : activeVpc.name
                                      ? [{ Key: 'Name', Value: activeVpc.name }]
                                      : []
                                  }
                                  columnDefinitions={[
                                    { id: 'key', header: 'Key', cell: (t) => <code>{t.Key}</code> },
                                    { id: 'value', header: 'Value', cell: (t) => t.Value },
                                  ]}
                                  empty="No tags."
                                />
                              ),
                            },
                          ]}
                        />
                      </Container>
                    </div>
                  )}
                </SpaceBetween>
              ),
            },
            {
              id: 'subnets',
              label: `Subnets (${subnets.length})`,
              content: (
                <SpaceBetween size="m">
                  <Table
                    selectionType="multi"
                    selectedItems={selSubnets}
                    onSelectionChange={({ detail }) => setSelSubnets(detail.selectedItems)}
                    trackBy="subnetId"
                    loading={loading}
                    loadingText="Loading subnets..."
                    header={
                      <Header
                        variant="h2"
                        counter={selSubnets.length ? `(${selSubnets.length}/${subnets.length})` : `(${subnets.length})`}
                        actions={
                          <SpaceBetween direction="horizontal" size="xs">
                            <Button iconName="refresh" ariaLabel="Refresh subnets" onClick={loadAll} />
                            <Button
                              disabled={!activeSubnet}
                              onClick={() =>
                                activeSubnet &&
                                setDeleteTarget({
                                  label: 'subnet',
                                  id: activeSubnet.subnetId,
                                  endpoint: `/api/services/vpc/subnets/${encodeURIComponent(
                                    activeSubnet.subnetId
                                  )}`,
                                })
                              }
                            >
                              Delete
                            </Button>
                            <Button
                              variant="primary"
                              wrapText={false}
                              onClick={() => navigate('/vpc/subnets/create')}
                            >
                              Create subnet
                            </Button>
                          </SpaceBetween>
                        }
                      >
                        Subnets
                      </Header>
                    }
                    filter={vpcFilterControl}
                    items={subnets.filter(
                      (s) => matchVpc(s.vpcId) && match(s.name, s.subnetId, s.vpcId, s.cidrBlock, s.availabilityZone)
                    )}
                    columnDefinitions={[
                      { id: 'name', header: 'Name', cell: (s) => s.name || '-' },
                      {
                        id: 'id',
                        header: 'Subnet ID',
                        cell: (s) => (
                          <button
                            type="button"
                            className="sim-underlined-link"
                            onClick={(e) => {
                              e.stopPropagation();
                              setSelSubnets([s]);
                            }}
                          >
                            <code>{s.subnetId}</code>
                          </button>
                        ),
                      },
                      { id: 'state', header: 'State', cell: (s) => <StatusIndicator type="success">{s.state}</StatusIndicator> },
                      { id: 'vpc', header: 'VPC', cell: (s) => <code>{s.vpcId}</code> },
                      { id: 'cidr', header: 'IPv4 CIDR', cell: (s) => s.cidrBlock },
                      { id: 'ips', header: 'Available IPs', cell: (s) => s.availableIpAddressCount },
                      { id: 'az', header: 'Availability Zone', cell: (s) => s.availabilityZone },
                    ]}
                    empty="No subnets."
                  />
                  {activeSubnet && (
                    <Container header={<Header variant="h2">{activeSubnet.subnetId}</Header>}>
                      <Tabs
                        tabs={[
                          {
                            id: 'details',
                            label: 'Details',
                            content: (
                              <KeyValuePairs
                                columns={3}
                                items={[
                                  { label: 'Subnet ID', value: <code>{activeSubnet.subnetId}</code> },
                                  { label: 'VPC ID', value: <code>{activeSubnet.vpcId}</code> },
                                  { label: 'State', value: <StatusIndicator type="success">{activeSubnet.state}</StatusIndicator> },
                                  { label: 'IPv4 CIDR', value: activeSubnet.cidrBlock },
                                  { label: 'Availability Zone', value: activeSubnet.availabilityZone },
                                  { label: 'Available IPv4 addresses', value: String(activeSubnet.availableIpAddressCount) },
                                ]}
                              />
                            ),
                          },
                          {
                            id: 'tags',
                            label: 'Tags',
                            content: (
                              <Table
                                trackBy="Key"
                                items={
                                  activeSubnet.tags && activeSubnet.tags.length > 0
                                    ? activeSubnet.tags
                                    : activeSubnet.name
                                    ? [{ Key: 'Name', Value: activeSubnet.name }]
                                    : []
                                }
                                columnDefinitions={[
                                  { id: 'key', header: 'Key', cell: (t) => <code>{t.Key}</code> },
                                  { id: 'value', header: 'Value', cell: (t) => t.Value },
                                ]}
                                empty="No tags."
                              />
                            ),
                          },
                        ]}
                      />
                    </Container>
                  )}
                </SpaceBetween>
              ),
            },
            {
              id: 'route-tables',
              label: `Route tables (${rtbs.length})`,
              content: (
                <SpaceBetween size="m">
                  <Table
                    selectionType="multi"
                    selectedItems={selRtbs}
                    onSelectionChange={({ detail }) => setSelRtbs(detail.selectedItems)}
                    trackBy="routeTableId"
                    loading={loading}
                    loadingText="Loading route tables..."
                    header={
                      <Header
                        variant="h2"
                        counter={selRtbs.length ? `(${selRtbs.length}/${rtbs.length})` : `(${rtbs.length})`}
                        actions={
                          <SpaceBetween direction="horizontal" size="xs">
                            <Button iconName="refresh" ariaLabel="Refresh route tables" onClick={loadAll} />
                            <Button
                              disabled={!activeRtb}
                              onClick={() => activeRtb && openRouteModalFor(activeRtb)}
                            >
                              Add route
                            </Button>
                            <Button
                              disabled={!activeRtb}
                              onClick={() =>
                                activeRtb &&
                                setDeleteTarget({
                                  label: 'route table',
                                  id: activeRtb.routeTableId,
                                  endpoint: `/api/services/vpc/route-tables/${encodeURIComponent(
                                    activeRtb.routeTableId
                                  )}`,
                                  note: 'Main or associated route tables must be disassociated before deletion.',
                                })
                              }
                            >
                              Delete
                            </Button>
                            <Button
                              variant="primary"
                              wrapText={false}
                              onClick={() => navigate('/vpc/route-tables/create')}
                            >
                              Create route table
                            </Button>
                          </SpaceBetween>
                        }
                      >
                        Route tables
                      </Header>
                    }
                    filter={vpcFilterControl}
                    items={rtbs.filter((r) => matchVpc(r.vpcId) && match(r.name, r.routeTableId, r.vpcId))}
                    columnDefinitions={[
                      { id: 'name', header: 'Name', cell: (r) => r.name || '-' },
                      {
                        id: 'id',
                        header: 'Route table ID',
                        cell: (r) => (
                          <button
                            type="button"
                            className="sim-underlined-link"
                            onClick={(e) => {
                              e.stopPropagation();
                              setSelRtbs([r]);
                            }}
                          >
                            <code>{r.routeTableId}</code>
                          </button>
                        ),
                      },
                      { id: 'vpc', header: 'VPC', cell: (r) => <code>{r.vpcId}</code> },
                      { id: 'routes', header: 'Routes', cell: (r) => `${r.routes.length} route(s)` },
                      {
                        id: 'assoc',
                        header: 'Associations',
                        cell: (r) =>
                          r.associations
                            .map((a) => (a.main ? 'Main' : a.subnetId))
                            .filter(Boolean)
                            .join(', ') || '-',
                      },
                    ]}
                    empty="No route tables."
                  />

                  {activeRtb && (
                    <Container
                      header={
                        <Header
                          variant="h2"
                          actions={
                            <Button variant="primary" onClick={() => openRouteModalFor(activeRtb)}>
                              Add route
                            </Button>
                          }
                        >
                          {activeRtb.routeTableId}
                        </Header>
                      }
                    >
                      <Tabs
                        tabs={[
                          {
                            id: 'routes',
                            label: `Routes (${activeRtb.routes.length})`,
                            content: (
                              <Table
                                trackBy={(rt) => `${rt.destinationCidrBlock}-${rt.target}`}
                                items={activeRtb.routes}
                                columnDefinitions={[
                                  { id: 'dest', header: 'Destination', cell: (rt) => <code>{rt.destinationCidrBlock}</code> },
                                  { id: 'target', header: 'Target', cell: (rt) => <code>{rt.target}</code> },
                                  { id: 'state', header: 'Status', cell: (rt) => <StatusIndicator type="success">{rt.state}</StatusIndicator> },
                                  {
                                    id: 'remove',
                                    header: 'Remove',
                                    cell: (rt) =>
                                      rt.target !== 'local' ? (
                                        <Button
                                          onClick={async () => {
                                            setDenied(null);
                                            try {
                                              await api.delete(
                                                `/api/services/vpc/route-tables/${encodeURIComponent(
                                                  activeRtb.routeTableId
                                                )}/routes?destinationCidrBlock=${encodeURIComponent(
                                                  rt.destinationCidrBlock
                                                )}`
                                              );
                                              addFlash({
                                                type: 'success',
                                                content: `Deleted route ${rt.destinationCidrBlock}.`,
                                              });
                                              await loadAll();
                                            } catch (e: unknown) {
                                              handleActionError(e, 'Failed to delete route.');
                                            }
                                          }}
                                        >
                                          Delete
                                        </Button>
                                      ) : (
                                        '-'
                                      ),
                                  },
                                ]}
                              />
                            ),
                          },
                          {
                            id: 'assoc',
                            label: `Subnet associations (${activeRtb.associations.length})`,
                            content: (
                              <Table
                                trackBy="associationId"
                                items={activeRtb.associations}
                                columnDefinitions={[
                                  { id: 'id', header: 'Association ID', cell: (a) => <code>{a.associationId}</code> },
                                  { id: 'subnet', header: 'Subnet ID', cell: (a) => <code>{a.subnetId || 'Main'}</code> },
                                  { id: 'main', header: 'Main', cell: (a) => (a.main ? 'Yes' : 'No') },
                                  {
                                    id: 'disassoc',
                                    header: 'Action',
                                    cell: (a) =>
                                      !a.main && a.associationId ? (
                                        <Button
                                          onClick={async () => {
                                            setDenied(null);
                                            try {
                                              await api.post(
                                                `/api/services/vpc/route-tables/${encodeURIComponent(
                                                  activeRtb.routeTableId
                                                )}/disassociate`,
                                                { associationId: a.associationId }
                                              );
                                              addFlash({
                                                type: 'success',
                                                content: `Disassociated subnet ${a.subnetId}.`,
                                              });
                                              await loadAll();
                                            } catch (e: unknown) {
                                              handleActionError(e, 'Failed to disassociate subnet.');
                                            }
                                          }}
                                        >
                                          Disassociate subnet
                                        </Button>
                                      ) : (
                                        '-'
                                      ),
                                  },
                                ]}
                              />
                            ),
                          },
                        ]}
                      />
                    </Container>
                  )}
                </SpaceBetween>
              ),
            },
            {
              id: 'internet-gateways',
              label: `Internet gateways (${igws.length})`,
              content: (
                <SpaceBetween size="m">
                  <Table
                    selectionType="multi"
                    selectedItems={selIgws}
                    onSelectionChange={({ detail }) => setSelIgws(detail.selectedItems)}
                    trackBy="internetGatewayId"
                    loading={loading}
                    loadingText="Loading internet gateways..."
                    header={
                      <Header
                        variant="h2"
                        counter={selIgws.length ? `(${selIgws.length}/${igws.length})` : `(${igws.length})`}
                        actions={
                          <SpaceBetween direction="horizontal" size="xs">
                            <Button iconName="refresh" ariaLabel="Refresh IGWs" onClick={loadAll} />
                            <Button
                              disabled={!activeIgw || activeIgw.attachments.length > 0}
                              onClick={() => activeIgw && openIgwAttachModal(activeIgw)}
                            >
                              Attach to VPC
                            </Button>
                            <Button
                              disabled={!activeIgw || activeIgw.attachments.length === 0 || saving}
                              onClick={async () => {
                                if (!activeIgw || activeIgw.attachments.length === 0) return;
                                const vpcId = activeIgw.attachments[0].vpcId;
                                setSaving(true);
                                setDenied(null);
                                try {
                                  await api.post(
                                    `/api/services/vpc/internet-gateways/${encodeURIComponent(
                                      activeIgw.internetGatewayId
                                    )}/detach`,
                                    { vpcId }
                                  );
                                  addFlash({
                                    type: 'success',
                                    content: `Detached ${activeIgw.internetGatewayId} from ${vpcId}.`,
                                  });
                                  await loadAll();
                                } catch (e: unknown) {
                                  handleActionError(e, 'Failed to detach internet gateway.');
                                } finally {
                                  setSaving(false);
                                }
                              }}
                            >
                              Detach from VPC
                            </Button>
                            <Button
                              disabled={!activeIgw}
                              onClick={() =>
                                activeIgw &&
                                setDeleteTarget({
                                  label: 'internet gateway',
                                  id: activeIgw.internetGatewayId,
                                  endpoint: `/api/services/vpc/internet-gateways/${encodeURIComponent(
                                    activeIgw.internetGatewayId
                                  )}`,
                                  note: 'Detach the internet gateway from any VPC before deleting.',
                                })
                              }
                            >
                              Delete
                            </Button>
                          </SpaceBetween>
                        }
                      >
                        Internet gateways
                      </Header>
                    }
                    filter={
                      <TextFilter
                        filteringText={filter}
                        onChange={({ detail }) => setFilter(detail.filteringText)}
                        filteringPlaceholder="Filter internet gateways"
                      />
                    }
                    items={igws.filter((i) =>
                      match(i.name, i.internetGatewayId, ...i.attachments.map((a) => a.vpcId))
                    )}
                    columnDefinitions={[
                      { id: 'name', header: 'Name', cell: (i) => i.name || '-' },
                      {
                        id: 'id',
                        header: 'Internet gateway ID',
                        cell: (i) => (
                          <button
                            type="button"
                            className="sim-underlined-link"
                            onClick={(e) => {
                              e.stopPropagation();
                              setSelIgws([i]);
                            }}
                          >
                            <code>{i.internetGatewayId}</code>
                          </button>
                        ),
                      },
                      {
                        id: 'state',
                        header: 'State',
                        cell: (i) =>
                          i.attachments.length > 0 ? (
                            <StatusIndicator type="success">{i.attachments[0].state}</StatusIndicator>
                          ) : (
                            <StatusIndicator type="stopped">detached</StatusIndicator>
                          ),
                      },
                      {
                        id: 'att',
                        header: 'VPC ID',
                        cell: (i) => i.attachments.map((a) => a.vpcId).join(', ') || '-',
                      },
                    ]}
                    empty="No Internet Gateways."
                  />
                  {activeIgw && (
                    <Container header={<Header variant="h2">{activeIgw.internetGatewayId}</Header>}>
                      <KeyValuePairs
                        columns={3}
                        items={[
                          { label: 'Internet gateway ID', value: <code>{activeIgw.internetGatewayId}</code> },
                          { label: 'Name', value: activeIgw.name || '-' },
                          {
                            label: 'Attachments',
                            value: activeIgw.attachments.map((a) => `${a.vpcId} (${a.state})`).join(', ') || 'Detached',
                          },
                        ]}
                      />
                    </Container>
                  )}
                </SpaceBetween>
              ),
            },
            {
              id: 'nat-gateways',
              label: `NAT gateways (${natGws.length})`,
              content: (
                <SpaceBetween size="m">
                  <Table
                    selectionType="single"
                    selectedItems={selNatGws}
                    onSelectionChange={({ detail }) => setSelNatGws(detail.selectedItems)}
                    trackBy="natGatewayId"
                    loading={loading}
                    loadingText="Loading NAT gateways..."
                    header={
                      <Header
                        variant="h2"
                        counter={`(${natGws.length})`}
                        actions={
                          <SpaceBetween direction="horizontal" size="xs">
                            <Button iconName="refresh" ariaLabel="Refresh NAT gateways" onClick={loadAll} />
                            <Button
                              disabled={!activeNatGw}
                              onClick={() =>
                                activeNatGw &&
                                setDeleteTarget({
                                  label: 'NAT gateway',
                                  id: activeNatGw.natGatewayId,
                                  endpoint: `/api/services/vpc/nat-gateways/${encodeURIComponent(
                                    activeNatGw.natGatewayId
                                  )}`,
                                })
                              }
                            >
                              Delete
                            </Button>
                            <Button
                              variant="primary"
                              wrapText={false}
                              onClick={() => navigate('/vpc/nat-gateways/create')}
                            >
                              Create NAT gateway
                            </Button>
                          </SpaceBetween>
                        }
                      >
                        NAT gateways
                      </Header>
                    }
                    filter={vpcFilterControl}
                    items={natGws.filter(
                      (n) => matchVpc(n.vpcId) && match(n.natGatewayId, n.vpcId, n.subnetId, n.state)
                    )}
                    columnDefinitions={[
                      {
                        id: 'id',
                        header: 'NAT gateway ID',
                        cell: (n) => (
                          <button
                            type="button"
                            className="sim-underlined-link"
                            onClick={(e) => {
                              e.stopPropagation();
                              setSelNatGws([n]);
                            }}
                          >
                            <code>{n.natGatewayId}</code>
                          </button>
                        ),
                      },
                      {
                        id: 'state',
                        header: 'State',
                        cell: (n) => (
                          <StatusIndicator
                            type={
                              n.state === 'available'
                                ? 'success'
                                : n.state === 'deleted'
                                ? 'stopped'
                                : 'in-progress'
                            }
                          >
                            {n.state}
                          </StatusIndicator>
                        ),
                      },
                      { id: 'conn', header: 'Connectivity type', cell: (n) => n.connectivityType },
                      { id: 'vpc', header: 'VPC', cell: (n) => <code>{n.vpcId}</code> },
                      { id: 'subnet', header: 'Subnet', cell: (n) => <code>{n.subnetId}</code> },
                      { id: 'pubIp', header: 'Public IPv4', cell: (n) => n.publicIp || '-' },
                    ]}
                    empty="No NAT gateways in this region."
                  />
                  {activeNatGw && (
                    <Container header={<Header variant="h2">{activeNatGw.natGatewayId}</Header>}>
                      <KeyValuePairs
                        columns={3}
                        items={[
                          { label: 'NAT gateway ID', value: <code>{activeNatGw.natGatewayId}</code> },
                          { label: 'ARN', value: <code>{activeNatGw.arn}</code> },
                          { label: 'Connectivity type', value: activeNatGw.connectivityType },
                          { label: 'VPC ID', value: <code>{activeNatGw.vpcId}</code> },
                          { label: 'Subnet ID', value: <code>{activeNatGw.subnetId}</code> },
                          { label: 'Public IPv4', value: activeNatGw.publicIp || '-' },
                        ]}
                      />
                    </Container>
                  )}
                </SpaceBetween>
              ),
            },
            {
              id: 'peering',
              label: `Peering connections (${peerings.length})`,
              content: (
                <SpaceBetween size="m">
                  <Table
                    selectionType="single"
                    selectedItems={selPeerings}
                    onSelectionChange={({ detail }) => setSelPeerings(detail.selectedItems)}
                    trackBy="vpcPeeringConnectionId"
                    loading={loading}
                    loadingText="Loading peering connections..."
                    header={
                      <Header
                        variant="h2"
                        counter={`(${peerings.length})`}
                        actions={
                          <SpaceBetween direction="horizontal" size="xs">
                            <Button iconName="refresh" ariaLabel="Refresh peering connections" onClick={loadAll} />
                            <Button
                              disabled={!activePeering || activePeering.statusCode === 'active'}
                              onClick={async () => {
                                if (!activePeering) return;
                                setDenied(null);
                                try {
                                  await api.post(
                                    `/api/services/vpc/peering/${encodeURIComponent(
                                      activePeering.vpcPeeringConnectionId
                                    )}/accept`
                                  );
                                  addFlash({
                                    type: 'success',
                                    content: `Accepted peering connection ${activePeering.vpcPeeringConnectionId}.`,
                                  });
                                  await loadAll();
                                } catch (e: unknown) {
                                  handleActionError(e, 'Accept failed.');
                                }
                              }}
                            >
                              Accept request
                            </Button>
                            <Button
                              disabled={!activePeering}
                              onClick={() =>
                                activePeering &&
                                setDeleteTarget({
                                  label: 'peering connection',
                                  id: activePeering.vpcPeeringConnectionId,
                                  endpoint: `/api/services/vpc/peering/${encodeURIComponent(
                                    activePeering.vpcPeeringConnectionId
                                  )}`,
                                })
                              }
                            >
                              Delete
                            </Button>
                            <Button
                              variant="primary"
                              wrapText={false}
                              onClick={() => navigate('/vpc/peering/create')}
                            >
                              Create peering connection
                            </Button>
                          </SpaceBetween>
                        }
                      >
                        Peering connections
                      </Header>
                    }
                    items={peerings.filter((p) =>
                      match(
                        p.vpcPeeringConnectionId,
                        p.requesterVpcId,
                        p.accepterVpcId,
                        p.statusCode
                      )
                    )}
                    columnDefinitions={[
                      {
                        id: 'id',
                        header: 'Peering connection ID',
                        cell: (p) => (
                          <button
                            type="button"
                            className="sim-underlined-link"
                            onClick={(e) => {
                              e.stopPropagation();
                              setSelPeerings([p]);
                            }}
                          >
                            <code>{p.vpcPeeringConnectionId}</code>
                          </button>
                        ),
                      },
                      {
                        id: 'status',
                        header: 'Status',
                        cell: (p) => (
                          <StatusIndicator
                            type={
                              p.statusCode === 'active'
                                ? 'success'
                                : p.statusCode === 'deleted'
                                ? 'stopped'
                                : 'pending'
                            }
                          >
                            {p.statusCode}
                          </StatusIndicator>
                        ),
                      },
                      { id: 'req', header: 'Requester VPC', cell: (p) => <code>{p.requesterVpcId}</code> },
                      { id: 'reqCidr', header: 'Requester CIDR', cell: (p) => p.requesterCidrBlock || '-' },
                      { id: 'acc', header: 'Accepter VPC', cell: (p) => <code>{p.accepterVpcId}</code> },
                      { id: 'accCidr', header: 'Accepter CIDR', cell: (p) => p.accepterCidrBlock || '-' },
                    ]}
                    empty="No VPC peering connections in this region."
                  />
                  {activePeering && (
                    <Container header={<Header variant="h2">{activePeering.vpcPeeringConnectionId}</Header>}>
                      <KeyValuePairs
                        columns={3}
                        items={[
                          { label: 'Connection ID', value: <code>{activePeering.vpcPeeringConnectionId}</code> },
                          { label: 'Status', value: activePeering.statusCode },
                          { label: 'ARN', value: <code>{activePeering.arn}</code> },
                          { label: 'Requester VPC', value: <code>{activePeering.requesterVpcId}</code> },
                          { label: 'Accepter VPC', value: <code>{activePeering.accepterVpcId}</code> },
                          { label: 'Status message', value: activePeering.statusMessage || '-' },
                        ]}
                      />
                    </Container>
                  )}
                </SpaceBetween>
              ),
            },
            {
              id: 'security-groups',
              label: `Security groups (${sgs.length})`,
              content: (
                <SpaceBetween size="m">
                  <Table
                    selectionType="multi"
                    selectedItems={selSgs}
                    onSelectionChange={({ detail }) => setSelSgs(detail.selectedItems)}
                    trackBy="groupId"
                    loading={loading}
                    loadingText="Loading security groups..."
                    header={
                      <Header
                        variant="h2"
                        counter={selSgs.length ? `(${selSgs.length}/${sgs.length})` : `(${sgs.length})`}
                        actions={
                          <SpaceBetween direction="horizontal" size="xs">
                            <Button iconName="refresh" ariaLabel="Refresh security groups" onClick={loadAll} />
                            <Button
                              disabled={!activeSg}
                              onClick={() =>
                                activeSg &&
                                setSgRuleModal({ sg: activeSg, direction: 'ingress' })
                              }
                            >
                              Add inbound rule
                            </Button>
                            <Button
                              disabled={!activeSg}
                              onClick={() =>
                                activeSg &&
                                setDeleteTarget({
                                  label: 'security group',
                                  id: activeSg.groupId,
                                  endpoint: `/api/services/vpc/security-groups/${encodeURIComponent(
                                    activeSg.groupId
                                  )}`,
                                  note: activeSg.groupName === 'default'
                                    ? 'Default security groups cannot be deleted.'
                                    : undefined,
                                })
                              }
                            >
                              Delete
                            </Button>
                            <Button
                              variant="primary"
                              wrapText={false}
                              onClick={() => navigate('/vpc/security-groups/create')}
                            >
                              Create security group
                            </Button>
                          </SpaceBetween>
                        }
                      >
                        Security groups
                      </Header>
                    }
                    filter={vpcFilterControl}
                    items={sgs.filter(
                      (g) => matchVpc(g.vpcId) && match(g.groupName, g.groupId, g.vpcId, g.description)
                    )}
                    columnDefinitions={[
                      { id: 'name', header: 'Security group name', cell: (g) => g.groupName },
                      {
                        id: 'id',
                        header: 'Security group ID',
                        cell: (g) => (
                          <button
                            type="button"
                            className="sim-underlined-link"
                            onClick={(e) => {
                              e.stopPropagation();
                              setSelSgs([g]);
                            }}
                          >
                            <code>{g.groupId}</code>
                          </button>
                        ),
                      },
                      { id: 'vpc', header: 'VPC ID', cell: (g) => <code>{g.vpcId}</code> },
                      { id: 'desc', header: 'Description', cell: (g) => g.description || '-' },
                      { id: 'inCount', header: 'Inbound rules', cell: (g) => String(g.inboundRules.length) },
                      { id: 'outCount', header: 'Outbound rules', cell: (g) => String(g.outboundRules.length) },
                    ]}
                    empty="No security groups."
                  />

                  {activeSg && (
                    <Container
                      header={
                        <Header variant="h2" description={activeSg.description}>
                          {activeSg.groupId} ({activeSg.groupName})
                        </Header>
                      }
                    >
                      <Tabs
                        tabs={[
                          {
                            id: 'inbound',
                            label: `Inbound rules (${activeSg.inboundRules.length})`,
                            content: (
                              <Table
                                trackBy={({ rule, ir }) =>
                                  `${rule.IpProtocol}-${rule.FromPort ?? -1}-${rule.ToPort ?? -1}-${ir.CidrIp}`
                                }
                                header={
                                  <Header
                                    variant="h3"
                                    actions={
                                      <Button
                                        variant="primary"
                                        onClick={() =>
                                          setSgRuleModal({ sg: activeSg, direction: 'ingress' })
                                        }
                                      >
                                        Add inbound rule
                                      </Button>
                                    }
                                  >
                                    Inbound rules
                                  </Header>
                                }
                                items={activeSg.inboundRules.flatMap((rule) =>
                                  (rule.IpRanges || []).map((ir) => ({ rule, ir }))
                                )}
                                columnDefinitions={[
                                  { id: 'proto', header: 'Protocol', cell: ({ rule }) => rule.IpProtocol },
                                  {
                                    id: 'port',
                                    header: 'Port range',
                                    cell: ({ rule }) =>
                                      rule.FromPort !== undefined
                                        ? `${rule.FromPort}${
                                            rule.ToPort && rule.ToPort !== rule.FromPort
                                              ? `-${rule.ToPort}`
                                              : ''
                                          }`
                                        : 'All',
                                  },
                                  { id: 'source', header: 'Source', cell: ({ ir }) => <code>{ir.CidrIp}</code> },
                                  {
                                    id: 'revoke',
                                    header: 'Action',
                                    cell: ({ rule, ir }) => (
                                      <Button
                                        onClick={async () => {
                                          setDenied(null);
                                          try {
                                            await api.delete(
                                              `/api/services/vpc/security-groups/${encodeURIComponent(
                                                activeSg.groupId
                                              )}/ingress?protocol=${encodeURIComponent(
                                                rule.IpProtocol
                                              )}&fromPort=${rule.FromPort ?? -1}&toPort=${
                                                rule.ToPort ?? -1
                                              }&cidrIp=${encodeURIComponent(ir.CidrIp)}`
                                            );
                                            addFlash({ type: 'success', content: 'Revoked ingress rule.' });
                                            await loadAll();
                                          } catch (e: unknown) {
                                            handleActionError(e, 'Failed to revoke ingress rule.');
                                          }
                                        }}
                                      >
                                        Revoke
                                      </Button>
                                    ),
                                  },
                                ]}
                                empty="No inbound rules."
                              />
                            ),
                          },
                          {
                            id: 'outbound',
                            label: `Outbound rules (${activeSg.outboundRules.length})`,
                            content: (
                              <Table
                                trackBy={({ rule, ir }) =>
                                  `${rule.IpProtocol}-${rule.FromPort ?? -1}-${rule.ToPort ?? -1}-${ir.CidrIp}`
                                }
                                header={
                                  <Header
                                    variant="h3"
                                    actions={
                                      <Button
                                        variant="primary"
                                        onClick={() =>
                                          setSgRuleModal({ sg: activeSg, direction: 'egress' })
                                        }
                                      >
                                        Add outbound rule
                                      </Button>
                                    }
                                  >
                                    Outbound rules
                                  </Header>
                                }
                                items={activeSg.outboundRules.flatMap((rule) =>
                                  (rule.IpRanges || []).map((ir) => ({ rule, ir }))
                                )}
                                columnDefinitions={[
                                  { id: 'proto', header: 'Protocol', cell: ({ rule }) => rule.IpProtocol },
                                  {
                                    id: 'port',
                                    header: 'Port range',
                                    cell: ({ rule }) =>
                                      rule.FromPort !== undefined
                                        ? `${rule.FromPort}${
                                            rule.ToPort && rule.ToPort !== rule.FromPort
                                              ? `-${rule.ToPort}`
                                              : ''
                                          }`
                                        : 'All',
                                  },
                                  { id: 'dest', header: 'Destination', cell: ({ ir }) => <code>{ir.CidrIp}</code> },
                                  {
                                    id: 'revoke',
                                    header: 'Action',
                                    cell: ({ rule, ir }) => (
                                      <Button
                                        onClick={async () => {
                                          setDenied(null);
                                          try {
                                            await api.delete(
                                              `/api/services/vpc/security-groups/${encodeURIComponent(
                                                activeSg.groupId
                                              )}/egress?protocol=${encodeURIComponent(
                                                rule.IpProtocol
                                              )}&fromPort=${rule.FromPort ?? -1}&toPort=${
                                                rule.ToPort ?? -1
                                              }&cidrIp=${encodeURIComponent(ir.CidrIp)}`
                                            );
                                            addFlash({ type: 'success', content: 'Revoked egress rule.' });
                                            await loadAll();
                                          } catch (e: unknown) {
                                            handleActionError(e, 'Failed to revoke egress rule.');
                                          }
                                        }}
                                      >
                                        Revoke
                                      </Button>
                                    ),
                                  },
                                ]}
                                empty="No outbound rules."
                              />
                            ),
                          },
                        ]}
                      />
                    </Container>
                  )}
                </SpaceBetween>
              ),
            },
            {
              id: 'network-acls',
              label: `Network ACLs (${nacls.length})`,
              content: (
                <SpaceBetween size="m">
                  <Table
                    selectionType="multi"
                    selectedItems={selNacls}
                    onSelectionChange={({ detail }) => setSelNacls(detail.selectedItems)}
                    trackBy="networkAclId"
                    loading={loading}
                    loadingText="Loading network ACLs..."
                    header={
                      <Header
                        variant="h2"
                        counter={selNacls.length ? `(${selNacls.length}/${nacls.length})` : `(${nacls.length})`}
                        actions={
                          <SpaceBetween direction="horizontal" size="xs">
                            <Button iconName="refresh" ariaLabel="Refresh NACLs" onClick={loadAll} />
                            <Button
                              disabled={!activeNacl}
                              onClick={() =>
                                activeNacl &&
                                setDeleteTarget({
                                  label: 'network ACL',
                                  id: activeNacl.networkAclId,
                                  endpoint: `/api/services/vpc/network-acls/${encodeURIComponent(
                                    activeNacl.networkAclId
                                  )}`,
                                  note: activeNacl.isDefault
                                    ? 'Default network ACLs cannot be deleted.'
                                    : undefined,
                                })
                              }
                            >
                              Delete
                            </Button>
                            <Button
                              variant="primary"
                              wrapText={false}
                              onClick={() => navigate('/vpc/network-acls/create')}
                            >
                              Create network ACL
                            </Button>
                          </SpaceBetween>
                        }
                      >
                        Network ACLs
                      </Header>
                    }
                    filter={vpcFilterControl}
                    items={nacls.filter((n) => matchVpc(n.vpcId) && match(n.name, n.networkAclId, n.vpcId))}
                    columnDefinitions={[
                      { id: 'name', header: 'Name', cell: (n) => n.name || '-' },
                      {
                        id: 'id',
                        header: 'Network ACL ID',
                        cell: (n) => (
                          <button
                            type="button"
                            className="sim-underlined-link"
                            onClick={(e) => {
                              e.stopPropagation();
                              setSelNacls([n]);
                            }}
                          >
                            <code>{n.networkAclId}</code>
                          </button>
                        ),
                      },
                      { id: 'vpc', header: 'VPC', cell: (n) => <code>{n.vpcId}</code> },
                      { id: 'def', header: 'Default', cell: (n) => (n.isDefault ? 'Yes' : 'No') },
                      { id: 'rules', header: 'Entries', cell: (n) => n.entries.length },
                    ]}
                    empty="No NACLs."
                  />
                  {activeNacl && (
                    <Container header={<Header variant="h2">{activeNacl.networkAclId}</Header>}>
                      <Tabs
                        tabs={[
                          {
                            id: 'inbound',
                            label: `Inbound rules (${activeNacl.entries.filter((e) => !e.Egress).length})`,
                            content: renderNaclEntriesTable(activeNacl, false),
                          },
                          {
                            id: 'outbound',
                            label: `Outbound rules (${activeNacl.entries.filter((e) => e.Egress).length})`,
                            content: renderNaclEntriesTable(activeNacl, true),
                          },
                        ]}
                      />
                    </Container>
                  )}
                </SpaceBetween>
              ),
            },
          ]}
        />
      </SpaceBetween>

      {/* Attach IGW Modal */}
      <Modal
        visible={!!igwAttachModal}
        onDismiss={() => {
          auxReqRef.current++;
          setAuxLoading(false);
          setIgwAttachModal(null);
        }}
        header={`Attach ${igwAttachModal?.internetGatewayId || ''} to VPC`}
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button
                variant="link"
                onClick={() => {
                  auxReqRef.current++;
                  setAuxLoading(false);
                  setIgwAttachModal(null);
                }}
              >
                Cancel
              </Button>
              <Button
                variant="primary"
                loading={saving}
                disabled={auxLoading || !igwAttachVpcId}
                onClick={async () => {
                  if (!igwAttachModal) return;
                  setSaving(true);
                  setDenied(null);
                  try {
                    await api.post(
                      `/api/services/vpc/internet-gateways/${encodeURIComponent(
                        igwAttachModal.internetGatewayId
                      )}/attach`,
                      { vpcId: igwAttachVpcId }
                    );
                    addFlash({
                      type: 'success',
                      content: `Attached ${igwAttachModal.internetGatewayId} to ${igwAttachVpcId}.`,
                    });
                    setIgwAttachModal(null);
                    await loadAll();
                  } catch (e: unknown) {
                    handleActionError(e, 'Failed to attach internet gateway.', () =>
                      setIgwAttachModal(null)
                    );
                  } finally {
                    setSaving(false);
                  }
                }}
              >
                Attach internet gateway
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <FormField label="Available VPC">
          <Select
            statusType={auxLoading ? 'loading' : 'finished'}
            loadingText="Loading VPCs..."
            selectedOption={
              igwAttachVpcId
                ? (() => {
                    const v = vpcs.find((x) => x.vpcId === igwAttachVpcId);
                    return {
                      label: v ? `${v.name || v.vpcId} (${v.vpcId})` : igwAttachVpcId,
                      value: igwAttachVpcId,
                    };
                  })()
                : null
            }
            onChange={({ detail }) => setIgwAttachVpcId(detail.selectedOption.value || '')}
            options={vpcs.map((v) => ({
              label: `${v.name || v.vpcId} (${v.vpcId})`,
              value: v.vpcId,
              description: v.cidrBlock,
            }))}
            placeholder="Select a VPC"
          />
        </FormField>
      </Modal>

      {/* Add Route Modal */}
      <Modal
        visible={!!routeModal}
        onDismiss={() => setRouteModal(null)}
        header={`Add Route to ${routeModal?.name || routeModal?.routeTableId || ''}`}
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button variant="link" onClick={() => setRouteModal(null)}>Cancel</Button>
              <Button
                variant="primary"
                loading={saving}
                disabled={!routeTarget}
                onClick={async () => {
                  if (!routeModal) return;
                  setSaving(true);
                  setDenied(null);
                  try {
                    await api.post(
                      `/api/services/vpc/route-tables/${encodeURIComponent(
                        routeModal.routeTableId
                      )}/routes`,
                      {
                        destinationCidrBlock: routeDest.trim(),
                        gatewayId: routeTarget.trim(),
                      }
                    );
                    addFlash({ type: 'success', content: `Added route ${routeDest} -> ${routeTarget}` });
                    setRouteModal(null);
                    await loadAll();
                  } catch (e: unknown) {
                    handleActionError(e, 'Failed to add route.', () => setRouteModal(null));
                  } finally {
                    setSaving(false);
                  }
                }}
              >
                Add Route
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="m">
          <FormField label="Destination CIDR">
            <Input value={routeDest} onChange={({ detail }) => setRouteDest(detail.value)} />
          </FormField>
          <FormField label="Target Gateway ID">
            <Select
              selectedOption={routeTarget ? { label: routeTarget, value: routeTarget } : null}
              onChange={({ detail }) => setRouteTarget(detail.selectedOption.value || '')}
              options={(() => {
                const attached = routeModal
                  ? igws.filter((i) => i.attachments.some((a) => a.vpcId === routeModal.vpcId))
                  : igws;
                const list = attached.length > 0 ? attached : igws;
                return list.map((i) => ({
                  label: `${i.name || i.internetGatewayId} (${i.internetGatewayId})`,
                  value: i.internetGatewayId,
                  description:
                    attached.length === 0
                      ? 'No IGW attached to this VPC — showing all gateways'
                      : `Attached to ${routeModal?.vpcId}`,
                }));
              })()}
            />
          </FormField>
        </SpaceBetween>
      </Modal>

      {/* Add SG Rule Modal (Inbound & Outbound) */}
      <Modal
        visible={!!sgRuleModal}
        onDismiss={() => setSgRuleModal(null)}
        header={`Add ${sgRuleModal?.direction === 'egress' ? 'Outbound' : 'Inbound'} Rule to ${
          sgRuleModal?.sg.groupName || ''
        }`}
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button variant="link" onClick={() => setSgRuleModal(null)}>Cancel</Button>
              <Button
                variant="primary"
                loading={saving}
                onClick={async () => {
                  if (!sgRuleModal) return;
                  const p = Number(sgPort);
                  setSaving(true);
                  setDenied(null);
                  try {
                    await api.post(
                      `/api/services/vpc/security-groups/${encodeURIComponent(
                        sgRuleModal.sg.groupId
                      )}/${sgRuleModal.direction}`,
                      {
                        protocol: sgProto,
                        fromPort: sgProto === '-1' ? -1 : p,
                        toPort: sgProto === '-1' ? -1 : p,
                        cidrIp: sgCidr.trim(),
                      }
                    );
                    addFlash({
                      type: 'success',
                      content: `Added ${
                        sgRuleModal.direction === 'egress' ? 'outbound' : 'inbound'
                      } ${sgProto}${sgProto === '-1' ? '' : `/${p}`} (${sgCidr})`,
                    });
                    setSgRuleModal(null);
                    await loadAll();
                  } catch (e: unknown) {
                    handleActionError(e, 'Failed to save security group rule.', () =>
                      setSgRuleModal(null)
                    );
                  } finally {
                    setSaving(false);
                  }
                }}
              >
                Save Rule
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="m">
          <FormField label="Protocol">
            <Select
              selectedOption={{ label: sgProto.toUpperCase(), value: sgProto }}
              onChange={({ detail }) => setSgProto(detail.selectedOption.value || 'tcp')}
              options={[
                { label: 'TCP', value: 'tcp' },
                { label: 'UDP', value: 'udp' },
                { label: 'All (-1)', value: '-1' },
              ]}
            />
          </FormField>
          {sgProto !== '-1' && (
            <FormField label="Port">
              <Input type="number" value={sgPort} onChange={({ detail }) => setSgPort(detail.value)} />
            </FormField>
          )}
          <FormField label={sgRuleModal?.direction === 'egress' ? 'Destination CIDR' : 'Source CIDR'}>
            <Input value={sgCidr} onChange={({ detail }) => setSgCidr(detail.value)} />
          </FormField>
        </SpaceBetween>
      </Modal>

      {/* Add Network ACL Entry Modal */}
      <Modal
        visible={!!naclEntryModal}
        onDismiss={() => setNaclEntryModal(null)}
        header={`Add ${naclEntryModal?.egress ? 'outbound' : 'inbound'} rule to ${
          naclEntryModal?.nacl.networkAclId || ''
        }`}
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button variant="link" onClick={() => setNaclEntryModal(null)}>Cancel</Button>
              <Button
                variant="primary"
                loading={saving}
                onClick={async () => {
                  if (!naclEntryModal) return;
                  const rn = Number(entryRuleNumber);
                  if (!Number.isInteger(rn) || rn < 1 || rn > 32766) {
                    addFlash({
                      type: 'error',
                      content: 'Rule number must be an integer between 1 and 32766.',
                    });
                    return;
                  }
                  const payload: {
                    ruleNumber: number;
                    protocol: string;
                    ruleAction: 'allow' | 'deny';
                    egress: boolean;
                    cidrBlock: string;
                    fromPort?: number;
                    toPort?: number;
                  } = {
                    ruleNumber: rn,
                    protocol: entryProtocol,
                    ruleAction: entryAction,
                    egress: naclEntryModal.egress,
                    cidrBlock: entryCidr.trim(),
                  };
                  if (entryProtocol !== '-1') {
                    payload.fromPort = Number(entryFromPort);
                    payload.toPort = Number(entryToPort);
                  }
                  setSaving(true);
                  setDenied(null);
                  try {
                    await api.post(
                      `/api/services/vpc/network-acls/${encodeURIComponent(
                        naclEntryModal.nacl.networkAclId
                      )}/entries`,
                      payload
                    );
                    addFlash({
                      type: 'success',
                      content: `Added ${naclEntryModal.egress ? 'outbound' : 'inbound'} rule #${rn}.`,
                    });
                    setNaclEntryModal(null);
                    await loadAll();
                  } catch (e: unknown) {
                    handleActionError(e, 'Failed to add Network ACL rule.', () =>
                      setNaclEntryModal(null)
                    );
                  } finally {
                    setSaving(false);
                  }
                }}
              >
                Save rule
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="m">
          <FormField label="Rule number" description="Integer between 1 and 32766.">
            <Input
              type="number"
              value={entryRuleNumber}
              onChange={({ detail }) => setEntryRuleNumber(detail.value)}
            />
          </FormField>
          <FormField label="Protocol">
            <Select
              selectedOption={{
                label:
                  entryProtocol === '-1'
                    ? 'All (-1)'
                    : entryProtocol === '6'
                    ? 'TCP (6)'
                    : entryProtocol === '17'
                    ? 'UDP (17)'
                    : 'ICMP (1)',
                value: entryProtocol,
              }}
              onChange={({ detail }) => setEntryProtocol(detail.selectedOption.value || '6')}
              options={[
                { label: 'TCP (6)', value: '6' },
                { label: 'UDP (17)', value: '17' },
                { label: 'ICMP (1)', value: '1' },
                { label: 'All (-1)', value: '-1' },
              ]}
            />
          </FormField>
          {entryProtocol !== '-1' && (
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12 }}>
              <FormField label="From port">
                <Input
                  type="number"
                  value={entryFromPort}
                  onChange={({ detail }) => setEntryFromPort(detail.value)}
                />
              </FormField>
              <FormField label="To port">
                <Input
                  type="number"
                  value={entryToPort}
                  onChange={({ detail }) => setEntryToPort(detail.value)}
                />
              </FormField>
            </div>
          )}
          <FormField label={naclEntryModal?.egress ? 'Destination CIDR' : 'Source CIDR'}>
            <Input value={entryCidr} onChange={({ detail }) => setEntryCidr(detail.value)} />
          </FormField>
          <FormField label="Allow / Deny">
            <RadioGroup
              value={entryAction}
              onChange={({ detail }) => setEntryAction(detail.value as 'allow' | 'deny')}
              items={[
                { value: 'allow', label: 'Allow' },
                { value: 'deny', label: 'Deny' },
              ]}
            />
          </FormField>
        </SpaceBetween>
      </Modal>

      {/* Shared Delete Confirmation Modal */}
      <Modal
        visible={!!deleteTarget}
        onDismiss={() => setDeleteTarget(null)}
        header={`Delete ${deleteTarget?.label || ''}`}
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button variant="link" onClick={() => setDeleteTarget(null)}>Cancel</Button>
              <Button variant="primary" loading={saving} onClick={executeDelete}>
                Delete
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="xs">
          <Box>
            Delete {deleteTarget?.label} <code>{deleteTarget?.id}</code>?
          </Box>
          {deleteTarget?.note && (
            <Box variant="small" color="text-body-secondary">
              {deleteTarget.note}
            </Box>
          )}
        </SpaceBetween>
      </Modal>
    </ContentLayout>
  );
}
