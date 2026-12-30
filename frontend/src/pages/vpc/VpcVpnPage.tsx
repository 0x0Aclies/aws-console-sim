import { useEffect, useRef, useState } from 'react';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import ContentLayout from '@cloudscape-design/components/content-layout';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import Modal from '@cloudscape-design/components/modal';
import Select from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table from '@cloudscape-design/components/table';
import Tabs from '@cloudscape-design/components/tabs';
import TextFilter from '@cloudscape-design/components/text-filter';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type {
  AccessDeniedDetail,
  VpcCustomerGatewayItem,
  VpcItem,
  VpcVpnConnectionItem,
  VpcVpnGatewayItem,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';

type VpnMode = 'customer-gateways' | 'vpn-gateways' | 'vpn-connections';

function getErrorMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

const MODE_META: Record<VpnMode, { title: string; description: string }> = {
  'customer-gateways': {
    title: 'Customer gateways',
    description: 'Represent your on-premises or remote VPN endpoint devices.',
  },
  'vpn-gateways': {
    title: 'Virtual private gateways',
    description: 'Manage the VPN concentrator on the AWS side of a Site-to-Site VPN connection.',
  },
  'vpn-connections': {
    title: 'Site-to-Site VPN connections',
    description: 'Connect your VPC or transit gateway to a remote network over IPsec VPN.',
  },
};

export default function VpcVpnPage({ mode }: { mode: VpnMode }) {
  const navigate = useNavigate();
  const { region, activePrincipal, addFlash, refreshNonce } = useConsole();

  const [cgws, setCgws] = useState<VpcCustomerGatewayItem[]>([]);
  const [vgws, setVgws] = useState<VpcVpnGatewayItem[]>([]);
  const [vpns, setVpns] = useState<VpcVpnConnectionItem[]>([]);
  const [selCgw, setSelCgw] = useState<VpcCustomerGatewayItem[]>([]);
  const [selVgw, setSelVgw] = useState<VpcVpnGatewayItem[]>([]);
  const [selVpn, setSelVpn] = useState<VpcVpnConnectionItem[]>([]);

  const [filter, setFilter] = useState('');
  const [loading, setLoading] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);

  // CGW modal
  const [cgwModal, setCgwModal] = useState(false);
  const [cgwName, setCgwName] = useState('');
  const [cgwIp, setCgwIp] = useState('203.0.113.10');
  const [cgwAsn, setCgwAsn] = useState('65000');

  // VGW modal & Attach modal
  const [vgwModal, setVgwModal] = useState(false);
  const [vgwName, setVgwName] = useState('');
  const [vgwAsn, setVgwAsn] = useState('64512');
  const [attachModal, setAttachModal] = useState(false);
  const [vpcs, setVpcs] = useState<VpcItem[]>([]);
  const [attachVpcId, setAttachVpcId] = useState('');

  const [auxLoading, setAuxLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [deleteOpen, setDeleteOpen] = useState(false);

  const reqRef = useRef(0);
  const auxReqRef = useRef(0);

  const closeAuxModals = () => {
    auxReqRef.current++;
    setAuxLoading(false);
    setAttachModal(false);
  };

  useEffect(() => {
    auxReqRef.current++;
    setDenied(null);
    setCgwModal(false);
    setVgwModal(false);
    setAttachModal(false);
    setDeleteOpen(false);
    setAuxLoading(false);
    setCgws([]);
    setVgws([]);
    setVpns([]);
    setVpcs([]);
    setSelCgw([]);
    setSelVgw([]);
    setSelVpn([]);
    setFilter('');
  }, [region, activePrincipal.arn, mode]);

  const load = async () => {
    const reqId = ++reqRef.current;
    setLoading(true);
    setDenied(null);
    try {
      if (mode === 'customer-gateways') {
        const res = await api.get<{ customerGateways: VpcCustomerGatewayItem[] }>(
          '/api/services/vpc/customer-gateways'
        );
        if (reqId !== reqRef.current) return;
        setCgws(res.customerGateways || []);
        setSelCgw([]);
      } else if (mode === 'vpn-gateways') {
        const res = await api.get<{ vpnGateways: VpcVpnGatewayItem[] }>(
          '/api/services/vpc/vpn-gateways'
        );
        if (reqId !== reqRef.current) return;
        setVgws(res.vpnGateways || []);
        setSelVgw([]);
      } else {
        const res = await api.get<{ vpnConnections: VpcVpnConnectionItem[] }>(
          '/api/services/vpc/vpn-connections'
        );
        if (reqId !== reqRef.current) return;
        setVpns(res.vpnConnections || []);
        setSelVpn([]);
      }
    } catch (e: unknown) {
      if (reqId !== reqRef.current) return;
      if (mode === 'customer-gateways') setCgws([]);
      else if (mode === 'vpn-gateways') setVgws([]);
      else setVpns([]);
      if (e instanceof ApiError && (e.status === 403 || e.denied)) {
        if (e.denied) setDenied(e.denied);
        else addFlash({ type: 'error', content: e.message || 'Access denied.' });
      } else {
        addFlash({
          type: 'error',
          header: `Failed to load ${MODE_META[mode].title.toLowerCase()}`,
          content: getErrorMessage(e),
        });
      }
    } finally {
      if (reqId === reqRef.current) setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, [region, activePrincipal.arn, refreshNonce, mode]);

  const activeCgw = selCgw[0] || null;
  const activeVgw = selVgw[0] || null;
  const activeVpn = selVpn[0] || null;

  const openAttachModal = async () => {
    if (!activeVgw) return;
    const reqId = ++auxReqRef.current;
    setDenied(null);
    setVpcs([]);
    setAttachVpcId('');
    setAuxLoading(true);
    setAttachModal(true);
    try {
      const res = await api.get<{ vpcs: VpcItem[] }>('/api/services/vpc/vpcs');
      if (reqId !== auxReqRef.current) return;
      const list = res.vpcs || [];
      setVpcs(list);
      setAttachVpcId(list[0]?.vpcId || '');
    } catch (e: unknown) {
      if (reqId !== auxReqRef.current) return;
      if (e instanceof ApiError && (e.status === 403 || e.denied)) {
        closeAuxModals();
        if (e.denied) setDenied(e.denied);
        else addFlash({ type: 'error', content: e.message || 'Access denied.' });
      } else {
        addFlash({ type: 'error', header: 'Failed to load VPCs', content: getErrorMessage(e) });
      }
    } finally {
      if (reqId === auxReqRef.current) setAuxLoading(false);
    }
  };

  const handleCreateCgw = async () => {
    const asn = Number(cgwAsn);
    if (!cgwIp.trim() || !Number.isInteger(asn) || asn <= 0) {
      addFlash({
        type: 'error',
        header: 'Validation error',
        content: 'Enter a valid IPv4 address and positive BGP ASN.',
      });
      return;
    }
    setSaving(true);
    setDenied(null);
    try {
      await api.post('/api/services/vpc/customer-gateways', {
        ipAddress: cgwIp.trim(),
        bgpAsn: asn,
        type: 'ipsec.1',
        ...(cgwName.trim() ? { name: cgwName.trim() } : {}),
      });
      setCgwModal(false);
      addFlash({ type: 'success', content: 'Created customer gateway.' });
      await load();
    } catch (e: unknown) {
      if (e instanceof ApiError && (e.status === 403 || e.denied)) {
        setCgwModal(false);
        if (e.denied) setDenied(e.denied);
        else addFlash({ type: 'error', content: e.message || 'Access denied.' });
      } else {
        addFlash({
          type: 'error',
          header: 'Create customer gateway failed',
          content: getErrorMessage(e),
        });
      }
    } finally {
      setSaving(false);
    }
  };

  const handleCreateVgw = async () => {
    const asn = vgwAsn.trim() ? Number(vgwAsn) : undefined;
    if (asn !== undefined && (!Number.isInteger(asn) || asn <= 0)) {
      addFlash({
        type: 'error',
        header: 'Validation error',
        content: 'Amazon side ASN must be a positive integer.',
      });
      return;
    }
    setSaving(true);
    setDenied(null);
    try {
      await api.post('/api/services/vpc/vpn-gateways', {
        type: 'ipsec.1',
        ...(asn !== undefined ? { amazonSideAsn: asn } : {}),
        ...(vgwName.trim() ? { name: vgwName.trim() } : {}),
      });
      setVgwModal(false);
      addFlash({ type: 'success', content: 'Created virtual private gateway.' });
      await load();
    } catch (e: unknown) {
      if (e instanceof ApiError && (e.status === 403 || e.denied)) {
        setVgwModal(false);
        if (e.denied) setDenied(e.denied);
        else addFlash({ type: 'error', content: e.message || 'Access denied.' });
      } else {
        addFlash({
          type: 'error',
          header: 'Create virtual private gateway failed',
          content: getErrorMessage(e),
        });
      }
    } finally {
      setSaving(false);
    }
  };

  const handleAttachVgw = async () => {
    if (!activeVgw || !attachVpcId) return;
    setSaving(true);
    setDenied(null);
    try {
      await api.post(
        `/api/services/vpc/vpn-gateways/${encodeURIComponent(activeVgw.vpnGatewayId)}/attach`,
        { vpcId: attachVpcId }
      );
      closeAuxModals();
      addFlash({
        type: 'success',
        content: `Attached ${activeVgw.vpnGatewayId} to ${attachVpcId}.`,
      });
      await load();
    } catch (e: unknown) {
      if (e instanceof ApiError && (e.status === 403 || e.denied)) {
        closeAuxModals();
        if (e.denied) setDenied(e.denied);
        else addFlash({ type: 'error', content: e.message || 'Access denied.' });
      } else {
        addFlash({
          type: 'error',
          header: 'Attach virtual private gateway failed',
          content: getErrorMessage(e),
        });
      }
    } finally {
      setSaving(false);
    }
  };

  const handleDetachVgw = async () => {
    const attachments = activeVgw?.vpcAttachments ?? [];
    if (!activeVgw || attachments.length === 0) return;
    const targetVpc = attachments[0].vpcId;
    setSaving(true);
    setDenied(null);
    try {
      await api.post(
        `/api/services/vpc/vpn-gateways/${encodeURIComponent(activeVgw.vpnGatewayId)}/detach`,
        { vpcId: targetVpc }
      );
      addFlash({
        type: 'success',
        content: `Detached ${activeVgw.vpnGatewayId} from ${targetVpc}.`,
      });
      await load();
    } catch (e: unknown) {
      if (e instanceof ApiError && (e.status === 403 || e.denied)) {
        if (e.denied) setDenied(e.denied);
        else addFlash({ type: 'error', content: e.message || 'Access denied.' });
      } else {
        addFlash({
          type: 'error',
          header: 'Detach virtual private gateway failed',
          content: getErrorMessage(e),
        });
      }
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = async () => {
    setSaving(true);
    setDenied(null);
    try {
      if (mode === 'customer-gateways' && activeCgw) {
        await api.delete(
          `/api/services/vpc/customer-gateways/${encodeURIComponent(activeCgw.customerGatewayId)}`
        );
        addFlash({ type: 'success', content: `Deleted ${activeCgw.customerGatewayId}.` });
      } else if (mode === 'vpn-gateways' && activeVgw) {
        await api.delete(
          `/api/services/vpc/vpn-gateways/${encodeURIComponent(activeVgw.vpnGatewayId)}`
        );
        addFlash({ type: 'success', content: `Deleted ${activeVgw.vpnGatewayId}.` });
      } else if (mode === 'vpn-connections' && activeVpn) {
        await api.delete(
          `/api/services/vpc/vpn-connections/${encodeURIComponent(activeVpn.vpnConnectionId)}`
        );
        addFlash({ type: 'success', content: `Deleted ${activeVpn.vpnConnectionId}.` });
      }
      setDeleteOpen(false);
      await load();
    } catch (e: unknown) {
      if (e instanceof ApiError && (e.status === 403 || e.denied)) {
        setDeleteOpen(false);
        if (e.denied) setDenied(e.denied);
        else addFlash({ type: 'error', content: e.message || 'Access denied.' });
      } else {
        addFlash({
          type: 'error',
          header: 'Delete failed',
          content: getErrorMessage(e),
        });
      }
    } finally {
      setSaving(false);
    }
  };

  const q = filter.trim().toLowerCase();
  const deleteTargetId =
    mode === 'customer-gateways'
      ? activeCgw?.customerGatewayId
      : mode === 'vpn-gateways'
      ? activeVgw?.vpnGatewayId
      : activeVpn?.vpnConnectionId;

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — ${MODE_META[mode].description}`}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="vpc" size={28} />
            <span>{MODE_META[mode].title}</span>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="m">
        {denied && <AccessDeniedAlert denied={denied} />}

        <Tabs
          activeTabId={mode}
          onChange={({ detail }) => navigate(`/vpc/${detail.activeTabId}`)}
          tabs={[
            {
              id: 'customer-gateways',
              label: 'Customer gateways',
              content: (
                <Table
                  selectionType="single"
                  selectedItems={selCgw}
                  onSelectionChange={({ detail }) => setSelCgw(detail.selectedItems)}
                  trackBy="customerGatewayId"
                  loading={loading && mode === 'customer-gateways'}
                  loadingText="Loading customer gateways..."
                  header={
                    <Header
                      variant="h2"
                      counter={`(${cgws.length})`}
                      actions={
                        <SpaceBetween direction="horizontal" size="xs">
                          <Button iconName="refresh" ariaLabel="Refresh customer gateways" onClick={load} />
                          <Button disabled={!activeCgw} onClick={() => setDeleteOpen(true)}>
                            Delete
                          </Button>
                          <Button
                            variant="primary"
                            onClick={() => {
                              setCgwName('');
                              setCgwIp('203.0.113.10');
                              setCgwAsn('65000');
                              setCgwModal(true);
                            }}
                          >
                            Create customer gateway
                          </Button>
                        </SpaceBetween>
                      }
                    >
                      Customer gateways
                    </Header>
                  }
                  filter={
                    <TextFilter
                      filteringText={filter}
                      onChange={({ detail }) => setFilter(detail.filteringText)}
                      filteringPlaceholder="Filter customer gateways"
                    />
                  }
                  items={cgws.filter(
                    (c) =>
                      !q ||
                      c.customerGatewayId.toLowerCase().includes(q) ||
                      (c.name || '').toLowerCase().includes(q) ||
                      c.ipAddress.toLowerCase().includes(q)
                  )}
                  columnDefinitions={[
                    { id: 'name', header: 'Name', cell: (c) => c.name || '-' },
                    { id: 'id', header: 'Customer gateway ID', cell: (c) => <code>{c.customerGatewayId}</code> },
                    {
                      id: 'state',
                      header: 'State',
                      cell: (c) => (
                        <StatusIndicator type={c.state === 'available' ? 'success' : 'stopped'}>
                          {c.state}
                        </StatusIndicator>
                      ),
                    },
                    { id: 'type', header: 'Type', cell: (c) => c.type },
                    { id: 'ip', header: 'IP address', cell: (c) => <code>{c.ipAddress}</code> },
                    { id: 'asn', header: 'BGP ASN', cell: (c) => String(c.bgpAsn) },
                  ]}
                  empty="No customer gateways in this region."
                />
              ),
            },
            {
              id: 'vpn-gateways',
              label: 'Virtual private gateways',
              content: (
                <Table
                  selectionType="single"
                  selectedItems={selVgw}
                  onSelectionChange={({ detail }) => setSelVgw(detail.selectedItems)}
                  trackBy="vpnGatewayId"
                  loading={loading && mode === 'vpn-gateways'}
                  loadingText="Loading virtual private gateways..."
                  header={
                    <Header
                      variant="h2"
                      counter={`(${vgws.length})`}
                      actions={
                        <SpaceBetween direction="horizontal" size="xs">
                          <Button iconName="refresh" ariaLabel="Refresh virtual private gateways" onClick={load} />
                          <Button
                            disabled={!activeVgw || (activeVgw.vpcAttachments ?? []).length > 0}
                            onClick={openAttachModal}
                          >
                            Attach to VPC
                          </Button>
                          <Button
                            disabled={!activeVgw || (activeVgw.vpcAttachments ?? []).length === 0 || saving}
                            onClick={handleDetachVgw}
                          >
                            Detach from VPC
                          </Button>
                          <Button disabled={!activeVgw} onClick={() => setDeleteOpen(true)}>
                            Delete
                          </Button>
                          <Button
                            variant="primary"
                            onClick={() => {
                              setVgwName('');
                              setVgwAsn('64512');
                              setVgwModal(true);
                            }}
                          >
                            Create virtual private gateway
                          </Button>
                        </SpaceBetween>
                      }
                    >
                      Virtual private gateways
                    </Header>
                  }
                  filter={
                    <TextFilter
                      filteringText={filter}
                      onChange={({ detail }) => setFilter(detail.filteringText)}
                      filteringPlaceholder="Filter virtual private gateways"
                    />
                  }
                  items={vgws.filter(
                    (g) =>
                      !q ||
                      g.vpnGatewayId.toLowerCase().includes(q) ||
                      (g.name || '').toLowerCase().includes(q) ||
                      (g.vpcAttachments ?? []).some((a) => a.vpcId.toLowerCase().includes(q))
                  )}
                  columnDefinitions={[
                    { id: 'name', header: 'Name', cell: (g) => g.name || '-' },
                    { id: 'id', header: 'Virtual private gateway ID', cell: (g) => <code>{g.vpnGatewayId}</code> },
                    {
                      id: 'state',
                      header: 'State',
                      cell: (g) => (
                        <StatusIndicator type={g.state === 'available' ? 'success' : 'stopped'}>
                          {g.state}
                        </StatusIndicator>
                      ),
                    },
                    { id: 'type', header: 'Type', cell: (g) => g.type },
                    { id: 'asn', header: 'Amazon side ASN', cell: (g) => g.amazonSideAsn ?? '-' },
                    {
                      id: 'vpc',
                      header: 'VPC attachment',
                      cell: (g) => {
                        const attachments = g.vpcAttachments ?? [];
                        return attachments.length > 0
                          ? attachments.map((a) => `${a.vpcId} (${a.state})`).join(', ')
                          : 'Detached';
                      },
                    },
                  ]}
                  empty="No virtual private gateways in this region."
                />
              ),
            },
            {
              id: 'vpn-connections',
              label: 'Site-to-Site VPN connections',
              content: (
                <Table
                  selectionType="single"
                  selectedItems={selVpn}
                  onSelectionChange={({ detail }) => setSelVpn(detail.selectedItems)}
                  trackBy="vpnConnectionId"
                  loading={loading && mode === 'vpn-connections'}
                  loadingText="Loading Site-to-Site VPN connections..."
                  header={
                    <Header
                      variant="h2"
                      counter={`(${vpns.length})`}
                      actions={
                        <SpaceBetween direction="horizontal" size="xs">
                          <Button iconName="refresh" ariaLabel="Refresh VPN connections" onClick={load} />
                          <Button disabled={!activeVpn} onClick={() => setDeleteOpen(true)}>
                            Delete
                          </Button>
                          <Button
                            variant="primary"
                            wrapText={false}
                            onClick={() => navigate('/vpc/vpn-connections/create')}
                          >
                            Create VPN connection
                          </Button>
                        </SpaceBetween>
                      }
                    >
                      Site-to-Site VPN connections
                    </Header>
                  }
                  filter={
                    <TextFilter
                      filteringText={filter}
                      onChange={({ detail }) => setFilter(detail.filteringText)}
                      filteringPlaceholder="Filter VPN connections"
                    />
                  }
                  items={vpns.filter(
                    (v) =>
                      !q ||
                      v.vpnConnectionId.toLowerCase().includes(q) ||
                      (v.name || '').toLowerCase().includes(q) ||
                      v.customerGatewayId.toLowerCase().includes(q) ||
                      (v.vpnGatewayId || '').toLowerCase().includes(q) ||
                      (v.transitGatewayId || '').toLowerCase().includes(q)
                  )}
                  columnDefinitions={[
                    { id: 'name', header: 'Name', cell: (v) => v.name || '-' },
                    { id: 'id', header: 'VPN ID', cell: (v) => <code>{v.vpnConnectionId}</code> },
                    {
                      id: 'state',
                      header: 'State',
                      cell: (v) => (
                        <StatusIndicator
                          type={
                            v.state === 'available'
                              ? 'success'
                              : v.state === 'deleted'
                              ? 'stopped'
                              : 'in-progress'
                          }
                        >
                          {v.state}
                        </StatusIndicator>
                      ),
                    },
                    { id: 'cgw', header: 'Customer gateway', cell: (v) => <code>{v.customerGatewayId}</code> },
                    {
                      id: 'target',
                      header: 'Target gateway',
                      cell: (v) => (
                        <code>{v.vpnGatewayId || v.transitGatewayId || '-'}</code>
                      ),
                    },
                    {
                      id: 'routing',
                      header: 'Routing',
                      cell: (v) => (v.staticRoutesOnly ? 'Static' : 'Dynamic'),
                    },
                    { id: 'type', header: 'Type', cell: (v) => v.type },
                  ]}
                  empty="No Site-to-Site VPN connections in this region."
                />
              ),
            },
          ]}
        />
      </SpaceBetween>

      {/* Create CGW Modal */}
      <Modal
        visible={cgwModal}
        onDismiss={() => setCgwModal(false)}
        header="Create customer gateway"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button variant="link" onClick={() => setCgwModal(false)}>
                Cancel
              </Button>
              <Button variant="primary" loading={saving} onClick={handleCreateCgw}>
                Create customer gateway
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="m">
          <FormField label="Name tag (optional)">
            <Input
              value={cgwName}
              onChange={({ detail }) => setCgwName(detail.value)}
              placeholder="e.g. hq-firewall-cgw"
            />
          </FormField>
          <FormField label="IP address" description="Static IPv4 address for the customer gateway.">
            <Input value={cgwIp} onChange={({ detail }) => setCgwIp(detail.value)} />
          </FormField>
          <FormField label="BGP ASN">
            <Input
              type="number"
              value={cgwAsn}
              onChange={({ detail }) => setCgwAsn(detail.value)}
            />
          </FormField>
        </SpaceBetween>
      </Modal>

      {/* Create VGW Modal */}
      <Modal
        visible={vgwModal}
        onDismiss={() => setVgwModal(false)}
        header="Create virtual private gateway"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button variant="link" onClick={() => setVgwModal(false)}>
                Cancel
              </Button>
              <Button variant="primary" loading={saving} onClick={handleCreateVgw}>
                Create virtual private gateway
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="m">
          <FormField label="Name tag (optional)">
            <Input
              value={vgwName}
              onChange={({ detail }) => setVgwName(detail.value)}
              placeholder="e.g. prod-vgw"
            />
          </FormField>
          <FormField label="Amazon side ASN (optional)">
            <Input
              type="number"
              value={vgwAsn}
              onChange={({ detail }) => setVgwAsn(detail.value)}
            />
          </FormField>
        </SpaceBetween>
      </Modal>

      {/* Attach VGW to VPC Modal */}
      <Modal
        visible={attachModal}
        onDismiss={closeAuxModals}
        header={`Attach ${activeVgw?.vpnGatewayId || ''} to VPC`}
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button variant="link" onClick={closeAuxModals}>
                Cancel
              </Button>
              <Button
                variant="primary"
                loading={saving}
                disabled={auxLoading || !attachVpcId}
                onClick={handleAttachVgw}
              >
                Attach to VPC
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
              attachVpcId
                ? (() => {
                    const v = vpcs.find((x) => x.vpcId === attachVpcId);
                    return {
                      label: v ? `${v.name || v.vpcId} (${v.vpcId})` : attachVpcId,
                      value: attachVpcId,
                    };
                  })()
                : null
            }
            onChange={({ detail }) => setAttachVpcId(detail.selectedOption.value || '')}
            options={vpcs.map((v) => ({
              label: `${v.name || v.vpcId} (${v.vpcId})`,
              value: v.vpcId,
              description: v.cidrBlock,
            }))}
            placeholder="Select a VPC"
          />
        </FormField>
      </Modal>

      {/* Delete confirmation modal */}
      <Modal
        visible={deleteOpen}
        onDismiss={() => setDeleteOpen(false)}
        header={`Delete ${MODE_META[mode].title.slice(0, -1).toLowerCase()}`}
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button variant="link" onClick={() => setDeleteOpen(false)}>
                Cancel
              </Button>
              <Button variant="primary" loading={saving} onClick={handleDelete}>
                Delete
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <Box>
          Delete <code>{deleteTargetId}</code>?
        </Box>
      </Modal>
    </ContentLayout>
  );
}
