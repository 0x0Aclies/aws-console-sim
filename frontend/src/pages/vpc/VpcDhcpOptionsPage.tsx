import { useEffect, useRef, useState } from 'react';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import KeyValuePairs from '@cloudscape-design/components/key-value-pairs';
import Modal from '@cloudscape-design/components/modal';
import Select from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Table from '@cloudscape-design/components/table';
import TextFilter from '@cloudscape-design/components/text-filter';
import { ApiError, api } from '../../api/client';
import type { AccessDeniedDetail, VpcDhcpOptionsItem, VpcItem } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';

function getErrorMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

function splitCsv(raw: string): string[] {
  return raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

function readConfigValues(item: VpcDhcpOptionsItem, key: string): string[] {
  if (key === 'domain-name' && item.domainName) return [item.domainName];
  if (key === 'domain-name-servers' && item.domainNameServers?.length) {
    return item.domainNameServers;
  }
  if (key === 'ntp-servers' && item.ntpServers?.length) return item.ntpServers;
  const found = item.configurations?.find((c) => c.key === key);
  return found?.values || [];
}

export default function VpcDhcpOptionsPage() {
  const { region, activePrincipal, addFlash, refreshNonce } = useConsole();
  const [items, setItems] = useState<VpcDhcpOptionsItem[]>([]);
  const [selected, setSelected] = useState<VpcDhcpOptionsItem[]>([]);
  const [filter, setFilter] = useState('');
  const [loading, setLoading] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);

  // Create modal
  const [createOpen, setCreateOpen] = useState(false);
  const [name, setName] = useState('');
  const [domainName, setDomainName] = useState('');
  const [domainNameServers, setDomainNameServers] = useState('AmazonProvidedDNS');
  const [ntpServers, setNtpServers] = useState('');
  const [creating, setCreating] = useState(false);

  // Associate modal
  const [associateOpen, setAssociateOpen] = useState(false);
  const [vpcs, setVpcs] = useState<VpcItem[]>([]);
  const [assocVpcId, setAssocVpcId] = useState('');
  const [auxLoading, setAuxLoading] = useState(false);
  const [associating, setAssociating] = useState(false);

  // Delete modal
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [deleting, setDeleting] = useState(false);

  const reqRef = useRef(0);
  const auxReqRef = useRef(0);

  const closeAssociateModal = () => {
    auxReqRef.current++;
    setAuxLoading(false);
    setAssociateOpen(false);
  };

  useEffect(() => {
    auxReqRef.current++;
    setDenied(null);
    setCreateOpen(false);
    setAssociateOpen(false);
    setDeleteOpen(false);
    setAuxLoading(false);
    setItems([]);
    setSelected([]);
    setVpcs([]);
  }, [region, activePrincipal.arn]);

  const load = async () => {
    const reqId = ++reqRef.current;
    setLoading(true);
    setDenied(null);
    try {
      const res = await api.get<{ dhcpOptions: VpcDhcpOptionsItem[] }>(
        '/api/services/vpc/dhcp-options'
      );
      if (reqId !== reqRef.current) return;
      const list = res.dhcpOptions || [];
      setItems(list);
      setSelected((prev) =>
        prev
          .map((x) => list.find((y) => y.dhcpOptionsId === x.dhcpOptionsId))
          .filter((x): x is VpcDhcpOptionsItem => Boolean(x))
      );
    } catch (e: unknown) {
      if (reqId !== reqRef.current) return;
      setItems([]);
      setSelected([]);
      if (e instanceof ApiError && (e.status === 403 || e.denied)) {
        if (e.denied) setDenied(e.denied);
        else addFlash({ type: 'error', content: e.message || 'Access denied.' });
      } else {
        addFlash({
          type: 'error',
          header: 'Failed to load DHCP option sets',
          content: getErrorMessage(e),
        });
      }
    } finally {
      if (reqId === reqRef.current) setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, [region, activePrincipal.arn, refreshNonce]);

  const active = selected[0] || null;

  const openAssociateModal = async () => {
    if (!active) return;
    const reqId = ++auxReqRef.current;
    setDenied(null);
    setVpcs([]);
    setAssocVpcId('');
    setAuxLoading(true);
    setAssociateOpen(true);
    try {
      const res = await api.get<{ vpcs: VpcItem[] }>('/api/services/vpc/vpcs');
      if (reqId !== auxReqRef.current) return;
      const list = res.vpcs || [];
      setVpcs(list);
      setAssocVpcId(list[0]?.vpcId || '');
    } catch (e: unknown) {
      if (reqId !== auxReqRef.current) return;
      if (e instanceof ApiError && (e.status === 403 || e.denied)) {
        closeAssociateModal();
        if (e.denied) setDenied(e.denied);
        else addFlash({ type: 'error', content: e.message || 'Access denied.' });
      } else {
        addFlash({
          type: 'error',
          header: 'Failed to load VPCs',
          content: getErrorMessage(e),
        });
      }
    } finally {
      if (reqId === auxReqRef.current) setAuxLoading(false);
    }
  };

  const handleCreate = async () => {
    const dnsList = splitCsv(domainNameServers);
    const ntpList = splitCsv(ntpServers);
    if (!domainName.trim() && dnsList.length === 0 && ntpList.length === 0) {
      addFlash({
        type: 'error',
        header: 'Validation error',
        content: 'Provide at least one DHCP configuration (domain name, DNS servers, or NTP servers).',
      });
      return;
    }
    setCreating(true);
    setDenied(null);
    try {
      const payload: {
        name?: string;
        domainName?: string;
        domainNameServers?: string[];
        ntpServers?: string[];
      } = {};
      if (name.trim()) payload.name = name.trim();
      if (domainName.trim()) payload.domainName = domainName.trim();
      if (dnsList.length > 0) payload.domainNameServers = dnsList;
      if (ntpList.length > 0) payload.ntpServers = ntpList;

      await api.post('/api/services/vpc/dhcp-options', payload);
      setCreateOpen(false);
      setName('');
      setDomainName('');
      setDomainNameServers('AmazonProvidedDNS');
      setNtpServers('');
      addFlash({ type: 'success', content: 'Created DHCP option set.' });
      await load();
    } catch (e: unknown) {
      if (e instanceof ApiError && (e.status === 403 || e.denied)) {
        setCreateOpen(false);
        if (e.denied) setDenied(e.denied);
        else addFlash({ type: 'error', content: e.message || 'Access denied.' });
      } else {
        addFlash({
          type: 'error',
          header: 'Create DHCP option set failed',
          content: getErrorMessage(e),
        });
      }
    } finally {
      setCreating(false);
    }
  };

  const handleAssociate = async () => {
    if (!active || !assocVpcId) return;
    setAssociating(true);
    setDenied(null);
    try {
      await api.post(
        `/api/services/vpc/dhcp-options/${encodeURIComponent(active.dhcpOptionsId)}/associate`,
        { vpcId: assocVpcId }
      );
      closeAssociateModal();
      addFlash({
        type: 'success',
        content: `Associated ${active.dhcpOptionsId} with ${assocVpcId}.`,
      });
      await load();
    } catch (e: unknown) {
      if (e instanceof ApiError && (e.status === 403 || e.denied)) {
        closeAssociateModal();
        if (e.denied) setDenied(e.denied);
        else addFlash({ type: 'error', content: e.message || 'Access denied.' });
      } else {
        addFlash({
          type: 'error',
          header: 'Associate DHCP option set failed',
          content: getErrorMessage(e),
        });
      }
    } finally {
      setAssociating(false);
    }
  };

  const handleDelete = async () => {
    if (!active) return;
    setDeleting(true);
    setDenied(null);
    try {
      await api.delete(
        `/api/services/vpc/dhcp-options/${encodeURIComponent(active.dhcpOptionsId)}`
      );
      setDeleteOpen(false);
      addFlash({
        type: 'success',
        content: `Deleted DHCP option set ${active.dhcpOptionsId}.`,
      });
      await load();
    } catch (e: unknown) {
      if (e instanceof ApiError && (e.status === 403 || e.denied)) {
        setDeleteOpen(false);
        if (e.denied) setDenied(e.denied);
        else addFlash({ type: 'error', content: e.message || 'Access denied.' });
      } else {
        addFlash({
          type: 'error',
          header: 'Delete DHCP option set failed',
          content: getErrorMessage(e),
        });
      }
    } finally {
      setDeleting(false);
    }
  };

  const q = filter.trim().toLowerCase();
  const filtered = items.filter((d) => {
    if (!q) return true;
    const dns = readConfigValues(d, 'domain-name-servers').join(', ');
    const dom = readConfigValues(d, 'domain-name').join(', ');
    return (
      d.dhcpOptionsId.toLowerCase().includes(q) ||
      (d.name || '').toLowerCase().includes(q) ||
      dns.toLowerCase().includes(q) ||
      dom.toLowerCase().includes(q)
    );
  });

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Manage DHCP option sets defining DNS and NTP configuration for VPCs.`}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="vpc" size={28} />
            <span>DHCP option sets</span>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="m">
        {denied && <AccessDeniedAlert denied={denied} />}

        <Table
          selectionType="single"
          selectedItems={selected}
          onSelectionChange={({ detail }) => setSelected(detail.selectedItems)}
          trackBy="dhcpOptionsId"
          loading={loading}
          loadingText="Loading DHCP option sets..."
          header={
            <Header
              variant="h2"
              counter={
                selected.length ? `(${selected.length}/${items.length})` : `(${items.length})`
              }
              actions={
                <SpaceBetween direction="horizontal" size="xs">
                  <Button iconName="refresh" ariaLabel="Refresh DHCP option sets" onClick={load} />
                  <Button disabled={!active} onClick={openAssociateModal}>
                    Associate VPC
                  </Button>
                  <Button disabled={!active} onClick={() => setDeleteOpen(true)}>
                    Delete
                  </Button>
                  <Button
                    variant="primary"
                    onClick={() => {
                      setName('');
                      setDomainName('');
                      setDomainNameServers('AmazonProvidedDNS');
                      setNtpServers('');
                      setCreateOpen(true);
                    }}
                  >
                    Create DHCP option set
                  </Button>
                </SpaceBetween>
              }
            >
              DHCP option sets
            </Header>
          }
          filter={
            <TextFilter
              filteringText={filter}
              onChange={({ detail }) => setFilter(detail.filteringText)}
              filteringPlaceholder="Filter DHCP option sets by ID, name, domain, or DNS"
            />
          }
          items={filtered}
          columnDefinitions={[
            { id: 'name', header: 'Name', cell: (d) => d.name || '-' },
            {
              id: 'id',
              header: 'DHCP option set ID',
              cell: (d) => (
                <button
                  type="button"
                  className="sim-underlined-link"
                  onClick={(e) => {
                    e.stopPropagation();
                    setSelected([d]);
                  }}
                >
                  <code>{d.dhcpOptionsId}</code>
                </button>
              ),
            },
            {
              id: 'domain',
              header: 'Domain name',
              cell: (d) => readConfigValues(d, 'domain-name').join(', ') || '-',
            },
            {
              id: 'dns',
              header: 'Domain name servers',
              cell: (d) => readConfigValues(d, 'domain-name-servers').join(', ') || '-',
            },
            {
              id: 'ntp',
              header: 'NTP servers',
              cell: (d) => readConfigValues(d, 'ntp-servers').join(', ') || '-',
            },
            {
              id: 'vpcs',
              header: 'Associated VPCs',
              cell: (d) => (d.associatedVpcs?.length ? d.associatedVpcs.join(', ') : '-'),
            },
          ]}
          empty={
            <div className="sim-empty-centered">
              <strong>No DHCP option sets</strong>
              <Box color="text-body-secondary">
                Create a DHCP option set in {region} to configure DNS and NTP options.
              </Box>
            </div>
          }
        />

        {active && (
          <Container header={<Header variant="h2">{active.dhcpOptionsId}</Header>}>
            <KeyValuePairs
              columns={3}
              items={[
                { label: 'DHCP option set ID', value: <code>{active.dhcpOptionsId}</code> },
                { label: 'Name', value: active.name || '-' },
                {
                  label: 'Domain name',
                  value: readConfigValues(active, 'domain-name').join(', ') || '-',
                },
                {
                  label: 'Domain name servers',
                  value: readConfigValues(active, 'domain-name-servers').join(', ') || '-',
                },
                {
                  label: 'NTP servers',
                  value: readConfigValues(active, 'ntp-servers').join(', ') || '-',
                },
                {
                  label: 'Associated VPCs',
                  value: active.associatedVpcs?.length ? (
                    <span>
                      {active.associatedVpcs.map((id) => (
                        <code key={id} style={{ marginRight: 8 }}>
                          {id}
                        </code>
                      ))}
                    </span>
                  ) : (
                    'None'
                  ),
                },
              ]}
            />
          </Container>
        )}
      </SpaceBetween>

      <Modal
        visible={createOpen}
        onDismiss={() => setCreateOpen(false)}
        header="Create DHCP option set"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button variant="link" onClick={() => setCreateOpen(false)}>
                Cancel
              </Button>
              <Button variant="primary" loading={creating} onClick={handleCreate}>
                Create DHCP option set
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="m">
          <FormField label="Name tag (optional)">
            <Input
              value={name}
              onChange={({ detail }) => setName(detail.value)}
              placeholder="e.g. corp-dhcp-options"
            />
          </FormField>
          <FormField label="Domain name (optional)" description="e.g. internal.example.com">
            <Input
              value={domainName}
              onChange={({ detail }) => setDomainName(detail.value)}
              placeholder="us-east-1.compute.internal"
            />
          </FormField>
          <FormField
            label="Domain name servers"
            description="Comma-separated list of IPv4 addresses or AmazonProvidedDNS."
          >
            <Input
              value={domainNameServers}
              onChange={({ detail }) => setDomainNameServers(detail.value)}
              placeholder="AmazonProvidedDNS"
            />
          </FormField>
          <FormField
            label="NTP servers (optional)"
            description="Comma-separated list of IPv4 NTP server addresses."
          >
            <Input
              value={ntpServers}
              onChange={({ detail }) => setNtpServers(detail.value)}
              placeholder="169.254.169.123"
            />
          </FormField>
        </SpaceBetween>
      </Modal>

      <Modal
        visible={associateOpen}
        onDismiss={closeAssociateModal}
        header={`Associate ${active?.dhcpOptionsId || ''} with VPC`}
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button variant="link" onClick={closeAssociateModal}>
                Cancel
              </Button>
              <Button
                variant="primary"
                loading={associating}
                disabled={auxLoading || !assocVpcId}
                onClick={handleAssociate}
              >
                Save changes
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <FormField label="VPC">
          <Select
            statusType={auxLoading ? 'loading' : 'finished'}
            loadingText="Loading VPCs..."
            selectedOption={
              assocVpcId
                ? (() => {
                    const v = vpcs.find((x) => x.vpcId === assocVpcId);
                    return {
                      label: v ? `${v.name || v.vpcId} (${v.vpcId})` : assocVpcId,
                      value: assocVpcId,
                    };
                  })()
                : null
            }
            onChange={({ detail }) => setAssocVpcId(detail.selectedOption.value || '')}
            options={vpcs.map((v) => ({
              label: `${v.name || v.vpcId} (${v.vpcId})`,
              value: v.vpcId,
              description: v.cidrBlock,
            }))}
            placeholder="Select a VPC"
          />
        </FormField>
      </Modal>

      <Modal
        visible={deleteOpen}
        onDismiss={() => setDeleteOpen(false)}
        header="Delete DHCP option set"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button variant="link" onClick={() => setDeleteOpen(false)}>
                Cancel
              </Button>
              <Button variant="primary" loading={deleting} onClick={handleDelete}>
                Delete
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <Box>
          Delete DHCP option set <code>{active?.dhcpOptionsId}</code>? Option sets currently associated with a VPC cannot be deleted.
        </Box>
      </Modal>
    </ContentLayout>
  );
}
