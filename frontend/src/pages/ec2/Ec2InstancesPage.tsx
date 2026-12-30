import { useEffect, useState } from 'react';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import ButtonDropdown from '@cloudscape-design/components/button-dropdown';
import ColumnLayout from '@cloudscape-design/components/column-layout';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import Header from '@cloudscape-design/components/header';
import KeyValuePairs from '@cloudscape-design/components/key-value-pairs';
import Modal from '@cloudscape-design/components/modal';
import SpaceBetween from '@cloudscape-design/components/space-between';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table from '@cloudscape-design/components/table';
import Tabs from '@cloudscape-design/components/tabs';
import TextFilter from '@cloudscape-design/components/text-filter';
import Alert from '@cloudscape-design/components/alert';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type { AccessDeniedDetail, Ec2Instance, Ec2VolumeItem } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';

function stateIndicatorType(state: string): 'success' | 'stopped' | 'error' | 'in-progress' {
  if (state === 'running') return 'success';
  if (state === 'stopped') return 'stopped';
  if (state === 'terminated') return 'error';
  return 'in-progress';
}

export default function Ec2InstancesPage() {
  const { region, addFlash, refreshNonce } = useConsole();
  const navigate = useNavigate();
  const [instances, setInstances] = useState<Ec2Instance[]>([]);
  const [volumes, setVolumes] = useState<Ec2VolumeItem[]>([]);
  const [selected, setSelected] = useState<Ec2Instance[]>([]);
  const [filter, setFilter] = useState('');
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [connectOpen, setConnectOpen] = useState(false);
  const [detailTab, setDetailTab] = useState('details');
  const [loading, setLoading] = useState(false);

  const load = async () => {
    setLoading(true);
    try {
      const [instRes, volRes] = await Promise.all([
        api.get<{ instances: Ec2Instance[] }>('/api/services/ec2/instances'),
        api.get<{ volumes: Ec2VolumeItem[] }>('/api/services/ec2/volumes').catch(() => ({ volumes: [] })),
      ]);
      setInstances(instRes.instances);
      setVolumes(volRes.volumes);
      setSelected((prev) =>
        prev
          .map((item) => instRes.instances.find((i) => i.instanceId === item.instanceId))
          .filter((i): i is Ec2Instance => Boolean(i))
      );
    } catch (e: any) {
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else addFlash({ type: 'error', header: 'Failed to load instances', content: e.message });
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, [region, refreshNonce]);

  const actBatch = async (targets: Ec2Instance[], action: string) => {
    if (targets.length === 0) return;
    setDenied(null);
    const succeeded: string[] = [];
    for (const inst of targets) {
      try {
        await api.post(`/api/services/ec2/instances/${inst.instanceId}/${action}`);
        succeeded.push(inst.instanceId);
      } catch (e: any) {
        if (e instanceof ApiError && e.denied) {
          setDenied(e.denied);
          break;
        }
        addFlash({ type: 'error', header: `Failed to ${action} ${inst.instanceId}`, content: e.message });
      }
    }
    if (succeeded.length > 0) {
      addFlash({
        type: 'success',
        header: `Instance ${action} requested`,
        content: `Requested ${action} on ${succeeded.join(', ')}.`,
      });
    }
    load();
  };

  const copyText = async (label: string, text: string) => {
    try {
      if (!navigator.clipboard?.writeText) throw new Error('Clipboard API unavailable');
      await navigator.clipboard.writeText(text);
      addFlash({ type: 'info', content: `Copied ${label}: ${text}` });
    } catch {
      addFlash({ type: 'info', content: `${label}: ${text}` });
    }
  };

  const filtered = instances.filter((i) => {
    const q = filter.trim().toLowerCase();
    if (!q) return true;
    return (
      (i.name || '').toLowerCase().includes(q) ||
      i.instanceId.toLowerCase().includes(q) ||
      i.instanceType.toLowerCase().includes(q) ||
      i.state.toLowerCase().includes(q) ||
      (i.availabilityZone || '').toLowerCase().includes(q) ||
      (i.privateIp || '').toLowerCase().includes(q) ||
      (i.publicIp || '').toLowerCase().includes(q)
    );
  });

  const active = selected.length === 1 ? selected[0] : selected[0] || null;
  const canStart = selected.some((i) => i.state === 'stopped');
  const canStop = selected.some((i) => i.state === 'running');
  const canTerminate = selected.some((i) => i.state !== 'terminated');
  const attachedVolumes = active
    ? volumes.filter((v) => v.attachments.some((a) => a.instanceId === active.instanceId))
    : [];

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Simulated EC2 lifecycle metadata (does not boot real hypervisor VMs).`}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="ec2" size={28} />
            <span>Instances</span>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="m">
        {denied && <AccessDeniedAlert denied={denied} />}
        <Table
          selectionType="multi"
          selectedItems={selected}
          onSelectionChange={({ detail }) => setSelected(detail.selectedItems)}
          trackBy="instanceId"
          loading={loading}
          loadingText="Loading EC2 instances..."
          header={
            <Header
              variant="h2"
              counter={selected.length > 0 ? `(${selected.length}/${instances.length})` : `(${instances.length})`}
              actions={
                <SpaceBetween direction="horizontal" size="xs">
                  <Button iconName="refresh" ariaLabel="Refresh instances" onClick={load} />
                  <Button disabled={selected.length !== 1} onClick={() => setConnectOpen(true)}>
                    Connect
                  </Button>
                  <ButtonDropdown
                    disabled={selected.length === 0 || !canTerminate}
                    items={[
                      {
                        id: 'start',
                        text: 'Start instance',
                        disabled: !canStart,
                      },
                      {
                        id: 'stop',
                        text: 'Stop instance',
                        disabled: !canStop,
                      },
                      {
                        id: 'terminate',
                        text: 'Terminate instance',
                        disabled: !canTerminate,
                      },
                    ]}
                    onItemClick={({ detail }) => {
                      const targets = selected.filter((i) => {
                        if (detail.id === 'start') return i.state === 'stopped';
                        if (detail.id === 'stop') return i.state === 'running';
                        return i.state !== 'terminated';
                      });
                      actBatch(targets, detail.id);
                    }}
                  >
                    Instance state
                  </ButtonDropdown>
                  <ButtonDropdown
                    disabled={selected.length !== 1}
                    items={[
                      { id: 'view-details', text: 'View details' },
                      { id: 'copy-id', text: 'Copy Instance ID' },
                      { id: 'copy-arn', text: 'Copy ARN' },
                    ]}
                    onItemClick={({ detail }) => {
                      if (!active) return;
                      if (detail.id === 'view-details') {
                        setDetailTab('details');
                        document.getElementById('ec2-instance-details')?.scrollIntoView({ behavior: 'smooth' });
                      } else if (detail.id === 'copy-id') {
                        copyText('Instance ID', active.instanceId);
                      } else if (detail.id === 'copy-arn') {
                        copyText('ARN', active.arn);
                      }
                    }}
                  >
                    Actions
                  </ButtonDropdown>
                  <Button variant="primary" onClick={() => navigate('/ec2/launch')}>
                    Launch instances
                  </Button>
                </SpaceBetween>
              }
            >
              Instances
            </Header>
          }
          filter={
            <TextFilter
              filteringText={filter}
              onChange={({ detail }) => setFilter(detail.filteringText)}
              filteringPlaceholder="Find instances by attribute or keyword"
            />
          }
          items={filtered}
          columnDefinitions={[
            { id: 'name', header: 'Name', cell: (i) => i.name || '-' },
            {
              id: 'id',
              header: 'Instance ID',
              cell: (i) => (
                <button
                  type="button"
                  className="sim-underlined-link"
                  onClick={(e) => {
                    e.stopPropagation();
                    setSelected([i]);
                    setDetailTab('details');
                    setTimeout(() => {
                      document.getElementById('ec2-instance-details')?.scrollIntoView({ behavior: 'smooth' });
                    }, 40);
                  }}
                >
                  <code>{i.instanceId}</code>
                </button>
              ),
            },
            {
              id: 'state',
              header: 'Instance state',
              cell: (i) => <StatusIndicator type={stateIndicatorType(i.state)}>{i.state}</StatusIndicator>,
            },
            { id: 'type', header: 'Instance type', cell: (i) => i.instanceType },
            { id: 'az', header: 'Availability Zone', cell: (i) => i.availabilityZone || '-' },
            { id: 'publicIp', header: 'Public IP', cell: (i) => i.publicIp || '-' },
            { id: 'privateIp', header: 'Private IP', cell: (i) => i.privateIp || '-' },
            {
              id: 'sg',
              header: 'Security group',
              cell: (i) =>
                i.securityGroups?.length > 0
                  ? i.securityGroups.map((sg) => sg.groupName || sg.groupId).join(', ')
                  : '-',
            },
          ]}
          empty={
            <div className="sim-empty-centered">
              <strong>No instances</strong>
              <Box color="text-body-secondary">You do not have any EC2 instances in {region}.</Box>
              <Button variant="primary" onClick={() => navigate('/ec2/launch')}>
                Launch instances
              </Button>
            </div>
          }
        />

        {active && (
          <div id="ec2-instance-details">
            <Container
              header={
                <Header
                  variant="h2"
                  description={active.name || 'Unnamed instance'}
                  actions={
                    <SpaceBetween direction="horizontal" size="xs">
                      <Button onClick={() => copyText('Instance ID', active.instanceId)}>
                        Copy ID
                      </Button>
                      <Button onClick={() => setConnectOpen(true)}>Connect</Button>
                    </SpaceBetween>
                  }
                >
                  {active.instanceId}
                </Header>
              }
            >
              <Tabs
                activeTabId={detailTab}
                onChange={({ detail }) => setDetailTab(detail.activeTabId)}
                tabs={[
                  {
                    id: 'details',
                    label: 'Details',
                    content: (
                      <SpaceBetween size="m">
                        <ColumnLayout columns={3} variant="text-grid">
                          <KeyValuePairs
                            items={[
                              { label: 'Instance ID', value: <code>{active.instanceId}</code> },
                              {
                                label: 'Instance state',
                                value: (
                                  <StatusIndicator type={stateIndicatorType(active.state)}>
                                    {active.state}
                                  </StatusIndicator>
                                ),
                              },
                              { label: 'Instance type', value: active.instanceType },
                            ]}
                          />
                          <KeyValuePairs
                            items={[
                              { label: 'AMI ID', value: <code>{active.imageId || '-'}</code> },
                              { label: 'Availability Zone', value: active.availabilityZone || '-' },
                              { label: 'Launch time', value: active.launchTime || '-' },
                            ]}
                          />
                          <KeyValuePairs
                            items={[
                              { label: 'Key pair assigned', value: active.keyName || '-' },
                              { label: 'IAM instance profile / role', value: 'None attached (simulated metadata)' },
                              { label: 'Instance ARN', value: <code>{active.arn}</code> },
                            ]}
                          />
                        </ColumnLayout>
                      </SpaceBetween>
                    ),
                  },
                  {
                    id: 'security',
                    label: 'Security',
                    content: (
                      <SpaceBetween size="m">
                        <KeyValuePairs
                          columns={2}
                          items={[
                            { label: 'IAM Role', value: 'None attached' },
                            { label: 'Key pair name', value: active.keyName || '-' },
                          ]}
                        />
                        <Table
                          header={<Header variant="h3">Security groups ({active.securityGroups.length})</Header>}
                          items={active.securityGroups}
                          columnDefinitions={[
                            { id: 'groupId', header: 'Security group ID', cell: (sg) => <code>{sg.groupId}</code> },
                            { id: 'groupName', header: 'Security group name', cell: (sg) => sg.groupName || '-' },
                          ]}
                          empty="No security groups attached."
                        />
                      </SpaceBetween>
                    ),
                  },
                  {
                    id: 'networking',
                    label: 'Networking',
                    content: (
                      <KeyValuePairs
                        columns={3}
                        items={[
                          { label: 'Public IPv4 address', value: active.publicIp || '-' },
                          { label: 'Private IPv4 address', value: active.privateIp || '-' },
                          { label: 'Availability Zone', value: active.availabilityZone || '-' },
                          { label: 'VPC ID', value: <code>{active.vpcId || '-'}</code> },
                          { label: 'Subnet ID', value: <code>{active.subnetId || '-'}</code> },
                          { label: 'Owner account', value: '1234-5678-9012' },
                        ]}
                      />
                    ),
                  },
                  {
                    id: 'storage',
                    label: 'Storage',
                    content: (
                      <Table
                        header={<Header variant="h3">Block devices ({attachedVolumes.length})</Header>}
                        items={attachedVolumes}
                        columnDefinitions={[
                          { id: 'volumeId', header: 'Volume ID', cell: (v) => <code>{v.volumeId}</code> },
                          { id: 'device', header: 'Device name', cell: (v) => v.attachments.find((a) => a.instanceId === active.instanceId)?.device || '-' },
                          { id: 'size', header: 'Volume size', cell: (v) => `${v.size} GiB` },
                          { id: 'type', header: 'Volume type', cell: (v) => v.volumeType },
                          { id: 'encrypted', header: 'Encrypted', cell: (v) => (v.encrypted ? 'Yes' : 'No') },
                          { id: 'state', header: 'State', cell: (v) => <StatusIndicator type={v.state === 'in-use' ? 'success' : 'info'}>{v.state}</StatusIndicator> },
                        ]}
                        empty="No EBS volumes reported attached to this instance in local Moto metadata."
                      />
                    ),
                  },
                  {
                    id: 'tags',
                    label: 'Tags',
                    content: (
                      <Table
                        items={active.name ? [{ key: 'Name', value: active.name }] : []}
                        columnDefinitions={[
                          { id: 'key', header: 'Key', cell: (t) => <code>{t.key}</code> },
                          { id: 'value', header: 'Value', cell: (t) => t.value },
                        ]}
                        empty="No tags associated with this instance."
                      />
                    ),
                  },
                ]}
              />
            </Container>
          </div>
        )}
      </SpaceBetween>

      <Modal
        visible={connectOpen}
        onDismiss={() => setConnectOpen(false)}
        header={`Connect to instance${active ? ` (${active.instanceId})` : ''}`}
        footer={
          <Box float="right">
            <Button variant="primary" onClick={() => setConnectOpen(false)}>
              Close
            </Button>
          </Box>
        }
      >
        <SpaceBetween size="m">
          <Alert type="info" header="Simulated EC2 metadata — no guest OS SSH">
            This simulator models EC2 API state, VPC routing, security groups, and IAM policies
            locally via Moto. It does not boot a Linux hypervisor VM, SSH daemon, or SSM agent.
          </Alert>
          {active && (
            <KeyValuePairs
              columns={2}
              items={[
                { label: 'Instance ID', value: <code>{active.instanceId}</code> },
                { label: 'Public IP', value: active.publicIp || '-' },
                { label: 'Private IP', value: active.privateIp || '-' },
                { label: 'Key pair', value: active.keyName || '-' },
              ]}
            />
          )}
          <Box variant="small" color="text-body-secondary">
            To test AWS CLI calls against this instance metadata, open the{' '}
            <strong>CloudShell</strong> pane below and run{' '}
            <code>aws ec2 describe-instances --instance-ids {active?.instanceId || 'i-...'}</code>.
          </Box>
        </SpaceBetween>
      </Modal>
    </ContentLayout>
  );
}
