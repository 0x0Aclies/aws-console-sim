import { useEffect, useRef, useState } from 'react';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import ButtonDropdown from '@cloudscape-design/components/button-dropdown';
import ColumnLayout from '@cloudscape-design/components/column-layout';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import KeyValuePairs from '@cloudscape-design/components/key-value-pairs';
import Modal from '@cloudscape-design/components/modal';
import SpaceBetween from '@cloudscape-design/components/space-between';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table from '@cloudscape-design/components/table';
import TextFilter from '@cloudscape-design/components/text-filter';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type {
  AccessDeniedDetail,
  AutoScalingGroupItem,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';

function getErrorMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

function parseCapacity(
  minRaw: string,
  desiredRaw: string,
  maxRaw: string
): { min: number; desired: number; max: number } | { error: string } {
  if (!minRaw.trim() || !desiredRaw.trim() || !maxRaw.trim()) {
    return { error: 'Min, Desired, and Max capacity values are required.' };
  }
  const min = Number(minRaw);
  const desired = Number(desiredRaw);
  const max = Number(maxRaw);
  if (
    !Number.isInteger(min) ||
    !Number.isInteger(desired) ||
    !Number.isInteger(max) ||
    min < 0 ||
    min > 100 ||
    desired < 0 ||
    desired > 100 ||
    max < 0 ||
    max > 100
  ) {
    return { error: 'Min, Desired, and Max capacity must be integers between 0 and 100.' };
  }
  if (min > max) {
    return { error: 'Min capacity cannot exceed Max capacity.' };
  }
  if (desired < min || desired > max) {
    return { error: 'Desired capacity must be between Min and Max capacity.' };
  }
  return { min, desired, max };
}

export default function Ec2AutoScalingGroupsPage() {
  const navigate = useNavigate();
  const { region, activePrincipal, addFlash, refreshNonce } = useConsole();
  const [groups, setGroups] = useState<AutoScalingGroupItem[]>([]);
  const [selected, setSelected] = useState<AutoScalingGroupItem[]>([]);
  const [filter, setFilter] = useState('');
  const [loading, setLoading] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);

  // Edit capacity modal
  const [editOpen, setEditOpen] = useState(false);
  const [editMin, setEditMin] = useState('0');
  const [editDesired, setEditDesired] = useState('0');
  const [editMax, setEditMax] = useState('0');
  const [saving, setSaving] = useState(false);

  // Delete confirm modal
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [deleting, setDeleting] = useState(false);

  const reqRef = useRef(0);

  useEffect(() => {
    setDenied(null);
    setEditOpen(false);
    setDeleteOpen(false);
    setSelected([]);
  }, [region, activePrincipal.arn]);

  const load = async () => {
    const reqId = ++reqRef.current;
    setLoading(true);
    setDenied(null);
    try {
      const res = await api.get<{ groups: AutoScalingGroupItem[] }>(
        '/api/services/autoscaling/groups'
      );
      if (reqId !== reqRef.current) return;
      const list = res.groups || [];
      setGroups(list);
      setSelected((prev) =>
        prev
          .map((item) => list.find((g) => g.autoScalingGroupName === item.autoScalingGroupName))
          .filter((g): g is AutoScalingGroupItem => Boolean(g))
      );
    } catch (e: unknown) {
      if (reqId !== reqRef.current) return;
      setGroups([]);
      setSelected([]);
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else
        addFlash({
          type: 'error',
          header: 'Failed to load Auto Scaling groups',
          content: getErrorMessage(e),
        });
    } finally {
      if (reqId === reqRef.current) setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, [region, activePrincipal.arn, refreshNonce]);

  const active = selected[0] || null;

  const openEditModal = () => {
    if (!active) return;
    setEditMin(String(active.minSize));
    setEditDesired(String(active.desiredCapacity));
    setEditMax(String(active.maxSize));
    setEditOpen(true);
  };

  const handleSaveCapacity = async () => {
    if (!active) return;
    const parsed = parseCapacity(editMin, editDesired, editMax);
    if ('error' in parsed) {
      addFlash({ type: 'error', header: 'Validation error', content: parsed.error });
      return;
    }
    const { min, desired, max } = parsed;
    setSaving(true);
    setDenied(null);
    try {
      await api.put(`/api/services/autoscaling/groups/${encodeURIComponent(active.autoScalingGroupName)}`, {
        minSize: min,
        maxSize: max,
        desiredCapacity: desired,
      });
      setEditOpen(false);
      addFlash({
        type: 'success',
        header: 'Capacity updated',
        content: `Updated ${active.autoScalingGroupName} to min ${min} / desired ${desired} / max ${max}.`,
      });
      await load();
    } catch (e: unknown) {
      if (e instanceof ApiError && (e.status === 403 || e.denied)) {
        setEditOpen(false);
        if (e.denied) setDenied(e.denied);
      } else {
        addFlash({
          type: 'error',
          header: 'Update capacity failed',
          content: getErrorMessage(e),
        });
      }
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = async () => {
    if (!active) return;
    setDeleting(true);
    setDenied(null);
    try {
      await api.delete(
        `/api/services/autoscaling/groups/${encodeURIComponent(active.autoScalingGroupName)}?forceDelete=true`
      );
      setDeleteOpen(false);
      addFlash({
        type: 'success',
        header: 'Auto Scaling group deleted',
        content: (
          <span>
            Deleted <code>{active.autoScalingGroupName}</code>.
          </span>
        ),
      });
      setSelected([]);
      await load();
    } catch (e: unknown) {
      if (e instanceof ApiError && (e.status === 403 || e.denied)) {
        setDeleteOpen(false);
        if (e.denied) setDenied(e.denied);
      } else {
        addFlash({
          type: 'error',
          header: 'Delete Auto Scaling group failed',
          content: getErrorMessage(e),
        });
      }
    } finally {
      setDeleting(false);
    }
  };

  const filtered = groups.filter((g) => {
    const q = filter.trim().toLowerCase();
    if (!q) return true;
    return (
      g.autoScalingGroupName.toLowerCase().includes(q) ||
      (g.launchTemplate?.launchTemplateName || '').toLowerCase().includes(q) ||
      (g.launchTemplate?.launchTemplateId || '').toLowerCase().includes(q)
    );
  });

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Automatically scale EC2 capacity using launch templates and desired capacity rules.`}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="ec2" size={28} />
            <span>Auto Scaling groups</span>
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
          trackBy="autoScalingGroupName"
          loading={loading}
          loadingText="Loading Auto Scaling groups..."
          header={
            <Header
              variant="h2"
              counter={
                selected.length > 0 ? `(${selected.length}/${groups.length})` : `(${groups.length})`
              }
              actions={
                <SpaceBetween direction="horizontal" size="xs">
                  <Button iconName="refresh" ariaLabel="Refresh Auto Scaling groups" onClick={load} />
                  <Button onClick={() => navigate('/ec2/launch-templates')}>Launch templates</Button>
                  <ButtonDropdown
                    disabled={!active}
                    items={[
                      { id: 'edit', text: 'Edit capacity' },
                      { id: 'delete', text: 'Delete' },
                    ]}
                    onItemClick={({ detail }) => {
                      if (!active) return;
                      if (detail.id === 'edit') openEditModal();
                      else if (detail.id === 'delete') setDeleteOpen(true);
                    }}
                  >
                    Actions
                  </ButtonDropdown>
                  <Button
                    variant="primary"
                    wrapText={false}
                    onClick={() => navigate('/ec2/auto-scaling-groups/create')}
                  >
                    Create Auto Scaling group
                  </Button>
                </SpaceBetween>
              }
            >
              Auto Scaling groups
            </Header>
          }
          filter={
            <TextFilter
              filteringText={filter}
              onChange={({ detail }) => setFilter(detail.filteringText)}
              filteringPlaceholder="Search your Auto Scaling groups"
            />
          }
          items={filtered}
          columnDefinitions={[
            { id: 'name', header: 'Name', cell: (g) => g.autoScalingGroupName },
            {
              id: 'status',
              header: 'Status',
              cell: (g) => {
                const count = g.instances?.length || 0;
                const matched = count === g.desiredCapacity;
                return (
                  <StatusIndicator type={matched ? 'success' : 'in-progress'}>
                    {matched ? 'In service' : 'Updating capacity'}
                  </StatusIndicator>
                );
              },
            },
            {
              id: 'lt',
              header: 'Launch template',
              cell: (g) =>
                g.launchTemplate ? (
                  <code>
                    {g.launchTemplate.launchTemplateName || g.launchTemplate.launchTemplateId}{' '}
                    ({g.launchTemplate.version || '$Latest'})
                  </code>
                ) : (
                  '-'
                ),
            },
            {
              id: 'instances',
              header: 'Instances',
              cell: (g) => g.instances?.length ?? 0,
            },
            {
              id: 'desired',
              header: 'Desired capacity',
              cell: (g) => g.desiredCapacity,
            },
            {
              id: 'minMax',
              header: 'Min / Max',
              cell: (g) => `${g.minSize} / ${g.maxSize}`,
            },
          ]}
          empty={
            <div className="sim-empty-centered">
              <strong>No Auto Scaling groups</strong>
              <Box color="text-body-secondary">
                Create a launch template first, then create an Auto Scaling group in {region}.
              </Box>
              <Button
                variant="primary"
                wrapText={false}
                onClick={() => navigate('/ec2/auto-scaling-groups/create')}
              >
                Create Auto Scaling group
              </Button>
            </div>
          }
        />

        {active && (
          <Container
            header={
              <Header
                variant="h2"
                description={`ARN: ${active.arn}`}
                actions={
                  <SpaceBetween direction="horizontal" size="xs">
                    <Button onClick={openEditModal}>Edit capacity</Button>
                    <Button onClick={() => setDeleteOpen(true)}>Delete</Button>
                  </SpaceBetween>
                }
              >
                {active.autoScalingGroupName}
              </Header>
            }
          >
            <SpaceBetween size="m">
              <ColumnLayout columns={3} variant="text-grid">
                <KeyValuePairs
                  items={[
                    { label: 'Desired capacity', value: active.desiredCapacity },
                    { label: 'Min capacity', value: active.minSize },
                    { label: 'Max capacity', value: active.maxSize },
                  ]}
                />
                <KeyValuePairs
                  items={[
                    {
                      label: 'Launch template',
                      value: active.launchTemplate
                        ? `${active.launchTemplate.launchTemplateName || active.launchTemplate.launchTemplateId} (${active.launchTemplate.version})`
                        : '-',
                    },
                    {
                      label: 'Availability Zones',
                      value: active.availabilityZones?.join(', ') || '-',
                    },
                    {
                      label: 'Subnets',
                      value: <code>{active.vpcZoneIdentifier || '-'}</code>,
                    },
                  ]}
                />
                <KeyValuePairs
                  items={[
                    { label: 'Health check type', value: active.healthCheckType || 'EC2' },
                    {
                      label: 'Health check grace period',
                      value: `${active.healthCheckGracePeriod} s`,
                    },
                    { label: 'Created time', value: active.createdTime || '-' },
                  ]}
                />
              </ColumnLayout>

              <Table
                header={
                  <Header variant="h3">Instances ({active.instances?.length || 0})</Header>
                }
                items={active.instances || []}
                columnDefinitions={[
                  {
                    id: 'instanceId',
                    header: 'Instance ID',
                    cell: (i) => <code>{i.instanceId}</code>,
                  },
                  { id: 'az', header: 'Availability Zone', cell: (i) => i.availabilityZone || '-' },
                  {
                    id: 'lifecycle',
                    header: 'Lifecycle state',
                    cell: (i) => i.lifecycleState || '-',
                  },
                  {
                    id: 'health',
                    header: 'Health status',
                    cell: (i) => (
                      <StatusIndicator type={i.healthStatus === 'Healthy' ? 'success' : 'error'}>
                        {i.healthStatus}
                      </StatusIndicator>
                    ),
                  },
                ]}
                empty="No instances currently managed by this Auto Scaling group."
              />
            </SpaceBetween>
          </Container>
        )}
      </SpaceBetween>

      <Modal
        visible={editOpen}
        onDismiss={() => setEditOpen(false)}
        header={`Edit capacity — ${active?.autoScalingGroupName || ''}`}
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button onClick={() => setEditOpen(false)}>Cancel</Button>
              <Button variant="primary" loading={saving} onClick={handleSaveCapacity}>
                Save capacity
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <ColumnLayout columns={3}>
          <FormField label="Desired capacity">
            <Input
              type="number"
              value={editDesired}
              onChange={({ detail }) => setEditDesired(detail.value)}
            />
          </FormField>
          <FormField label="Min capacity">
            <Input
              type="number"
              value={editMin}
              onChange={({ detail }) => setEditMin(detail.value)}
            />
          </FormField>
          <FormField label="Max capacity">
            <Input
              type="number"
              value={editMax}
              onChange={({ detail }) => setEditMax(detail.value)}
            />
          </FormField>
        </ColumnLayout>
      </Modal>

      <Modal
        visible={deleteOpen}
        onDismiss={() => setDeleteOpen(false)}
        header="Delete Auto Scaling group"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button onClick={() => setDeleteOpen(false)}>Cancel</Button>
              <Button variant="primary" loading={deleting} onClick={handleDelete}>
                Delete
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <Box>
          Delete Auto Scaling group <strong>{active?.autoScalingGroupName}</strong> (force delete enabled) in{' '}
          <code>{region}</code>?
        </Box>
      </Modal>
    </ContentLayout>
  );
}
