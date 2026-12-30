import { useEffect, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import ContentLayout from '@cloudscape-design/components/content-layout';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Icon from '@cloudscape-design/components/icon';
import Input from '@cloudscape-design/components/input';
import Modal from '@cloudscape-design/components/modal';
import Select from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table from '@cloudscape-design/components/table';
import TextFilter from '@cloudscape-design/components/text-filter';
import { ApiError, api } from '../../api/client';
import type { AccessDeniedDetail, Ec2PlacementGroupItem } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';

const STRATEGY_OPTIONS = [
  {
    label: 'cluster',
    value: 'cluster',
    description: 'Packs instances close together inside a single Availability Zone.',
  },
  {
    label: 'spread',
    value: 'spread',
    description: 'Strictly places instances on distinct underlying hardware.',
  },
  {
    label: 'partition',
    value: 'partition',
    description: 'Spreads instances across logical partitions.',
  },
];

function getErrorMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

export default function Ec2PlacementGroupsPage() {
  const { region, activePrincipal, addFlash, refreshNonce } = useConsole();
  const [groups, setGroups] = useState<Ec2PlacementGroupItem[]>([]);
  const [selected, setSelected] = useState<Ec2PlacementGroupItem[]>([]);
  const [filter, setFilter] = useState('');
  const [loading, setLoading] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);

  // Create modal
  const [createOpen, setCreateOpen] = useState(false);
  const [groupName, setGroupName] = useState('');
  const [strategy, setStrategy] = useState<'cluster' | 'spread' | 'partition'>('cluster');
  const [creating, setCreating] = useState(false);

  // Delete modal
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [deleting, setDeleting] = useState(false);

  const reqRef = useRef(0);

  useEffect(() => {
    setDenied(null);
    setCreateOpen(false);
    setDeleteOpen(false);
    setSelected([]);
  }, [region, activePrincipal.arn]);

  const load = async () => {
    const reqId = ++reqRef.current;
    setLoading(true);
    setDenied(null);
    try {
      const res = await api.get<{ placementGroups: Ec2PlacementGroupItem[] }>(
        '/api/services/ec2/placement-groups'
      );
      if (reqId !== reqRef.current) return;
      setGroups(res.placementGroups || []);
      setSelected([]);
    } catch (e: unknown) {
      if (reqId !== reqRef.current) return;
      setGroups([]);
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else
        addFlash({
          type: 'error',
          header: 'Failed to load placement groups',
          content: getErrorMessage(e),
        });
    } finally {
      if (reqId === reqRef.current) setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, [region, activePrincipal.arn, refreshNonce]);

  const handleCreate = async () => {
    if (!groupName.trim()) {
      addFlash({ type: 'error', header: 'Validation error', content: 'Placement group name is required.' });
      return;
    }
    setCreating(true);
    setDenied(null);
    try {
      const created = await api.post<Ec2PlacementGroupItem>('/api/services/ec2/placement-groups', {
        groupName: groupName.trim(),
        strategy,
      });
      setCreateOpen(false);
      setGroupName('');
      addFlash({
        type: 'success',
        header: 'Placement group created',
        content: (
          <span>
            Created <code>{created.groupName}</code> ({created.strategy}).
          </span>
        ),
      });
      await load();
    } catch (e: unknown) {
      if (e instanceof ApiError && (e.status === 403 || e.denied)) {
        setCreateOpen(false);
        if (e.denied) setDenied(e.denied);
      } else {
        addFlash({
          type: 'error',
          header: 'Create placement group failed',
          content: getErrorMessage(e),
        });
      }
    } finally {
      setCreating(false);
    }
  };

  const active = selected[0] || null;

  const handleDelete = async () => {
    if (!active) return;
    setDeleting(true);
    setDenied(null);
    try {
      await api.delete(`/api/services/ec2/placement-groups/${encodeURIComponent(active.groupName)}`);
      setDeleteOpen(false);
      addFlash({
        type: 'success',
        header: 'Placement group deleted',
        content: (
          <span>
            Deleted <code>{active.groupName}</code>.
          </span>
        ),
      });
      await load();
    } catch (e: unknown) {
      if (e instanceof ApiError && (e.status === 403 || e.denied)) {
        setDeleteOpen(false);
        if (e.denied) setDenied(e.denied);
      } else {
        addFlash({
          type: 'error',
          header: 'Delete placement group failed',
          content: getErrorMessage(e),
        });
      }
    } finally {
      setDeleting(false);
    }
  };

  const copyText = async (label: string, text: string) => {
    try {
      if (!navigator.clipboard?.writeText) throw new Error('Clipboard unavailable');
      await navigator.clipboard.writeText(text);
      addFlash({ type: 'info', content: `Copied ${label}: ${text}` });
    } catch {
      addFlash({ type: 'info', content: `${label}: ${text}` });
    }
  };

  const filtered = groups.filter((g) => {
    const q = filter.trim().toLowerCase();
    if (!q) return true;
    return (
      g.groupName.toLowerCase().includes(q) ||
      g.groupId.toLowerCase().includes(q) ||
      g.strategy.toLowerCase().includes(q) ||
      g.arn.toLowerCase().includes(q)
    );
  });

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Organize EC2 instance placement strategies (cluster, spread, partition).`}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="ec2" size={28} />
            <span>Placement groups</span>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="m">
        <Alert type="info">
          Placement groups are persisted in local SQLite and cleared on environment reset.
        </Alert>

        {denied && <AccessDeniedAlert denied={denied} />}

        <Table
          selectionType="single"
          selectedItems={selected}
          onSelectionChange={({ detail }) => setSelected(detail.selectedItems)}
          trackBy="groupName"
          loading={loading}
          loadingText="Loading placement groups..."
          header={
            <Header
              variant="h2"
              counter={
                selected.length > 0 ? `(${selected.length}/${groups.length})` : `(${groups.length})`
              }
              actions={
                <SpaceBetween direction="horizontal" size="xs">
                  <Button iconName="refresh" ariaLabel="Refresh placement groups" onClick={load} />
                  <Button disabled={!active} onClick={() => setDeleteOpen(true)}>
                    Delete
                  </Button>
                  <Button
                    variant="primary"
                    onClick={() => {
                      setGroupName('');
                      setStrategy('cluster');
                      setCreateOpen(true);
                    }}
                  >
                    Create placement group
                  </Button>
                </SpaceBetween>
              }
            >
              Placement groups
            </Header>
          }
          filter={
            <TextFilter
              filteringText={filter}
              onChange={({ detail }) => setFilter(detail.filteringText)}
              filteringPlaceholder="Filter placement groups by name, ID, strategy, or ARN"
            />
          }
          items={filtered}
          columnDefinitions={[
            { id: 'name', header: 'Name', cell: (g) => g.groupName },
            { id: 'id', header: 'Group ID', cell: (g) => <code>{g.groupId}</code> },
            { id: 'strategy', header: 'Strategy', cell: (g) => g.strategy },
            {
              id: 'state',
              header: 'State',
              cell: (g) => (
                <StatusIndicator type={g.state === 'available' ? 'success' : 'in-progress'}>
                  {g.state}
                </StatusIndicator>
              ),
            },
            {
              id: 'createTime',
              header: 'Create time',
              cell: (g) => g.createTime || '-',
            },
            {
              id: 'arn',
              header: 'ARN',
              cell: (g) => (
                <span className="sim-arn-copy-cell">
                  <code className="sim-arn-ellipsis" title={g.arn}>
                    {g.arn}
                  </code>
                  <button
                    type="button"
                    className="sim-copy-icon-btn"
                    aria-label={`Copy ARN for ${g.groupName}`}
                    onClick={(e) => {
                      e.stopPropagation();
                      copyText('ARN', g.arn);
                    }}
                  >
                    <Icon name="copy" size="small" />
                  </button>
                </span>
              ),
            },
          ]}
          empty={
            <div className="sim-empty-centered">
              <strong>No placement groups</strong>
              <Box color="text-body-secondary">
                Create a placement group in {region} to model cluster, spread, or partition strategies.
              </Box>
              <Button
                variant="primary"
                onClick={() => {
                  setGroupName('');
                  setStrategy('cluster');
                  setCreateOpen(true);
                }}
              >
                Create placement group
              </Button>
            </div>
          }
        />
      </SpaceBetween>

      <Modal
        visible={createOpen}
        onDismiss={() => setCreateOpen(false)}
        header="Create placement group"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button onClick={() => setCreateOpen(false)}>Cancel</Button>
              <Button variant="primary" loading={creating} onClick={handleCreate}>
                Create group
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="m">
          <FormField label="Name" constraintText="Max 255 characters.">
            <Input
              value={groupName}
              onChange={({ detail }) => setGroupName(detail.value)}
              placeholder="e.g. hpc-cluster-pg"
            />
          </FormField>
          <FormField label="Placement strategy">
            <Select
              selectedOption={
                STRATEGY_OPTIONS.find((o) => o.value === strategy) || STRATEGY_OPTIONS[0]
              }
              onChange={({ detail }) =>
                setStrategy((detail.selectedOption.value || 'cluster') as 'cluster' | 'spread' | 'partition')
              }
              options={STRATEGY_OPTIONS}
            />
          </FormField>
        </SpaceBetween>
      </Modal>

      <Modal
        visible={deleteOpen}
        onDismiss={() => setDeleteOpen(false)}
        header="Delete placement group"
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
          Delete placement group <strong>{active?.groupName}</strong> in <code>{region}</code>?
        </Box>
      </Modal>
    </ContentLayout>
  );
}
