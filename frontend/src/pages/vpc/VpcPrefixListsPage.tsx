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
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table from '@cloudscape-design/components/table';
import TextFilter from '@cloudscape-design/components/text-filter';
import Toggle from '@cloudscape-design/components/toggle';
import { ApiError, api } from '../../api/client';
import type {
  AccessDeniedDetail,
  VpcPrefixListEntry,
  VpcPrefixListItem,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';

function getErrorMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

interface EntryDraft {
  id: number;
  cidr: string;
  description: string;
}

export default function VpcPrefixListsPage() {
  const { region, activePrincipal, addFlash, refreshNonce } = useConsole();
  const [items, setItems] = useState<VpcPrefixListItem[]>([]);
  const [selected, setSelected] = useState<VpcPrefixListItem[]>([]);
  const [includeAws, setIncludeAws] = useState(false);
  const [filter, setFilter] = useState('');
  const [loading, setLoading] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);

  // Create modal
  const [createOpen, setCreateOpen] = useState(false);
  const [plName, setPlName] = useState('');
  const [addressFamily, setAddressFamily] = useState<'IPv4' | 'IPv6'>('IPv4');
  const [maxEntries, setMaxEntries] = useState('10');
  const [entries, setEntries] = useState<EntryDraft[]>([{ id: 1, cidr: '10.0.0.0/16', description: '' }]);
  const [creating, setCreating] = useState(false);
  const nextEntryId = useRef(2);

  // Delete modal
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [deleting, setDeleting] = useState(false);

  const reqRef = useRef(0);

  useEffect(() => {
    setDenied(null);
    setCreateOpen(false);
    setDeleteOpen(false);
    setItems([]);
    setSelected([]);
  }, [region, activePrincipal.arn]);

  const load = async (awsFlag = includeAws) => {
    const reqId = ++reqRef.current;
    setLoading(true);
    setDenied(null);
    try {
      const res = await api.get<{ prefixLists: VpcPrefixListItem[] }>(
        `/api/services/vpc/prefix-lists?includeAws=${awsFlag ? 'true' : 'false'}`
      );
      if (reqId !== reqRef.current) return;
      const list = res.prefixLists || [];
      setItems(list);
      setSelected((prev) =>
        prev
          .map((x) => list.find((y) => y.prefixListId === x.prefixListId))
          .filter((x): x is VpcPrefixListItem => Boolean(x))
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
          header: 'Failed to load managed prefix lists',
          content: getErrorMessage(e),
        });
      }
    } finally {
      if (reqId === reqRef.current) setLoading(false);
    }
  };

  useEffect(() => {
    load(includeAws);
  }, [region, activePrincipal.arn, refreshNonce, includeAws]);

  const active = selected[0] || null;
  const isAwsOwned = active ? Boolean(active.isAwsManaged || active.ownerId === 'AWS') : false;

  const handleCreate = async () => {
    const maxNum = Number(maxEntries);
    if (!plName.trim()) {
      addFlash({ type: 'error', header: 'Validation error', content: 'Prefix list name is required.' });
      return;
    }
    if (!Number.isInteger(maxNum) || maxNum < 1) {
      addFlash({ type: 'error', header: 'Validation error', content: 'Max entries must be a positive integer.' });
      return;
    }
    const cleanEntries: VpcPrefixListEntry[] = entries
      .filter((e) => e.cidr.trim())
      .map((e) => ({
        cidr: e.cidr.trim(),
        ...(e.description.trim() ? { description: e.description.trim() } : {}),
      }));
    if (cleanEntries.length > maxNum) {
      addFlash({
        type: 'error',
        header: 'Validation error',
        content: `Number of entries (${cleanEntries.length}) exceeds max entries (${maxNum}).`,
      });
      return;
    }

    setCreating(true);
    setDenied(null);
    try {
      await api.post('/api/services/vpc/prefix-lists', {
        prefixListName: plName.trim(),
        addressFamily,
        maxEntries: maxNum,
        entries: cleanEntries,
      });
      setCreateOpen(false);
      setPlName('');
      setAddressFamily('IPv4');
      setMaxEntries('10');
      setEntries([{ id: nextEntryId.current++, cidr: '10.0.0.0/16', description: '' }]);
      addFlash({ type: 'success', content: `Created prefix list ${plName.trim()}.` });
      await load();
    } catch (e: unknown) {
      if (e instanceof ApiError && (e.status === 403 || e.denied)) {
        setCreateOpen(false);
        if (e.denied) setDenied(e.denied);
        else addFlash({ type: 'error', content: e.message || 'Access denied.' });
      } else {
        addFlash({
          type: 'error',
          header: 'Create prefix list failed',
          content: getErrorMessage(e),
        });
      }
    } finally {
      setCreating(false);
    }
  };

  const handleDelete = async () => {
    if (!active) return;
    setDeleting(true);
    setDenied(null);
    try {
      await api.delete(
        `/api/services/vpc/prefix-lists/${encodeURIComponent(active.prefixListId)}`
      );
      setDeleteOpen(false);
      addFlash({ type: 'success', content: `Deleted prefix list ${active.prefixListId}.` });
      await load();
    } catch (e: unknown) {
      if (e instanceof ApiError && (e.status === 403 || e.denied)) {
        setDeleteOpen(false);
        if (e.denied) setDenied(e.denied);
        else addFlash({ type: 'error', content: e.message || 'Access denied.' });
      } else {
        addFlash({
          type: 'error',
          header: 'Delete prefix list failed',
          content: getErrorMessage(e),
        });
      }
    } finally {
      setDeleting(false);
    }
  };

  const q = filter.trim().toLowerCase();
  const filtered = items.filter(
    (p) =>
      !q ||
      p.prefixListName.toLowerCase().includes(q) ||
      p.prefixListId.toLowerCase().includes(q) ||
      p.addressFamily.toLowerCase().includes(q) ||
      (p.ownerId || '').toLowerCase().includes(q)
  );

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Manage sets of CIDR blocks reusable across security groups and route tables.`}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="vpc" size={28} />
            <span>Managed prefix lists</span>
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
          trackBy="prefixListId"
          loading={loading}
          loadingText="Loading managed prefix lists..."
          header={
            <Header
              variant="h2"
              counter={
                selected.length ? `(${selected.length}/${items.length})` : `(${items.length})`
              }
              actions={
                <SpaceBetween direction="horizontal" size="xs">
                  <Button
                    iconName="refresh"
                    ariaLabel="Refresh prefix lists"
                    onClick={() => load()}
                  />
                  <Button
                    disabled={!active || isAwsOwned}
                    onClick={() => setDeleteOpen(true)}
                  >
                    Delete
                  </Button>
                  <Button
                    variant="primary"
                    onClick={() => {
                      setPlName('');
                      setAddressFamily('IPv4');
                      setMaxEntries('10');
                      setEntries([{ id: nextEntryId.current++, cidr: '', description: '' }]);
                      setCreateOpen(true);
                    }}
                  >
                    Create prefix list
                  </Button>
                </SpaceBetween>
              }
            >
              Managed prefix lists
            </Header>
          }
          filter={
            <div className="sim-vpc-filter-bar">
              <div style={{ flex: 1, minWidth: 220 }}>
                <TextFilter
                  filteringText={filter}
                  onChange={({ detail }) => setFilter(detail.filteringText)}
                  filteringPlaceholder="Filter prefix lists by name, ID, family, or owner"
                />
              </div>
              <Toggle
                checked={includeAws}
                onChange={({ detail }) => setIncludeAws(detail.checked)}
              >
                Include AWS managed
              </Toggle>
            </div>
          }
          items={filtered}
          columnDefinitions={[
            { id: 'name', header: 'Prefix list name', cell: (p) => p.prefixListName },
            {
              id: 'id',
              header: 'Prefix list ID',
              cell: (p) => (
                <button
                  type="button"
                  className="sim-underlined-link"
                  onClick={(e) => {
                    e.stopPropagation();
                    setSelected([p]);
                  }}
                >
                  <code>{p.prefixListId}</code>
                </button>
              ),
            },
            { id: 'max', header: 'Max entries', cell: (p) => p.maxEntries ?? '-' },
            { id: 'entries', header: 'Entries', cell: (p) => p.entries?.length ?? 0 },
            { id: 'family', header: 'Address family', cell: (p) => p.addressFamily },
            {
              id: 'state',
              header: 'State',
              cell: (p) => (
                <StatusIndicator
                  type={
                    p.state.includes('complete')
                      ? 'success'
                      : p.state.includes('failed')
                      ? 'error'
                      : 'in-progress'
                  }
                >
                  {p.state}
                </StatusIndicator>
              ),
            },
            { id: 'owner', header: 'Owner', cell: (p) => p.ownerId || '-' },
          ]}
          empty={
            <div className="sim-empty-centered">
              <strong>No managed prefix lists</strong>
              <Box color="text-body-secondary">
                Create a customer-managed prefix list or toggle &quot;Include AWS managed&quot;.
              </Box>
            </div>
          }
        />

        {active && (
          <Container header={<Header variant="h2">{active.prefixListName}</Header>}>
            <SpaceBetween size="m">
              <KeyValuePairs
                columns={3}
                items={[
                  { label: 'Prefix list ID', value: <code>{active.prefixListId}</code> },
                  { label: 'Address family', value: active.addressFamily },
                  { label: 'Owner', value: active.ownerId || '-' },
                  { label: 'Max entries', value: String(active.maxEntries ?? '-') },
                  { label: 'Version', value: String(active.version ?? '-') },
                  { label: 'State', value: active.state },
                ]}
              />
              <Table
                variant="embedded"
                trackBy="cidr"
                header={
                  <Header variant="h3" counter={`(${active.entries?.length || 0})`}>
                    Entries
                  </Header>
                }
                items={active.entries || []}
                columnDefinitions={[
                  { id: 'cidr', header: 'CIDR', cell: (e) => <code>{e.cidr}</code> },
                  { id: 'desc', header: 'Description', cell: (e) => e.description || '-' },
                ]}
                empty="No CIDR entries defined."
              />
            </SpaceBetween>
          </Container>
        )}
      </SpaceBetween>

      <Modal
        visible={createOpen}
        onDismiss={() => setCreateOpen(false)}
        header="Create prefix list"
        size="medium"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button variant="link" onClick={() => setCreateOpen(false)}>
                Cancel
              </Button>
              <Button variant="primary" loading={creating} onClick={handleCreate}>
                Create prefix list
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="m">
          <FormField label="Prefix list name">
            <Input
              value={plName}
              onChange={({ detail }) => setPlName(detail.value)}
              placeholder="e.g. office-egress-ips"
            />
          </FormField>
          <FormField label="Address family">
            <Select
              selectedOption={{ label: addressFamily, value: addressFamily }}
              onChange={({ detail }) =>
                setAddressFamily((detail.selectedOption.value || 'IPv4') as 'IPv4' | 'IPv6')
              }
              options={[
                { label: 'IPv4', value: 'IPv4' },
                { label: 'IPv6', value: 'IPv6' },
              ]}
            />
          </FormField>
          <FormField label="Max entries">
            <Input
              type="number"
              value={maxEntries}
              onChange={({ detail }) => setMaxEntries(detail.value)}
            />
          </FormField>
          <FormField
            label="Prefix list entries"
            description="Add one or more CIDR blocks and optional descriptions."
          >
            <SpaceBetween size="xs">
              {entries.map((entry, idx) => (
                <div
                  key={entry.id}
                  style={{ display: 'grid', gridTemplateColumns: '1fr 1fr auto', gap: 8 }}
                >
                  <Input
                    value={entry.cidr}
                    placeholder={addressFamily === 'IPv6' ? '2001:db8::/32' : '10.0.0.0/16'}
                    ariaLabel={`Entry ${idx + 1} CIDR`}
                    onChange={({ detail }) =>
                      setEntries((prev) =>
                        prev.map((row) =>
                          row.id === entry.id ? { ...row, cidr: detail.value } : row
                        )
                      )
                    }
                  />
                  <Input
                    value={entry.description}
                    placeholder="Description (optional)"
                    ariaLabel={`Entry ${idx + 1} description`}
                    onChange={({ detail }) =>
                      setEntries((prev) =>
                        prev.map((row) =>
                          row.id === entry.id ? { ...row, description: detail.value } : row
                        )
                      )
                    }
                  />
                  <Button
                    iconName="remove"
                    ariaLabel={`Remove entry ${idx + 1}`}
                    disabled={entries.length === 1}
                    onClick={() =>
                      setEntries((prev) => prev.filter((row) => row.id !== entry.id))
                    }
                  />
                </div>
              ))}
              <div>
                <Button
                  iconName="add-plus"
                  onClick={() =>
                    setEntries((prev) => [
                      ...prev,
                      { id: nextEntryId.current++, cidr: '', description: '' },
                    ])
                  }
                >
                  Add new entry
                </Button>
              </div>
            </SpaceBetween>
          </FormField>
        </SpaceBetween>
      </Modal>

      <Modal
        visible={deleteOpen}
        onDismiss={() => setDeleteOpen(false)}
        header="Delete prefix list"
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
          Delete prefix list <strong>{active?.prefixListName}</strong> (<code>{active?.prefixListId}</code>)?
        </Box>
      </Modal>
    </ContentLayout>
  );
}
