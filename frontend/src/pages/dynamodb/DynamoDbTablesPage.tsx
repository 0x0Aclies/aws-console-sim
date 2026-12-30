import { useEffect, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import ButtonDropdown from '@cloudscape-design/components/button-dropdown';
import ContentLayout from '@cloudscape-design/components/content-layout';
import Header from '@cloudscape-design/components/header';
import SpaceBetween from '@cloudscape-design/components/space-between';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table from '@cloudscape-design/components/table';
import TextFilter from '@cloudscape-design/components/text-filter';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type { AccessDeniedDetail, DynamoTableItem } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';

function getErrorMessage(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message) return err.message;
  return fallback;
}

function keyOf(table: DynamoTableItem, role: 'HASH' | 'RANGE'): string {
  const entry = Array.isArray(table.keySchema)
    ? table.keySchema.find((k) => k.KeyType === role)
    : undefined;
  if (!entry) return '-';
  const attr = Array.isArray(table.attributeDefinitions)
    ? table.attributeDefinitions.find((a) => a.AttributeName === entry.AttributeName)
    : undefined;
  return attr ? `${entry.AttributeName} (${attr.AttributeType})` : entry.AttributeName;
}

export default function DynamoDbTablesPage() {
  const { region, activePrincipal, addFlash, refreshNonce } = useConsole();
  const navigate = useNavigate();
  const [tables, setTables] = useState<DynamoTableItem[]>([]);
  const [selected, setSelected] = useState<DynamoTableItem[]>([]);
  const [filter, setFilter] = useState('');
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const ctxGenRef = useRef(0);
  const reqIdRef = useRef(0);

  const load = async () => {
    const gen = ctxGenRef.current;
    const reqId = ++reqIdRef.current;
    setLoading(true);
    setDenied(null);
    setErrorMsg(null);
    try {
      const res = await api.get<{ tables: DynamoTableItem[] }>('/api/services/dynamodb/tables');
      if (gen !== ctxGenRef.current || reqId !== reqIdRef.current) return;
      const list = Array.isArray(res.tables) ? res.tables : [];
      setTables(list);
      setSelected((prev) => prev.filter((item) => list.some((t) => t.tableName === item.tableName)));
    } catch (e: unknown) {
      if (gen !== ctxGenRef.current || reqId !== reqIdRef.current) return;
      setTables([]);
      setSelected([]);
      if (e instanceof ApiError && e.status === 403 && e.denied) setDenied(e.denied);
      else setErrorMsg(getErrorMessage(e, 'Failed to load tables.'));
    } finally {
      if (gen === ctxGenRef.current && reqId === reqIdRef.current) {
        setLoading(false);
      }
    }
  };

  useEffect(() => {
    ctxGenRef.current += 1;
    setTables([]);
    setSelected([]);
    setDenied(null);
    setErrorMsg(null);
    void load();
  }, [region, activePrincipal.arn, refreshNonce]);

  const handleDelete = async () => {
    if (selected.length === 0) return;
    const gen = ctxGenRef.current;
    setBusy(true);
    setDenied(null);
    setErrorMsg(null);
    try {
      for (const t of selected) {
        try {
          await api.delete(`/api/services/dynamodb/tables/${encodeURIComponent(t.tableName)}`);
          if (gen !== ctxGenRef.current) return;
          addFlash({ type: 'success', content: `Deleted table ${t.tableName}.` });
        } catch (e: unknown) {
          if (gen !== ctxGenRef.current) return;
          if (e instanceof ApiError && e.status === 403 && e.denied) {
            setDenied(e.denied);
            break;
          }
          setErrorMsg(getErrorMessage(e, `Failed to delete ${t.tableName}.`));
        }
      }
      if (gen !== ctxGenRef.current) return;
      setSelected([]);
      void load();
    } finally {
      if (gen === ctxGenRef.current) setBusy(false);
    }
  };

  const filtered = tables.filter((t) => {
    const q = filter.trim().toLowerCase();
    if (!q) return true;
    const billing = typeof t.billingMode === 'string' ? t.billingMode.toLowerCase() : '';
    return t.tableName.toLowerCase().includes(q) || billing.includes(q);
  });

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Live Moto-backed NoSQL tables with Scan, Query, PutItem, and DeleteItem.`}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="dynamodb" size={28} />
            <span>Tables</span>
            <Badge color="green">Live</Badge>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="m">
        {denied && <AccessDeniedAlert denied={denied} />}
        {errorMsg && (
          <Alert type="error" header="DynamoDB error" dismissible onDismiss={() => setErrorMsg(null)}>
            {errorMsg}
          </Alert>
        )}

        <Table
          selectionType="multi"
          selectedItems={selected}
          onSelectionChange={({ detail }) => setSelected(detail.selectedItems)}
          trackBy="tableName"
          loading={loading}
          loadingText="Loading tables..."
          header={
            <Header
              variant="h2"
              counter={selected.length > 0 ? `(${selected.length}/${tables.length})` : `(${tables.length})`}
              actions={
                <SpaceBetween direction="horizontal" size="xs">
                  <Button
                    iconName="refresh"
                    ariaLabel="Refresh tables"
                    wrapText={false}
                    loading={loading}
                    onClick={() => void load()}
                  />
                  <ButtonDropdown
                    disabled={selected.length === 0 || busy}
                    items={[
                      { id: 'explore', text: 'Explore items', disabled: selected.length !== 1 },
                      { id: 'view', text: 'View overview', disabled: selected.length !== 1 },
                    ]}
                    onItemClick={({ detail }) => {
                      if (selected[0]) {
                        const tab = detail.id === 'explore' ? '?tab=items' : '';
                        navigate(`/dynamodb/tables/${encodeURIComponent(selected[0].tableName)}${tab}`);
                      }
                    }}
                  >
                    Actions
                  </ButtonDropdown>
                  <Button
                    wrapText={false}
                    loading={busy}
                    disabled={selected.length === 0}
                    onClick={() => void handleDelete()}
                  >
                    Delete
                  </Button>
                  <Button
                    variant="primary"
                    wrapText={false}
                    onClick={() => navigate('/dynamodb/tables/create')}
                  >
                    Create table
                  </Button>
                </SpaceBetween>
              }
            >
              Tables
            </Header>
          }
          filter={
            <TextFilter
              filteringText={filter}
              onChange={({ detail }) => setFilter(detail.filteringText)}
              filteringPlaceholder="Find tables"
            />
          }
          items={filtered}
          columnDefinitions={[
            {
              id: 'name',
              header: 'Name',
              cell: (t) => (
                <button
                  type="button"
                  className="sim-underlined-link"
                  onClick={() => navigate(`/dynamodb/tables/${encodeURIComponent(t.tableName)}`)}
                >
                  {t.tableName}
                </button>
              ),
            },
            {
              id: 'status',
              header: 'Status',
              cell: (t) =>
                t.tableStatus ? (
                  <StatusIndicator type={t.tableStatus === 'ACTIVE' ? 'success' : 'in-progress'}>
                    {t.tableStatus}
                  </StatusIndicator>
                ) : (
                  '-'
                ),
            },
            { id: 'pk', header: 'Partition key', cell: (t) => keyOf(t, 'HASH') },
            { id: 'sk', header: 'Sort key', cell: (t) => keyOf(t, 'RANGE') },
            {
              id: 'gsi',
              header: 'Indexes',
              cell: (t) => {
                if (typeof t.gsiCount === 'number') return String(t.gsiCount);
                if (Array.isArray(t.globalSecondaryIndexes)) {
                  return String(t.globalSecondaryIndexes.length);
                }
                return '-';
              },
            },
            { id: 'billing', header: 'Billing mode', cell: (t) => t.billingMode || '-' },
            {
              id: 'items',
              header: 'Items',
              cell: (t) => (typeof t.itemCount === 'number' ? String(t.itemCount) : '-'),
            },
          ]}
          empty={
            <div className="sim-empty-centered">
              <strong>No tables</strong>
              <Box color="text-body-secondary">You do not have any DynamoDB tables in {region}.</Box>
              <Button
                variant="primary"
                wrapText={false}
                onClick={() => navigate('/dynamodb/tables/create')}
              >
                Create table
              </Button>
            </div>
          }
        />
      </SpaceBetween>
    </ContentLayout>
  );
}
