import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import ColumnLayout from '@cloudscape-design/components/column-layout';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import KeyValuePairs from '@cloudscape-design/components/key-value-pairs';
import Modal from '@cloudscape-design/components/modal';
import Select from '@cloudscape-design/components/select';
import type { SelectProps } from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table from '@cloudscape-design/components/table';
import Tabs from '@cloudscape-design/components/tabs';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type { AccessDeniedDetail, DynamoTableItem } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import JsonPolicyEditor from '../../components/JsonPolicyEditor';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';
import {
  getErrorMessage,
  isRecord,
  keyNameOf,
  keyOf,
  keyTypeOf,
  parseKeyValue,
} from './dynamodbUtils';

export default function DynamoDbExploreItemsPage() {
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  const { region, activePrincipal, addFlash, refreshNonce } = useConsole();

  const ctxGenRef = useRef(0);
  const tablesReqRef = useRef(0);
  const itemsReqRef = useRef(0);

  const tableParam = searchParams.get('table') || '';

  const [tables, setTables] = useState<DynamoTableItem[]>([]);
  const [tablesLoading, setTablesLoading] = useState(false);
  const [selectedTableName, setSelectedTableName] = useState(tableParam);

  const [queryMode, setQueryMode] = useState<'scan' | 'query'>('scan');
  const [scanFilterExpr, setScanFilterExpr] = useState('');
  const [queryPkVal, setQueryPkVal] = useState('');
  const [querySkVal, setQuerySkVal] = useState('');

  const [items, setItems] = useState<Record<string, unknown>[]>([]);
  const [selectedItems, setSelectedItems] = useState<Record<string, unknown>[]>([]);
  const [running, setRunning] = useState(false);

  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const [putOpen, setPutOpen] = useState(false);
  const [itemJson, setItemJson] = useState('{\n  "id": "item-1",\n  "name": "Sample"\n}');
  const [putError, setPutError] = useState<string | null>(null);
  const [putting, setPutting] = useState(false);

  const activeTable = useMemo(
    () => tables.find((t) => t.tableName === selectedTableName) ?? null,
    [tables, selectedTableName]
  );

  const pkName = useMemo(() => keyNameOf(activeTable, 'HASH'), [activeTable]);
  const skName = useMemo(() => keyNameOf(activeTable, 'RANGE'), [activeTable]);
  const pkType = useMemo(() => keyTypeOf(activeTable, pkName), [activeTable, pkName]);
  const skType = useMemo(() => keyTypeOf(activeTable, skName), [activeTable, skName]);

  const runScanForTable = useCallback(
    async (tableName: string, filterExpr: string) => {
      if (!tableName) return;
      const gen = ctxGenRef.current;
      const reqId = ++itemsReqRef.current;
      setRunning(true);
      setDenied(null);
      setErrorMsg(null);
      try {
        const res = await api.post<{ items: Record<string, unknown>[] }>(
          `/api/services/dynamodb/tables/${encodeURIComponent(tableName)}/scan`,
          {
            limit: 100,
            filterExpression: filterExpr.trim() || undefined,
          }
        );
        if (gen !== ctxGenRef.current || reqId !== itemsReqRef.current) return;
        setItems(Array.isArray(res.items) ? res.items : []);
        setSelectedItems([]);
      } catch (e: unknown) {
        if (gen !== ctxGenRef.current || reqId !== itemsReqRef.current) return;
        setItems([]);
        setSelectedItems([]);
        if (e instanceof ApiError && e.status === 403 && e.denied) setDenied(e.denied);
        else setErrorMsg(getErrorMessage(e, 'Scan failed.'));
      } finally {
        if (gen === ctxGenRef.current && reqId === itemsReqRef.current) setRunning(false);
      }
    },
    []
  );

  const loadTables = useCallback(async () => {
    const gen = ctxGenRef.current;
    const reqId = ++tablesReqRef.current;
    setTablesLoading(true);
    setDenied(null);
    setErrorMsg(null);
    try {
      const res = await api.get<{ tables: DynamoTableItem[] }>('/api/services/dynamodb/tables');
      if (gen !== ctxGenRef.current || reqId !== tablesReqRef.current) return;
      const list = Array.isArray(res.tables) ? res.tables : [];
      setTables(list);
      setSelectedTableName((prev) => {
        const preferred = prev || tableParam;
        if (preferred && list.some((t) => t.tableName === preferred)) return preferred;
        return list[0]?.tableName ?? '';
      });
    } catch (e: unknown) {
      if (gen !== ctxGenRef.current || reqId !== tablesReqRef.current) return;
      setTables([]);
      setItems([]);
      setSelectedItems([]);
      setSelectedTableName('');
      if (e instanceof ApiError && e.status === 403 && e.denied) setDenied(e.denied);
      else setErrorMsg(getErrorMessage(e, 'Failed to load tables.'));
    } finally {
      if (gen === ctxGenRef.current && reqId === tablesReqRef.current) setTablesLoading(false);
    }
  }, [tableParam]);

  useEffect(() => {
    ctxGenRef.current += 1;
    tablesReqRef.current += 1;
    itemsReqRef.current += 1;
    setTables([]);
    setItems([]);
    setSelectedItems([]);
    setDenied(null);
    setErrorMsg(null);
    void loadTables();
  }, [region, activePrincipal.arn, refreshNonce, loadTables]);

  useEffect(() => {
    if (!selectedTableName || !activeTable) {
      setItems([]);
      setSelectedItems([]);
      return;
    }
    const pk = keyNameOf(activeTable, 'HASH') || 'id';
    const sk = keyNameOf(activeTable, 'RANGE');
    setItemJson(
      JSON.stringify(
        sk ? { [pk]: 'item-1', [sk]: 'v1', name: 'Sample' } : { [pk]: 'item-1', name: 'Sample' },
        null,
        2
      )
    );
    void runScanForTable(selectedTableName, '');
  }, [selectedTableName, activeTable, runScanForTable]);

  const handleSelectTable = (name: string) => {
    setSelectedTableName(name);
    setScanFilterExpr('');
    setQueryPkVal('');
    setQuerySkVal('');
    setSelectedItems([]);
    setSearchParams(name ? { table: name } : {}, { replace: true });
  };

  const runQuery = async () => {
    if (!selectedTableName || !pkName) return;
    if (!queryPkVal.trim()) {
      setErrorMsg('Enter a partition key value to run a query.');
      return;
    }
    const pkParsed = parseKeyValue(queryPkVal, pkType, `Partition key "${pkName}"`);
    if (!pkParsed.ok) {
      setErrorMsg(pkParsed.error);
      return;
    }
    const body: Record<string, unknown> = {
      partitionKeyName: pkName,
      partitionKeyValue: pkParsed.value,
      limit: 100,
    };
    if (skName && querySkVal.trim()) {
      const skParsed = parseKeyValue(querySkVal, skType, `Sort key "${skName}"`);
      if (!skParsed.ok) {
        setErrorMsg(skParsed.error);
        return;
      }
      body.sortKeyName = skName;
      body.sortKeyValue = skParsed.value;
    }
    const gen = ctxGenRef.current;
    const reqId = ++itemsReqRef.current;
    setRunning(true);
    setDenied(null);
    setErrorMsg(null);
    try {
      const res = await api.post<{ items: Record<string, unknown>[] }>(
        `/api/services/dynamodb/tables/${encodeURIComponent(selectedTableName)}/query`,
        body
      );
      if (gen !== ctxGenRef.current || reqId !== itemsReqRef.current) return;
      setItems(Array.isArray(res.items) ? res.items : []);
      setSelectedItems([]);
    } catch (e: unknown) {
      if (gen !== ctxGenRef.current || reqId !== itemsReqRef.current) return;
      setItems([]);
      setSelectedItems([]);
      if (e instanceof ApiError && e.status === 403 && e.denied) setDenied(e.denied);
      else setErrorMsg(getErrorMessage(e, 'Query failed.'));
    } finally {
      if (gen === ctxGenRef.current && reqId === itemsReqRef.current) setRunning(false);
    }
  };

  const handlePutItem = async () => {
    if (!selectedTableName) return;
    setPutError(null);
    setDenied(null);
    let parsed: unknown;
    try {
      parsed = JSON.parse(itemJson);
    } catch (e: unknown) {
      setPutError(getErrorMessage(e, 'Invalid JSON syntax.'));
      return;
    }
    if (!isRecord(parsed)) {
      setPutError('Item document must be a JSON object.');
      return;
    }
    const gen = ctxGenRef.current;
    setPutting(true);
    try {
      await api.post(
        `/api/services/dynamodb/tables/${encodeURIComponent(selectedTableName)}/items`,
        { item: parsed }
      );
      if (gen !== ctxGenRef.current) return;
      setPutOpen(false);
      addFlash({
        type: 'success',
        header: 'Item saved',
        content: `Put item into ${selectedTableName}.`,
      });
      void runScanForTable(selectedTableName, scanFilterExpr);
    } catch (e: unknown) {
      if (gen !== ctxGenRef.current) return;
      if (e instanceof ApiError && e.status === 403 && e.denied) {
        setPutOpen(false);
        setDenied(e.denied);
      } else {
        setPutError(getErrorMessage(e, 'PutItem failed.'));
      }
    } finally {
      if (gen === ctxGenRef.current) setPutting(false);
    }
  };

  const handleDeleteSelected = async () => {
    if (!selectedTableName || selectedItems.length === 0 || !pkName) return;
    const gen = ctxGenRef.current;
    setDenied(null);
    setErrorMsg(null);
    let deletedCount = 0;
    const total = selectedItems.length;
    for (const row of selectedItems) {
      const key: Record<string, unknown> = { [pkName]: row[pkName] };
      if (skName && row[skName] !== undefined) key[skName] = row[skName];
      try {
        await api.post(
          `/api/services/dynamodb/tables/${encodeURIComponent(selectedTableName)}/items/delete`,
          { key }
        );
        if (gen !== ctxGenRef.current) return;
        deletedCount += 1;
      } catch (e: unknown) {
        if (gen !== ctxGenRef.current) return;
        if (e instanceof ApiError && e.status === 403 && e.denied) {
          setDenied(e.denied);
          break;
        }
        setErrorMsg(getErrorMessage(e, 'DeleteItem failed.'));
      }
    }
    if (deletedCount === total) {
      addFlash({ type: 'success', content: `Deleted ${deletedCount} item(s).` });
    } else if (deletedCount > 0) {
      addFlash({ type: 'warning', content: `Deleted ${deletedCount} of ${total} item(s).` });
    }
    setSelectedItems([]);
    if (queryMode === 'query' && queryPkVal.trim()) {
      void runQuery();
    } else {
      void runScanForTable(selectedTableName, scanFilterExpr);
    }
  };

  const tableOptions: SelectProps.Option[] = useMemo(
    () =>
      tables.map((t) => ({
        value: t.tableName,
        label: t.tableName,
        description: `PK: ${keyOf(t, 'HASH')} · ${t.itemCount ?? 0} item(s)`,
      })),
    [tables]
  );

  const selectedOption =
    tableOptions.find((o) => o.value === selectedTableName) ?? null;

  const getItemTrackKey = (row: Record<string, unknown>): string => {
    const keyParts: Record<string, unknown> = {};
    if (pkName && row[pkName] !== undefined) keyParts[pkName] = row[pkName];
    if (skName && row[skName] !== undefined) keyParts[skName] = row[skName];
    if (Object.keys(keyParts).length > 0) return JSON.stringify(keyParts);
    const idx = items.indexOf(row);
    return idx >= 0 ? `idx:${idx}` : JSON.stringify(row);
  };

  const dynamicColumns = useMemo(() => {
    const keys = new Set<string>();
    if (pkName) keys.add(pkName);
    if (skName) keys.add(skName);
    for (const row of items) {
      Object.keys(row).forEach((k) => keys.add(k));
    }
    return Array.from(keys).slice(0, 7).map((k) => ({
      id: k,
      header: k,
      minWidth: 110,
      cell: (row: Record<string, unknown>) => {
        const v = row[k];
        if (v === undefined) return '—';
        if (typeof v === 'object' && v !== null) {
          return <span className="sim-ddb-mono-wrap">{JSON.stringify(v)}</span>;
        }
        return <span className="sim-ddb-mono-wrap">{String(v)}</span>;
      },
    }));
  }, [items, pkName, skName]);

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Select a table to scan, query, create, or delete items.`}
          actions={
            <SpaceBetween direction="horizontal" size="xs">
              <Button
                iconName="refresh"
                ariaLabel="Refresh tables"
                wrapText={false}
                loading={tablesLoading || running}
                onClick={() => void loadTables()}
              />
              {selectedTableName && (
                <Button
                  wrapText={false}
                  onClick={() =>
                    navigate(`/dynamodb/tables/${encodeURIComponent(selectedTableName)}?tab=items`)
                  }
                >
                  Open in table view
                </Button>
              )}
              <Button
                variant="primary"
                wrapText={false}
                disabled={!activeTable}
                onClick={() => {
                  setPutError(null);
                  setPutOpen(true);
                }}
              >
                Create item
              </Button>
            </SpaceBetween>
          }
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="dynamodb" size={28} />
            <span>Explore items</span>
            <Badge color="green">Live</Badge>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="m">
        {denied && <AccessDeniedAlert denied={denied} />}
        {errorMsg && (
          <Alert type="error" header="Explore items error" dismissible onDismiss={() => setErrorMsg(null)}>
            {errorMsg}
          </Alert>
        )}

        <Container header={<Header variant="h2">Table selector</Header>}>
          <SpaceBetween size="m">
            <ColumnLayout columns={2}>
              <FormField label="Select table" description="Choose a DynamoDB table in the active region.">
                <Select
                  selectedOption={selectedOption}
                  options={tableOptions}
                  loadingText="Loading tables..."
                  statusType={tablesLoading ? 'loading' : 'finished'}
                  placeholder="Choose a table"
                  filteringType="auto"
                  empty={`No tables found in ${region}.`}
                  onChange={({ detail }) => {
                    if (detail.selectedOption.value) {
                      handleSelectTable(detail.selectedOption.value);
                    }
                  }}
                />
              </FormField>

              {activeTable && (
                <KeyValuePairs
                  columns={2}
                  items={[
                    {
                      label: 'Status',
                      value: (
                        <StatusIndicator
                          type={activeTable.tableStatus === 'ACTIVE' ? 'success' : 'in-progress'}
                        >
                          {activeTable.tableStatus}
                        </StatusIndicator>
                      ),
                    },
                    { label: 'Billing mode', value: activeTable.billingMode },
                    { label: 'Partition key', value: keyOf(activeTable, 'HASH') },
                    { label: 'Sort key', value: keyOf(activeTable, 'RANGE') },
                  ]}
                />
              )}
            </ColumnLayout>

            {!tablesLoading && tables.length === 0 && !denied && (
              <Box color="text-body-secondary">
                No tables available in {region}.{' '}
                <Button
                  variant="inline-link"
                  wrapText={false}
                  onClick={() => navigate('/dynamodb/tables/create')}
                >
                  Create a table
                </Button>{' '}
                to explore items.
              </Box>
            )}
          </SpaceBetween>
        </Container>

        {activeTable && (
          <>
            <Container header={<Header variant="h2">Scan or query items</Header>}>
              <Tabs
                activeTabId={queryMode}
                onChange={({ detail }) => setQueryMode(detail.activeTabId as 'scan' | 'query')}
                tabs={[
                  {
                    id: 'scan',
                    label: 'Scan',
                    content: (
                      <SpaceBetween size="s">
                        <FormField label="Filter expression (optional)">
                          <Input
                            value={scanFilterExpr}
                            onChange={({ detail }) => setScanFilterExpr(detail.value)}
                            placeholder="e.g. attribute_exists(email)"
                          />
                        </FormField>
                        <SpaceBetween direction="horizontal" size="xs">
                          <Button
                            variant="primary"
                            wrapText={false}
                            loading={running}
                            onClick={() => void runScanForTable(selectedTableName, scanFilterExpr)}
                          >
                            Run scan
                          </Button>
                          <Button
                            wrapText={false}
                            onClick={() => navigate('/dynamodb/partiql')}
                          >
                            Open PartiQL editor
                          </Button>
                        </SpaceBetween>
                      </SpaceBetween>
                    ),
                  },
                  {
                    id: 'query',
                    label: 'Query',
                    content: (
                      <SpaceBetween size="s">
                        <ColumnLayout columns={2}>
                          <FormField label={`Partition key (${pkName || 'PK'} — ${pkType})`}>
                            <Input
                              value={queryPkVal}
                              onChange={({ detail }) => setQueryPkVal(detail.value)}
                              placeholder={
                                pkType === 'N'
                                  ? 'Enter numeric partition key value'
                                  : 'Enter exact partition key value'
                              }
                            />
                          </FormField>
                          {skName && (
                            <FormField label={`Sort key (${skName} — ${skType}) — optional`}>
                              <Input
                                value={querySkVal}
                                onChange={({ detail }) => setQuerySkVal(detail.value)}
                                placeholder={
                                  skType === 'N'
                                    ? 'Enter numeric sort key value'
                                    : 'Enter exact sort key value'
                                }
                              />
                            </FormField>
                          )}
                        </ColumnLayout>
                        <Button
                          variant="primary"
                          wrapText={false}
                          loading={running}
                          onClick={() => void runQuery()}
                        >
                          Run query
                        </Button>
                      </SpaceBetween>
                    ),
                  },
                ]}
              />
            </Container>

            <Table
              wrapLines
              selectionType="multi"
              selectedItems={selectedItems}
              onSelectionChange={({ detail }) => setSelectedItems(detail.selectedItems)}
              loading={running}
              loadingText="Loading items..."
              trackBy={getItemTrackKey}
              header={
                <Header
                  variant="h3"
                  counter={`(${items.length})`}
                  actions={
                    <SpaceBetween direction="horizontal" size="xs">
                      <Button
                        iconName="refresh"
                        ariaLabel="Refresh items"
                        wrapText={false}
                        onClick={() => {
                          if (queryMode === 'query' && queryPkVal.trim()) {
                            void runQuery();
                          } else {
                            void runScanForTable(selectedTableName, scanFilterExpr);
                          }
                        }}
                      />
                      <Button
                        wrapText={false}
                        disabled={selectedItems.length === 0}
                        onClick={() => void handleDeleteSelected()}
                      >
                        Delete selected
                      </Button>
                      <Button
                        variant="primary"
                        wrapText={false}
                        onClick={() => {
                          setPutError(null);
                          setPutOpen(true);
                        }}
                      >
                        Create item
                      </Button>
                    </SpaceBetween>
                  }
                >
                  Items returned
                </Header>
              }
              items={items}
              columnDefinitions={
                dynamicColumns.length > 0
                  ? dynamicColumns
                  : [
                      {
                        id: 'empty',
                        header: 'Item',
                        cell: (r) => <span className="sim-ddb-mono-wrap">{JSON.stringify(r)}</span>,
                      },
                    ]
              }
              empty={
                <div className="sim-empty-centered">
                  <strong>No items returned</strong>
                  <Box color="text-body-secondary">
                    Create an item or adjust your scan/query parameters.
                  </Box>
                </div>
              }
            />
          </>
        )}
      </SpaceBetween>

      <Modal
        visible={putOpen}
        onDismiss={() => setPutOpen(false)}
        header={`Create / Put item — ${selectedTableName}`}
        size="large"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button wrapText={false} onClick={() => setPutOpen(false)}>
                Cancel
              </Button>
              <Button
                variant="primary"
                wrapText={false}
                loading={putting}
                onClick={() => void handlePutItem()}
              >
                Put item
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="s">
          {putError && (
            <Alert type="error" header="PutItem failed" dismissible onDismiss={() => setPutError(null)}>
              {putError}
            </Alert>
          )}
          <JsonPolicyEditor
            value={itemJson}
            onChange={setItemJson}
            label="Item JSON (automatically marshaled to DynamoDB AttributeValues)"
            height="260px"
          />
        </SpaceBetween>
      </Modal>
    </ContentLayout>
  );
}
