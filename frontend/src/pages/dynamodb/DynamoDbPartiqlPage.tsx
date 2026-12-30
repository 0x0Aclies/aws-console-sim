import React, { Suspense, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import Header from '@cloudscape-design/components/header';
import SegmentedControl from '@cloudscape-design/components/segmented-control';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Spinner from '@cloudscape-design/components/spinner';
import Table from '@cloudscape-design/components/table';
import { Mode } from '@cloudscape-design/global-styles';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type {
  AccessDeniedDetail,
  DynamoPartiqlResponse,
  DynamoTableItem,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';
import { getErrorMessage, keyNameOf, keyOf } from './dynamodbUtils';

const LazyPartiqlAceEditor = React.lazy(() => import('./PartiqlAceEditor'));

export default function DynamoDbPartiqlPage() {
  const navigate = useNavigate();
  const { region, activePrincipal, mode, addFlash, refreshNonce } = useConsole();

  const ctxGenRef = useRef(0);
  const tablesReqRef = useRef(0);
  const execReqRef = useRef(0);

  const [tables, setTables] = useState<DynamoTableItem[]>([]);
  const [tablesLoading, setTablesLoading] = useState(false);
  const [selectedTableName, setSelectedTableName] = useState('');

  const [statement, setStatement] = useState('');
  const [running, setRunning] = useState(false);
  const [results, setResults] = useState<Record<string, unknown>[]>([]);
  const [hasExecuted, setHasExecuted] = useState(false);
  const [viewMode, setViewMode] = useState<'table' | 'json'>('table');

  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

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
        if (prev && list.some((t) => t.tableName === prev)) return prev;
        return list[0]?.tableName ?? '';
      });
    } catch (e: unknown) {
      if (gen !== ctxGenRef.current || reqId !== tablesReqRef.current) return;
      setTables([]);
      setSelectedTableName('');
      if (e instanceof ApiError && e.status === 403 && e.denied) setDenied(e.denied);
      else setErrorMsg(getErrorMessage(e, 'Failed to load tables.'));
    } finally {
      if (gen === ctxGenRef.current && reqId === tablesReqRef.current) setTablesLoading(false);
    }
  }, []);

  useEffect(() => {
    ctxGenRef.current += 1;
    tablesReqRef.current += 1;
    execReqRef.current += 1;
    setTables([]);
    setResults([]);
    setHasExecuted(false);
    setDenied(null);
    setErrorMsg(null);
    void loadTables();
  }, [region, activePrincipal.arn, refreshNonce, loadTables]);

  const activeTable = useMemo(
    () => tables.find((t) => t.tableName === selectedTableName) ?? tables[0] ?? null,
    [tables, selectedTableName]
  );

  const insertSelectSample = (tableName: string) => {
    setSelectedTableName(tableName);
    setStatement(`SELECT * FROM "${tableName}"`);
  };

  const insertWriteSample = () => {
    const target = activeTable;
    const tableName = target?.tableName || 'example-table';
    const pk = keyNameOf(target, 'HASH') || 'id';
    const sk = keyNameOf(target, 'RANGE');
    const sample = sk
      ? `{'${pk}': 'item-1', '${sk}': 'v1', 'name': 'Sample'}`
      : `{'${pk}': 'item-1', 'name': 'Sample'}`;
    setStatement(`INSERT INTO "${tableName}" VALUE ${sample}`);
  };

  const handleRun = async () => {
    const trimmed = statement.trim();
    if (!trimmed) {
      setErrorMsg('Enter a PartiQL statement before clicking Run.');
      return;
    }
    const gen = ctxGenRef.current;
    const reqId = ++execReqRef.current;
    setRunning(true);
    setDenied(null);
    setErrorMsg(null);
    try {
      const res = await api.post<DynamoPartiqlResponse>('/api/services/dynamodb/partiql', {
        statement: trimmed,
      });
      if (gen !== ctxGenRef.current || reqId !== execReqRef.current) return;
      const rows = Array.isArray(res.items) ? res.items : [];
      setResults(rows);
      setHasExecuted(true);
      addFlash({
        type: 'success',
        content: `PartiQL executed (${rows.length} item${rows.length === 1 ? '' : 's'} returned).`,
      });
    } catch (e: unknown) {
      if (gen !== ctxGenRef.current || reqId !== execReqRef.current) return;
      // Preserve user statement on error while clearing stale result rows.
      setResults([]);
      if (e instanceof ApiError && e.status === 403 && e.denied) {
        setDenied(e.denied);
      } else {
        setErrorMsg(getErrorMessage(e, 'PartiQL execution failed.'));
      }
    } finally {
      if (gen === ctxGenRef.current && reqId === execReqRef.current) setRunning(false);
    }
  };

  const dynamicColumns = useMemo(() => {
    const keys = new Set<string>();
    for (const row of results) {
      Object.keys(row).forEach((k) => keys.add(k));
    }
    return Array.from(keys).slice(0, 8).map((k) => ({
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
  }, [results]);

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Run PartiQL statements against DynamoDB tables with Table and JSON result views.`}
          actions={
            <SpaceBetween direction="horizontal" size="xs">
              <Button
                iconName="refresh"
                ariaLabel="Refresh tables"
                wrapText={false}
                loading={tablesLoading}
                onClick={() => void loadTables()}
              />
              <Button wrapText={false} onClick={() => navigate('/dynamodb/tables')}>
                Tables
              </Button>
            </SpaceBetween>
          }
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="dynamodb" size={28} />
            <span>PartiQL editor</span>
            <Badge color="green">Live</Badge>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="m">
        {denied && <AccessDeniedAlert denied={denied} />}
        {errorMsg && (
          <Alert type="error" header="PartiQL error" dismissible onDismiss={() => setErrorMsg(null)}>
            {errorMsg}
          </Alert>
        )}

        <div className="sim-ddb-partiql-layout">
          <Container
            header={
              <Header variant="h2" counter={`(${tables.length})`}>
                Tables
              </Header>
            }
          >
            {tablesLoading ? (
              <Box padding="m" textAlign="center">
                <Spinner /> Loading tables...
              </Box>
            ) : tables.length === 0 ? (
              <SpaceBetween size="xs">
                <Box variant="small" color="text-body-secondary">
                  No tables in {region}.
                </Box>
                <Button
                  variant="inline-link"
                  wrapText={false}
                  onClick={() => navigate('/dynamodb/tables/create')}
                >
                  Create table
                </Button>
              </SpaceBetween>
            ) : (
              <div className="sim-ddb-table-list">
                {tables.map((t) => (
                  <button
                    key={t.tableName}
                    type="button"
                    className="sim-ddb-table-list-btn"
                    onClick={() => insertSelectSample(t.tableName)}
                  >
                    <span className="sim-ddb-table-list-name">{t.tableName}</span>
                    <span className="sim-ddb-table-list-meta">
                      PK: {keyOf(t, 'HASH')}
                    </span>
                  </button>
                ))}
              </div>
            )}
          </Container>

          <SpaceBetween size="m">
            <Container
              header={
                <Header
                  variant="h2"
                  description="Click any table on the left to insert a SELECT template, or use quick-fill samples."
                  actions={
                    <SpaceBetween direction="horizontal" size="xs">
                      <Button
                        wrapText={false}
                        disabled={!activeTable}
                        onClick={() => {
                          if (activeTable) insertSelectSample(activeTable.tableName);
                        }}
                      >
                        Sample SELECT
                      </Button>
                      <Button wrapText={false} onClick={insertWriteSample}>
                        Sample INSERT
                      </Button>
                      <Button
                        variant="primary"
                        wrapText={false}
                        loading={running}
                        onClick={() => void handleRun()}
                      >
                        Run
                      </Button>
                    </SpaceBetween>
                  }
                >
                  Statement editor
                </Header>
              }
            >
              <Suspense
                fallback={
                  <Box padding="l" textAlign="center">
                    <Spinner /> Loading PartiQL editor...
                  </Box>
                }
              >
                <LazyPartiqlAceEditor
                  value={statement}
                  onChange={setStatement}
                  dark={mode === Mode.Dark}
                  height="220px"
                />
              </Suspense>
            </Container>

            <Container
              header={
                <Header
                  variant="h2"
                  counter={hasExecuted ? `(${results.length})` : undefined}
                  actions={
                    <SegmentedControl
                      selectedId={viewMode}
                      onChange={({ detail }) => setViewMode(detail.selectedId as 'table' | 'json')}
                      label="Result view mode"
                      options={[
                        { id: 'table', text: 'Table' },
                        { id: 'json', text: 'JSON' },
                      ]}
                    />
                  }
                >
                  Items returned
                </Header>
              }
            >
              {viewMode === 'json' ? (
                <pre className="sim-ddb-json-pre">{JSON.stringify(results, null, 2)}</pre>
              ) : (
                <Table
                  wrapLines
                  variant="embedded"
                  loading={running}
                  loadingText="Executing PartiQL statement..."
                  items={results}
                  trackBy={(row) => JSON.stringify(row)}
                  columnDefinitions={
                    dynamicColumns.length > 0
                      ? dynamicColumns
                      : [
                          {
                            id: 'item',
                            header: 'Item',
                            cell: (r) => <span className="sim-ddb-mono-wrap">{JSON.stringify(r)}</span>,
                          },
                        ]
                  }
                  empty={
                    <div className="sim-empty-centered">
                      <strong>{hasExecuted ? 'No items returned' : 'Run a query'}</strong>
                      <Box color="text-body-secondary">
                        {hasExecuted
                          ? 'The statement succeeded with zero rows returned.'
                          : 'Enter a PartiQL statement and click Run to view results.'}
                      </Box>
                    </div>
                  }
                />
              )}
            </Container>
          </SpaceBetween>
        </div>
      </SpaceBetween>
    </ContentLayout>
  );
}
