import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import ContentLayout from '@cloudscape-design/components/content-layout';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import Modal from '@cloudscape-design/components/modal';
import Select from '@cloudscape-design/components/select';
import type { SelectProps } from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table from '@cloudscape-design/components/table';
import TextFilter from '@cloudscape-design/components/text-filter';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type {
  AccessDeniedDetail,
  DynamoBackupItem,
  DynamoBackupsResponse,
  DynamoTableItem,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';
import { formatBytes, formatDateTime, getErrorMessage } from './dynamodbUtils';

export default function DynamoDbBackupsPage() {
  const navigate = useNavigate();
  const { region, activePrincipal, addFlash, refreshNonce } = useConsole();

  const ctxGenRef = useRef(0);
  const reqIdRef = useRef(0);

  const [backups, setBackups] = useState<DynamoBackupItem[]>([]);
  const [tables, setTables] = useState<DynamoTableItem[]>([]);
  const [selected, setSelected] = useState<DynamoBackupItem[]>([]);
  const [filter, setFilter] = useState('');
  const [loading, setLoading] = useState(false);

  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const [createOpen, setCreateOpen] = useState(false);
  const [createTableName, setCreateTableName] = useState('');
  const [createBackupName, setCreateBackupName] = useState('');
  const [createError, setCreateError] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);

  const [restoreTarget, setRestoreTarget] = useState<DynamoBackupItem | null>(null);
  const [restoreTableName, setRestoreTableName] = useState('');
  const [restoreError, setRestoreError] = useState<string | null>(null);
  const [restoring, setRestoring] = useState(false);

  const [deleteTarget, setDeleteTarget] = useState<DynamoBackupItem | null>(null);
  const [deleting, setDeleting] = useState(false);

  const loadData = useCallback(async () => {
    const gen = ctxGenRef.current;
    const reqId = ++reqIdRef.current;
    setLoading(true);
    setDenied(null);
    setErrorMsg(null);

    const [backupsRes, tablesRes] = await Promise.allSettled([
      api.get<DynamoBackupsResponse>('/api/services/dynamodb/backups'),
      api.get<{ tables: DynamoTableItem[] }>('/api/services/dynamodb/tables'),
    ]);

    if (gen !== ctxGenRef.current || reqId !== reqIdRef.current) return;

    if (backupsRes.status === 'fulfilled') {
      const list = Array.isArray(backupsRes.value.backups) ? backupsRes.value.backups : [];
      setBackups(list);
      setSelected((prev) => prev.filter((item) => list.some((b) => b.backupArn === item.backupArn)));
    } else {
      const err: unknown = backupsRes.reason;
      setBackups([]);
      setSelected([]);
      if (err instanceof ApiError && err.status === 403 && err.denied) {
        setDenied(err.denied);
      } else {
        setErrorMsg(getErrorMessage(err, 'Failed to load backups.'));
      }
    }

    if (tablesRes.status === 'fulfilled') {
      const list = Array.isArray(tablesRes.value.tables) ? tablesRes.value.tables : [];
      setTables(list);
      setCreateTableName((prev) =>
        prev && list.some((t) => t.tableName === prev) ? prev : list[0]?.tableName ?? ''
      );
    } else {
      setTables([]);
    }

    setLoading(false);
  }, []);

  useEffect(() => {
    ctxGenRef.current += 1;
    reqIdRef.current += 1;
    setBackups([]);
    setTables([]);
    setSelected([]);
    setDenied(null);
    setErrorMsg(null);
    void loadData();
  }, [region, activePrincipal.arn, refreshNonce, loadData]);

  const tableOptions: SelectProps.Option[] = useMemo(
    () => tables.map((t) => ({ value: t.tableName, label: t.tableName })),
    [tables]
  );

  const filtered = useMemo(() => {
    const q = filter.trim().toLowerCase();
    if (!q) return backups;
    return backups.filter(
      (b) =>
        b.backupName.toLowerCase().includes(q) ||
        (b.tableName || '').toLowerCase().includes(q) ||
        b.backupArn.toLowerCase().includes(q)
    );
  }, [backups, filter]);

  const handleCreateBackup = async () => {
    setCreateError(null);
    if (!createTableName) {
      setCreateError('Select a source table.');
      return;
    }
    const name = createBackupName.trim();
    if (!name) {
      setCreateError('Enter a backup name.');
      return;
    }
    const gen = ctxGenRef.current;
    setCreating(true);
    try {
      await api.post('/api/services/dynamodb/backups', {
        tableName: createTableName,
        backupName: name,
      });
      if (gen !== ctxGenRef.current) return;
      setCreateOpen(false);
      setCreateBackupName('');
      addFlash({
        type: 'success',
        header: 'Backup created',
        content: `Created backup "${name}" for table ${createTableName}.`,
      });
      void loadData();
    } catch (e: unknown) {
      if (gen !== ctxGenRef.current) return;
      if (e instanceof ApiError && e.status === 403 && e.denied) {
        setCreateOpen(false);
        setDenied(e.denied);
      } else {
        setCreateError(getErrorMessage(e, 'Failed to create backup.'));
      }
    } finally {
      if (gen === ctxGenRef.current) setCreating(false);
    }
  };

  const handleRestore = async () => {
    if (!restoreTarget) return;
    setRestoreError(null);
    const targetName = restoreTableName.trim();
    if (!targetName) {
      setRestoreError('Enter a new table name for the restore.');
      return;
    }
    const gen = ctxGenRef.current;
    setRestoring(true);
    try {
      await api.post('/api/services/dynamodb/backups/restore', {
        backupArn: restoreTarget.backupArn,
        targetTableName: targetName,
      });
      if (gen !== ctxGenRef.current) return;
      setRestoreTarget(null);
      setRestoreTableName('');
      addFlash({
        type: 'success',
        header: 'Table restored',
        content: `Restored backup "${restoreTarget.backupName}" into table "${targetName}".`,
      });
      void loadData();
    } catch (e: unknown) {
      if (gen !== ctxGenRef.current) return;
      if (e instanceof ApiError && e.status === 403 && e.denied) {
        setRestoreTarget(null);
        setDenied(e.denied);
      } else {
        setRestoreError(getErrorMessage(e, 'Failed to restore backup.'));
      }
    } finally {
      if (gen === ctxGenRef.current) setRestoring(false);
    }
  };

  const handleDelete = async () => {
    if (!deleteTarget) return;
    const gen = ctxGenRef.current;
    setDeleting(true);
    setDenied(null);
    setErrorMsg(null);
    try {
      await api.delete(
        `/api/services/dynamodb/backups?backupArn=${encodeURIComponent(deleteTarget.backupArn)}`
      );
      if (gen !== ctxGenRef.current) return;
      addFlash({
        type: 'success',
        header: 'Backup deleted',
        content: `Deleted backup "${deleteTarget.backupName}".`,
      });
      setDeleteTarget(null);
      setSelected([]);
      void loadData();
    } catch (e: unknown) {
      if (gen !== ctxGenRef.current) return;
      setDeleteTarget(null);
      if (e instanceof ApiError && e.status === 403 && e.denied) setDenied(e.denied);
      else setErrorMsg(getErrorMessage(e, 'Failed to delete backup.'));
    } finally {
      if (gen === ctxGenRef.current) setDeleting(false);
    }
  };

  const activeSelected = selected[0] ?? null;

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Create, restore, and delete on-demand DynamoDB table backups.`}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="dynamodb" size={28} />
            <span>Backups</span>
            <Badge color="green">Live</Badge>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="m">
        {denied && <AccessDeniedAlert denied={denied} />}
        {errorMsg && (
          <Alert type="error" header="Backups error" dismissible onDismiss={() => setErrorMsg(null)}>
            {errorMsg}
          </Alert>
        )}

        <Table
          wrapLines
          selectionType="single"
          selectedItems={selected}
          onSelectionChange={({ detail }) => setSelected(detail.selectedItems)}
          trackBy="backupArn"
          loading={loading}
          loadingText="Loading backups..."
          header={
            <Header
              variant="h2"
              counter={`(${backups.length})`}
              actions={
                <SpaceBetween direction="horizontal" size="xs">
                  <Button
                    iconName="refresh"
                    ariaLabel="Refresh backups"
                    wrapText={false}
                    loading={loading}
                    onClick={() => void loadData()}
                  />
                  <Button
                    wrapText={false}
                    disabled={!activeSelected}
                    onClick={() => {
                      if (activeSelected) {
                        setRestoreError(null);
                        setRestoreTableName(`${activeSelected.tableName || 'table'}-restored`);
                        setRestoreTarget(activeSelected);
                      }
                    }}
                  >
                    Restore
                  </Button>
                  <Button
                    wrapText={false}
                    disabled={!activeSelected}
                    onClick={() => {
                      if (activeSelected) setDeleteTarget(activeSelected);
                    }}
                  >
                    Delete
                  </Button>
                  <Button
                    variant="primary"
                    wrapText={false}
                    onClick={() => {
                      setCreateError(null);
                      setCreateBackupName('');
                      setCreateOpen(true);
                    }}
                  >
                    Create backup
                  </Button>
                </SpaceBetween>
              }
            >
              On-demand backups
            </Header>
          }
          filter={
            <TextFilter
              filteringText={filter}
              onChange={({ detail }) => setFilter(detail.filteringText)}
              filteringPlaceholder="Find backups"
            />
          }
          items={filtered}
          columnDefinitions={[
            {
              id: 'name',
              header: 'Backup name',
              minWidth: 160,
              cell: (b) => <span className="sim-ddb-mono-wrap">{b.backupName}</span>,
            },
            {
              id: 'table',
              header: 'Table name',
              minWidth: 140,
              cell: (b) =>
                b.tableName ? (
                  <button
                    type="button"
                    className="sim-underlined-link"
                    onClick={() => navigate(`/dynamodb/tables/${encodeURIComponent(b.tableName || '')}`)}
                  >
                    {b.tableName}
                  </button>
                ) : (
                  '—'
                ),
            },
            {
              id: 'status',
              header: 'Status',
              minWidth: 110,
              cell: (b) => (
                <StatusIndicator
                  type={
                    b.backupStatus === 'AVAILABLE'
                      ? 'success'
                      : b.backupStatus === 'DELETED'
                        ? 'stopped'
                        : 'in-progress'
                  }
                >
                  {b.backupStatus}
                </StatusIndicator>
              ),
            },
            {
              id: 'type',
              header: 'Type',
              minWidth: 90,
              cell: (b) => b.backupType || 'USER',
            },
            {
              id: 'size',
              header: 'Size',
              minWidth: 90,
              cell: (b) => formatBytes(b.backupSizeBytes),
            },
            {
              id: 'created',
              header: 'Creation time',
              minWidth: 160,
              cell: (b) => formatDateTime(b.backupCreationDateTime),
            },
          ]}
          empty={
            <div className="sim-empty-centered">
              <strong>No backups</strong>
              <Box color="text-body-secondary">
                Create an on-demand backup for a DynamoDB table in {region}.
              </Box>
              <Button
                variant="primary"
                wrapText={false}
                onClick={() => {
                  setCreateError(null);
                  setCreateOpen(true);
                }}
              >
                Create backup
              </Button>
            </div>
          }
        />
      </SpaceBetween>

      <Modal
        visible={createOpen}
        onDismiss={() => setCreateOpen(false)}
        header="Create on-demand backup"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button wrapText={false} onClick={() => setCreateOpen(false)}>
                Cancel
              </Button>
              <Button
                variant="primary"
                wrapText={false}
                loading={creating}
                onClick={() => void handleCreateBackup()}
              >
                Create backup
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="m">
          {createError && (
            <Alert type="error" header="Create backup failed" dismissible onDismiss={() => setCreateError(null)}>
              {createError}
            </Alert>
          )}
          <FormField label="Source table">
            <Select
              selectedOption={tableOptions.find((o) => o.value === createTableName) ?? null}
              options={tableOptions}
              placeholder="Choose a table"
              empty={`No tables found in ${region}.`}
              onChange={({ detail }) => {
                if (detail.selectedOption.value) setCreateTableName(detail.selectedOption.value);
              }}
            />
          </FormField>
          <FormField label="Backup name" description="3–255 characters (letters, numbers, _, -, .).">
            <Input
              value={createBackupName}
              onChange={({ detail }) => setCreateBackupName(detail.value)}
              placeholder="e.g. orders-backup-001"
            />
          </FormField>
        </SpaceBetween>
      </Modal>

      <Modal
        visible={restoreTarget !== null}
        onDismiss={() => setRestoreTarget(null)}
        header="Restore backup to new table"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button wrapText={false} onClick={() => setRestoreTarget(null)}>
                Cancel
              </Button>
              <Button
                variant="primary"
                wrapText={false}
                loading={restoring}
                onClick={() => void handleRestore()}
              >
                Restore
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="m">
          {restoreError && (
            <Alert type="error" header="Restore failed" dismissible onDismiss={() => setRestoreError(null)}>
              {restoreError}
            </Alert>
          )}
          <Box color="text-body-secondary">
            Restoring <strong>{restoreTarget?.backupName}</strong> (from{' '}
            <code>{restoreTarget?.tableName || 'unknown'}</code>).
          </Box>
          <FormField label="New table name" description="DynamoDB restores backups into a new table.">
            <Input
              value={restoreTableName}
              onChange={({ detail }) => setRestoreTableName(detail.value)}
              placeholder="e.g. orders-restored"
            />
          </FormField>
        </SpaceBetween>
      </Modal>

      <Modal
        visible={deleteTarget !== null}
        onDismiss={() => setDeleteTarget(null)}
        header="Delete backup"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button wrapText={false} onClick={() => setDeleteTarget(null)}>
                Cancel
              </Button>
              <Button
                variant="primary"
                wrapText={false}
                loading={deleting}
                onClick={() => void handleDelete()}
              >
                Delete
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <Box>
          Are you sure you want to delete backup <strong>{deleteTarget?.backupName}</strong>? This
          action cannot be undone.
        </Box>
      </Modal>
    </ContentLayout>
  );
}
