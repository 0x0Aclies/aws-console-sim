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
import RadioGroup from '@cloudscape-design/components/radio-group';
import Select from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Spinner from '@cloudscape-design/components/spinner';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table from '@cloudscape-design/components/table';
import Tabs from '@cloudscape-design/components/tabs';
import Toggle from '@cloudscape-design/components/toggle';
import { useNavigate, useParams, useSearchParams } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type {
  AccessDeniedDetail,
  DynamoBackupItem,
  DynamoBackupsConfigResponse,
  DynamoBackupsResponse,
  DynamoGsiItem,
  DynamoTableItem,
  DynamoTablePolicyResponse,
  DynamoTtlResponse,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import JsonPolicyEditor from '../../components/JsonPolicyEditor';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';
import {
  buildSampleTablePolicy,
  formatBytes,
  formatDateTime,
  formatPolicyJson,
  getErrorMessage,
  isRecord,
  keyNameOf,
  keyTypeOf,
  parseKeyValue,
} from './dynamodbUtils';

interface DynamoTagItem {
  Key: string;
  Value: string;
}

interface EditableTagRow extends DynamoTagItem {
  id: string;
}

interface DynamoTagsResponse {
  tableName: string;
  tags: DynamoTagItem[];
}

type LoadStatus = 'idle' | 'loading' | 'loaded' | 'error';

const MAX_TAGS = 50;
const MAX_TAG_KEY_LEN = 128;
const MAX_TAG_VAL_LEN = 256;

const KEY_TYPE_OPTIONS = [
  { value: 'S', label: 'String (S)' },
  { value: 'N', label: 'Number (N)' },
  { value: 'B', label: 'Binary (B)' },
];

const PROJECTION_OPTIONS = [
  { value: 'ALL', label: 'ALL' },
  { value: 'KEYS_ONLY', label: 'KEYS_ONLY' },
];

const STREAM_VIEW_OPTIONS = [
  { value: 'NEW_AND_OLD_IMAGES', label: 'New and old images (NEW_AND_OLD_IMAGES)' },
  { value: 'NEW_IMAGE', label: 'New image (NEW_IMAGE)' },
  { value: 'OLD_IMAGE', label: 'Old image (OLD_IMAGE)' },
  { value: 'KEYS_ONLY', label: 'Keys only (KEYS_ONLY)' },
];

const VALID_TABS = new Set(['overview', 'indexes', 'items', 'backups', 'permissions', 'tags']);

function safeDecodeURIComponent(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return '';
  }
}

export default function DynamoDbDetailPage() {
  const { name = '' } = useParams();
  const decodedName = useMemo(() => safeDecodeURIComponent(name), [name]);
  const [searchParams] = useSearchParams();
  const navigate = useNavigate();
  const { region, activePrincipal, addFlash, refreshNonce } = useConsole();

  const ctxGenRef = useRef(0);
  const tagsReqRef = useRef(0);
  const backupsReqRef = useRef(0);
  const policyReqRef = useRef(0);
  const itemsReqRef = useRef(0);
  const tagCounterRef = useRef(1);

  const initialTabParam = searchParams.get('tab') || 'overview';
  const initialTab = VALID_TABS.has(initialTabParam) ? initialTabParam : 'overview';

  const [table, setTable] = useState<DynamoTableItem | null>(null);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [pageError, setPageError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [activeTab, setActiveTab] = useState(initialTab);

  // Overview: Capacity modal
  const [capacityOpen, setCapacityOpen] = useState(false);
  const [capBillingMode, setCapBillingMode] = useState<'PAY_PER_REQUEST' | 'PROVISIONED'>('PAY_PER_REQUEST');
  const [capRcu, setCapRcu] = useState('5');
  const [capWcu, setCapWcu] = useState('5');
  const [capError, setCapError] = useState<string | null>(null);
  const [capSaving, setCapSaving] = useState(false);

  // Overview: Streams modal
  const [streamsOpen, setStreamsOpen] = useState(false);
  const [streamEnabled, setStreamEnabled] = useState(false);
  const [streamViewType, setStreamViewType] = useState('NEW_AND_OLD_IMAGES');
  const [streamError, setStreamError] = useState<string | null>(null);
  const [streamSaving, setStreamSaving] = useState(false);

  // Indexes: Create / Delete GSI
  const [selectedGsis, setSelectedGsis] = useState<DynamoGsiItem[]>([]);
  const [createGsiOpen, setCreateGsiOpen] = useState(false);
  const [gsiName, setGsiName] = useState('');
  const [gsiPkName, setGsiPkName] = useState('');
  const [gsiPkType, setGsiPkType] = useState('S');
  const [gsiSkName, setGsiSkName] = useState('');
  const [gsiSkType, setGsiSkType] = useState('S');
  const [gsiProjection, setGsiProjection] = useState('ALL');
  const [gsiRcu, setGsiRcu] = useState('5');
  const [gsiWcu, setGsiWcu] = useState('5');
  const [gsiError, setGsiError] = useState<string | null>(null);
  const [gsiSaving, setGsiSaving] = useState(false);
  const [deleteGsiTarget, setDeleteGsiTarget] = useState<DynamoGsiItem | null>(null);
  const [deletingGsi, setDeletingGsi] = useState(false);
  const [indexError, setIndexError] = useState<string | null>(null);

  // Explore items
  const [queryMode, setQueryMode] = useState<'scan' | 'query'>('scan');
  const [items, setItems] = useState<Record<string, unknown>[]>([]);
  const [selectedItems, setSelectedItems] = useState<Record<string, unknown>[]>([]);
  const [scanFilterExpr, setScanFilterExpr] = useState('');
  const [queryPkVal, setQueryPkVal] = useState('');
  const [querySkVal, setQuerySkVal] = useState('');
  const [running, setRunning] = useState(false);
  const [itemsError, setItemsError] = useState<string | null>(null);
  const [putOpen, setPutOpen] = useState(false);
  const [itemJson, setItemJson] = useState('{\n  "id": "item-1",\n  "name": "Sample"\n}');
  const [putError, setPutError] = useState<string | null>(null);
  const [putting, setPutting] = useState(false);

  // Backups, PITR & TTL
  const [pitrStatus, setPitrStatus] = useState<string>('DISABLED');
  const [pitrEarliest, setPitrEarliest] = useState<string | null>(null);
  const [pitrLatest, setPitrLatest] = useState<string | null>(null);
  const [pitrLoaded, setPitrLoaded] = useState(false);
  const [pitrError, setPitrError] = useState<string | null>(null);
  const [pitrSaving, setPitrSaving] = useState(false);

  const [ttlStatus, setTtlStatus] = useState<string>('DISABLED');
  const [ttlAttrName, setTtlAttrName] = useState('');
  const [ttlLoaded, setTtlLoaded] = useState(false);
  const [ttlError, setTtlError] = useState<string | null>(null);
  const [ttlSaving, setTtlSaving] = useState(false);
  const [ttlModalOpen, setTtlModalOpen] = useState(false);
  const [ttlDraftEnabled, setTtlDraftEnabled] = useState(true);
  const [ttlDraftAttr, setTtlDraftAttr] = useState('expiresAt');

  const [tableBackups, setTableBackups] = useState<DynamoBackupItem[]>([]);
  const [backupsLoading, setBackupsLoading] = useState(false);
  const [backupsError, setBackupsError] = useState<string | null>(null);
  const [backupsDenied, setBackupsDenied] = useState<AccessDeniedDetail | null>(null);
  const [selectedBackup, setSelectedBackup] = useState<DynamoBackupItem[]>([]);
  const [createBackupOpen, setCreateBackupOpen] = useState(false);
  const [newBackupName, setNewBackupName] = useState('');
  const [createBackupError, setCreateBackupError] = useState<string | null>(null);
  const [creatingBackup, setCreatingBackup] = useState(false);
  const [restoreTarget, setRestoreTarget] = useState<DynamoBackupItem | null>(null);
  const [restoreTableName, setRestoreTableName] = useState('');
  const [restoreError, setRestoreError] = useState<string | null>(null);
  const [restoring, setRestoring] = useState(false);
  const [deleteBackupTarget, setDeleteBackupTarget] = useState<DynamoBackupItem | null>(null);
  const [deletingBackup, setDeletingBackup] = useState(false);

  // Permissions (Resource-based policy) — fail closed
  const [policyStatus, setPolicyStatus] = useState<LoadStatus>('idle');
  const [policyText, setPolicyText] = useState('');
  const [hasServerPolicy, setHasServerPolicy] = useState(false);
  const [policyLoadError, setPolicyLoadError] = useState<string | null>(null);
  const [policyDenied, setPolicyDenied] = useState<AccessDeniedDetail | null>(null);
  const [policySaveError, setPolicySaveError] = useState<string | null>(null);
  const [policySaving, setPolicySaving] = useState(false);
  const [policyDeleting, setPolicyDeleting] = useState(false);
  const [deletePolicyOpen, setDeletePolicyOpen] = useState(false);

  // Tags — fail closed
  const [tags, setTags] = useState<EditableTagRow[]>([]);
  const [tagsStatus, setTagsStatus] = useState<LoadStatus>('idle');
  const [tagsLoadError, setTagsLoadError] = useState<string | null>(null);
  const [tagsDenied, setTagsDenied] = useState<AccessDeniedDetail | null>(null);
  const [tagsSaveError, setTagsSaveError] = useState<string | null>(null);
  const [tagsSaving, setTagsSaving] = useState(false);
  const [tagsShowValidation, setTagsShowValidation] = useState(false);

  const pkName = useMemo(() => keyNameOf(table, 'HASH'), [table]);
  const skName = useMemo(() => keyNameOf(table, 'RANGE'), [table]);
  const pkType = useMemo(() => keyTypeOf(table, pkName), [table, pkName]);
  const skType = useMemo(() => keyTypeOf(table, skName), [table, skName]);

  const tagValidation = useMemo(() => {
    const rowErrors: Record<string, { key?: string; value?: string }> = {};
    const summaryErrors: string[] = [];
    if (tags.length > MAX_TAGS) {
      summaryErrors.push(`Maximum of ${MAX_TAGS} tags allowed (currently ${tags.length}).`);
    }
    const counts = new Map<string, number>();
    for (const t of tags) {
      const k = t.Key.trim();
      if (k) counts.set(k, (counts.get(k) || 0) + 1);
    }
    let hasBlank = false;
    let hasDup = false;
    let hasKeyTooLong = false;
    let hasValTooLong = false;
    for (const t of tags) {
      const entry: { key?: string; value?: string } = {};
      const k = t.Key.trim();
      if (!k) {
        entry.key = 'Tag key is required.';
        hasBlank = true;
      } else if (k.length > MAX_TAG_KEY_LEN) {
        entry.key = `Tag key must be ${MAX_TAG_KEY_LEN} characters or fewer.`;
        hasKeyTooLong = true;
      } else if ((counts.get(k) || 0) > 1) {
        entry.key = `Duplicate tag key "${k}".`;
        hasDup = true;
      }
      if (t.Value.length > MAX_TAG_VAL_LEN) {
        entry.value = `Tag value must be ${MAX_TAG_VAL_LEN} characters or fewer.`;
        hasValTooLong = true;
      }
      if (entry.key || entry.value) rowErrors[t.id] = entry;
    }
    if (hasBlank) summaryErrors.push('All tag rows must have a non-blank key (or be removed).');
    if (hasDup) summaryErrors.push('Tag keys must be unique.');
    if (hasKeyTooLong) summaryErrors.push(`Tag keys must be ${MAX_TAG_KEY_LEN} characters or fewer.`);
    if (hasValTooLong) summaryErrors.push(`Tag values must be ${MAX_TAG_VAL_LEN} characters or fewer.`);
    return { rowErrors, summaryErrors, hasAnyError: summaryErrors.length > 0 };
  }, [tags]);

  const toEditableTags = (raw: DynamoTagItem[]): EditableTagRow[] =>
    raw.map((t) => ({
      id: `tag-${tagCounterRef.current++}`,
      Key: t.Key,
      Value: t.Value,
    }));

  const getItemTrackKey = (row: Record<string, unknown>): string => {
    const keyParts: Record<string, unknown> = {};
    if (pkName && row[pkName] !== undefined) keyParts[pkName] = row[pkName];
    if (skName && row[skName] !== undefined) keyParts[skName] = row[skName];
    if (Object.keys(keyParts).length > 0) return JSON.stringify(keyParts);
    const idx = items.indexOf(row);
    return idx >= 0 ? `idx:${idx}` : JSON.stringify(row);
  };

  const loadTable = useCallback(async () => {
    const gen = ctxGenRef.current;
    setLoading(true);
    setDenied(null);
    setPageError(null);
    try {
      const t = await api.get<DynamoTableItem>(
        `/api/services/dynamodb/tables/${encodeURIComponent(decodedName)}`
      );
      if (gen !== ctxGenRef.current) return;
      setTable(t);
      const pk = keyNameOf(t, 'HASH') || 'id';
      const sk = keyNameOf(t, 'RANGE');
      setItemJson(
        JSON.stringify(
          sk ? { [pk]: 'item-1', [sk]: 'v1', name: 'Sample' } : { [pk]: 'item-1', name: 'Sample' },
          null,
          2
        )
      );
    } catch (e: unknown) {
      if (gen !== ctxGenRef.current) return;
      setTable(null);
      if (e instanceof ApiError && e.status === 403 && e.denied) setDenied(e.denied);
      else setPageError(getErrorMessage(e, 'Failed to load table.'));
    } finally {
      if (gen === ctxGenRef.current) setLoading(false);
    }
  }, [decodedName]);

  const runScan = useCallback(async () => {
    const gen = ctxGenRef.current;
    const reqId = ++itemsReqRef.current;
    setRunning(true);
    setItemsError(null);
    setDenied(null);
    try {
      const res = await api.post<{ items: Record<string, unknown>[] }>(
        `/api/services/dynamodb/tables/${encodeURIComponent(decodedName)}/scan`,
        {
          limit: 100,
          filterExpression: scanFilterExpr.trim() || undefined,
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
      else setItemsError(getErrorMessage(e, 'Scan failed.'));
    } finally {
      if (gen === ctxGenRef.current && reqId === itemsReqRef.current) setRunning(false);
    }
  }, [decodedName, scanFilterExpr]);

  const loadBackupsAndProtection = useCallback(async () => {
    const gen = ctxGenRef.current;
    const reqId = ++backupsReqRef.current;
    setBackupsLoading(true);
    setBackupsError(null);
    setBackupsDenied(null);
    setPitrError(null);
    setTtlError(null);

    const enc = encodeURIComponent(decodedName);
    const [pitrRes, ttlRes, listRes] = await Promise.allSettled([
      api.get<DynamoBackupsConfigResponse>(`/api/services/dynamodb/tables/${enc}/backups-config`),
      api.get<DynamoTtlResponse>(`/api/services/dynamodb/tables/${enc}/ttl`),
      api.get<DynamoBackupsResponse>(`/api/services/dynamodb/backups`),
    ]);

    if (gen !== ctxGenRef.current || reqId !== backupsReqRef.current) return;

    let firstDenied: AccessDeniedDetail | null = null;

    if (pitrRes.status === 'fulfilled') {
      setPitrStatus(pitrRes.value.pointInTimeRecoveryStatus || 'DISABLED');
      setPitrEarliest(pitrRes.value.earliestRestorableDateTime ?? null);
      setPitrLatest(pitrRes.value.latestRestorableDateTime ?? null);
      setPitrLoaded(true);
    } else {
      const err: unknown = pitrRes.reason;
      setPitrLoaded(false);
      if (err instanceof ApiError && err.status === 403 && err.denied && !firstDenied) {
        firstDenied = err.denied;
      }
      setPitrError(getErrorMessage(err, 'Failed to load PITR configuration.'));
    }

    if (ttlRes.status === 'fulfilled') {
      setTtlStatus(ttlRes.value.timeToLiveStatus || 'DISABLED');
      setTtlAttrName(ttlRes.value.attributeName || '');
      setTtlLoaded(true);
    } else {
      const err: unknown = ttlRes.reason;
      setTtlLoaded(false);
      if (err instanceof ApiError && err.status === 403 && err.denied && !firstDenied) {
        firstDenied = err.denied;
      }
      setTtlError(getErrorMessage(err, 'Failed to load TTL configuration.'));
    }

    if (listRes.status === 'fulfilled') {
      const all = Array.isArray(listRes.value.backups) ? listRes.value.backups : [];
      const scoped = all.filter((b) => !b.tableName || b.tableName === decodedName);
      setTableBackups(scoped);
      setSelectedBackup((prev) =>
        prev.filter((item) => scoped.some((b) => b.backupArn === item.backupArn))
      );
    } else {
      const err: unknown = listRes.reason;
      setTableBackups([]);
      setSelectedBackup([]);
      if (err instanceof ApiError && err.status === 403 && err.denied && !firstDenied) {
        firstDenied = err.denied;
      } else {
        setBackupsError(getErrorMessage(err, 'Failed to load backups.'));
      }
    }

    setBackupsDenied(firstDenied);
    setBackupsLoading(false);
  }, [decodedName]);

  const loadPolicy = useCallback(async () => {
    const gen = ctxGenRef.current;
    const reqId = ++policyReqRef.current;
    setPolicyStatus('loading');
    setPolicyLoadError(null);
    setPolicyDenied(null);
    setPolicySaveError(null);
    try {
      const res = await api.get<DynamoTablePolicyResponse>(
        `/api/services/dynamodb/tables/${encodeURIComponent(decodedName)}/policy`
      );
      if (gen !== ctxGenRef.current || reqId !== policyReqRef.current) return;
      const raw = res.policy;
      if (raw && raw.trim()) {
        setPolicyText(formatPolicyJson(raw));
        setHasServerPolicy(true);
      } else {
        setPolicyText('');
        setHasServerPolicy(false);
      }
      setPolicyStatus('loaded');
    } catch (e: unknown) {
      if (gen !== ctxGenRef.current || reqId !== policyReqRef.current) return;
      // Fail closed: keep status 'error' so Save/Delete cannot clobber an unreadable policy.
      setPolicyText('');
      setHasServerPolicy(false);
      setPolicyStatus('error');
      if (e instanceof ApiError && e.status === 403) {
        if (e.denied) setPolicyDenied(e.denied);
        else setPolicyLoadError(getErrorMessage(e, 'Access denied while loading resource policy.'));
      } else {
        setPolicyLoadError(getErrorMessage(e, 'Failed to load resource-based policy.'));
      }
    }
  }, [decodedName]);

  const loadTags = useCallback(async () => {
    const gen = ctxGenRef.current;
    const reqId = ++tagsReqRef.current;
    setTagsStatus('loading');
    setTagsLoadError(null);
    setTagsDenied(null);
    setTagsSaveError(null);
    try {
      const res = await api.get<DynamoTagsResponse>(
        `/api/services/dynamodb/tables/${encodeURIComponent(decodedName)}/tags`
      );
      if (gen !== ctxGenRef.current || reqId !== tagsReqRef.current) return;
      setTags(toEditableTags(Array.isArray(res.tags) ? res.tags : []));
      setTagsShowValidation(false);
      setTagsStatus('loaded');
    } catch (e: unknown) {
      if (gen !== ctxGenRef.current || reqId !== tagsReqRef.current) return;
      // Fail closed: keep status 'error' so Save tags cannot overwrite unknown existing tags.
      setTags([]);
      setTagsStatus('error');
      if (e instanceof ApiError && e.status === 403) {
        if (e.denied) setTagsDenied(e.denied);
        else setTagsLoadError(getErrorMessage(e, 'Access denied while loading tags.'));
      } else {
        setTagsLoadError(getErrorMessage(e, 'Failed to load table tags.'));
      }
    }
  }, [decodedName]);

  useEffect(() => {
    ctxGenRef.current += 1;
    tagsReqRef.current += 1;
    backupsReqRef.current += 1;
    policyReqRef.current += 1;
    itemsReqRef.current += 1;

    setTable(null);
    setDenied(null);
    setPageError(null);
    setLoading(false);

    // Reset modal visibility, targets, saving flags, and scoped errors so stale state never flashes
    setCapacityOpen(false);
    setCapError(null);
    setCapSaving(false);

    setStreamsOpen(false);
    setStreamError(null);
    setStreamSaving(false);

    setSelectedGsis([]);
    setCreateGsiOpen(false);
    setGsiError(null);
    setGsiSaving(false);
    setDeleteGsiTarget(null);
    setDeletingGsi(false);
    setIndexError(null);

    setItems([]);
    setSelectedItems([]);
    setRunning(false);
    setItemsError(null);
    setPutOpen(false);
    setPutError(null);
    setPutting(false);

    setPitrStatus('DISABLED');
    setPitrEarliest(null);
    setPitrLatest(null);
    setPitrLoaded(false);
    setPitrError(null);
    setPitrSaving(false);

    setTtlStatus('DISABLED');
    setTtlAttrName('');
    setTtlLoaded(false);
    setTtlError(null);
    setTtlSaving(false);
    setTtlModalOpen(false);

    setTableBackups([]);
    setBackupsLoading(false);
    setBackupsError(null);
    setBackupsDenied(null);
    setSelectedBackup([]);
    setCreateBackupOpen(false);
    setCreateBackupError(null);
    setCreatingBackup(false);
    setRestoreTarget(null);
    setRestoreError(null);
    setRestoring(false);
    setDeleteBackupTarget(null);
    setDeletingBackup(false);

    setPolicyStatus('idle');
    setPolicyText('');
    setHasServerPolicy(false);
    setPolicyLoadError(null);
    setPolicyDenied(null);
    setPolicySaveError(null);
    setPolicySaving(false);
    setPolicyDeleting(false);
    setDeletePolicyOpen(false);

    setTags([]);
    setTagsStatus('idle');
    setTagsLoadError(null);
    setTagsDenied(null);
    setTagsSaveError(null);
    setTagsSaving(false);
    setTagsShowValidation(false);

    if (!decodedName) {
      setPageError('Invalid table name.');
      return;
    }

    void loadTable();
    void runScan();
    void loadBackupsAndProtection();
    void loadPolicy();
    void loadTags();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [decodedName, region, activePrincipal.arn, refreshNonce]);

  const refreshAll = () => {
    void loadTable();
    void runScan();
    void loadBackupsAndProtection();
    void loadPolicy();
    void loadTags();
  };

  // Overview: Capacity update
  const openCapacityModal = () => {
    if (!table) return;
    setCapBillingMode(table.billingMode === 'PROVISIONED' ? 'PROVISIONED' : 'PAY_PER_REQUEST');
    setCapRcu(String(Math.max(1, table.provisionedThroughput?.ReadCapacityUnits || 5)));
    setCapWcu(String(Math.max(1, table.provisionedThroughput?.WriteCapacityUnits || 5)));
    setCapError(null);
    setCapacityOpen(true);
  };

  const handleSaveCapacity = async () => {
    setCapError(null);
    const body: Record<string, unknown> = { billingMode: capBillingMode };
    if (capBillingMode === 'PROVISIONED') {
      const rcu = Number(capRcu);
      const wcu = Number(capWcu);
      if (!Number.isInteger(rcu) || rcu < 1 || !Number.isInteger(wcu) || wcu < 1) {
        setCapError('Read and write capacity units must be positive integers.');
        return;
      }
      body.readCapacityUnits = rcu;
      body.writeCapacityUnits = wcu;
    }
    const gen = ctxGenRef.current;
    setCapSaving(true);
    try {
      const updated = await api.put<DynamoTableItem>(
        `/api/services/dynamodb/tables/${encodeURIComponent(decodedName)}/capacity`,
        body
      );
      if (gen !== ctxGenRef.current) return;
      if (updated && updated.tableName) setTable(updated);
      else void loadTable();
      setCapacityOpen(false);
      addFlash({
        type: 'success',
        header: 'Capacity updated',
        content: `Updated billing mode to ${capBillingMode} for ${decodedName}.`,
      });
    } catch (e: unknown) {
      if (gen !== ctxGenRef.current) return;
      if (e instanceof ApiError && e.status === 403 && e.denied) {
        setCapacityOpen(false);
        setDenied(e.denied);
      } else {
        setCapError(getErrorMessage(e, 'Failed to update capacity settings.'));
      }
    } finally {
      if (gen === ctxGenRef.current) setCapSaving(false);
    }
  };

  // Overview: Streams update
  const openStreamsModal = () => {
    setStreamEnabled(Boolean(table?.streamSpecification?.StreamEnabled));
    setStreamViewType(table?.streamSpecification?.StreamViewType || 'NEW_AND_OLD_IMAGES');
    setStreamError(null);
    setStreamsOpen(true);
  };

  const handleSaveStreams = async () => {
    setStreamError(null);
    const body: Record<string, unknown> = { enabled: streamEnabled };
    if (streamEnabled) body.streamViewType = streamViewType;
    const gen = ctxGenRef.current;
    setStreamSaving(true);
    try {
      const updated = await api.put<DynamoTableItem>(
        `/api/services/dynamodb/tables/${encodeURIComponent(decodedName)}/streams`,
        body
      );
      if (gen !== ctxGenRef.current) return;
      if (updated && updated.tableName) setTable(updated);
      else void loadTable();
      setStreamsOpen(false);
      addFlash({
        type: 'success',
        header: 'Streams updated',
        content: streamEnabled
          ? `Enabled DynamoDB Streams (${streamViewType}) on ${decodedName}.`
          : `Disabled DynamoDB Streams on ${decodedName}.`,
      });
    } catch (e: unknown) {
      if (gen !== ctxGenRef.current) return;
      if (e instanceof ApiError && e.status === 403 && e.denied) {
        setStreamsOpen(false);
        setDenied(e.denied);
      } else {
        setStreamError(getErrorMessage(e, 'Failed to update DynamoDB Streams.'));
      }
    } finally {
      if (gen === ctxGenRef.current) setStreamSaving(false);
    }
  };

  // Indexes: Create / Delete GSI
  const handleCreateGsi = async () => {
    setGsiError(null);
    const nameTrim = gsiName.trim();
    const pkTrim = gsiPkName.trim();
    if (!nameTrim) {
      setGsiError('Enter an index name.');
      return;
    }
    if (!pkTrim) {
      setGsiError('Enter a partition key attribute name.');
      return;
    }
    const body: Record<string, unknown> = {
      indexName: nameTrim,
      partitionKey: { name: pkTrim, type: gsiPkType },
      projectionType: gsiProjection,
    };
    if (gsiSkName.trim()) {
      body.sortKey = { name: gsiSkName.trim(), type: gsiSkType };
    }
    if (table?.billingMode === 'PROVISIONED') {
      const rcu = Number(gsiRcu);
      const wcu = Number(gsiWcu);
      if (!Number.isInteger(rcu) || rcu < 1 || !Number.isInteger(wcu) || wcu < 1) {
        setGsiError('Index read and write capacity units must be positive integers.');
        return;
      }
      body.readCapacityUnits = rcu;
      body.writeCapacityUnits = wcu;
    }
    const gen = ctxGenRef.current;
    setGsiSaving(true);
    try {
      const updated = await api.post<DynamoTableItem>(
        `/api/services/dynamodb/tables/${encodeURIComponent(decodedName)}/indexes`,
        body
      );
      if (gen !== ctxGenRef.current) return;
      if (updated && updated.tableName) setTable(updated);
      else void loadTable();
      setCreateGsiOpen(false);
      setGsiName('');
      setGsiPkName('');
      setGsiSkName('');
      addFlash({
        type: 'success',
        header: 'Index created',
        content: `Created global secondary index "${nameTrim}".`,
      });
    } catch (e: unknown) {
      if (gen !== ctxGenRef.current) return;
      if (e instanceof ApiError && e.status === 403 && e.denied) {
        setCreateGsiOpen(false);
        setDenied(e.denied);
      } else {
        setGsiError(getErrorMessage(e, 'Failed to create global secondary index.'));
      }
    } finally {
      if (gen === ctxGenRef.current) setGsiSaving(false);
    }
  };

  const handleDeleteGsi = async () => {
    if (!deleteGsiTarget) return;
    const gen = ctxGenRef.current;
    setDeletingGsi(true);
    setIndexError(null);
    setDenied(null);
    try {
      await api.delete(
        `/api/services/dynamodb/tables/${encodeURIComponent(decodedName)}/indexes/${encodeURIComponent(deleteGsiTarget.indexName)}`
      );
      if (gen !== ctxGenRef.current) return;
      addFlash({
        type: 'success',
        header: 'Index deleted',
        content: `Deleted global secondary index "${deleteGsiTarget.indexName}".`,
      });
      setDeleteGsiTarget(null);
      setSelectedGsis([]);
      void loadTable();
    } catch (e: unknown) {
      if (gen !== ctxGenRef.current) return;
      setDeleteGsiTarget(null);
      if (e instanceof ApiError && e.status === 403 && e.denied) setDenied(e.denied);
      else setIndexError(getErrorMessage(e, 'Failed to delete index.'));
    } finally {
      if (gen === ctxGenRef.current) setDeletingGsi(false);
    }
  };

  // Explore items handlers
  const runQuery = async () => {
    if (!pkName || !queryPkVal.trim()) {
      setItemsError('Enter a partition key value to query.');
      return;
    }
    const pkParsed = parseKeyValue(queryPkVal, pkType, `Partition key "${pkName}"`);
    if (!pkParsed.ok) {
      setItemsError(pkParsed.error);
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
        setItemsError(skParsed.error);
        return;
      }
      body.sortKeyName = skName;
      body.sortKeyValue = skParsed.value;
    }
    const gen = ctxGenRef.current;
    const reqId = ++itemsReqRef.current;
    setRunning(true);
    setItemsError(null);
    setDenied(null);
    try {
      const res = await api.post<{ items: Record<string, unknown>[] }>(
        `/api/services/dynamodb/tables/${encodeURIComponent(decodedName)}/query`,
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
      else setItemsError(getErrorMessage(e, 'Query failed.'));
    } finally {
      if (gen === ctxGenRef.current && reqId === itemsReqRef.current) setRunning(false);
    }
  };

  const handlePutItem = async () => {
    setPutError(null);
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
      await api.post(`/api/services/dynamodb/tables/${encodeURIComponent(decodedName)}/items`, {
        item: parsed,
      });
      if (gen !== ctxGenRef.current) return;
      setPutOpen(false);
      addFlash({ type: 'success', header: 'Item saved', content: `Put item into ${decodedName}.` });
      void runScan();
      void loadTable();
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
    if (selectedItems.length === 0 || !pkName) return;
    const gen = ctxGenRef.current;
    setDenied(null);
    setItemsError(null);
    let deletedCount = 0;
    const totalCount = selectedItems.length;
    for (const row of selectedItems) {
      const key: Record<string, unknown> = { [pkName]: row[pkName] };
      if (skName && row[skName] !== undefined) key[skName] = row[skName];
      try {
        await api.post(
          `/api/services/dynamodb/tables/${encodeURIComponent(decodedName)}/items/delete`,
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
        setItemsError(getErrorMessage(e, 'DeleteItem failed.'));
      }
    }
    if (deletedCount === totalCount) {
      addFlash({ type: 'success', content: `Deleted ${deletedCount} item(s).` });
    } else if (deletedCount > 0) {
      addFlash({ type: 'warning', content: `Deleted ${deletedCount} of ${totalCount} item(s).` });
    }
    setSelectedItems([]);
    void runScan();
    void loadTable();
  };

  // Backups, PITR & TTL handlers
  const handleTogglePitr = async (enabled: boolean) => {
    const gen = ctxGenRef.current;
    setPitrSaving(true);
    setPitrError(null);
    setBackupsDenied(null);
    try {
      const res = await api.put<DynamoBackupsConfigResponse>(
        `/api/services/dynamodb/tables/${encodeURIComponent(decodedName)}/pitr`,
        { enabled }
      );
      if (gen !== ctxGenRef.current) return;
      setPitrStatus(res.pointInTimeRecoveryStatus || (enabled ? 'ENABLED' : 'DISABLED'));
      addFlash({
        type: 'success',
        header: 'PITR updated',
        content: enabled
          ? `Enabled point-in-time recovery for ${decodedName}.`
          : `Disabled point-in-time recovery for ${decodedName}.`,
      });
      void loadBackupsAndProtection();
    } catch (e: unknown) {
      if (gen !== ctxGenRef.current) return;
      if (e instanceof ApiError && e.status === 403 && e.denied) setBackupsDenied(e.denied);
      else setPitrError(getErrorMessage(e, 'Failed to update point-in-time recovery.'));
    } finally {
      if (gen === ctxGenRef.current) setPitrSaving(false);
    }
  };

  const handleSaveTtl = async () => {
    setTtlError(null);
    const attr = ttlDraftAttr.trim();
    if (!attr) {
      setTtlError('Enter a TTL attribute name.');
      return;
    }
    const gen = ctxGenRef.current;
    setTtlSaving(true);
    setBackupsDenied(null);
    try {
      const res = await api.put<DynamoTtlResponse>(
        `/api/services/dynamodb/tables/${encodeURIComponent(decodedName)}/ttl`,
        { enabled: ttlDraftEnabled, attributeName: attr }
      );
      if (gen !== ctxGenRef.current) return;
      setTtlStatus(res.timeToLiveStatus || (ttlDraftEnabled ? 'ENABLED' : 'DISABLED'));
      setTtlAttrName(res.attributeName ?? attr);
      setTtlModalOpen(false);
      addFlash({
        type: 'success',
        header: 'TTL updated',
        content: ttlDraftEnabled
          ? `Enabled TTL on attribute "${attr}" for ${decodedName}.`
          : `Disabled TTL on ${decodedName}.`,
      });
    } catch (e: unknown) {
      if (gen !== ctxGenRef.current) return;
      if (e instanceof ApiError && e.status === 403 && e.denied) {
        setTtlModalOpen(false);
        setBackupsDenied(e.denied);
      } else {
        setTtlError(getErrorMessage(e, 'Failed to update TTL.'));
      }
    } finally {
      if (gen === ctxGenRef.current) setTtlSaving(false);
    }
  };

  const handleCreateBackup = async () => {
    setCreateBackupError(null);
    const bName = newBackupName.trim();
    if (!bName) {
      setCreateBackupError('Enter a backup name.');
      return;
    }
    const gen = ctxGenRef.current;
    setCreatingBackup(true);
    try {
      await api.post('/api/services/dynamodb/backups', {
        tableName: decodedName,
        backupName: bName,
      });
      if (gen !== ctxGenRef.current) return;
      setCreateBackupOpen(false);
      setNewBackupName('');
      addFlash({
        type: 'success',
        header: 'Backup created',
        content: `Created backup "${bName}" for table ${decodedName}.`,
      });
      void loadBackupsAndProtection();
    } catch (e: unknown) {
      if (gen !== ctxGenRef.current) return;
      if (e instanceof ApiError && e.status === 403 && e.denied) {
        setCreateBackupOpen(false);
        setBackupsDenied(e.denied);
      } else {
        setCreateBackupError(getErrorMessage(e, 'Failed to create backup.'));
      }
    } finally {
      if (gen === ctxGenRef.current) setCreatingBackup(false);
    }
  };

  const handleRestoreBackup = async () => {
    if (!restoreTarget) return;
    setRestoreError(null);
    const targetName = restoreTableName.trim();
    if (!targetName) {
      setRestoreError('Enter a new table name.');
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
    } catch (e: unknown) {
      if (gen !== ctxGenRef.current) return;
      if (e instanceof ApiError && e.status === 403 && e.denied) {
        setRestoreTarget(null);
        setBackupsDenied(e.denied);
      } else {
        setRestoreError(getErrorMessage(e, 'Failed to restore backup.'));
      }
    } finally {
      if (gen === ctxGenRef.current) setRestoring(false);
    }
  };

  const handleDeleteBackup = async () => {
    if (!deleteBackupTarget) return;
    const gen = ctxGenRef.current;
    setDeletingBackup(true);
    setBackupsError(null);
    try {
      await api.delete(
        `/api/services/dynamodb/backups?backupArn=${encodeURIComponent(deleteBackupTarget.backupArn)}`
      );
      if (gen !== ctxGenRef.current) return;
      addFlash({
        type: 'success',
        header: 'Backup deleted',
        content: `Deleted backup "${deleteBackupTarget.backupName}".`,
      });
      setDeleteBackupTarget(null);
      setSelectedBackup([]);
      void loadBackupsAndProtection();
    } catch (e: unknown) {
      if (gen !== ctxGenRef.current) return;
      setDeleteBackupTarget(null);
      if (e instanceof ApiError && e.status === 403 && e.denied) setBackupsDenied(e.denied);
      else setBackupsError(getErrorMessage(e, 'Failed to delete backup.'));
    } finally {
      if (gen === ctxGenRef.current) setDeletingBackup(false);
    }
  };

  // Permissions: Resource-based policy handlers (fail-closed)
  const handleSavePolicy = async () => {
    if (policyStatus !== 'loaded') return;
    setPolicySaveError(null);
    setPolicyDenied(null);
    let parsed: unknown;
    try {
      parsed = JSON.parse(policyText);
    } catch (e: unknown) {
      setPolicySaveError(getErrorMessage(e, 'Invalid JSON policy document.'));
      return;
    }
    if (!isRecord(parsed)) {
      setPolicySaveError('Policy document must be a JSON object.');
      return;
    }
    const gen = ctxGenRef.current;
    setPolicySaving(true);
    try {
      const normalized = JSON.stringify(parsed, null, 2);
      const res = await api.put<DynamoTablePolicyResponse>(
        `/api/services/dynamodb/tables/${encodeURIComponent(decodedName)}/policy`,
        { policy: normalized }
      );
      if (gen !== ctxGenRef.current) return;
      setPolicyText(formatPolicyJson(res.policy || normalized));
      setHasServerPolicy(true);
      addFlash({
        type: 'success',
        header: 'Policy saved',
        content: `Saved resource-based policy for table ${decodedName}.`,
      });
    } catch (e: unknown) {
      if (gen !== ctxGenRef.current) return;
      if (e instanceof ApiError && e.status === 403) {
        if (e.denied) setPolicyDenied(e.denied);
        else setPolicySaveError(getErrorMessage(e, 'Access denied while saving resource policy.'));
      } else {
        setPolicySaveError(getErrorMessage(e, 'Failed to save resource-based policy.'));
      }
    } finally {
      if (gen === ctxGenRef.current) setPolicySaving(false);
    }
  };

  const handleDeletePolicy = async () => {
    if (policyStatus !== 'loaded') return;
    const gen = ctxGenRef.current;
    setPolicyDeleting(true);
    setPolicySaveError(null);
    setPolicyDenied(null);
    try {
      await api.delete(`/api/services/dynamodb/tables/${encodeURIComponent(decodedName)}/policy`);
      if (gen !== ctxGenRef.current) return;
      setDeletePolicyOpen(false);
      setPolicyText('');
      setHasServerPolicy(false);
      addFlash({
        type: 'success',
        header: 'Policy deleted',
        content: `Removed resource-based policy from table ${decodedName}.`,
      });
    } catch (e: unknown) {
      if (gen !== ctxGenRef.current) return;
      setDeletePolicyOpen(false);
      if (e instanceof ApiError && e.status === 403) {
        if (e.denied) setPolicyDenied(e.denied);
        else setPolicySaveError(getErrorMessage(e, 'Access denied while deleting resource policy.'));
      } else {
        setPolicySaveError(getErrorMessage(e, 'Failed to delete resource-based policy.'));
      }
    } finally {
      if (gen === ctxGenRef.current) setPolicyDeleting(false);
    }
  };

  // Delete table
  const handleDeleteTable = async () => {
    const gen = ctxGenRef.current;
    setDenied(null);
    setPageError(null);
    try {
      await api.delete(`/api/services/dynamodb/tables/${encodeURIComponent(decodedName)}`);
      if (gen !== ctxGenRef.current) return;
      addFlash({ type: 'success', content: `Deleted table ${decodedName}.` });
      navigate('/dynamodb/tables');
    } catch (e: unknown) {
      if (gen !== ctxGenRef.current) return;
      if (e instanceof ApiError && e.status === 403 && e.denied) setDenied(e.denied);
      else setPageError(getErrorMessage(e, 'Delete table failed.'));
    }
  };

  // Tags handlers (fail-closed)
  const handleAddTag = () => {
    if (tagsStatus !== 'loaded' || tags.length >= MAX_TAGS) return;
    const id = `tag-${tagCounterRef.current++}`;
    setTags((prev) => [...prev, { id, Key: '', Value: '' }]);
  };

  const handleUpdateTag = (id: string, patch: Partial<DynamoTagItem>) => {
    setTags((prev) => prev.map((t) => (t.id === id ? { ...t, ...patch } : t)));
  };

  const handleRemoveTag = (id: string) => {
    setTags((prev) => prev.filter((t) => t.id !== id));
  };

  const handleSaveTags = async () => {
    if (tagsStatus !== 'loaded') return;
    setTagsShowValidation(true);
    setTagsSaveError(null);
    setTagsDenied(null);
    if (tagValidation.hasAnyError) return;
    const gen = ctxGenRef.current;
    setTagsSaving(true);
    try {
      const payloadTags: DynamoTagItem[] = tags.map((t) => ({
        Key: t.Key.trim(),
        Value: t.Value,
      }));
      const res = await api.put<DynamoTagsResponse>(
        `/api/services/dynamodb/tables/${encodeURIComponent(decodedName)}/tags`,
        { tags: payloadTags }
      );
      if (gen !== ctxGenRef.current) return;
      const saved = Array.isArray(res.tags) ? res.tags : payloadTags;
      setTags(toEditableTags(saved));
      setTagsShowValidation(false);
      addFlash({
        type: 'success',
        header: 'Tags saved',
        content: `Saved ${saved.length} tag(s) for table ${decodedName}.`,
      });
    } catch (e: unknown) {
      if (gen !== ctxGenRef.current) return;
      if (e instanceof ApiError && e.status === 403) {
        if (e.denied) setTagsDenied(e.denied);
        else setTagsSaveError(getErrorMessage(e, 'Access denied while saving tags.'));
      } else {
        setTagsSaveError(getErrorMessage(e, 'Failed to save tags.'));
      }
    } finally {
      if (gen === ctxGenRef.current) setTagsSaving(false);
    }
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

  const streamsOn = Boolean(table?.streamSpecification?.StreamEnabled);
  const pitrOn = pitrStatus === 'ENABLED';
  const ttlOn = ttlStatus === 'ENABLED' || ttlStatus === 'ENABLING';
  const activeBackupRow = selectedBackup[0] ?? null;

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={table?.tableArn || `Region: ${region}`}
          actions={
            <SpaceBetween direction="horizontal" size="xs">
              <Button iconName="refresh" ariaLabel="Refresh table" wrapText={false} onClick={refreshAll} />
              <Button wrapText={false} onClick={() => void handleDeleteTable()}>
                Delete table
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
          <span className="sim-service-heading">
            <ServiceIcon serviceId="dynamodb" size={28} />
            <span>{decodedName}</span>
            <Badge color="green">Live</Badge>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="m">
        {denied && <AccessDeniedAlert denied={denied} />}
        {pageError && (
          <Alert type="error" header="DynamoDB error" dismissible onDismiss={() => setPageError(null)}>
            {pageError}
          </Alert>
        )}

        {loading && !table ? (
          <Box padding="l" textAlign="center">
            <Spinner /> Loading table...
          </Box>
        ) : (
          <Tabs
            activeTabId={activeTab}
            onChange={({ detail }) => setActiveTab(detail.activeTabId)}
            tabs={[
              {
                id: 'overview',
                label: 'Overview',
                content: table ? (
                  <SpaceBetween size="m">
                    <Container header={<Header variant="h2">General information</Header>}>
                      <KeyValuePairs
                        columns={3}
                        items={[
                          { label: 'Table name', value: table.tableName },
                          {
                            label: 'Status',
                            value: (
                              <StatusIndicator
                                type={table.tableStatus === 'ACTIVE' ? 'success' : 'in-progress'}
                              >
                                {table.tableStatus}
                              </StatusIndicator>
                            ),
                          },
                          { label: 'Partition key', value: pkName ? `${pkName} (${pkType})` : '—' },
                          { label: 'Sort key', value: skName ? `${skName} (${skType})` : '—' },
                          { label: 'Item count', value: String(table.itemCount ?? 0) },
                          { label: 'Table size', value: formatBytes(table.tableSizeBytes) },
                          {
                            label: 'ARN',
                            value: <span className="sim-ddb-mono-wrap">{table.tableArn}</span>,
                          },
                          { label: 'Created', value: formatDateTime(table.creationDateTime) },
                        ]}
                      />
                    </Container>

                    <ColumnLayout columns={2}>
                      <Container
                        header={
                          <Header
                            variant="h2"
                            actions={
                              <Button wrapText={false} onClick={openCapacityModal}>
                                Edit capacity
                              </Button>
                            }
                          >
                            Read/write capacity
                          </Header>
                        }
                      >
                        <KeyValuePairs
                          columns={2}
                          items={[
                            {
                              label: 'Capacity mode',
                              value:
                                table.billingMode === 'PROVISIONED' ? 'Provisioned' : 'On-demand',
                            },
                            { label: 'Billing mode value', value: table.billingMode },
                            {
                              label: 'Read capacity (RCU)',
                              value:
                                table.billingMode === 'PROVISIONED'
                                  ? String(table.provisionedThroughput?.ReadCapacityUnits ?? '—')
                                  : 'On-demand',
                            },
                            {
                              label: 'Write capacity (WCU)',
                              value:
                                table.billingMode === 'PROVISIONED'
                                  ? String(table.provisionedThroughput?.WriteCapacityUnits ?? '—')
                                  : 'On-demand',
                            },
                          ]}
                        />
                      </Container>

                      <Container
                        header={
                          <Header
                            variant="h2"
                            actions={
                              <Button wrapText={false} onClick={openStreamsModal}>
                                {streamsOn ? 'Manage stream' : 'Turn on'}
                              </Button>
                            }
                          >
                            DynamoDB Streams
                          </Header>
                        }
                      >
                        <KeyValuePairs
                          columns={2}
                          items={[
                            {
                              label: 'Stream status',
                              value: (
                                <StatusIndicator type={streamsOn ? 'success' : 'stopped'}>
                                  {streamsOn ? 'On' : 'Off'}
                                </StatusIndicator>
                              ),
                            },
                            {
                              label: 'View type',
                              value: table.streamSpecification?.StreamViewType || '—',
                            },
                            {
                              label: 'Latest stream ARN',
                              value: table.latestStreamArn ? (
                                <span className="sim-ddb-mono-wrap">{table.latestStreamArn}</span>
                              ) : (
                                '—'
                              ),
                            },
                          ]}
                        />
                      </Container>
                    </ColumnLayout>
                  </SpaceBetween>
                ) : null,
              },
              {
                id: 'indexes',
                label: 'Indexes',
                content: (
                  <SpaceBetween size="m">
                    {indexError && (
                      <Alert
                        type="error"
                        header="Index error"
                        dismissible
                        onDismiss={() => setIndexError(null)}
                      >
                        {indexError}
                      </Alert>
                    )}
                    <Table
                      wrapLines
                      selectionType="single"
                      selectedItems={selectedGsis}
                      onSelectionChange={({ detail }) => setSelectedGsis(detail.selectedItems)}
                      trackBy="indexName"
                      header={
                        <Header
                          variant="h2"
                          counter={`(${table?.globalSecondaryIndexes?.length || 0})`}
                          actions={
                            <SpaceBetween direction="horizontal" size="xs">
                              <Button
                                wrapText={false}
                                disabled={selectedGsis.length === 0}
                                onClick={() => {
                                  if (selectedGsis[0]) setDeleteGsiTarget(selectedGsis[0]);
                                }}
                              >
                                Delete index
                              </Button>
                              <Button
                                variant="primary"
                                wrapText={false}
                                onClick={() => {
                                  setGsiError(null);
                                  setCreateGsiOpen(true);
                                }}
                              >
                                Create index
                              </Button>
                            </SpaceBetween>
                          }
                        >
                          Global secondary indexes
                        </Header>
                      }
                      items={table?.globalSecondaryIndexes || []}
                      columnDefinitions={[
                        {
                          id: 'name',
                          header: 'Index name',
                          minWidth: 150,
                          cell: (g) => <span className="sim-ddb-mono-wrap">{g.indexName}</span>,
                        },
                        {
                          id: 'status',
                          header: 'Status',
                          minWidth: 100,
                          cell: (g) => (
                            <StatusIndicator
                              type={g.indexStatus === 'ACTIVE' || !g.indexStatus ? 'success' : 'in-progress'}
                            >
                              {g.indexStatus || 'ACTIVE'}
                            </StatusIndicator>
                          ),
                        },
                        {
                          id: 'keys',
                          header: 'Key schema',
                          minWidth: 180,
                          cell: (g) =>
                            g.keySchema.map((k) => `${k.AttributeName} (${k.KeyType})`).join(', '),
                        },
                        {
                          id: 'proj',
                          header: 'Projection',
                          minWidth: 100,
                          cell: (g) => g.projection?.ProjectionType || 'ALL',
                        },
                        {
                          id: 'items',
                          header: 'Items',
                          minWidth: 70,
                          cell: (g) => String(g.itemCount ?? 0),
                        },
                        {
                          id: 'size',
                          header: 'Size',
                          minWidth: 80,
                          cell: (g) => formatBytes(g.indexSizeBytes),
                        },
                      ]}
                      empty="No global secondary indexes configured."
                    />
                  </SpaceBetween>
                ),
              },
              {
                id: 'items',
                label: 'Explore items',
                content: (
                  <SpaceBetween size="m">
                    {itemsError && (
                      <Alert
                        type="error"
                        header="Items error"
                        dismissible
                        onDismiss={() => setItemsError(null)}
                      >
                        {itemsError}
                      </Alert>
                    )}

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
                                <Button
                                  variant="primary"
                                  wrapText={false}
                                  loading={running}
                                  onClick={() => void runScan()}
                                >
                                  Run scan
                                </Button>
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
                                onClick={() => void (queryMode === 'scan' ? runScan() : runQuery())}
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
                      trackBy={getItemTrackKey}
                      columnDefinitions={
                        dynamicColumns.length > 0
                          ? dynamicColumns
                          : [
                              {
                                id: 'empty',
                                header: 'Item',
                                cell: (r) => (
                                  <span className="sim-ddb-mono-wrap">{JSON.stringify(r)}</span>
                                ),
                              },
                            ]
                      }
                      empty={
                        <div className="sim-empty-centered">
                          <strong>No items returned</strong>
                          <Box color="text-body-secondary">
                            Create an item or adjust your query parameters.
                          </Box>
                        </div>
                      }
                    />
                  </SpaceBetween>
                ),
              },
              {
                id: 'backups',
                label: 'Backups',
                content: (
                  <SpaceBetween size="m">
                    {backupsDenied && <AccessDeniedAlert denied={backupsDenied} />}

                    <ColumnLayout columns={2}>
                      <Container
                        header={
                          <Header
                            variant="h2"
                            actions={
                              <Button
                                wrapText={false}
                                loading={pitrSaving}
                                disabled={!pitrLoaded || pitrSaving}
                                onClick={() => void handleTogglePitr(!pitrOn)}
                              >
                                {pitrOn ? 'Turn off PITR' : 'Turn on PITR'}
                              </Button>
                            }
                          >
                            Point-in-time recovery (PITR)
                          </Header>
                        }
                      >
                        <SpaceBetween size="xs">
                          {pitrError && (
                            <Alert type="error" header="PITR error">
                              {pitrError}
                            </Alert>
                          )}
                          <KeyValuePairs
                            columns={2}
                            items={[
                              {
                                label: 'Status',
                                value: pitrLoaded ? (
                                  <StatusIndicator type={pitrOn ? 'success' : 'stopped'}>
                                    {pitrStatus}
                                  </StatusIndicator>
                                ) : (
                                  '—'
                                ),
                              },
                              {
                                label: 'Earliest restore',
                                value: formatDateTime(pitrEarliest),
                              },
                              {
                                label: 'Latest restore',
                                value: formatDateTime(pitrLatest),
                              },
                            ]}
                          />
                        </SpaceBetween>
                      </Container>

                      <Container
                        header={
                          <Header
                            variant="h2"
                            actions={
                              <Button
                                wrapText={false}
                                disabled={!ttlLoaded || ttlSaving}
                                onClick={() => {
                                  setTtlError(null);
                                  setTtlDraftEnabled(!ttlOn);
                                  setTtlDraftAttr(ttlAttrName || 'expiresAt');
                                  setTtlModalOpen(true);
                                }}
                              >
                                {ttlOn ? 'Turn off / Edit' : 'Turn on TTL'}
                              </Button>
                            }
                          >
                            Time to Live (TTL)
                          </Header>
                        }
                      >
                        <SpaceBetween size="xs">
                          {ttlError && !ttlModalOpen && (
                            <Alert type="error" header="TTL error">
                              {ttlError}
                            </Alert>
                          )}
                          <KeyValuePairs
                            columns={2}
                            items={[
                              {
                                label: 'Status',
                                value: ttlLoaded ? (
                                  <StatusIndicator type={ttlOn ? 'success' : 'stopped'}>
                                    {ttlStatus}
                                  </StatusIndicator>
                                ) : (
                                  '—'
                                ),
                              },
                              {
                                label: 'TTL attribute',
                                value: ttlAttrName ? <code>{ttlAttrName}</code> : '—',
                              },
                            ]}
                          />
                        </SpaceBetween>
                      </Container>
                    </ColumnLayout>

                    {backupsError && (
                      <Alert
                        type="error"
                        header="Backups error"
                        dismissible
                        onDismiss={() => setBackupsError(null)}
                      >
                        {backupsError}
                      </Alert>
                    )}

                    <Table
                      wrapLines
                      selectionType="single"
                      selectedItems={selectedBackup}
                      onSelectionChange={({ detail }) => setSelectedBackup(detail.selectedItems)}
                      trackBy="backupArn"
                      loading={backupsLoading}
                      loadingText="Loading backups..."
                      header={
                        <Header
                          variant="h2"
                          counter={`(${tableBackups.length})`}
                          actions={
                            <SpaceBetween direction="horizontal" size="xs">
                              <Button
                                iconName="refresh"
                                ariaLabel="Refresh backups"
                                wrapText={false}
                                loading={backupsLoading}
                                onClick={() => void loadBackupsAndProtection()}
                              />
                              <Button
                                wrapText={false}
                                disabled={!activeBackupRow}
                                onClick={() => {
                                  if (activeBackupRow) {
                                    setRestoreError(null);
                                    setRestoreTableName(`${decodedName}-restored`);
                                    setRestoreTarget(activeBackupRow);
                                  }
                                }}
                              >
                                Restore
                              </Button>
                              <Button
                                wrapText={false}
                                disabled={!activeBackupRow}
                                onClick={() => {
                                  if (activeBackupRow) setDeleteBackupTarget(activeBackupRow);
                                }}
                              >
                                Delete
                              </Button>
                              <Button
                                variant="primary"
                                wrapText={false}
                                onClick={() => {
                                  setCreateBackupError(null);
                                  setNewBackupName('');
                                  setCreateBackupOpen(true);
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
                      items={tableBackups}
                      columnDefinitions={[
                        {
                          id: 'name',
                          header: 'Backup name',
                          minWidth: 160,
                          cell: (b) => <span className="sim-ddb-mono-wrap">{b.backupName}</span>,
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
                      empty="No on-demand backups exist for this table."
                    />
                  </SpaceBetween>
                ),
              },
              {
                id: 'permissions',
                label: 'Permissions',
                content: (
                  <SpaceBetween size="m">
                    {policyDenied && <AccessDeniedAlert denied={policyDenied} />}

                    {policySaveError && (
                      <Alert
                        type="error"
                        header="Failed to save policy"
                        dismissible
                        onDismiss={() => setPolicySaveError(null)}
                      >
                        {policySaveError}
                      </Alert>
                    )}

                    <Container
                      header={
                        <Header
                          variant="h2"
                          description="Attach a resource-based IAM policy JSON document directly to this table."
                          actions={
                            <SpaceBetween direction="horizontal" size="xs">
                              <Button
                                iconName="refresh"
                                ariaLabel="Refresh policy"
                                wrapText={false}
                                disabled={policyStatus === 'loading' || policySaving || policyDeleting}
                                onClick={() => void loadPolicy()}
                              />
                              <Button
                                wrapText={false}
                                disabled={
                                  policyStatus !== 'loaded' ||
                                  policySaving ||
                                  policyDeleting ||
                                  !table
                                }
                                onClick={() => {
                                  if (table) setPolicyText(buildSampleTablePolicy(table.tableArn));
                                }}
                              >
                                Insert sample
                              </Button>
                              <Button
                                wrapText={false}
                                disabled={
                                  policyStatus !== 'loaded' ||
                                  !hasServerPolicy ||
                                  policySaving ||
                                  policyDeleting
                                }
                                onClick={() => setDeletePolicyOpen(true)}
                              >
                                Delete policy
                              </Button>
                              <Button
                                variant="primary"
                                wrapText={false}
                                loading={policySaving}
                                disabled={policyStatus !== 'loaded' || policySaving || policyDeleting}
                                onClick={() => void handleSavePolicy()}
                              >
                                Save policy
                              </Button>
                            </SpaceBetween>
                          }
                        >
                          Resource-based policy
                        </Header>
                      }
                    >
                      {policyStatus === 'loading' || policyStatus === 'idle' ? (
                        <Box padding="l" textAlign="center">
                          <Spinner /> Loading resource-based policy...
                        </Box>
                      ) : policyStatus === 'error' ? (
                        <Alert
                          type="error"
                          header="Unable to load existing resource-based policy"
                          action={
                            <Button wrapText={false} onClick={() => void loadPolicy()}>
                              Retry
                            </Button>
                          }
                        >
                          {policyLoadError ||
                            'Existing policy could not be read (dynamodb:GetResourcePolicy).'}{' '}
                          Saving and deleting are disabled to prevent overwriting an unreadable
                          policy.
                        </Alert>
                      ) : (
                        <SpaceBetween size="s">
                          {!hasServerPolicy && (
                            <Box variant="small" color="text-body-secondary">
                              No resource-based policy is currently attached to{' '}
                              <strong>{decodedName}</strong>. Enter a JSON document or click{' '}
                              <strong>Insert sample</strong>, then click <strong>Save policy</strong>.
                            </Box>
                          )}
                          <JsonPolicyEditor
                            value={policyText}
                            onChange={setPolicyText}
                            readOnly={policySaving || policyDeleting}
                            label="Table resource-based policy (JSON)"
                            height="300px"
                          />
                        </SpaceBetween>
                      )}
                    </Container>
                  </SpaceBetween>
                ),
              },
              {
                id: 'tags',
                label: 'Tags',
                content: (
                  <SpaceBetween size="m">
                    {tagsDenied && <AccessDeniedAlert denied={tagsDenied} />}

                    {tagsSaveError && (
                      <Alert
                        type="error"
                        header="Failed to save tags"
                        dismissible
                        onDismiss={() => setTagsSaveError(null)}
                      >
                        {tagsSaveError}
                      </Alert>
                    )}

                    <Container
                      header={
                        <Header
                          variant="h2"
                          counter={tagsStatus === 'loaded' ? `(${tags.length})` : undefined}
                          description="Manage key-value metadata tags attached to this DynamoDB table."
                          actions={
                            <SpaceBetween direction="horizontal" size="xs">
                              <Button
                                iconName="refresh"
                                ariaLabel="Refresh tags"
                                wrapText={false}
                                disabled={tagsStatus === 'loading' || tagsSaving}
                                onClick={() => void loadTags()}
                              />
                              <Button
                                wrapText={false}
                                disabled={tagsStatus !== 'loaded' || tagsSaving || tags.length >= MAX_TAGS}
                                onClick={handleAddTag}
                              >
                                Add new tag
                              </Button>
                              <Button
                                variant="primary"
                                wrapText={false}
                                loading={tagsSaving}
                                disabled={tagsStatus !== 'loaded' || tagsSaving}
                                onClick={() => void handleSaveTags()}
                              >
                                Save tags
                              </Button>
                            </SpaceBetween>
                          }
                        >
                          Tags
                        </Header>
                      }
                    >
                      {tagsStatus === 'loading' || tagsStatus === 'idle' ? (
                        <Box padding="l" textAlign="center">
                          <Spinner /> Loading tags...
                        </Box>
                      ) : tagsStatus === 'error' ? (
                        <Alert
                          type="error"
                          header="Unable to load existing tags"
                          action={
                            <Button wrapText={false} onClick={() => void loadTags()}>
                              Retry
                            </Button>
                          }
                        >
                          {tagsLoadError ||
                            'Existing tags could not be read (dynamodb:ListTagsOfResource).'}{' '}
                          Saving is disabled to prevent accidentally overwriting existing tags.
                        </Alert>
                      ) : (
                        <SpaceBetween size="s">
                          {tagsShowValidation && tagValidation.summaryErrors.length > 0 && (
                            <Alert type="error" header="Fix tag validation errors">
                              {tagValidation.summaryErrors.map((msg, idx) => (
                                <div key={idx}>{msg}</div>
                              ))}
                            </Alert>
                          )}

                          {tags.length === 0 ? (
                            <Box variant="small" color="text-body-secondary">
                              No tags configured for this table. Click <strong>Add new tag</strong>{' '}
                              to add one, then click <strong>Save tags</strong>.
                            </Box>
                          ) : (
                            <SpaceBetween size="xs">
                              {tags.map((tag) => {
                                const rowErr = tagValidation.rowErrors[tag.id] || {};
                                return (
                                  <div key={tag.id} className="sim-ddb-tag-row">
                                    <FormField
                                      label="Key"
                                      errorText={tagsShowValidation ? rowErr.key : undefined}
                                    >
                                      <Input
                                        value={tag.Key}
                                        disabled={tagsSaving}
                                        invalid={tagsShowValidation && Boolean(rowErr.key)}
                                        placeholder="Key (1–128 chars)"
                                        onChange={({ detail }) =>
                                          handleUpdateTag(tag.id, { Key: detail.value })
                                        }
                                      />
                                    </FormField>
                                    <FormField
                                      label="Value - optional"
                                      errorText={
                                        tagsShowValidation || tag.Value.length > MAX_TAG_VAL_LEN
                                          ? rowErr.value
                                          : undefined
                                      }
                                    >
                                      <Input
                                        value={tag.Value}
                                        disabled={tagsSaving}
                                        invalid={Boolean(rowErr.value)}
                                        placeholder="Value (0–256 chars)"
                                        onChange={({ detail }) =>
                                          handleUpdateTag(tag.id, { Value: detail.value })
                                        }
                                      />
                                    </FormField>
                                    <Box margin={{ top: 'xl' }}>
                                      <Button
                                        wrapText={false}
                                        disabled={tagsSaving}
                                        onClick={() => handleRemoveTag(tag.id)}
                                      >
                                        Remove
                                      </Button>
                                    </Box>
                                  </div>
                                );
                              })}
                            </SpaceBetween>
                          )}

                          <Box variant="small" color="text-body-secondary">
                            {tags.length} / {MAX_TAGS} tags
                          </Box>
                        </SpaceBetween>
                      )}
                    </Container>
                  </SpaceBetween>
                ),
              },
            ]}
          />
        )}
      </SpaceBetween>

      {/* Edit capacity modal */}
      <Modal
        visible={capacityOpen}
        onDismiss={() => setCapacityOpen(false)}
        header="Edit read/write capacity"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button wrapText={false} onClick={() => setCapacityOpen(false)}>
                Cancel
              </Button>
              <Button
                variant="primary"
                wrapText={false}
                loading={capSaving}
                onClick={() => void handleSaveCapacity()}
              >
                Save changes
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="m">
          {capError && (
            <Alert type="error" header="Capacity update failed" dismissible onDismiss={() => setCapError(null)}>
              {capError}
            </Alert>
          )}
          <FormField label="Capacity mode">
            <RadioGroup
              value={capBillingMode}
              onChange={({ detail }) =>
                setCapBillingMode(detail.value as 'PAY_PER_REQUEST' | 'PROVISIONED')
              }
              items={[
                { value: 'PAY_PER_REQUEST', label: 'On-demand (PAY_PER_REQUEST)' },
                { value: 'PROVISIONED', label: 'Provisioned (PROVISIONED)' },
              ]}
            />
          </FormField>
          {capBillingMode === 'PROVISIONED' && (
            <ColumnLayout columns={2}>
              <FormField label="Read capacity units (RCU)">
                <Input type="number" value={capRcu} onChange={({ detail }) => setCapRcu(detail.value)} />
              </FormField>
              <FormField label="Write capacity units (WCU)">
                <Input type="number" value={capWcu} onChange={({ detail }) => setCapWcu(detail.value)} />
              </FormField>
            </ColumnLayout>
          )}
        </SpaceBetween>
      </Modal>

      {/* Streams modal */}
      <Modal
        visible={streamsOpen}
        onDismiss={() => setStreamsOpen(false)}
        header="Manage DynamoDB Streams"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button wrapText={false} onClick={() => setStreamsOpen(false)}>
                Cancel
              </Button>
              <Button
                variant="primary"
                wrapText={false}
                loading={streamSaving}
                onClick={() => void handleSaveStreams()}
              >
                Save
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="m">
          {streamError && (
            <Alert type="error" header="Streams update failed" dismissible onDismiss={() => setStreamError(null)}>
              {streamError}
            </Alert>
          )}
          <Toggle checked={streamEnabled} onChange={({ detail }) => setStreamEnabled(detail.checked)}>
            Enable DynamoDB Streams for this table
          </Toggle>
          {streamEnabled && (
            <FormField label="View type">
              <Select
                selectedOption={STREAM_VIEW_OPTIONS.find((o) => o.value === streamViewType) ?? STREAM_VIEW_OPTIONS[0]}
                options={STREAM_VIEW_OPTIONS}
                onChange={({ detail }) => {
                  if (detail.selectedOption.value) setStreamViewType(detail.selectedOption.value);
                }}
              />
            </FormField>
          )}
        </SpaceBetween>
      </Modal>

      {/* Create GSI modal */}
      <Modal
        visible={createGsiOpen}
        onDismiss={() => setCreateGsiOpen(false)}
        header="Create global secondary index"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button wrapText={false} onClick={() => setCreateGsiOpen(false)}>
                Cancel
              </Button>
              <Button
                variant="primary"
                wrapText={false}
                loading={gsiSaving}
                onClick={() => void handleCreateGsi()}
              >
                Create index
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="m">
          {gsiError && (
            <Alert type="error" header="Create index failed" dismissible onDismiss={() => setGsiError(null)}>
              {gsiError}
            </Alert>
          )}
          <FormField label="Index name">
            <Input
              value={gsiName}
              onChange={({ detail }) => setGsiName(detail.value)}
              placeholder="e.g. status-createdAt-index"
            />
          </FormField>
          <ColumnLayout columns={2}>
            <FormField label="Partition key name">
              <Input
                value={gsiPkName}
                onChange={({ detail }) => setGsiPkName(detail.value)}
                placeholder="e.g. status"
              />
            </FormField>
            <FormField label="Partition key type">
              <Select
                selectedOption={KEY_TYPE_OPTIONS.find((o) => o.value === gsiPkType) ?? KEY_TYPE_OPTIONS[0]}
                options={KEY_TYPE_OPTIONS}
                onChange={({ detail }) => {
                  if (detail.selectedOption.value) setGsiPkType(detail.selectedOption.value);
                }}
              />
            </FormField>
          </ColumnLayout>
          <ColumnLayout columns={2}>
            <FormField label="Sort key name - optional">
              <Input
                value={gsiSkName}
                onChange={({ detail }) => setGsiSkName(detail.value)}
                placeholder="e.g. createdAt"
              />
            </FormField>
            <FormField label="Sort key type">
              <Select
                selectedOption={KEY_TYPE_OPTIONS.find((o) => o.value === gsiSkType) ?? KEY_TYPE_OPTIONS[0]}
                options={KEY_TYPE_OPTIONS}
                onChange={({ detail }) => {
                  if (detail.selectedOption.value) setGsiSkType(detail.selectedOption.value);
                }}
              />
            </FormField>
          </ColumnLayout>
          <FormField label="Attribute projections">
            <Select
              selectedOption={PROJECTION_OPTIONS.find((o) => o.value === gsiProjection) ?? PROJECTION_OPTIONS[0]}
              options={PROJECTION_OPTIONS}
              onChange={({ detail }) => {
                if (detail.selectedOption.value) setGsiProjection(detail.selectedOption.value);
              }}
            />
          </FormField>
          {table?.billingMode === 'PROVISIONED' && (
            <ColumnLayout columns={2}>
              <FormField label="Read capacity (RCU)">
                <Input type="number" value={gsiRcu} onChange={({ detail }) => setGsiRcu(detail.value)} />
              </FormField>
              <FormField label="Write capacity (WCU)">
                <Input type="number" value={gsiWcu} onChange={({ detail }) => setGsiWcu(detail.value)} />
              </FormField>
            </ColumnLayout>
          )}
        </SpaceBetween>
      </Modal>

      {/* Delete GSI modal */}
      <Modal
        visible={deleteGsiTarget !== null}
        onDismiss={() => setDeleteGsiTarget(null)}
        header="Delete global secondary index"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button wrapText={false} onClick={() => setDeleteGsiTarget(null)}>
                Cancel
              </Button>
              <Button
                variant="primary"
                wrapText={false}
                loading={deletingGsi}
                onClick={() => void handleDeleteGsi()}
              >
                Delete index
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <Box>
          Delete index <strong>{deleteGsiTarget?.indexName}</strong> from table{' '}
          <strong>{decodedName}</strong>?
        </Box>
      </Modal>

      {/* PutItem modal */}
      <Modal
        visible={putOpen}
        onDismiss={() => setPutOpen(false)}
        header="Create / Put item"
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

      {/* TTL modal */}
      <Modal
        visible={ttlModalOpen}
        onDismiss={() => setTtlModalOpen(false)}
        header="Configure Time to Live (TTL)"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button wrapText={false} onClick={() => setTtlModalOpen(false)}>
                Cancel
              </Button>
              <Button
                variant="primary"
                wrapText={false}
                loading={ttlSaving}
                onClick={() => void handleSaveTtl()}
              >
                Save TTL
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="m">
          {ttlError && (
            <Alert type="error" header="TTL error" dismissible onDismiss={() => setTtlError(null)}>
              {ttlError}
            </Alert>
          )}
          <Toggle
            checked={ttlDraftEnabled}
            onChange={({ detail }) => setTtlDraftEnabled(detail.checked)}
          >
            Enable TTL expiration
          </Toggle>
          <FormField
            label="TTL attribute name"
            description="Numeric Unix epoch timestamp attribute used for item expiration."
          >
            <Input
              value={ttlDraftAttr}
              onChange={({ detail }) => setTtlDraftAttr(detail.value)}
              placeholder="e.g. expiresAt"
            />
          </FormField>
        </SpaceBetween>
      </Modal>

      {/* Create backup modal */}
      <Modal
        visible={createBackupOpen}
        onDismiss={() => setCreateBackupOpen(false)}
        header={`Create backup — ${decodedName}`}
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button wrapText={false} onClick={() => setCreateBackupOpen(false)}>
                Cancel
              </Button>
              <Button
                variant="primary"
                wrapText={false}
                loading={creatingBackup}
                onClick={() => void handleCreateBackup()}
              >
                Create backup
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="m">
          {createBackupError && (
            <Alert
              type="error"
              header="Create backup failed"
              dismissible
              onDismiss={() => setCreateBackupError(null)}
            >
              {createBackupError}
            </Alert>
          )}
          <FormField label="Backup name" description="3–255 characters.">
            <Input
              value={newBackupName}
              onChange={({ detail }) => setNewBackupName(detail.value)}
              placeholder={`e.g. ${decodedName}-backup-001`}
            />
          </FormField>
        </SpaceBetween>
      </Modal>

      {/* Restore backup modal */}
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
                onClick={() => void handleRestoreBackup()}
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
          <FormField label="New table name">
            <Input
              value={restoreTableName}
              onChange={({ detail }) => setRestoreTableName(detail.value)}
              placeholder="e.g. restored-table"
            />
          </FormField>
        </SpaceBetween>
      </Modal>

      {/* Delete backup modal */}
      <Modal
        visible={deleteBackupTarget !== null}
        onDismiss={() => setDeleteBackupTarget(null)}
        header="Delete backup"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button wrapText={false} onClick={() => setDeleteBackupTarget(null)}>
                Cancel
              </Button>
              <Button
                variant="primary"
                wrapText={false}
                loading={deletingBackup}
                onClick={() => void handleDeleteBackup()}
              >
                Delete
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <Box>
          Are you sure you want to delete backup <strong>{deleteBackupTarget?.backupName}</strong>?
        </Box>
      </Modal>

      {/* Delete policy modal */}
      <Modal
        visible={deletePolicyOpen}
        onDismiss={() => setDeletePolicyOpen(false)}
        header="Delete resource-based policy"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button wrapText={false} onClick={() => setDeletePolicyOpen(false)}>
                Cancel
              </Button>
              <Button
                variant="primary"
                wrapText={false}
                loading={policyDeleting}
                onClick={() => void handleDeletePolicy()}
              >
                Delete policy
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <Box>
          Remove the resource-based IAM policy from table <strong>{decodedName}</strong>?
        </Box>
      </Modal>
    </ContentLayout>
  );
}
