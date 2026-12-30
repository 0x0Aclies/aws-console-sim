import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import ButtonDropdown from '@cloudscape-design/components/button-dropdown';
import Checkbox from '@cloudscape-design/components/checkbox';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import KeyValuePairs from '@cloudscape-design/components/key-value-pairs';
import Modal from '@cloudscape-design/components/modal';
import Select, { type SelectProps } from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Spinner from '@cloudscape-design/components/spinner';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table from '@cloudscape-design/components/table';
import Tabs from '@cloudscape-design/components/tabs';
import TextFilter from '@cloudscape-design/components/text-filter';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { api } from '../../api/client';
import type {
  AccessDeniedDetail,
  RdsClusterItem,
  RdsInstanceExtended,
  RdsParameterGroupItem,
  RdsSnapshot,
  RdsTagsResponse,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';
import RdsTagEditor from './RdsTagEditor';
import {
  RDS_INSTANCE_CLASSES,
  fmtDate,
  getErrorMessage,
  isForbidden,
  rdsStatusType,
  rowsToTags,
  validateTagRows,
  type EditableTagRow,
  type TagsLoadStatus,
} from './rdsUtils';

const CLUSTER_ENGINES: SelectProps.Option[] = [
  { label: 'aurora-postgresql', value: 'aurora-postgresql', description: 'Aurora PostgreSQL-Compatible' },
  { label: 'aurora-mysql', value: 'aurora-mysql', description: 'Aurora MySQL-Compatible' },
];

export default function RdsPage({ mode }: { mode: 'databases' | 'snapshots' }) {
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  const { region, activePrincipal, refreshNonce, bumpRefresh, addFlash } = useConsole();

  const reqIdRef = useRef(0);
  const tagReqRef = useRef(0);
  const paramGroupReqRef = useRef(0);
  const tagSeqRef = useRef(1);

  const initialTab = searchParams.get('tab') === 'clusters' ? 'clusters' : 'instances';
  const [dbTab, setDbTab] = useState<'instances' | 'clusters'>(initialTab);

  useEffect(() => {
    const qTab = searchParams.get('tab');
    if (qTab === 'clusters' || qTab === 'instances') {
      setDbTab(qTab);
    }
  }, [searchParams]);

  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [pageError, setPageError] = useState<string | null>(null);
  const [instances, setInstances] = useState<RdsInstanceExtended[]>([]);
  const [clusters, setClusters] = useState<RdsClusterItem[]>([]);
  const [clustersDenied, setClustersDenied] = useState<AccessDeniedDetail | null>(null);
  const [clustersError, setClustersError] = useState<string | null>(null);
  const [clustersLoading, setClustersLoading] = useState(false);

  const [snapshots, setSnapshots] = useState<RdsSnapshot[]>([]);
  const [selectedInstances, setSelectedInstances] = useState<RdsInstanceExtended[]>([]);
  const [selectedClusters, setSelectedClusters] = useState<RdsClusterItem[]>([]);
  const [selectedSnapshots, setSelectedSnapshots] = useState<RdsSnapshot[]>([]);
  const [filter, setFilter] = useState('');
  const [clusterFilter, setClusterFilter] = useState('');
  const [loading, setLoading] = useState(false);
  const [activeTab, setActiveTab] = useState('connectivity');
  const [submitting, setSubmitting] = useState(false);

  // Parameter groups for Modify modal
  const [paramGroups, setParamGroups] = useState<RdsParameterGroupItem[]>([]);

  // Delete DB modal
  const [deleteDbOpen, setDeleteDbOpen] = useState(false);
  const [skipFinalSnap, setSkipFinalSnap] = useState(true);
  const [finalSnapId, setFinalSnapId] = useState('');

  // Modify DB modal
  const [modifyOpen, setModifyOpen] = useState(false);
  const [modClass, setModClass] = useState('db.t3.micro');
  const [modStorage, setModStorage] = useState('20');
  const [modBackupRetention, setModBackupRetention] = useState('7');
  const [modDeletionProtection, setModDeletionProtection] = useState(false);
  const [modPublicAccess, setModPublicAccess] = useState(false);
  const [modMultiAz, setModMultiAz] = useState(false);
  const [modParamGroup, setModParamGroup] = useState('');
  const [modApplyImmediately, setModApplyImmediately] = useState(true);
  const [modError, setModError] = useState<string | null>(null);

  // Fail-closed Tags modal for DB instance
  const [tagsOpen, setTagsOpen] = useState(false);
  const [tagsTargetDb, setTagsTargetDb] = useState('');
  const [tagsStatus, setTagsStatus] = useState<TagsLoadStatus>('idle');
  const [tagsRows, setTagsRows] = useState<EditableTagRow[]>([]);
  const [tagsDenied, setTagsDenied] = useState<AccessDeniedDetail | null>(null);
  const [tagsError, setTagsError] = useState<string | null>(null);
  const [tagsSaving, setTagsSaving] = useState(false);
  const [tagsValidationAttempted, setTagsValidationAttempted] = useState(false);

  // Create/Delete Aurora cluster modals
  const [createClusterOpen, setCreateClusterOpen] = useState(false);
  const [clusterIdInput, setClusterIdInput] = useState('');
  const [clusterEngine, setClusterEngine] = useState('aurora-postgresql');
  const [clusterDbName, setClusterDbName] = useState('appdb');
  const [clusterMasterUser, setClusterMasterUser] = useState('dbadmin');
  const [clusterMasterPass, setClusterMasterPass] = useState('');
  const [clusterEncrypted, setClusterEncrypted] = useState(true);
  const [clusterDeletionProtection, setClusterDeletionProtection] = useState(false);
  const [clusterCreateError, setClusterCreateError] = useState<string | null>(null);
  const [deleteClusterOpen, setDeleteClusterOpen] = useState(false);
  const [skipClusterFinalSnap, setSkipClusterFinalSnap] = useState(true);
  const [clusterFinalSnapId, setClusterFinalSnapId] = useState('');

  // Snapshot modals
  const [deleteSnapOpen, setDeleteSnapOpen] = useState(false);
  const [copySnapOpen, setCopySnapOpen] = useState(false);
  const [copySourceSnap, setCopySourceSnap] = useState<RdsSnapshot | null>(null);
  const [copyTargetId, setCopyTargetId] = useState('');
  const [copyTagsFlag, setCopyTagsFlag] = useState(true);
  const [copyError, setCopyError] = useState<string | null>(null);

  const [restoreOpen, setRestoreOpen] = useState(false);
  const [restoreSourceSnap, setRestoreSourceSnap] = useState<RdsSnapshot | null>(null);
  const [restoreDbId, setRestoreDbId] = useState('');
  const [restoreDbClass, setRestoreDbClass] = useState('db.t3.micro');
  const [restorePublic, setRestorePublic] = useState(false);
  const [restoreMultiAz, setRestoreMultiAz] = useState(false);
  const [restoreError, setRestoreError] = useState<string | null>(null);

  const activeDb = selectedInstances[0] || null;
  const tagValidation = useMemo(() => validateTagRows(tagsRows), [tagsRows]);

  const loadClusters = useCallback(async () => {
    const reqId = reqIdRef.current;
    setClustersLoading(true);
    setClustersDenied(null);
    setClustersError(null);
    try {
      const res = await api.get<{ clusters: RdsClusterItem[] }>('/api/services/rds/clusters');
      if (reqId !== reqIdRef.current) return;
      const list = res.clusters ?? [];
      setClusters(list);
      setSelectedClusters((prev) =>
        prev
          .map((p) => list.find((c) => c.dbClusterIdentifier === p.dbClusterIdentifier))
          .filter((c): c is RdsClusterItem => Boolean(c))
      );
    } catch (e: unknown) {
      if (reqId !== reqIdRef.current) return;
      setClusters([]);
      setSelectedClusters([]);
      if (isForbidden(e) && e.denied) {
        setClustersDenied(e.denied);
      } else {
        setClustersError(getErrorMessage(e, 'Failed to load DB clusters.'));
      }
    } finally {
      if (reqId === reqIdRef.current) setClustersLoading(false);
    }
  }, []);

  const loadData = useCallback(async () => {
    const reqId = ++reqIdRef.current;
    setLoading(true);
    setDenied(null);
    setPageError(null);
    try {
      if (mode === 'databases') {
        const res = await api.get<{ instances: RdsInstanceExtended[] }>(
          '/api/services/rds/instances'
        );
        if (reqId !== reqIdRef.current) return;
        const list = res.instances ?? [];
        setInstances(list);
        setSelectedInstances((prev) =>
          prev
            .map((p) => list.find((i) => i.dbInstanceIdentifier === p.dbInstanceIdentifier))
            .filter((i): i is RdsInstanceExtended => Boolean(i))
        );
        // Load clusters alongside instances
        void loadClusters();
      } else {
        const res = await api.get<{ snapshots: RdsSnapshot[] }>('/api/services/rds/snapshots');
        if (reqId !== reqIdRef.current) return;
        const list = res.snapshots ?? [];
        setSnapshots(list);
        setSelectedSnapshots((prev) =>
          prev
            .map((p) => list.find((s) => s.dbSnapshotIdentifier === p.dbSnapshotIdentifier))
            .filter((s): s is RdsSnapshot => Boolean(s))
        );
      }
    } catch (e: unknown) {
      if (reqId !== reqIdRef.current) return;
      if (mode === 'databases') {
        setInstances([]);
        setSelectedInstances([]);
      } else {
        setSnapshots([]);
        setSelectedSnapshots([]);
      }
      if (isForbidden(e) && e.denied) {
        setDenied(e.denied);
      } else {
        setPageError(getErrorMessage(e, `Failed to load RDS ${mode}.`));
      }
      if (mode === 'databases') {
        void loadClusters();
      }
    } finally {
      if (reqId === reqIdRef.current) setLoading(false);
    }
  }, [mode, loadClusters]);

  useEffect(() => {
    reqIdRef.current += 1;
    tagReqRef.current += 1;
    paramGroupReqRef.current += 1;
    setDenied(null);
    setPageError(null);
    setClustersDenied(null);
    setClustersError(null);
    setDeleteDbOpen(false);
    setModifyOpen(false);
    setTagsOpen(false);
    setTagsTargetDb('');
    setTagsStatus('idle');
    setTagsRows([]);
    setTagsDenied(null);
    setTagsError(null);
    setCreateClusterOpen(false);
    setClusterMasterPass('');
    setDeleteClusterOpen(false);
    setDeleteSnapOpen(false);
    setCopySnapOpen(false);
    setCopySourceSnap(null);
    setRestoreOpen(false);
    setRestoreSourceSnap(null);
    setInstances([]);
    setClusters([]);
    setSnapshots([]);
    setParamGroups([]);
    setSelectedInstances([]);
    setSelectedClusters([]);
    setSelectedSnapshots([]);
    setFilter('');
    setClusterFilter('');
    void loadData();
    return () => {
      reqIdRef.current += 1;
      tagReqRef.current += 1;
      paramGroupReqRef.current += 1;
      setClusterMasterPass('');
    };
  }, [mode, region, activePrincipal.arn, refreshNonce, loadData]);

  useEffect(() => {
    setActiveTab('connectivity');
  }, [activeDb?.dbInstanceIdentifier]);

  const filteredInstances = useMemo(() => {
    const q = filter.trim().toLowerCase();
    if (!q) return instances;
    return instances.filter(
      (i) =>
        i.dbInstanceIdentifier.toLowerCase().includes(q) ||
        i.engine.toLowerCase().includes(q) ||
        i.status.toLowerCase().includes(q)
    );
  }, [instances, filter]);

  const filteredClusters = useMemo(() => {
    const q = clusterFilter.trim().toLowerCase();
    if (!q) return clusters;
    return clusters.filter(
      (c) =>
        c.dbClusterIdentifier.toLowerCase().includes(q) ||
        c.engine.toLowerCase().includes(q) ||
        c.status.toLowerCase().includes(q)
    );
  }, [clusters, clusterFilter]);

  const filteredSnapshots = useMemo(() => {
    const q = filter.trim().toLowerCase();
    if (!q) return snapshots;
    return snapshots.filter(
      (s) =>
        s.dbSnapshotIdentifier.toLowerCase().includes(q) ||
        s.dbInstanceIdentifier.toLowerCase().includes(q) ||
        s.engine.toLowerCase().includes(q)
    );
  }, [snapshots, filter]);

  const handleDbAction = async (
    inst: RdsInstanceExtended,
    action: 'start' | 'stop' | 'reboot' | 'snapshot' | 'modify' | 'tags' | 'delete'
  ) => {
    if (action === 'snapshot') {
      navigate(`/rds/snapshots/create?db=${encodeURIComponent(inst.dbInstanceIdentifier)}`);
      return;
    }
    if (action === 'modify') {
      openModifyModal(inst);
      return;
    }
    if (action === 'tags') {
      openTagsModal(inst);
      return;
    }
    if (action === 'delete') {
      setSelectedInstances([inst]);
      setSkipFinalSnap(true);
      setFinalSnapId('');
      setDeleteDbOpen(true);
      return;
    }
    setDenied(null);
    setPageError(null);
    try {
      await api.post(
        `/api/services/rds/instances/${encodeURIComponent(inst.dbInstanceIdentifier)}/${action}`
      );
      addFlash({
        type: 'success',
        content: `Requested ${action} on ${inst.dbInstanceIdentifier}.`,
      });
      bumpRefresh();
    } catch (e: unknown) {
      if (isForbidden(e) && e.denied) setDenied(e.denied);
      else setPageError(getErrorMessage(e, `DB ${action} failed.`));
    }
  };

  const openModifyModal = (inst: RdsInstanceExtended) => {
    setSelectedInstances([inst]);
    setModClass(inst.dbInstanceClass || 'db.t3.micro');
    setModStorage(String(inst.allocatedStorage || 20));
    setModBackupRetention(String(inst.backupRetentionPeriod ?? 0));
    setModDeletionProtection(Boolean(inst.deletionProtection));
    setModPublicAccess(Boolean(inst.publiclyAccessible));
    setModMultiAz(Boolean(inst.multiAz));
    setModParamGroup(inst.dbParameterGroups?.[0]?.dbParameterGroupName ?? '');
    setModApplyImmediately(true);
    setModError(null);
    setModifyOpen(true);
    const reqId = reqIdRef.current;
    const pgReqId = ++paramGroupReqRef.current;
    setParamGroups([]);
    api
      .get<{ parameterGroups: RdsParameterGroupItem[] }>('/api/services/rds/parameter-groups')
      .then((res) => {
        if (reqId !== reqIdRef.current || pgReqId !== paramGroupReqRef.current) return;
        setParamGroups(res.parameterGroups ?? []);
      })
      .catch(() => {
        if (reqId !== reqIdRef.current || pgReqId !== paramGroupReqRef.current) return;
        setParamGroups([]);
      });
  };

  const handleSaveModify = async () => {
    if (!activeDb) return;
    setModError(null);
    const storageNum = Number(modStorage.trim());
    const retentionNum = Number(modBackupRetention.trim());
    if (!Number.isInteger(storageNum) || storageNum < 5 || storageNum > 65536) {
      setModError('Allocated storage must be an integer between 5 and 65536 GiB.');
      return;
    }
    if (!Number.isInteger(retentionNum) || retentionNum < 0 || retentionNum > 35) {
      setModError('Backup retention period must be an integer between 0 and 35 days.');
      return;
    }

    const reqId = reqIdRef.current;
    setSubmitting(true);
    try {
      const payload: Record<string, unknown> = {
        dbInstanceClass: modClass,
        allocatedStorage: storageNum,
        backupRetentionPeriod: retentionNum,
        deletionProtection: modDeletionProtection,
        publiclyAccessible: modPublicAccess,
        multiAz: modMultiAz,
        applyImmediately: modApplyImmediately,
      };
      if (modParamGroup.trim()) {
        payload.dbParameterGroupName = modParamGroup.trim();
      }
      await api.put(
        `/api/services/rds/instances/${encodeURIComponent(activeDb.dbInstanceIdentifier)}`,
        payload
      );
      if (reqId !== reqIdRef.current) return;
      addFlash({
        type: 'success',
        content: `Modified DB instance ${activeDb.dbInstanceIdentifier}.`,
      });
      setModifyOpen(false);
      bumpRefresh();
    } catch (e: unknown) {
      if (reqId !== reqIdRef.current) return;
      if (isForbidden(e) && e.denied) {
        setModifyOpen(false);
        setDenied(e.denied);
      } else {
        setModError(getErrorMessage(e, 'Failed to modify DB instance.'));
      }
    } finally {
      if (reqId === reqIdRef.current) setSubmitting(false);
    }
  };

  const openTagsModal = (inst: RdsInstanceExtended) => {
    const req = ++tagReqRef.current;
    setTagsTargetDb(inst.dbInstanceIdentifier);
    setTagsStatus('loading');
    setTagsRows([]);
    setTagsDenied(null);
    setTagsError(null);
    setTagsValidationAttempted(false);
    setTagsOpen(true);

    api
      .get<RdsTagsResponse>(
        `/api/services/rds/instances/${encodeURIComponent(inst.dbInstanceIdentifier)}/tags`
      )
      .then((res) => {
        if (req !== tagReqRef.current) return;
        const rows: EditableTagRow[] = (res.tags ?? []).map((t) => ({
          id: `db-tag-${tagSeqRef.current++}`,
          Key: t.Key,
          Value: t.Value,
        }));
        setTagsRows(rows);
        setTagsStatus('loaded');
      })
      .catch((e: unknown) => {
        if (req !== tagReqRef.current) return;
        if (isForbidden(e) && e.denied) {
          setTagsDenied(e.denied);
          setTagsStatus('denied');
        } else {
          setTagsError(getErrorMessage(e, 'Failed to load tags. Saving is disabled to prevent accidental overwrite.'));
          setTagsStatus('error');
        }
      });
  };

  const handleSaveTags = async () => {
    // Fail-closed guard: NEVER overwrite tags unless loaded cleanly
    if (tagsStatus !== 'loaded') return;
    setTagsValidationAttempted(true);
    setTagsError(null);
    setTagsDenied(null);
    if (!tagValidation.isValid) {
      setTagsError(tagValidation.summaryErrors.join(' '));
      return;
    }

    const req = tagReqRef.current;
    setTagsSaving(true);
    try {
      await api.put(
        `/api/services/rds/instances/${encodeURIComponent(tagsTargetDb)}/tags`,
        { tags: rowsToTags(tagsRows) }
      );
      if (req !== tagReqRef.current) return;
      addFlash({
        type: 'success',
        content: `Saved ${tagsRows.length} tag(s) on ${tagsTargetDb}.`,
      });
      setTagsOpen(false);
      bumpRefresh();
    } catch (e: unknown) {
      if (req !== tagReqRef.current) return;
      if (isForbidden(e) && e.denied) {
        setTagsDenied(e.denied);
      } else {
        setTagsError(getErrorMessage(e, 'Failed to save tags.'));
      }
    } finally {
      if (req === tagReqRef.current) setTagsSaving(false);
    }
  };

  const handleDeleteDb = async () => {
    if (selectedInstances.length === 0) return;
    if (!skipFinalSnap && (selectedInstances.length !== 1 || !finalSnapId.trim())) {
      setPageError('Provide a final snapshot identifier (supported for single-instance delete).');
      return;
    }
    const reqId = reqIdRef.current;
    setSubmitting(true);
    setDenied(null);
    let deleted = 0;
    try {
      for (const inst of selectedInstances) {
        const qs = new URLSearchParams({
          skipFinalSnapshot: skipFinalSnap ? 'true' : 'false',
        });
        if (!skipFinalSnap && finalSnapId.trim()) {
          qs.set('finalDBSnapshotIdentifier', finalSnapId.trim());
        }
        await api.delete(
          `/api/services/rds/instances/${encodeURIComponent(inst.dbInstanceIdentifier)}?${qs.toString()}`
        );
        deleted += 1;
      }
      if (reqId !== reqIdRef.current) return;
      addFlash({
        type: 'success',
        content: `Deleted ${deleted} DB instance${deleted === 1 ? '' : 's'}.`,
      });
      setDeleteDbOpen(false);
      setFinalSnapId('');
      setSkipFinalSnap(true);
      setSelectedInstances([]);
      bumpRefresh();
    } catch (e: unknown) {
      if (reqId !== reqIdRef.current) return;
      setDeleteDbOpen(false);
      if (isForbidden(e) && e.denied) setDenied(e.denied);
      else setPageError(getErrorMessage(e, 'Delete DB failed.'));
      if (deleted > 0) bumpRefresh();
    } finally {
      if (reqId === reqIdRef.current) setSubmitting(false);
    }
  };

  const handleCreateCluster = async () => {
    setClusterCreateError(null);
    if (!clusterIdInput.trim() || !clusterMasterUser.trim() || clusterMasterPass.length < 8) {
      setClusterCreateError('Cluster identifier, master username, and password (min 8 chars) are required.');
      return;
    }
    const reqId = reqIdRef.current;
    setSubmitting(true);
    try {
      const payload: Record<string, unknown> = {
        dbClusterIdentifier: clusterIdInput.trim(),
        engine: clusterEngine,
        masterUsername: clusterMasterUser.trim(),
        masterUserPassword: clusterMasterPass,
        storageEncrypted: clusterEncrypted,
        deletionProtection: clusterDeletionProtection,
      };
      if (clusterDbName.trim()) payload.databaseName = clusterDbName.trim();
      const created = await api.post<RdsClusterItem>('/api/services/rds/clusters', payload);
      if (reqId !== reqIdRef.current) return;
      setClusterMasterPass('');
      addFlash({
        type: 'success',
        content: `Created Aurora cluster ${created.dbClusterIdentifier}.`,
      });
      setCreateClusterOpen(false);
      setClusterIdInput('');
      bumpRefresh();
    } catch (e: unknown) {
      if (reqId !== reqIdRef.current) return;
      if (isForbidden(e) && e.denied) {
        setClusterMasterPass('');
        setCreateClusterOpen(false);
        setClustersDenied(e.denied);
      } else {
        setClusterCreateError(getErrorMessage(e, 'Failed to create Aurora cluster.'));
      }
    } finally {
      if (reqId === reqIdRef.current) setSubmitting(false);
    }
  };

  const handleDeleteClusters = async () => {
    if (selectedClusters.length === 0) return;
    if (!skipClusterFinalSnap && (selectedClusters.length !== 1 || !clusterFinalSnapId.trim())) {
      setClustersError('Provide a final snapshot identifier for single-cluster delete.');
      return;
    }
    const reqId = reqIdRef.current;
    setSubmitting(true);
    setClustersDenied(null);
    let deleted = 0;
    try {
      for (const c of selectedClusters) {
        const qs = new URLSearchParams({
          skipFinalSnapshot: skipClusterFinalSnap ? 'true' : 'false',
        });
        if (!skipClusterFinalSnap && clusterFinalSnapId.trim()) {
          qs.set('finalDBSnapshotIdentifier', clusterFinalSnapId.trim());
        }
        await api.delete(
          `/api/services/rds/clusters/${encodeURIComponent(c.dbClusterIdentifier)}?${qs.toString()}`
        );
        deleted += 1;
      }
      if (reqId !== reqIdRef.current) return;
      addFlash({
        type: 'success',
        content: `Deleted ${deleted} DB cluster${deleted === 1 ? '' : 's'}.`,
      });
      setDeleteClusterOpen(false);
      setClusterFinalSnapId('');
      setSelectedClusters([]);
      bumpRefresh();
    } catch (e: unknown) {
      if (reqId !== reqIdRef.current) return;
      setDeleteClusterOpen(false);
      if (isForbidden(e) && e.denied) setClustersDenied(e.denied);
      else setClustersError(getErrorMessage(e, 'Failed to delete DB cluster.'));
      if (deleted > 0) bumpRefresh();
    } finally {
      if (reqId === reqIdRef.current) setSubmitting(false);
    }
  };

  const handleDeleteSnapshots = async () => {
    if (selectedSnapshots.length === 0) return;
    const reqId = reqIdRef.current;
    setSubmitting(true);
    setDenied(null);
    let deleted = 0;
    try {
      for (const s of selectedSnapshots) {
        await api.delete(
          `/api/services/rds/snapshots/${encodeURIComponent(s.dbSnapshotIdentifier)}`
        );
        deleted += 1;
      }
      if (reqId !== reqIdRef.current) return;
      addFlash({
        type: 'success',
        content: `Deleted ${deleted} snapshot${deleted === 1 ? '' : 's'}.`,
      });
      setDeleteSnapOpen(false);
      setSelectedSnapshots([]);
      bumpRefresh();
    } catch (e: unknown) {
      if (reqId !== reqIdRef.current) return;
      setDeleteSnapOpen(false);
      if (isForbidden(e) && e.denied) setDenied(e.denied);
      else setPageError(getErrorMessage(e, 'Delete snapshot failed.'));
      if (deleted > 0) bumpRefresh();
    } finally {
      if (reqId === reqIdRef.current) setSubmitting(false);
    }
  };

  const openCopyModal = (snap: RdsSnapshot) => {
    setCopySourceSnap(snap);
    setCopyTargetId(`${snap.dbSnapshotIdentifier}-copy`);
    setCopyTagsFlag(true);
    setCopyError(null);
    setCopySnapOpen(true);
  };

  const handleCopySnapshot = async () => {
    if (!copySourceSnap) return;
    if (!copyTargetId.trim()) {
      setCopyError('Target snapshot identifier is required.');
      return;
    }
    const reqId = reqIdRef.current;
    setSubmitting(true);
    setCopyError(null);
    try {
      const copied = await api.post<RdsSnapshot>(
        `/api/services/rds/snapshots/${encodeURIComponent(copySourceSnap.dbSnapshotIdentifier)}/copy`,
        {
          targetDBSnapshotIdentifier: copyTargetId.trim(),
          copyTags: copyTagsFlag,
        }
      );
      if (reqId !== reqIdRef.current) return;
      addFlash({
        type: 'success',
        content: `Copied snapshot to ${copied.dbSnapshotIdentifier || copyTargetId.trim()}.`,
      });
      setCopySnapOpen(false);
      bumpRefresh();
    } catch (e: unknown) {
      if (reqId !== reqIdRef.current) return;
      if (isForbidden(e) && e.denied) {
        setCopySnapOpen(false);
        setDenied(e.denied);
      } else {
        setCopyError(getErrorMessage(e, 'Failed to copy snapshot.'));
      }
    } finally {
      if (reqId === reqIdRef.current) setSubmitting(false);
    }
  };

  const openRestoreModal = (snap: RdsSnapshot) => {
    setRestoreSourceSnap(snap);
    setRestoreDbId(`${snap.dbInstanceIdentifier || 'restored'}-restored`);
    setRestoreDbClass('db.t3.micro');
    setRestorePublic(false);
    setRestoreMultiAz(false);
    setRestoreError(null);
    setRestoreOpen(true);
  };

  const handleRestoreSnapshot = async () => {
    if (!restoreSourceSnap) return;
    if (!restoreDbId.trim()) {
      setRestoreError('Target DB instance identifier is required.');
      return;
    }
    const reqId = reqIdRef.current;
    setSubmitting(true);
    setRestoreError(null);
    try {
      const restored = await api.post<RdsInstanceExtended>(
        `/api/services/rds/snapshots/${encodeURIComponent(restoreSourceSnap.dbSnapshotIdentifier)}/restore`,
        {
          dbInstanceIdentifier: restoreDbId.trim(),
          dbInstanceClass: restoreDbClass,
          publiclyAccessible: restorePublic,
          multiAz: restoreMultiAz,
        }
      );
      if (reqId !== reqIdRef.current) return;
      addFlash({
        type: 'success',
        content: `Restored DB instance ${restored.dbInstanceIdentifier || restoreDbId.trim()} from snapshot ${restoreSourceSnap.dbSnapshotIdentifier}.`,
      });
      setRestoreOpen(false);
      navigate('/rds/databases');
      bumpRefresh();
    } catch (e: unknown) {
      if (reqId !== reqIdRef.current) return;
      if (isForbidden(e) && e.denied) {
        setRestoreOpen(false);
        setDenied(e.denied);
      } else {
        setRestoreError(getErrorMessage(e, 'Failed to restore DB instance from snapshot.'));
      }
    } finally {
      if (reqId === reqIdRef.current) setSubmitting(false);
    }
  };

  const paramGroupOptions: SelectProps.Option[] = useMemo(
    () => [
      { label: '(keep current)', value: '' },
      ...paramGroups.map((pg) => ({
        label: `${pg.dbParameterGroupName} (${pg.dbParameterGroupFamily})`,
        value: pg.dbParameterGroupName,
      })),
    ],
    [paramGroups]
  );

  if (mode === 'snapshots') {
    const activeSnap = selectedSnapshots[0] || null;
    return (
      <ContentLayout
        header={
          <Header
            variant="h1"
            description={`Region: ${region} • State & metadata simulation (no real database VM)`}
            counter={`(${snapshots.length})`}
            actions={
              <SpaceBetween direction="horizontal" size="xs">
                <Button wrapText={false} onClick={() => void loadData()} loading={loading}>
                  Refresh
                </Button>
                <Button
                  wrapText={false}
                  disabled={!activeSnap}
                  onClick={() => activeSnap && openCopyModal(activeSnap)}
                >
                  Copy snapshot
                </Button>
                <Button
                  wrapText={false}
                  disabled={!activeSnap}
                  onClick={() => activeSnap && openRestoreModal(activeSnap)}
                >
                  Restore snapshot
                </Button>
                <Button
                  wrapText={false}
                  disabled={selectedSnapshots.length === 0}
                  onClick={() => setDeleteSnapOpen(true)}
                >
                  Delete ({selectedSnapshots.length})
                </Button>
                <Button
                  variant="primary"
                  wrapText={false}
                  onClick={() => navigate('/rds/snapshots/create')}
                >
                  Take snapshot
                </Button>
              </SpaceBetween>
            }
          >
            <span className="sim-service-heading">
              <ServiceIcon serviceId="rds" size={26} />
              <span>DB snapshots</span>
              <Badge color="blue">Modeled</Badge>
            </span>
          </Header>
        }
      >
        <SpaceBetween size="l">
          <Alert type="info" header="Modeled simulation — metadata only">
            RDS instances and snapshots are state-modeled with live IAM enforcement and CloudTrail
            auditing. No live PostgreSQL, MySQL, or MariaDB server process is running.
          </Alert>

          {denied && <AccessDeniedAlert denied={denied} />}
          {pageError && (
            <Alert type="error" dismissible onDismiss={() => setPageError(null)}>
              {pageError}
            </Alert>
          )}

          <Table
            loading={loading}
            loadingText="Loading DB snapshots..."
            selectionType="multi"
            selectedItems={selectedSnapshots}
            onSelectionChange={({ detail: d }) => setSelectedSnapshots(d.selectedItems)}
            trackBy="dbSnapshotIdentifier"
            items={filteredSnapshots}
            empty={
              <Box textAlign="center" padding="l">
                <SpaceBetween size="s">
                  <b>No DB snapshots in {region}</b>
                  <Button
                    variant="primary"
                    wrapText={false}
                    onClick={() => navigate('/rds/snapshots/create')}
                  >
                    Take snapshot
                  </Button>
                </SpaceBetween>
              </Box>
            }
            filter={
              <TextFilter
                filteringText={filter}
                onChange={({ detail: d }) => setFilter(d.filteringText)}
                filteringPlaceholder="Filter snapshots"
              />
            }
            columnDefinitions={[
              {
                id: 'id',
                header: 'Snapshot identifier',
                minWidth: 200,
                cell: (s) => <code>{s.dbSnapshotIdentifier}</code>,
                sortingField: 'dbSnapshotIdentifier',
              },
              {
                id: 'db',
                header: 'DB identifier',
                minWidth: 160,
                cell: (s) => <code>{s.dbInstanceIdentifier}</code>,
              },
              {
                id: 'status',
                header: 'Status',
                minWidth: 130,
                cell: (s) => (
                  <span className="sim-rds-nowrap">
                    <StatusIndicator type={rdsStatusType(s.status)}>
                      {s.status}
                    </StatusIndicator>
                  </span>
                ),
              },
              {
                id: 'engine',
                header: 'Engine',
                minWidth: 140,
                cell: (s) => (
                  <span className="sim-rds-nowrap">
                    {`${s.engine}${s.engineVersion ? ` ${s.engineVersion}` : ''}`}
                  </span>
                ),
              },
              {
                id: 'storage',
                header: 'Allocated storage',
                minWidth: 120,
                cell: (s) => <span className="sim-rds-nowrap">{s.allocatedStorage} GiB</span>,
              },
              {
                id: 'type',
                header: 'Type',
                minWidth: 100,
                cell: (s) => <span className="sim-rds-nowrap">{s.snapshotType || 'manual'}</span>,
              },
              {
                id: 'encrypted',
                header: 'Encrypted',
                minWidth: 100,
                cell: (s) => <span className="sim-rds-nowrap">{s.encrypted ? 'Yes' : 'No'}</span>,
              },
              {
                id: 'created',
                header: 'Created',
                minWidth: 170,
                cell: (s) => (
                  <span className="sim-rds-nowrap">{fmtDate(s.snapshotCreateTime)}</span>
                ),
              },
              {
                id: 'actions',
                header: 'Actions',
                minWidth: 210,
                cell: (s) => (
                  <div className="sim-rds-action-cell">
                    <Button wrapText={false} onClick={() => openCopyModal(s)}>
                      Copy
                    </Button>
                    <Button wrapText={false} onClick={() => openRestoreModal(s)}>
                      Restore
                    </Button>
                  </div>
                ),
              },
            ]}
          />
        </SpaceBetween>

        {/* Copy Snapshot Modal */}
        <Modal
          visible={copySnapOpen}
          onDismiss={() => setCopySnapOpen(false)}
          header="Copy DB snapshot"
          footer={
            <Box float="right">
              <SpaceBetween direction="horizontal" size="xs">
                <Button wrapText={false} disabled={submitting} onClick={() => setCopySnapOpen(false)}>
                  Cancel
                </Button>
                <Button
                  variant="primary"
                  wrapText={false}
                  loading={submitting}
                  onClick={() => void handleCopySnapshot()}
                >
                  Copy snapshot
                </Button>
              </SpaceBetween>
            </Box>
          }
        >
          <SpaceBetween size="m">
            {copyError && <Alert type="error">{copyError}</Alert>}
            <FormField label="Source snapshot">
              <Input value={copySourceSnap?.dbSnapshotIdentifier || ''} disabled />
            </FormField>
            <FormField label="Target snapshot identifier">
              <Input
                value={copyTargetId}
                disabled={submitting}
                onChange={({ detail }) => setCopyTargetId(detail.value)}
              />
            </FormField>
            <Checkbox
              checked={copyTagsFlag}
              disabled={submitting}
              onChange={({ detail }) => setCopyTagsFlag(detail.checked)}
            >
              Copy tags to target snapshot
            </Checkbox>
          </SpaceBetween>
        </Modal>

        {/* Restore DB Instance Modal */}
        <Modal
          visible={restoreOpen}
          onDismiss={() => setRestoreOpen(false)}
          header="Restore DB instance from snapshot"
          footer={
            <Box float="right">
              <SpaceBetween direction="horizontal" size="xs">
                <Button wrapText={false} disabled={submitting} onClick={() => setRestoreOpen(false)}>
                  Cancel
                </Button>
                <Button
                  variant="primary"
                  wrapText={false}
                  loading={submitting}
                  onClick={() => void handleRestoreSnapshot()}
                >
                  Restore DB instance
                </Button>
              </SpaceBetween>
            </Box>
          }
        >
          <SpaceBetween size="m">
            {restoreError && <Alert type="error">{restoreError}</Alert>}
            <FormField label="Source snapshot">
              <Input value={restoreSourceSnap?.dbSnapshotIdentifier || ''} disabled />
            </FormField>
            <FormField label="New DB instance identifier">
              <Input
                value={restoreDbId}
                disabled={submitting}
                onChange={({ detail }) => setRestoreDbId(detail.value)}
              />
            </FormField>
            <FormField label="DB instance class">
              <Select
                disabled={submitting}
                selectedOption={
                  RDS_INSTANCE_CLASSES.find((o) => o.value === restoreDbClass) ||
                  RDS_INSTANCE_CLASSES[0]
                }
                onChange={({ detail }) => {
                  if (detail.selectedOption.value) setRestoreDbClass(detail.selectedOption.value);
                }}
                options={RDS_INSTANCE_CLASSES}
              />
            </FormField>
            <Checkbox
              checked={restorePublic}
              disabled={submitting}
              onChange={({ detail }) => setRestorePublic(detail.checked)}
            >
              Publicly accessible
            </Checkbox>
            <Checkbox
              checked={restoreMultiAz}
              disabled={submitting}
              onChange={({ detail }) => setRestoreMultiAz(detail.checked)}
            >
              Multi-AZ deployment
            </Checkbox>
          </SpaceBetween>
        </Modal>

        <Modal
          visible={deleteSnapOpen}
          onDismiss={() => setDeleteSnapOpen(false)}
          header="Delete DB snapshots"
          footer={
            <Box float="right">
              <SpaceBetween direction="horizontal" size="xs">
                <Button wrapText={false} onClick={() => setDeleteSnapOpen(false)}>
                  Cancel
                </Button>
                <Button
                  variant="primary"
                  wrapText={false}
                  loading={submitting}
                  onClick={() => void handleDeleteSnapshots()}
                >
                  Delete
                </Button>
              </SpaceBetween>
            </Box>
          }
        >
          <Box>
            Delete <strong>{selectedSnapshots.length}</strong> snapshot(s)?{' '}
            {selectedSnapshots.map((s) => s.dbSnapshotIdentifier).join(', ')}
          </Box>
        </Modal>
      </ContentLayout>
    );
  }

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} • State & metadata simulation (no real Postgres/MySQL VM)`}
          actions={
            <SpaceBetween direction="horizontal" size="xs">
              <Button wrapText={false} onClick={() => void loadData()} loading={loading || clustersLoading}>
                Refresh
              </Button>
              {dbTab === 'clusters' ? (
                <Button
                  variant="primary"
                  wrapText={false}
                  onClick={() => {
                    setClusterCreateError(null);
                    setClusterMasterPass('');
                    setCreateClusterOpen(true);
                  }}
                >
                  Create cluster
                </Button>
              ) : (
                <Button
                  variant="primary"
                  wrapText={false}
                  onClick={() => navigate('/rds/databases/create')}
                >
                  Create database
                </Button>
              )}
            </SpaceBetween>
          }
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="rds" size={26} />
            <span>Databases</span>
            <Badge color="blue">Modeled</Badge>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="l">
        <Alert type="info" header="Modeled simulation — metadata only">
          RDS instances and Aurora clusters are state-modeled with live IAM evaluation and
          CloudTrail auditing. Passwords are never logged to CloudTrail and are cleared from the
          browser immediately upon submit. No live database VM is launched.
        </Alert>

        <Tabs
          activeTabId={dbTab}
          onChange={({ detail }) => {
            const next = detail.activeTabId === 'clusters' ? 'clusters' : 'instances';
            setDbTab(next);
            setSearchParams(next === 'clusters' ? { tab: 'clusters' } : {});
          }}
          tabs={[
            {
              id: 'instances',
              label: `DB instances (${instances.length})`,
              content: (
                <SpaceBetween size="l">
                  {denied && <AccessDeniedAlert denied={denied} />}
                  {pageError && (
                    <Alert type="error" dismissible onDismiss={() => setPageError(null)}>
                      {pageError}
                    </Alert>
                  )}

                  <Table
                    loading={loading}
                    loadingText="Loading DB instances..."
                    selectionType="multi"
                    selectedItems={selectedInstances}
                    onSelectionChange={({ detail: d }) => setSelectedInstances(d.selectedItems)}
                    trackBy="dbInstanceIdentifier"
                    items={filteredInstances}
                    header={
                      <Header
                        variant="h2"
                        counter={`(${instances.length})`}
                        actions={
                          <SpaceBetween direction="horizontal" size="xs">
                            <Button
                              wrapText={false}
                              disabled={!activeDb}
                              onClick={() => activeDb && openModifyModal(activeDb)}
                            >
                              Modify
                            </Button>
                            <ButtonDropdown
                              disabled={!activeDb}
                              items={[
                                { id: 'start', text: 'Start' },
                                { id: 'stop', text: 'Stop' },
                                { id: 'reboot', text: 'Reboot' },
                                { id: 'snapshot', text: 'Take snapshot' },
                                { id: 'tags', text: 'Manage tags' },
                                { id: 'delete', text: 'Delete' },
                              ]}
                              onItemClick={({ detail: d }) => {
                                if (!activeDb) return;
                                void handleDbAction(
                                  activeDb,
                                  d.id as
                                    | 'start'
                                    | 'stop'
                                    | 'reboot'
                                    | 'snapshot'
                                    | 'tags'
                                    | 'delete'
                                );
                              }}
                            >
                              Actions
                            </ButtonDropdown>
                            <Button
                              wrapText={false}
                              disabled={selectedInstances.length === 0}
                              onClick={() => {
                                setSkipFinalSnap(true);
                                setFinalSnapId('');
                                setDeleteDbOpen(true);
                              }}
                            >
                              Delete ({selectedInstances.length})
                            </Button>
                          </SpaceBetween>
                        }
                      >
                        DB instances
                      </Header>
                    }
                    empty={
                      <Box textAlign="center" padding="l">
                        <SpaceBetween size="s">
                          <b>No DB instances in {region}</b>
                          <Button
                            variant="primary"
                            wrapText={false}
                            onClick={() => navigate('/rds/databases/create')}
                          >
                            Create database
                          </Button>
                        </SpaceBetween>
                      </Box>
                    }
                    filter={
                      <TextFilter
                        filteringText={filter}
                        onChange={({ detail: d }) => setFilter(d.filteringText)}
                        filteringPlaceholder="Filter databases by identifier, engine, or status"
                      />
                    }
                    columnDefinitions={[
                      {
                        id: 'id',
                        header: 'DB identifier',
                        minWidth: 145,
                        width: 185,
                        cell: (d) => (
                          <span
                            title={d.dbInstanceIdentifier}
                            style={{
                              display: 'block',
                              maxWidth: 165,
                              overflow: 'hidden',
                              textOverflow: 'ellipsis',
                              whiteSpace: 'nowrap',
                            }}
                          >
                            <code>{d.dbInstanceIdentifier}</code>
                          </span>
                        ),
                        sortingField: 'dbInstanceIdentifier',
                      },
                      {
                        id: 'status',
                        header: 'Status',
                        minWidth: 112,
                        width: 122,
                        cell: (d) => (
                          <span className="sim-rds-nowrap">
                            <StatusIndicator type={rdsStatusType(d.status)}>
                              {d.status}
                            </StatusIndicator>
                          </span>
                        ),
                        sortingField: 'status',
                      },
                      {
                        id: 'engine',
                        header: 'Engine',
                        minWidth: 118,
                        width: 142,
                        cell: (d) => {
                          const label = `${d.engine}${d.engineVersion ? ` ${d.engineVersion}` : ''}`;
                          return (
                            <span
                              title={label}
                              style={{
                                display: 'block',
                                maxWidth: 130,
                                overflow: 'hidden',
                                textOverflow: 'ellipsis',
                                whiteSpace: 'nowrap',
                              }}
                            >
                              {label}
                            </span>
                          );
                        },
                        sortingField: 'engine',
                      },
                      {
                        id: 'size',
                        header: 'Class / Size',
                        minWidth: 148,
                        width: 170,
                        cell: (d) => (
                          <div>
                            <div className="sim-rds-nowrap">
                              {`${d.dbInstanceClass} • ${d.allocatedStorage} GiB`}
                            </div>
                            <Box fontSize="body-s" color="text-body-secondary">
                              {d.multiAz ? 'Multi-AZ' : 'Single-AZ'}
                            </Box>
                          </div>
                        ),
                      },
                      {
                        id: 'public',
                        header: 'Public',
                        minWidth: 78,
                        width: 86,
                        cell: (d) => (
                          <span className="sim-rds-nowrap">
                            {d.publiclyAccessible ? (
                              <StatusIndicator type="warning">Yes</StatusIndicator>
                            ) : (
                              <StatusIndicator type="success">No</StatusIndicator>
                            )}
                          </span>
                        ),
                      },
                      {
                        id: 'encrypted',
                        header: 'Encrypted',
                        minWidth: 92,
                        width: 100,
                        cell: (d) => (
                          <span className="sim-rds-nowrap">
                            {d.storageEncrypted ? (
                              <StatusIndicator type="success">Yes</StatusIndicator>
                            ) : (
                              <StatusIndicator type="warning">No</StatusIndicator>
                            )}
                          </span>
                        ),
                      },
                      {
                        id: 'actions',
                        header: 'Actions',
                        minWidth: 144,
                        width: 152,
                        cell: (d) => (
                          <div className="sim-rds-action-cell">
                            <Button wrapText={false} onClick={() => openModifyModal(d)}>
                              Modify
                            </Button>
                            <ButtonDropdown
                              variant="icon"
                              expandToViewport
                              ariaLabel={`More actions for ${d.dbInstanceIdentifier}`}
                              items={[
                                { id: 'tags', text: 'Manage tags' },
                                { id: 'snapshot', text: 'Take snapshot' },
                                { id: 'start', text: 'Start' },
                                { id: 'stop', text: 'Stop' },
                                { id: 'reboot', text: 'Reboot' },
                                { id: 'delete', text: 'Delete' },
                              ]}
                              onItemClick={({ detail: item }) => {
                                void handleDbAction(
                                  d,
                                  item.id as
                                    | 'start'
                                    | 'stop'
                                    | 'reboot'
                                    | 'snapshot'
                                    | 'tags'
                                    | 'delete'
                                );
                              }}
                            />
                          </div>
                        ),
                      },
                    ]}
                  />

                  {activeDb && (
                    <Container
                      header={
                        <Header variant="h2" description={activeDb.arn}>
                          {activeDb.dbInstanceIdentifier}
                        </Header>
                      }
                    >
                      <Tabs
                        activeTabId={activeTab}
                        onChange={({ detail: d }) => setActiveTab(d.activeTabId)}
                        tabs={[
                          {
                            id: 'connectivity',
                            label: 'Connectivity & security',
                            content: (
                              <KeyValuePairs
                                columns={3}
                                items={[
                                  {
                                    label: 'Endpoint',
                                    value: activeDb.endpoint?.address
                                      ? <code>{activeDb.endpoint.address}</code>
                                      : '—',
                                  },
                                  { label: 'Port', value: activeDb.endpoint?.port ?? '—' },
                                  {
                                    label: 'Publicly accessible',
                                    value: activeDb.publiclyAccessible ? 'Yes' : 'No',
                                  },
                                  { label: 'Availability Zone', value: activeDb.availabilityZone || '—' },
                                  {
                                    label: 'Subnet group',
                                    value: activeDb.dbSubnetGroupName || 'default',
                                  },
                                  {
                                    label: 'VPC security groups',
                                    value:
                                      activeDb.vpcSecurityGroupIds.length > 0
                                        ? activeDb.vpcSecurityGroupIds.join(', ')
                                        : 'default',
                                  },
                                  { label: 'ARN', value: <code>{activeDb.arn}</code> },
                                ]}
                              />
                            ),
                          },
                          {
                            id: 'configuration',
                            label: 'Configuration',
                            content: (
                              <KeyValuePairs
                                columns={3}
                                items={[
                                  {
                                    label: 'Engine & version',
                                    value: `${activeDb.engine}${activeDb.engineVersion ? ` ${activeDb.engineVersion}` : ''}`,
                                  },
                                  { label: 'Instance class', value: activeDb.dbInstanceClass },
                                  {
                                    label: 'Storage',
                                    value: `${activeDb.allocatedStorage} GiB (${activeDb.storageType || 'gp2'})`,
                                  },
                                  { label: 'Master username', value: activeDb.masterUsername || '—' },
                                  { label: 'Initial DB name', value: activeDb.dbName || '—' },
                                  { label: 'Multi-AZ', value: activeDb.multiAz ? 'Enabled' : 'Disabled' },
                                  {
                                    label: 'Parameter group(s)',
                                    value:
                                      activeDb.dbParameterGroups &&
                                      activeDb.dbParameterGroups.length > 0
                                        ? activeDb.dbParameterGroups
                                            .map((pg) => pg.dbParameterGroupName)
                                            .filter(Boolean)
                                            .join(', ')
                                        : '—',
                                  },
                                  {
                                    label: 'Backup retention',
                                    value: `${activeDb.backupRetentionPeriod} day(s)`,
                                  },
                                  {
                                    label: 'Deletion protection',
                                    value: activeDb.deletionProtection ? 'Enabled' : 'Disabled',
                                  },
                                  { label: 'Created time', value: fmtDate(activeDb.instanceCreateTime) },
                                ]}
                              />
                            ),
                          },
                          {
                            id: 'encryption',
                            label: 'Encryption',
                            content: (
                              <KeyValuePairs
                                columns={2}
                                items={[
                                  {
                                    label: 'Storage encryption',
                                    value: activeDb.storageEncrypted ? (
                                      <StatusIndicator type="success">Enabled</StatusIndicator>
                                    ) : (
                                      <StatusIndicator type="warning">Disabled</StatusIndicator>
                                    ),
                                  },
                                  {
                                    label: 'KMS key ID',
                                    value: activeDb.storageEncrypted
                                      ? activeDb.kmsKeyId
                                        ? <code>{activeDb.kmsKeyId}</code>
                                        : 'aws/rds (default managed key)'
                                      : '—',
                                  },
                                ]}
                              />
                            ),
                          },
                        ]}
                      />
                    </Container>
                  )}
                </SpaceBetween>
              ),
            },
            {
              id: 'clusters',
              label: `DB clusters (${clusters.length})`,
              content: (
                <SpaceBetween size="m">
                  {clustersDenied && <AccessDeniedAlert denied={clustersDenied} />}
                  {clustersError && (
                    <Alert type="error" dismissible onDismiss={() => setClustersError(null)}>
                      {clustersError}
                    </Alert>
                  )}

                  <Table
                    loading={clustersLoading}
                    loadingText="Loading Aurora DB clusters..."
                    selectionType="multi"
                    selectedItems={selectedClusters}
                    onSelectionChange={({ detail }) => setSelectedClusters(detail.selectedItems)}
                    trackBy="dbClusterIdentifier"
                    items={filteredClusters}
                    header={
                      <Header
                        variant="h2"
                        counter={`(${clusters.length})`}
                        actions={
                          <SpaceBetween direction="horizontal" size="xs">
                            <Button
                              wrapText={false}
                              disabled={selectedClusters.length === 0}
                              onClick={() => {
                                setSkipClusterFinalSnap(true);
                                setClusterFinalSnapId('');
                                setDeleteClusterOpen(true);
                              }}
                            >
                              Delete ({selectedClusters.length})
                            </Button>
                            <Button
                              variant="primary"
                              wrapText={false}
                              onClick={() => {
                                setClusterCreateError(null);
                                setClusterMasterPass('');
                                setCreateClusterOpen(true);
                              }}
                            >
                              Create cluster
                            </Button>
                          </SpaceBetween>
                        }
                      >
                        Aurora DB clusters
                      </Header>
                    }
                    filter={
                      <TextFilter
                        filteringText={clusterFilter}
                        onChange={({ detail }) => setClusterFilter(detail.filteringText)}
                        filteringPlaceholder="Filter clusters by identifier, engine, or status"
                      />
                    }
                    empty={
                      <Box textAlign="center" padding="l">
                        <SpaceBetween size="s">
                          <b>No Aurora DB clusters in {region}</b>
                          <Button
                            variant="primary"
                            wrapText={false}
                            onClick={() => setCreateClusterOpen(true)}
                          >
                            Create cluster
                          </Button>
                        </SpaceBetween>
                      </Box>
                    }
                    columnDefinitions={[
                      {
                        id: 'id',
                        header: 'Cluster identifier',
                        minWidth: 190,
                        cell: (c) => <code>{c.dbClusterIdentifier}</code>,
                      },
                      {
                        id: 'status',
                        header: 'Status',
                        minWidth: 130,
                        cell: (c) => (
                          <span className="sim-rds-nowrap">
                            <StatusIndicator type={rdsStatusType(c.status)}>
                              {c.status}
                            </StatusIndicator>
                          </span>
                        ),
                      },
                      {
                        id: 'engine',
                        header: 'Engine',
                        minWidth: 170,
                        cell: (c) => (
                          <span className="sim-rds-nowrap">
                            {`${c.engine}${c.engineVersion ? ` ${c.engineVersion}` : ''}`}
                          </span>
                        ),
                      },
                      {
                        id: 'endpoint',
                        header: 'Writer endpoint',
                        minWidth: 230,
                        cell: (c) => (c.endpoint ? <code>{c.endpoint}</code> : '—'),
                      },
                      {
                        id: 'encrypted',
                        header: 'Encrypted',
                        minWidth: 110,
                        cell: (c) => (
                          <span className="sim-rds-nowrap">
                            {c.storageEncrypted ? (
                              <StatusIndicator type="success">Yes</StatusIndicator>
                            ) : (
                              <StatusIndicator type="warning">No</StatusIndicator>
                            )}
                          </span>
                        ),
                      },
                      {
                        id: 'actions',
                        header: 'Actions',
                        minWidth: 120,
                        cell: (c) => (
                          <div className="sim-rds-action-cell">
                            <Button
                              wrapText={false}
                              onClick={() => {
                                setSelectedClusters([c]);
                                setSkipClusterFinalSnap(true);
                                setClusterFinalSnapId('');
                                setDeleteClusterOpen(true);
                              }}
                            >
                              Delete
                            </Button>
                          </div>
                        ),
                      },
                    ]}
                  />
                </SpaceBetween>
              ),
            },
          ]}
        />
      </SpaceBetween>

      {/* Modify DB Modal */}
      <Modal
        visible={modifyOpen}
        onDismiss={() => setModifyOpen(false)}
        header={`Modify DB instance: ${activeDb?.dbInstanceIdentifier ?? ''}`}
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button wrapText={false} disabled={submitting} onClick={() => setModifyOpen(false)}>
                Cancel
              </Button>
              <Button
                variant="primary"
                wrapText={false}
                loading={submitting}
                onClick={() => void handleSaveModify()}
              >
                Save modifications
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="m">
          {modError && <Alert type="error">{modError}</Alert>}
          <FormField label="DB instance class">
            <Select
              disabled={submitting}
              selectedOption={
                RDS_INSTANCE_CLASSES.find((o) => o.value === modClass) || RDS_INSTANCE_CLASSES[0]
              }
              onChange={({ detail }) => {
                if (detail.selectedOption.value) setModClass(detail.selectedOption.value);
              }}
              options={RDS_INSTANCE_CLASSES}
            />
          </FormField>
          <FormField label="Allocated storage (GiB)">
            <Input
              type="number"
              inputMode="numeric"
              value={modStorage}
              disabled={submitting}
              onChange={({ detail }) => setModStorage(detail.value)}
            />
          </FormField>
          <FormField label="Backup retention period (days, 0–35)">
            <Input
              type="number"
              inputMode="numeric"
              value={modBackupRetention}
              disabled={submitting}
              onChange={({ detail }) => setModBackupRetention(detail.value)}
            />
          </FormField>
          <FormField label="DB parameter group">
            <Select
              disabled={submitting}
              selectedOption={
                paramGroupOptions.find((o) => o.value === modParamGroup) || paramGroupOptions[0]
              }
              onChange={({ detail }) => setModParamGroup(detail.selectedOption.value ?? '')}
              options={paramGroupOptions}
            />
          </FormField>
          <Checkbox
            checked={modDeletionProtection}
            disabled={submitting}
            onChange={({ detail }) => setModDeletionProtection(detail.checked)}
          >
            Enable deletion protection
          </Checkbox>
          <Checkbox
            checked={modPublicAccess}
            disabled={submitting}
            onChange={({ detail }) => setModPublicAccess(detail.checked)}
          >
            Publicly accessible
          </Checkbox>
          <Checkbox
            checked={modMultiAz}
            disabled={submitting}
            onChange={({ detail }) => setModMultiAz(detail.checked)}
          >
            Multi-AZ deployment
          </Checkbox>
          <Checkbox
            checked={modApplyImmediately}
            disabled={submitting}
            onChange={({ detail }) => setModApplyImmediately(detail.checked)}
          >
            Apply immediately
          </Checkbox>
        </SpaceBetween>
      </Modal>

      {/* Fail-closed Tags Modal */}
      <Modal
        visible={tagsOpen}
        onDismiss={() => setTagsOpen(false)}
        header={`Manage tags: ${tagsTargetDb}`}
        size="large"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button wrapText={false} disabled={tagsSaving} onClick={() => setTagsOpen(false)}>
                Cancel
              </Button>
              <Button
                variant="primary"
                wrapText={false}
                loading={tagsSaving}
                disabled={tagsStatus !== 'loaded'}
                onClick={() => void handleSaveTags()}
              >
                Save tags
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="m">
          {tagsDenied && <AccessDeniedAlert denied={tagsDenied} />}
          {tagsError && <Alert type="error">{tagsError}</Alert>}
          {tagsStatus === 'loading' ? (
            <Box padding="m" textAlign="center">
              <Spinner /> Loading existing tags...
            </Box>
          ) : tagsStatus === 'loaded' ? (
            <RdsTagEditor
              rows={tagsRows}
              onChange={setTagsRows}
              validation={tagValidation}
              showValidation={tagsValidationAttempted}
              disabled={tagsSaving}
              nextId={() => `db-tag-${tagSeqRef.current++}`}
            />
          ) : (
            <Alert type="warning">
              Existing tags could not be loaded. Editing and saving are disabled (fail-closed) so
              existing tags cannot be accidentally wiped.
            </Alert>
          )}
        </SpaceBetween>
      </Modal>

      {/* Delete DB Modal */}
      <Modal
        visible={deleteDbOpen}
        onDismiss={() => setDeleteDbOpen(false)}
        header="Delete DB instance(s)"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button wrapText={false} onClick={() => setDeleteDbOpen(false)}>
                Cancel
              </Button>
              <Button
                variant="primary"
                wrapText={false}
                loading={submitting}
                onClick={() => void handleDeleteDb()}
              >
                Delete
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="m">
          <Box>
            Delete{' '}
            <strong>
              {selectedInstances.map((i) => i.dbInstanceIdentifier).join(', ')}
            </strong>
            ?
          </Box>
          <Checkbox
            checked={skipFinalSnap}
            onChange={({ detail: d }) => setSkipFinalSnap(d.checked)}
          >
            Skip final snapshot
          </Checkbox>
          {!skipFinalSnap && (
            <FormField label="Final DB snapshot identifier">
              <Input
                value={finalSnapId}
                onChange={({ detail: d }) => setFinalSnapId(d.value)}
                placeholder="final-snapshot-id"
              />
            </FormField>
          )}
        </SpaceBetween>
      </Modal>

      {/* Create Aurora Cluster Modal */}
      <Modal
        visible={createClusterOpen}
        onDismiss={() => {
          setClusterMasterPass('');
          setCreateClusterOpen(false);
        }}
        header="Create Aurora DB cluster"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button
                wrapText={false}
                disabled={submitting}
                onClick={() => {
                  setClusterMasterPass('');
                  setCreateClusterOpen(false);
                }}
              >
                Cancel
              </Button>
              <Button
                variant="primary"
                wrapText={false}
                loading={submitting}
                onClick={() => void handleCreateCluster()}
              >
                Create cluster
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="m">
          {clusterCreateError && <Alert type="error">{clusterCreateError}</Alert>}
          <FormField label="Cluster identifier">
            <Input
              value={clusterIdInput}
              disabled={submitting}
              placeholder="app-aurora-cluster"
              onChange={({ detail }) => setClusterIdInput(detail.value)}
            />
          </FormField>
          <FormField label="Engine">
            <Select
              disabled={submitting}
              selectedOption={
                CLUSTER_ENGINES.find((o) => o.value === clusterEngine) || CLUSTER_ENGINES[0]
              }
              onChange={({ detail }) => {
                if (detail.selectedOption.value) setClusterEngine(detail.selectedOption.value);
              }}
              options={CLUSTER_ENGINES}
            />
          </FormField>
          <FormField label="Master username">
            <Input
              value={clusterMasterUser}
              disabled={submitting}
              onChange={({ detail }) => setClusterMasterUser(detail.value)}
            />
          </FormField>
          <FormField label="Master password (synthetic, min 8 chars)">
            <Input
              type="password"
              autoComplete="new-password"
              value={clusterMasterPass}
              disabled={submitting}
              onChange={({ detail }) => setClusterMasterPass(detail.value)}
            />
          </FormField>
          <FormField label="Initial database name - optional">
            <Input
              value={clusterDbName}
              disabled={submitting}
              onChange={({ detail }) => setClusterDbName(detail.value)}
            />
          </FormField>
          <Checkbox
            checked={clusterEncrypted}
            disabled={submitting}
            onChange={({ detail }) => setClusterEncrypted(detail.checked)}
          >
            Enable storage encryption
          </Checkbox>
          <Checkbox
            checked={clusterDeletionProtection}
            disabled={submitting}
            onChange={({ detail }) => setClusterDeletionProtection(detail.checked)}
          >
            Enable deletion protection
          </Checkbox>
        </SpaceBetween>
      </Modal>

      {/* Delete Cluster Modal */}
      <Modal
        visible={deleteClusterOpen}
        onDismiss={() => setDeleteClusterOpen(false)}
        header="Delete Aurora DB cluster(s)"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button wrapText={false} onClick={() => setDeleteClusterOpen(false)}>
                Cancel
              </Button>
              <Button
                variant="primary"
                wrapText={false}
                loading={submitting}
                onClick={() => void handleDeleteClusters()}
              >
                Delete
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="m">
          <Box>
            Delete{' '}
            <strong>
              {selectedClusters.map((c) => c.dbClusterIdentifier).join(', ')}
            </strong>
            ?
          </Box>
          <Checkbox
            checked={skipClusterFinalSnap}
            onChange={({ detail }) => setSkipClusterFinalSnap(detail.checked)}
          >
            Skip final snapshot
          </Checkbox>
          {!skipClusterFinalSnap && (
            <FormField label="Final snapshot identifier">
              <Input
                value={clusterFinalSnapId}
                onChange={({ detail }) => setClusterFinalSnapId(detail.value)}
                placeholder="cluster-final-snap"
              />
            </FormField>
          )}
        </SpaceBetween>
      </Modal>
    </ContentLayout>
  );
}
