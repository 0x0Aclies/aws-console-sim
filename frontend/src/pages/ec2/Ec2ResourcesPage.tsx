import { useCallback, useEffect, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import Modal from '@cloudscape-design/components/modal';
import RadioGroup from '@cloudscape-design/components/radio-group';
import Select from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Spinner from '@cloudscape-design/components/spinner';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table from '@cloudscape-design/components/table';
import Toggle from '@cloudscape-design/components/toggle';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type {
  AccessDeniedDetail,
  EbsEncryptionDefaultResponse,
  Ec2ElasticIpItem,
  Ec2Instance,
  Ec2SnapshotCopyResponse,
  Ec2SnapshotItem,
  Ec2SnapshotPermissionsResponse,
  Ec2VolumeItem,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { REGIONS } from '../../constants/services';
import { useConsole } from '../../state/ConsoleContext';

interface KeyPairItem {
  keyPairId?: string;
  keyName: string;
  keyType: string;
  fingerprint: string;
}

const VOLUME_TYPE_OPTIONS = [
  { label: 'gp3 — General Purpose SSD', value: 'gp3' },
  { label: 'gp2 — General Purpose SSD (previous gen)', value: 'gp2' },
  { label: 'io2 — Provisioned IOPS SSD', value: 'io2' },
  { label: 'io1 — Provisioned IOPS SSD', value: 'io1' },
  { label: 'st1 — Throughput Optimized HDD', value: 'st1' },
  { label: 'sc1 — Cold HDD', value: 'sc1' },
  { label: 'standard — Magnetic', value: 'standard' },
];

const ACCOUNT_ID_REGEX = /^\d{12}$/;
const VOLUME_SIZE_MIN = 1;
const VOLUME_SIZE_MAX = 16384;
const VOLUME_IOPS_MIN = 100;
const VOLUME_IOPS_MAX = 64000;
const VOLUME_THROUGHPUT_MIN = 125;
const VOLUME_THROUGHPUT_MAX = 1000;

function getErrorMessage(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message) return err.message;
  return fallback;
}

function supportsIops(volumeType: string): boolean {
  return volumeType === 'gp3' || volumeType === 'io1' || volumeType === 'io2';
}

function parseStrictOptionalInt(value: string): { valid: boolean; value?: number } {
  const trimmed = value.trim();
  if (!trimmed) return { valid: true, value: undefined };
  if (!/^\d+$/.test(trimmed)) return { valid: false };
  const parsed = Number.parseInt(trimmed, 10);
  if (!Number.isSafeInteger(parsed)) return { valid: false };
  return { valid: true, value: parsed };
}

function validateVolumeParams(
  sizeStr: string,
  volumeType: string,
  iopsStr: string,
  throughputStr: string
):
  | { ok: true; size: number; iops?: number; throughput?: number }
  | { ok: false; error: string } {
  const sizeParsed = parseStrictOptionalInt(sizeStr);
  if (
    !sizeParsed.valid ||
    sizeParsed.value === undefined ||
    sizeParsed.value < VOLUME_SIZE_MIN ||
    sizeParsed.value > VOLUME_SIZE_MAX
  ) {
    return {
      ok: false,
      error: `Size must be an integer between ${VOLUME_SIZE_MIN} and ${VOLUME_SIZE_MAX} GiB.`,
    };
  }
  let iops: number | undefined;
  if (supportsIops(volumeType)) {
    const iopsParsed = parseStrictOptionalInt(iopsStr);
    if (
      !iopsParsed.valid ||
      (iopsParsed.value !== undefined &&
        (iopsParsed.value < VOLUME_IOPS_MIN || iopsParsed.value > VOLUME_IOPS_MAX))
    ) {
      return {
        ok: false,
        error: `IOPS must be an integer between ${VOLUME_IOPS_MIN} and ${VOLUME_IOPS_MAX}.`,
      };
    }
    iops = iopsParsed.value;
  }
  let throughput: number | undefined;
  if (volumeType === 'gp3') {
    const tpParsed = parseStrictOptionalInt(throughputStr);
    if (
      !tpParsed.valid ||
      (tpParsed.value !== undefined &&
        (tpParsed.value < VOLUME_THROUGHPUT_MIN || tpParsed.value > VOLUME_THROUGHPUT_MAX))
    ) {
      return {
        ok: false,
        error: `Throughput must be an integer between ${VOLUME_THROUGHPUT_MIN} and ${VOLUME_THROUGHPUT_MAX} MiB/s.`,
      };
    }
    throughput = tpParsed.value;
  }
  return { ok: true, size: sizeParsed.value, iops, throughput };
}

export default function Ec2ResourcesPage({
  mode,
}: {
  mode: 'volumes' | 'key-pairs' | 'snapshots' | 'elastic-ips';
}) {
  const navigate = useNavigate();
  const { region, activePrincipal, addFlash, refreshNonce } = useConsole();
  const [volumes, setVolumes] = useState<Ec2VolumeItem[]>([]);
  const [selectedVols, setSelectedVols] = useState<Ec2VolumeItem[]>([]);
  const [keyPairs, setKeyPairs] = useState<KeyPairItem[]>([]);
  const [selectedKeys, setSelectedKeys] = useState<KeyPairItem[]>([]);
  const [snapshots, setSnapshots] = useState<Ec2SnapshotItem[]>([]);
  const [selectedSnaps, setSelectedSnaps] = useState<Ec2SnapshotItem[]>([]);
  const [elasticIps, setElasticIps] = useState<Ec2ElasticIpItem[]>([]);
  const [selectedEips, setSelectedEips] = useState<Ec2ElasticIpItem[]>([]);
  const [instances, setInstances] = useState<Ec2Instance[]>([]);

  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [loading, setLoading] = useState(false);
  const [auxLoading, setAuxLoading] = useState(false);

  // EBS encryption by default state
  const [defaultEncryption, setDefaultEncryption] = useState<boolean | null>(null);
  const [defaultEncError, setDefaultEncError] = useState<string | null>(null);
  const [defaultEncUpdating, setDefaultEncUpdating] = useState(false);

  // Modify Volume modal state
  const [modifyVolTarget, setModifyVolTarget] = useState<Ec2VolumeItem | null>(null);
  const [modVolSize, setModVolSize] = useState('');
  const [modVolType, setModVolType] = useState('gp3');
  const [modVolIops, setModVolIops] = useState('');
  const [modVolThroughput, setModVolThroughput] = useState('');
  const [modVolError, setModVolError] = useState<string | null>(null);
  const [modVolSaving, setModVolSaving] = useState(false);

  // Snapshot copy modal
  const [copySnapTarget, setCopySnapTarget] = useState<Ec2SnapshotItem | null>(null);
  const [copyDestRegion, setCopyDestRegion] = useState(region);
  const [copyDesc, setCopyDesc] = useState('');
  const [copyError, setCopyError] = useState<string | null>(null);
  const [copyingSnap, setCopyingSnap] = useState(false);

  // Snapshot permissions modal
  const [permSnapTarget, setPermSnapTarget] = useState<Ec2SnapshotItem | null>(null);
  const [permIsPublic, setPermIsPublic] = useState(false);
  const [permInitialSharedIds, setPermInitialSharedIds] = useState<string[]>([]);
  const [permSharedIds, setPermSharedIds] = useState<string[]>([]);
  const [permNewAccountId, setPermNewAccountId] = useState('');
  const [permError, setPermError] = useState<string | null>(null);
  const [permLoadFailed, setPermLoadFailed] = useState(false);
  const [permSaving, setPermSaving] = useState(false);

  // Elastic IP associate modal
  const [assocModalOpen, setAssocModalOpen] = useState(false);
  const [assocInstanceId, setAssocInstanceId] = useState('');
  const [allocating, setAllocating] = useState(false);

  const reqRef = useRef(0);
  const auxReqRef = useRef(0);
  const contextGenRef = useRef(0);

  useEffect(() => {
    contextGenRef.current += 1;
    reqRef.current += 1;
    auxReqRef.current += 1;
    setDenied(null);
    setLoading(false);
    setAuxLoading(false);
    setVolumes([]);
    setKeyPairs([]);
    setSnapshots([]);
    setElasticIps([]);
    setInstances([]);
    setSelectedVols([]);
    setSelectedKeys([]);
    setSelectedSnaps([]);
    setSelectedEips([]);
    setDefaultEncryption(null);
    setDefaultEncError(null);
    setDefaultEncUpdating(false);
    setModifyVolTarget(null);
    setModVolError(null);
    setModVolSaving(false);
    setCopySnapTarget(null);
    setCopyError(null);
    setCopyingSnap(false);
    setCopyDestRegion(region);
    setPermSnapTarget(null);
    setPermError(null);
    setPermLoadFailed(false);
    setPermSaving(false);
    setPermInitialSharedIds([]);
    setPermSharedIds([]);
    setPermNewAccountId('');
    setAssocModalOpen(false);
    setAllocating(false);
  }, [mode, region, activePrincipal.arn]);

  const load = useCallback(async () => {
    const reqId = ++reqRef.current;
    setDenied(null);
    setLoading(true);
    try {
      if (mode === 'volumes') {
        const [vRes, encRes] = await Promise.allSettled([
          api.get<{ volumes: Ec2VolumeItem[] }>('/api/services/ec2/volumes'),
          api.get<EbsEncryptionDefaultResponse>('/api/services/ec2/ebs-encryption-default'),
        ]);
        if (reqId !== reqRef.current) return;
        if (vRes.status === 'fulfilled') {
          setVolumes(vRes.value.volumes || []);
        } else {
          setVolumes([]);
          const err: unknown = vRes.reason;
          if (err instanceof ApiError && err.denied) setDenied(err.denied);
          else
            addFlash({
              type: 'error',
              content: getErrorMessage(err, 'Failed to load EBS volumes.'),
            });
        }
        if (encRes.status === 'fulfilled') {
          setDefaultEncryption(Boolean(encRes.value.ebsEncryptionByDefault));
          setDefaultEncError(null);
        } else {
          setDefaultEncryption(null);
          const err: unknown = encRes.reason;
          if (err instanceof ApiError && err.denied) {
            setDefaultEncError(`Access denied (${err.denied.code})`);
          } else {
            setDefaultEncError(getErrorMessage(err, 'Unavailable'));
          }
        }
        setSelectedVols([]);
      } else if (mode === 'key-pairs') {
        const res = await api.get<{ keyPairs: KeyPairItem[] }>('/api/services/ec2/key-pairs');
        if (reqId !== reqRef.current) return;
        setKeyPairs(res.keyPairs || []);
        setSelectedKeys([]);
      } else if (mode === 'snapshots') {
        const sRes = await api.get<{ snapshots: Ec2SnapshotItem[] }>('/api/services/ec2/snapshots');
        if (reqId !== reqRef.current) return;
        setSnapshots(sRes.snapshots || []);
        setVolumes([]);
        setSelectedSnaps([]);
      } else if (mode === 'elastic-ips') {
        const [eRes, iRes] = await Promise.allSettled([
          api.get<{ elasticIps: Ec2ElasticIpItem[] }>('/api/services/ec2/elastic-ips'),
          api.get<{ instances: Ec2Instance[] }>('/api/services/ec2/instances'),
        ]);
        if (reqId !== reqRef.current) return;
        if (eRes.status === 'fulfilled') {
          setElasticIps(eRes.value.elasticIps || []);
        } else {
          setElasticIps([]);
          const err: unknown = eRes.reason;
          if (err instanceof ApiError && err.denied) setDenied(err.denied);
          else
            addFlash({
              type: 'error',
              content: getErrorMessage(err, 'Failed to load Elastic IPs.'),
            });
        }
        if (iRes.status === 'fulfilled') {
          setInstances((iRes.value.instances || []).filter((i) => i.state !== 'terminated'));
        } else {
          setInstances([]);
        }
        setSelectedEips([]);
      }
    } catch (e: unknown) {
      if (reqId !== reqRef.current) return;
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else
        addFlash({
          type: 'error',
          content: getErrorMessage(e, 'Failed to load EC2 resources.'),
        });
    } finally {
      if (reqId === reqRef.current) setLoading(false);
    }
  }, [mode, addFlash]);

  useEffect(() => {
    void load();
  }, [load, region, activePrincipal.arn, refreshNonce]);

  const handleToggleDefaultEncryption = async (enabled: boolean) => {
    const ctxGen = contextGenRef.current;
    setDefaultEncUpdating(true);
    setDenied(null);
    setDefaultEncError(null);
    try {
      const res = await api.put<EbsEncryptionDefaultResponse>(
        '/api/services/ec2/ebs-encryption-default',
        { enabled }
      );
      if (ctxGen !== contextGenRef.current) return;
      setDefaultEncryption(Boolean(res.ebsEncryptionByDefault));
      addFlash({
        type: 'success',
        content: `EBS encryption by default ${res.ebsEncryptionByDefault ? 'enabled' : 'disabled'} in ${region}.`,
      });
    } catch (e: unknown) {
      if (ctxGen !== contextGenRef.current) return;
      if (e instanceof ApiError && e.denied) {
        setDenied(e.denied);
        setDefaultEncError(`Access denied (${e.denied.code})`);
      } else {
        const msg = getErrorMessage(e, 'Failed to update EBS default encryption setting.');
        setDefaultEncError(msg);
        addFlash({ type: 'error', header: 'Update failed', content: msg });
      }
    } finally {
      if (ctxGen === contextGenRef.current) setDefaultEncUpdating(false);
    }
  };

  const openModifyVolumeModal = (vol: Ec2VolumeItem) => {
    setModifyVolTarget(vol);
    setModVolSize(String(vol.size));
    setModVolType(vol.volumeType || 'gp3');
    setModVolIops(vol.iops ? String(vol.iops) : '');
    setModVolThroughput(vol.throughput ? String(vol.throughput) : '');
    setModVolError(null);
  };

  const handleModifyVolume = async () => {
    if (!modifyVolTarget) return;
    const validated = validateVolumeParams(
      modVolSize,
      modVolType,
      modVolIops,
      modVolThroughput
    );
    if (!validated.ok) {
      setModVolError(validated.error);
      return;
    }
    const payload: {
      size: number;
      volumeType: string;
      iops?: number;
      throughput?: number;
    } = {
      size: validated.size,
      volumeType: modVolType,
    };
    if (validated.iops !== undefined) payload.iops = validated.iops;
    if (validated.throughput !== undefined) payload.throughput = validated.throughput;

    const ctxGen = contextGenRef.current;
    const targetId = modifyVolTarget.volumeId;
    setModVolSaving(true);
    setModVolError(null);
    setDenied(null);
    try {
      await api.put(`/api/services/ec2/volumes/${encodeURIComponent(targetId)}`, payload);
      if (ctxGen !== contextGenRef.current) return;
      setModifyVolTarget(null);
      addFlash({
        type: 'success',
        header: 'Volume modified',
        content: `Updated volume ${targetId} (${validated.size} GiB, ${modVolType}).`,
      });
      void load();
    } catch (e: unknown) {
      if (ctxGen !== contextGenRef.current) return;
      if (e instanceof ApiError && e.status === 403) {
        setModifyVolTarget(null);
        if (e.denied) setDenied(e.denied);
        else addFlash({ type: 'error', content: e.message });
      } else {
        setModVolError(getErrorMessage(e, 'Failed to modify volume.'));
      }
    } finally {
      if (ctxGen === contextGenRef.current) setModVolSaving(false);
    }
  };

  const openCopySnapshotModal = (snap: Ec2SnapshotItem) => {
    setCopySnapTarget(snap);
    setCopyDestRegion(region);
    setCopyDesc(snap.description ? `Copy of ${snap.description}` : `Copy of ${snap.snapshotId}`);
    setCopyError(null);
  };

  const handleCopySnapshot = async () => {
    if (!copySnapTarget) return;
    const ctxGen = contextGenRef.current;
    const targetId = copySnapTarget.snapshotId;
    setCopyingSnap(true);
    setCopyError(null);
    setDenied(null);
    try {
      const res = await api.post<Ec2SnapshotCopyResponse>(
        `/api/services/ec2/snapshots/${encodeURIComponent(targetId)}/copy`,
        {
          sourceRegion: region,
          destinationRegion: copyDestRegion,
          description: copyDesc.trim() || undefined,
        }
      );
      if (ctxGen !== contextGenRef.current) return;
      setCopySnapTarget(null);
      addFlash({
        type: 'success',
        header: 'Snapshot copied',
        content: `Copied ${targetId} to ${res.snapshotId} in ${copyDestRegion}.`,
      });
      if (copyDestRegion === region) {
        void load();
      }
    } catch (e: unknown) {
      if (ctxGen !== contextGenRef.current) return;
      if (e instanceof ApiError && e.status === 403) {
        setCopySnapTarget(null);
        if (e.denied) setDenied(e.denied);
        else addFlash({ type: 'error', content: e.message });
      } else {
        setCopyError(getErrorMessage(e, 'Failed to copy snapshot.'));
      }
    } finally {
      if (ctxGen === contextGenRef.current) setCopyingSnap(false);
    }
  };

  const closePermissionsModal = () => {
    auxReqRef.current += 1;
    setAuxLoading(false);
    setPermSnapTarget(null);
    setPermLoadFailed(false);
    setPermError(null);
  };

  const openPermissionsModal = async (snap: Ec2SnapshotItem) => {
    const reqId = ++auxReqRef.current;
    setPermSnapTarget(snap);
    setPermError(null);
    setPermLoadFailed(false);
    setPermNewAccountId('');
    setPermIsPublic(false);
    setPermInitialSharedIds([]);
    setPermSharedIds([]);
    setAuxLoading(true);
    try {
      const res = await api.get<Ec2SnapshotPermissionsResponse>(
        `/api/services/ec2/snapshots/${encodeURIComponent(snap.snapshotId)}/permissions`
      );
      if (reqId !== auxReqRef.current) return;
      const shared = Array.from(new Set(res.sharedAccountIds || []));
      setPermIsPublic(Boolean(res.isPublic));
      setPermInitialSharedIds(shared);
      setPermSharedIds(shared);
    } catch (e: unknown) {
      if (reqId !== auxReqRef.current) return;
      if (e instanceof ApiError && e.status === 403) {
        setPermSnapTarget(null);
        setPermLoadFailed(false);
        if (e.denied) setDenied(e.denied);
        else addFlash({ type: 'error', content: e.message });
      } else {
        setPermLoadFailed(true);
        setPermError(getErrorMessage(e, 'Failed to load snapshot permissions.'));
      }
    } finally {
      if (reqId === auxReqRef.current) setAuxLoading(false);
    }
  };

  const handleAddAccountId = () => {
    const trimmed = permNewAccountId.trim();
    if (!ACCOUNT_ID_REGEX.test(trimmed)) {
      setPermError('AWS account ID must be exactly 12 digits.');
      return;
    }
    if (permSharedIds.includes(trimmed)) {
      setPermError(`Account ${trimmed} is already in the shared list.`);
      return;
    }
    setPermError(null);
    setPermSharedIds((prev) => [...prev, trimmed]);
    setPermNewAccountId('');
  };

  const handleSavePermissions = async () => {
    if (!permSnapTarget || auxLoading || permLoadFailed) return;
    const addAccountIds = permSharedIds.filter((id) => !permInitialSharedIds.includes(id));
    const removeAccountIds = permInitialSharedIds.filter((id) => !permSharedIds.includes(id));

    const ctxGen = contextGenRef.current;
    const targetId = permSnapTarget.snapshotId;
    setPermSaving(true);
    setPermError(null);
    setDenied(null);
    try {
      await api.put(`/api/services/ec2/snapshots/${encodeURIComponent(targetId)}/permissions`, {
        isPublic: permIsPublic,
        addAccountIds,
        removeAccountIds,
      });
      if (ctxGen !== contextGenRef.current) return;
      setPermSnapTarget(null);
      addFlash({
        type: 'success',
        header: 'Snapshot permissions updated',
        content: `Updated permissions for ${targetId} (${permIsPublic ? 'Public' : 'Private'}).`,
      });
    } catch (e: unknown) {
      if (ctxGen !== contextGenRef.current) return;
      if (e instanceof ApiError && e.status === 403) {
        setPermSnapTarget(null);
        if (e.denied) setDenied(e.denied);
        else addFlash({ type: 'error', content: e.message });
      } else {
        setPermError(getErrorMessage(e, 'Failed to update snapshot permissions.'));
      }
    } finally {
      if (ctxGen === contextGenRef.current) setPermSaving(false);
    }
  };

  const deleteSelectedKeys = async () => {
    if (selectedKeys.length === 0) return;
    setDenied(null);
    for (const k of selectedKeys) {
      try {
        await api.delete(`/api/services/ec2/key-pairs/${encodeURIComponent(k.keyName)}`);
        addFlash({ type: 'success', content: `Deleted key pair ${k.keyName}.` });
      } catch (e: unknown) {
        if (e instanceof ApiError && e.denied) {
          setDenied(e.denied);
          break;
        }
        addFlash({ type: 'error', content: getErrorMessage(e, 'Failed to delete key pair.') });
      }
    }
    void load();
  };

  if (mode === 'volumes') {
    const activeVol = selectedVols.length === 1 ? selectedVols[0] : null;

    return (
      <ContentLayout
        header={
          <Header
            variant="h1"
            description={`Region: ${region} — Create, modify, and encrypt EBS block storage volumes.`}
          >
            <span className="sim-service-heading">
              <ServiceIcon serviceId="ec2" size={28} />
              <span>Volumes</span>
            </span>
          </Header>
        }
      >
        <SpaceBetween size="m">
          {denied && <AccessDeniedAlert denied={denied} />}

          <Container>
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: 16,
                flexWrap: 'wrap',
              }}
            >
              <SpaceBetween direction="horizontal" size="s" alignItems="center">
                <strong>EBS encryption by default ({region})</strong>
                {defaultEncryption === true && (
                  <StatusIndicator type="success">Enabled</StatusIndicator>
                )}
                {defaultEncryption === false && (
                  <StatusIndicator type="stopped">Disabled</StatusIndicator>
                )}
                {defaultEncryption === null && !defaultEncError && (
                  <StatusIndicator type="loading">Loading</StatusIndicator>
                )}
                {defaultEncError && (
                  <StatusIndicator type="warning">{defaultEncError}</StatusIndicator>
                )}
              </SpaceBetween>
              <Toggle
                checked={Boolean(defaultEncryption)}
                disabled={defaultEncryption === null || defaultEncUpdating}
                onChange={({ detail }) => void handleToggleDefaultEncryption(detail.checked)}
              >
                Always encrypt new EBS volumes
              </Toggle>
            </div>
          </Container>

          <Table
            selectionType="multi"
            selectedItems={selectedVols}
            onSelectionChange={({ detail }) => setSelectedVols(detail.selectedItems)}
            trackBy="volumeId"
            loading={loading}
            wrapLines
            header={
              <Header
                variant="h2"
                counter={
                  selectedVols.length
                    ? `(${selectedVols.length}/${volumes.length})`
                    : `(${volumes.length})`
                }
                actions={
                  <SpaceBetween direction="horizontal" size="xs">
                    <Button
                      iconName="refresh"
                      ariaLabel="Refresh volumes"
                      loading={loading}
                      onClick={() => void load()}
                    />
                    <Button
                      wrapText={false}
                      disabled={!activeVol}
                      onClick={() => {
                        if (activeVol) openModifyVolumeModal(activeVol);
                      }}
                    >
                      Modify volume
                    </Button>
                    <Button
                      variant="primary"
                      wrapText={false}
                      onClick={() => navigate('/ec2/volumes/create')}
                    >
                      Create volume
                    </Button>
                  </SpaceBetween>
                }
              >
                Volumes
              </Header>
            }
            items={volumes}
            columnDefinitions={[
              { id: 'id', header: 'Volume ID', cell: (v) => <code>{v.volumeId}</code> },
              { id: 'size', header: 'Size', width: 95, cell: (v) => `${v.size} GiB` },
              { id: 'type', header: 'Type', width: 80, cell: (v) => v.volumeType },
              {
                id: 'iops',
                header: 'IOPS',
                width: 80,
                cell: (v) => (v.iops !== undefined && v.iops !== null ? v.iops : '—'),
              },
              {
                id: 'state',
                header: 'State',
                width: 140,
                minWidth: 135,
                cell: (v) => (
                  <StatusIndicator type={v.state === 'in-use' ? 'success' : 'info'}>
                    {v.state}
                  </StatusIndicator>
                ),
              },
              {
                id: 'encrypted',
                header: 'Encryption',
                width: 120,
                cell: (v) => (v.encrypted ? 'Encrypted' : 'Not encrypted'),
              },
              { id: 'az', header: 'AZ', width: 125, cell: (v) => v.availabilityZone },
              {
                id: 'actions',
                header: 'Actions',
                width: 110,
                cell: (v) => (
                  <Button
                    wrapText={false}
                    onClick={(e) => {
                      e.stopPropagation();
                      openModifyVolumeModal(v);
                    }}
                  >
                    Modify
                  </Button>
                ),
              },
            ]}
            empty="No EBS volumes in this region."
          />
        </SpaceBetween>

        {/* Modify Volume Modal */}
        <Modal
          visible={Boolean(modifyVolTarget)}
          onDismiss={() => setModifyVolTarget(null)}
          header={`Modify volume ${modifyVolTarget?.volumeId || ''}`}
          footer={
            <Box float="right">
              <SpaceBetween direction="horizontal" size="xs">
                <Button variant="link" onClick={() => setModifyVolTarget(null)}>
                  Cancel
                </Button>
                <Button
                  variant="primary"
                  loading={modVolSaving}
                  onClick={() => void handleModifyVolume()}
                >
                  Modify
                </Button>
              </SpaceBetween>
            </Box>
          }
        >
          <SpaceBetween size="m">
            {modVolError && (
              <Alert type="error" header="Could not modify volume">
                {modVolError}
              </Alert>
            )}
            <FormField label="Volume type">
              <Select
                selectedOption={
                  VOLUME_TYPE_OPTIONS.find((opt) => opt.value === modVolType) || {
                    label: modVolType,
                    value: modVolType,
                  }
                }
                onChange={({ detail }) => setModVolType(detail.selectedOption.value || 'gp3')}
                options={VOLUME_TYPE_OPTIONS}
              />
            </FormField>
            <FormField label="Size (GiB)">
              <Input
                type="number"
                value={modVolSize}
                onChange={({ detail }) => setModVolSize(detail.value)}
              />
            </FormField>
            {supportsIops(modVolType) && (
              <FormField label="IOPS (optional)">
                <Input
                  type="number"
                  value={modVolIops}
                  onChange={({ detail }) => setModVolIops(detail.value)}
                  placeholder="3000"
                />
              </FormField>
            )}
            {modVolType === 'gp3' && (
              <FormField label="Throughput (MiB/s, optional)">
                <Input
                  type="number"
                  value={modVolThroughput}
                  onChange={({ detail }) => setModVolThroughput(detail.value)}
                  placeholder="125"
                />
              </FormField>
            )}
          </SpaceBetween>
        </Modal>
      </ContentLayout>
    );
  }

  if (mode === 'snapshots') {
    const activeSnap = selectedSnaps[0] || null;
    const selectedDestOption = REGIONS.find((r) => r.code === copyDestRegion);

    return (
      <ContentLayout
        header={
          <Header
            variant="h1"
            description={`Region: ${region} — Account-owned EBS volume snapshots, cross-region copy, and sharing permissions.`}
          >
            <span className="sim-service-heading">
              <ServiceIcon serviceId="ec2" size={28} />
              <span>Snapshots</span>
            </span>
          </Header>
        }
      >
        <SpaceBetween size="m">
          {denied && <AccessDeniedAlert denied={denied} />}
          <Table
            selectionType="single"
            selectedItems={selectedSnaps}
            onSelectionChange={({ detail }) => setSelectedSnaps(detail.selectedItems)}
            trackBy="snapshotId"
            loading={loading}
            wrapLines
            header={
              <Header
                variant="h2"
                counter={`(${snapshots.length})`}
                actions={
                  <SpaceBetween direction="horizontal" size="xs">
                    <Button
                      iconName="refresh"
                      ariaLabel="Refresh snapshots"
                      loading={loading}
                      onClick={() => void load()}
                    />
                    <Button
                      wrapText={false}
                      disabled={!activeSnap}
                      onClick={() => {
                        if (activeSnap) openCopySnapshotModal(activeSnap);
                      }}
                    >
                      Copy snapshot
                    </Button>
                    <Button
                      wrapText={false}
                      disabled={!activeSnap}
                      onClick={() => {
                        if (activeSnap) void openPermissionsModal(activeSnap);
                      }}
                    >
                      Modify permissions
                    </Button>
                    <Button
                      wrapText={false}
                      disabled={!activeSnap}
                      onClick={async () => {
                        if (!activeSnap) return;
                        setDenied(null);
                        try {
                          await api.delete(
                            `/api/services/ec2/snapshots/${encodeURIComponent(activeSnap.snapshotId)}`
                          );
                          addFlash({
                            type: 'success',
                            content: `Deleted snapshot ${activeSnap.snapshotId}.`,
                          });
                          void load();
                        } catch (e: unknown) {
                          if (e instanceof ApiError && e.denied) setDenied(e.denied);
                          else
                            addFlash({
                              type: 'error',
                              content: getErrorMessage(e, 'Delete failed.'),
                            });
                        }
                      }}
                    >
                      Delete snapshot
                    </Button>
                    <Button
                      variant="primary"
                      wrapText={false}
                      onClick={() => navigate('/ec2/snapshots/create')}
                    >
                      Create snapshot
                    </Button>
                  </SpaceBetween>
                }
              >
                Snapshots
              </Header>
            }
            items={snapshots}
            columnDefinitions={[
              { id: 'id', header: 'Snapshot ID', cell: (s) => <code>{s.snapshotId}</code> },
              {
                id: 'vol',
                header: 'Volume ID',
                cell: (s) => <code>{s.volumeId || '-'}</code>,
              },
              {
                id: 'size',
                header: 'Size',
                width: 90,
                cell: (s) => `${s.volumeSize} GiB`,
              },
              {
                id: 'state',
                header: 'State',
                width: 140,
                minWidth: 135,
                cell: (s) => (
                  <StatusIndicator type={s.state === 'completed' ? 'success' : 'in-progress'}>
                    {s.state || 'completed'}
                  </StatusIndicator>
                ),
              },
              {
                id: 'enc',
                header: 'Encryption',
                width: 120,
                cell: (s) => (s.encrypted ? 'Encrypted' : 'Not encrypted'),
              },
              { id: 'desc', header: 'Description', cell: (s) => s.description || '-' },
            ]}
            empty="No account-owned EBS snapshots in this region."
          />
        </SpaceBetween>

        {/* Copy Snapshot Modal */}
        <Modal
          visible={Boolean(copySnapTarget)}
          onDismiss={() => setCopySnapTarget(null)}
          header={`Copy snapshot ${copySnapTarget?.snapshotId || ''}`}
          footer={
            <Box float="right">
              <SpaceBetween direction="horizontal" size="xs">
                <Button variant="link" onClick={() => setCopySnapTarget(null)}>
                  Cancel
                </Button>
                <Button
                  variant="primary"
                  loading={copyingSnap}
                  onClick={() => void handleCopySnapshot()}
                >
                  Copy snapshot
                </Button>
              </SpaceBetween>
            </Box>
          }
        >
          <SpaceBetween size="m">
            {copyError && (
              <Alert type="error" header="Could not copy snapshot">
                {copyError}
              </Alert>
            )}
            <FormField label="Source region">
              <Input value={region} disabled onChange={() => {}} />
            </FormField>
            <FormField label="Destination region">
              <Select
                selectedOption={
                  selectedDestOption
                    ? {
                        label: `${selectedDestOption.name} (${selectedDestOption.code})`,
                        value: selectedDestOption.code,
                      }
                    : { label: copyDestRegion, value: copyDestRegion }
                }
                onChange={({ detail }) =>
                  setCopyDestRegion(detail.selectedOption.value || region)
                }
                options={REGIONS.map((r) => ({
                  label: `${r.name} (${r.code})`,
                  value: r.code,
                }))}
              />
            </FormField>
            <FormField label="Description (optional)">
              <Input
                value={copyDesc}
                onChange={({ detail }) => setCopyDesc(detail.value)}
                placeholder="Copied snapshot description"
              />
            </FormField>
          </SpaceBetween>
        </Modal>

        {/* Modify Snapshot Permissions Modal */}
        <Modal
          visible={Boolean(permSnapTarget)}
          onDismiss={closePermissionsModal}
          header={`Modify permissions: ${permSnapTarget?.snapshotId || ''}`}
          footer={
            <Box float="right">
              <SpaceBetween direction="horizontal" size="xs">
                <Button variant="link" onClick={closePermissionsModal}>
                  Cancel
                </Button>
                <Button
                  variant="primary"
                  loading={permSaving}
                  disabled={auxLoading || permLoadFailed}
                  onClick={() => void handleSavePermissions()}
                >
                  Save changes
                </Button>
              </SpaceBetween>
            </Box>
          }
        >
          <SpaceBetween size="m">
            {permError && (
              <Alert type="error" header="Permissions error">
                {permError}
              </Alert>
            )}
            {auxLoading ? (
              <Box padding="m" textAlign="center">
                <Spinner /> Loading current snapshot permissions...
              </Box>
            ) : permLoadFailed ? (
              <Box fontSize="body-s" color="text-body-secondary">
                Current snapshot permissions could not be loaded. Close this dialog and try again
                to avoid overwriting existing sharing settings.
              </Box>
            ) : (
              <>
                <FormField label="Snapshot visibility">
                  <RadioGroup
                    value={permIsPublic ? 'public' : 'private'}
                    onChange={({ detail }) => setPermIsPublic(detail.value === 'public')}
                    items={[
                      {
                        value: 'private',
                        label: 'Private',
                        description:
                          'Accessible only to your account and explicitly shared AWS accounts.',
                      },
                      {
                        value: 'public',
                        label: 'Public',
                        description: 'Accessible to all AWS accounts (createVolumePermission: all).',
                      },
                    ]}
                  />
                </FormField>

                <FormField
                  label="Shared AWS account IDs"
                  description="Add or remove 12-digit AWS account IDs allowed to create volumes from this snapshot."
                >
                  <SpaceBetween size="s">
                    <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                      <div style={{ flex: 1 }}>
                        <Input
                          value={permNewAccountId}
                          onChange={({ detail }) => {
                            setPermNewAccountId(detail.value);
                            if (permError) setPermError(null);
                          }}
                          placeholder="123456789012"
                        />
                      </div>
                      <Button wrapText={false} onClick={handleAddAccountId}>
                        Add account ID
                      </Button>
                    </div>

                    {permSharedIds.length === 0 ? (
                      <Box fontSize="body-s" color="text-body-secondary">
                        Not shared with any specific AWS account IDs.
                      </Box>
                    ) : (
                      <SpaceBetween size="xs">
                        {permSharedIds.map((accountId) => (
                          <div
                            key={accountId}
                            style={{
                              display: 'flex',
                              alignItems: 'center',
                              justifyContent: 'space-between',
                              gap: 8,
                            }}
                          >
                            <code>{accountId}</code>
                            <Button
                              wrapText={false}
                              onClick={() =>
                                setPermSharedIds((prev) => prev.filter((id) => id !== accountId))
                              }
                            >
                              Remove
                            </Button>
                          </div>
                        ))}
                      </SpaceBetween>
                    )}
                  </SpaceBetween>
                </FormField>
              </>
            )}
          </SpaceBetween>
        </Modal>
      </ContentLayout>
    );
  }

  if (mode === 'elastic-ips') {
    const activeEip = selectedEips[0] || null;
    return (
      <ContentLayout
        header={
          <Header
            variant="h1"
            description={`Region: ${region} — Allocate, associate, and release Elastic IPv4 addresses.`}
          >
            <span className="sim-service-heading">
              <ServiceIcon serviceId="ec2" size={28} />
              <span>Elastic IPs</span>
            </span>
          </Header>
        }
      >
        <SpaceBetween size="m">
          {denied && <AccessDeniedAlert denied={denied} />}
          <Table
            selectionType="single"
            selectedItems={selectedEips}
            onSelectionChange={({ detail }) => setSelectedEips(detail.selectedItems)}
            trackBy="allocationId"
            loading={loading}
            header={
              <Header
                variant="h2"
                counter={`(${elasticIps.length})`}
                actions={
                  <SpaceBetween direction="horizontal" size="xs">
                    <Button
                      iconName="refresh"
                      ariaLabel="Refresh Elastic IPs"
                      loading={loading}
                      onClick={() => void load()}
                    />
                    <Button
                      wrapText={false}
                      disabled={!activeEip || Boolean(activeEip.associationId)}
                      onClick={() => {
                        setAssocInstanceId(instances[0]?.instanceId || '');
                        setAssocModalOpen(true);
                      }}
                    >
                      Associate
                    </Button>
                    <Button
                      wrapText={false}
                      disabled={!activeEip || !activeEip.associationId}
                      onClick={async () => {
                        if (!activeEip) return;
                        setDenied(null);
                        try {
                          await api.post(
                            `/api/services/ec2/elastic-ips/${encodeURIComponent(
                              activeEip.allocationId
                            )}/disassociate`
                          );
                          addFlash({
                            type: 'success',
                            content: `Disassociated Elastic IP ${activeEip.publicIp}.`,
                          });
                          void load();
                        } catch (e: unknown) {
                          if (e instanceof ApiError && e.denied) setDenied(e.denied);
                          else
                            addFlash({
                              type: 'error',
                              content: getErrorMessage(e, 'Disassociate failed.'),
                            });
                        }
                      }}
                    >
                      Disassociate
                    </Button>
                    <Button
                      wrapText={false}
                      disabled={!activeEip}
                      onClick={async () => {
                        if (!activeEip) return;
                        setDenied(null);
                        try {
                          await api.delete(
                            `/api/services/ec2/elastic-ips/${encodeURIComponent(
                              activeEip.allocationId
                            )}`
                          );
                          addFlash({
                            type: 'success',
                            content: `Released Elastic IP ${activeEip.publicIp}.`,
                          });
                          void load();
                        } catch (e: unknown) {
                          if (e instanceof ApiError && e.denied) setDenied(e.denied);
                          else
                            addFlash({
                              type: 'error',
                              content: getErrorMessage(e, 'Release failed.'),
                            });
                        }
                      }}
                    >
                      Release
                    </Button>
                    <Button
                      variant="primary"
                      wrapText={false}
                      loading={allocating}
                      onClick={async () => {
                        const ctxGen = contextGenRef.current;
                        setDenied(null);
                        setAllocating(true);
                        try {
                          const res = await api.post<Ec2ElasticIpItem>(
                            '/api/services/ec2/elastic-ips',
                            { domain: 'vpc' }
                          );
                          if (ctxGen !== contextGenRef.current) return;
                          addFlash({
                            type: 'success',
                            content: `Allocated Elastic IP ${res.publicIp} (${res.allocationId}).`,
                          });
                          void load();
                        } catch (e: unknown) {
                          if (ctxGen !== contextGenRef.current) return;
                          if (e instanceof ApiError && e.denied) setDenied(e.denied);
                          else
                            addFlash({
                              type: 'error',
                              content: getErrorMessage(e, 'Allocation failed.'),
                            });
                        } finally {
                          if (ctxGen === contextGenRef.current) setAllocating(false);
                        }
                      }}
                    >
                      Allocate Elastic IP
                    </Button>
                  </SpaceBetween>
                }
              >
                Elastic IP addresses
              </Header>
            }
            items={elasticIps}
            columnDefinitions={[
              {
                id: 'publicIp',
                header: 'Allocated IPv4 address',
                cell: (e) => <code>{e.publicIp}</code>,
              },
              {
                id: 'allocId',
                header: 'Allocation ID',
                cell: (e) => <code>{e.allocationId}</code>,
              },
              { id: 'domain', header: 'Scope', cell: (e) => e.domain },
              {
                id: 'instance',
                header: 'Associated instance ID',
                cell: (e) => (e.instanceId ? <code>{e.instanceId}</code> : '-'),
              },
              {
                id: 'assocId',
                header: 'Association ID',
                cell: (e) => (e.associationId ? <code>{e.associationId}</code> : '-'),
              },
            ]}
            empty="No Elastic IP addresses allocated in this region."
          />
        </SpaceBetween>

        <Modal
          visible={assocModalOpen}
          onDismiss={() => setAssocModalOpen(false)}
          header={`Associate Elastic IP ${activeEip?.publicIp || ''}`}
          footer={
            <Box float="right">
              <SpaceBetween direction="horizontal" size="xs">
                <Button variant="link" onClick={() => setAssocModalOpen(false)}>
                  Cancel
                </Button>
                <Button
                  variant="primary"
                  disabled={!activeEip || !assocInstanceId.trim()}
                  onClick={async () => {
                    if (!activeEip) return;
                    setDenied(null);
                    try {
                      await api.post(
                        `/api/services/ec2/elastic-ips/${encodeURIComponent(
                          activeEip.allocationId
                        )}/associate`,
                        { instanceId: assocInstanceId.trim() }
                      );
                      addFlash({
                        type: 'success',
                        content: `Associated ${activeEip.publicIp} with ${assocInstanceId.trim()}.`,
                      });
                      setAssocModalOpen(false);
                      void load();
                    } catch (e: unknown) {
                      if (e instanceof ApiError && e.status === 403) {
                        setAssocModalOpen(false);
                        if (e.denied) setDenied(e.denied);
                        else addFlash({ type: 'error', content: e.message });
                      } else {
                        addFlash({
                          type: 'error',
                          content: getErrorMessage(e, 'Associate failed.'),
                        });
                      }
                    }
                  }}
                >
                  Associate
                </Button>
              </SpaceBetween>
            </Box>
          }
        >
          {instances.length > 0 ? (
            <FormField label="Target EC2 instance">
              <Select
                selectedOption={
                  instances.find((i) => i.instanceId === assocInstanceId)
                    ? {
                        label: `${
                          instances.find((i) => i.instanceId === assocInstanceId)?.name ||
                          assocInstanceId
                        } (${assocInstanceId})`,
                        value: assocInstanceId,
                      }
                    : null
                }
                onChange={({ detail }) => setAssocInstanceId(detail.selectedOption.value || '')}
                options={instances.map((i) => ({
                  label: `${i.name || i.instanceId} (${i.instanceId})`,
                  value: i.instanceId,
                  description: `${i.state} • ${i.instanceType}`,
                }))}
                placeholder="Select an instance"
              />
            </FormField>
          ) : (
            <FormField label="Instance ID">
              <Input
                value={assocInstanceId}
                onChange={({ detail }) => setAssocInstanceId(detail.value)}
                placeholder="i-..."
              />
            </FormField>
          )}
        </Modal>
      </ContentLayout>
    );
  }

  return (
    <ContentLayout
      header={
        <Header variant="h1" description={`Region: ${region} — EC2 SSH key pairs metadata.`}>
          <span className="sim-service-heading">
            <ServiceIcon serviceId="ec2" size={28} />
            <span>Key pairs</span>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="m">
        {denied && <AccessDeniedAlert denied={denied} />}
        <Table
          selectionType="multi"
          selectedItems={selectedKeys}
          onSelectionChange={({ detail }) => setSelectedKeys(detail.selectedItems)}
          trackBy="keyName"
          loading={loading}
          header={
            <Header
              variant="h2"
              counter={
                selectedKeys.length
                  ? `(${selectedKeys.length}/${keyPairs.length})`
                  : `(${keyPairs.length})`
              }
              actions={
                <SpaceBetween direction="horizontal" size="xs">
                  <Button
                    iconName="refresh"
                    ariaLabel="Refresh key pairs"
                    loading={loading}
                    onClick={() => void load()}
                  />
                  <Button
                    wrapText={false}
                    disabled={selectedKeys.length === 0}
                    onClick={() => void deleteSelectedKeys()}
                  >
                    Delete
                  </Button>
                  <Button
                    variant="primary"
                    wrapText={false}
                    onClick={() => navigate('/ec2/key-pairs/create')}
                  >
                    Create key pair
                  </Button>
                </SpaceBetween>
              }
            >
              Key pairs
            </Header>
          }
          items={keyPairs}
          columnDefinitions={[
            { id: 'name', header: 'Name', cell: (k) => k.keyName },
            { id: 'type', header: 'Type', cell: (k) => k.keyType },
            { id: 'fp', header: 'Fingerprint', cell: (k) => <code>{k.fingerprint}</code> },
          ]}
          empty="No key pairs."
        />
      </SpaceBetween>
    </ContentLayout>
  );
}
