import { useEffect, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Checkbox from '@cloudscape-design/components/checkbox';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import KeyValuePairs from '@cloudscape-design/components/key-value-pairs';
import Link from '@cloudscape-design/components/link';
import Modal from '@cloudscape-design/components/modal';
import Select from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Spinner from '@cloudscape-design/components/spinner';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table from '@cloudscape-design/components/table';
import Tabs from '@cloudscape-design/components/tabs';
import TextFilter from '@cloudscape-design/components/text-filter';
import Textarea from '@cloudscape-design/components/textarea';
import Toggle from '@cloudscape-design/components/toggle';
import { useNavigate, useParams } from 'react-router-dom';
import { api } from '../../api/client';
import type {
  AccessDeniedDetail,
  S3BucketDetail,
  S3BucketSummary,
  S3LifecycleRule,
  S3MultipartUploadItem,
  S3ObjectItem,
  S3ObjectPreview,
  S3ObjectVersionItem,
  S3Tag,
  S3TagsResponse,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import JsonPolicyEditor from '../../components/JsonPolicyEditor';
import { useConsole } from '../../state/ConsoleContext';
import BucketPermissionsExtras from './BucketPermissionsExtras';
import BucketPropertiesExtras from './BucketPropertiesExtras';
import {
  formatBytes,
  getErrorMessage,
  isAccessDeniedError,
  validateRelativeObjectPath,
} from './s3Utils';

function formatCompactTimestamp(iso: string): string {
  if (!iso) return '-';
  return iso.replace('T', ' ').replace(/\.\d+/, '').replace('+00:00', 'Z');
}

export default function S3BucketDetailPage() {
  const { bucket } = useParams();
  const navigate = useNavigate();
  const { region, activePrincipal, addFlash, refreshNonce, bumpRefresh } = useConsole();

  const [detail, setDetail] = useState<S3BucketDetail | null>(null);
  const [objects, setObjects] = useState<S3ObjectItem[]>([]);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);

  // Versions & multipart state
  const [objectsFilter, setObjectsFilter] = useState('');
  const [showVersions, setShowVersions] = useState(false);
  const [versionsPrefix, setVersionsPrefix] = useState('');
  const [versions, setVersions] = useState<S3ObjectVersionItem[]>([]);
  const [versionsLoading, setVersionsLoading] = useState(false);
  const [versionsError, setVersionsError] = useState<string | null>(null);

  const [multipartUploads, setMultipartUploads] = useState<S3MultipartUploadItem[]>([]);
  const [multipartLoading, setMultipartLoading] = useState(false);
  const [multipartError, setMultipartError] = useState<string | null>(null);

  const [bpa, setBpa] = useState({
    BlockPublicAcls: true,
    IgnorePublicAcls: true,
    BlockPublicPolicy: true,
    RestrictPublicBuckets: true,
  });
  const [policyJson, setPolicyJson] = useState('');

  // Upload modal
  const [uploadOpen, setUploadOpen] = useState(false);
  const [newKey, setNewKey] = useState('');
  const [newContent, setNewContent] = useState('');
  const [uploading, setUploading] = useState(false);

  // Preview modal
  const [previewObj, setPreviewObj] = useState<S3ObjectPreview | null>(null);

  // Copy modal
  const [copyOpen, setCopyOpen] = useState(false);
  const [copySourceKey, setCopySourceKey] = useState('');
  const [copyDestBucket, setCopyDestBucket] = useState('');
  const [copyDestKey, setCopyDestKey] = useState('');
  const [copyBuckets, setCopyBuckets] = useState<S3BucketSummary[]>([]);
  const [copyAuxLoading, setCopyAuxLoading] = useState(false);
  const [copying, setCopying] = useState(false);

  // Object tags modal
  const [objTagsOpen, setObjTagsOpen] = useState(false);
  const [objTagsKey, setObjTagsKey] = useState('');
  const [objTags, setObjTags] = useState<S3Tag[]>([]);
  const [newObjTagKey, setNewObjTagKey] = useState('');
  const [newObjTagValue, setNewObjTagValue] = useState('');
  const [objTagsLoading, setObjTagsLoading] = useState(false);
  const [objTagsSaving, setObjTagsSaving] = useState(false);

  // Lifecycle state
  const [lifecycleRules, setLifecycleRules] = useState<S3LifecycleRule[]>([]);
  const [lifecycleLoading, setLifecycleLoading] = useState(false);
  const [lifecycleOpen, setLifecycleOpen] = useState(false);
  const [ruleId, setRuleId] = useState('');
  const [rulePrefix, setRulePrefix] = useState('');
  const [ruleStatus, setRuleStatus] = useState<'Enabled' | 'Disabled'>('Enabled');
  const [ruleDays, setRuleDays] = useState('30');
  const [lifecycleSaving, setLifecycleSaving] = useState(false);

  const reqRef = useRef(0);
  const lifecycleReqRef = useRef(0);
  const versionsReqRef = useRef(0);
  const multipartReqRef = useRef(0);
  const auxReqRef = useRef(0);

  const parsedRuleDays = Number(ruleDays);
  const isRuleDaysValid =
    ruleDays.trim() !== '' && Number.isInteger(parsedRuleDays) && parsedRuleDays >= 1;

  const copyDestKeyError = copyDestKey
    ? validateRelativeObjectPath(copyDestKey, 'Destination key', true, 1024)
    : undefined;
  const trimmedObjTagKey = newObjTagKey.trim();
  const trimmedObjTagValue = newObjTagValue.trim();
  const isReplacingObjTag = objTags.some((t) => t.Key === trimmedObjTagKey);
  const newObjTagKeyError =
    trimmedObjTagKey.length > 128
      ? 'Tag key must be 128 characters or fewer.'
      : objTags.length >= 10 && trimmedObjTagKey.length > 0 && !isReplacingObjTag
      ? 'Maximum of 10 object tags allowed.'
      : undefined;
  const newObjTagValueError =
    trimmedObjTagValue.length > 256 ? 'Tag value must be 256 characters or fewer.' : undefined;
  const areObjTagsValid =
    objTags.length <= 10 &&
    objTags.every((t) => t.Key.length >= 1 && t.Key.length <= 128 && t.Value.length <= 256);

  const closeCopyModal = () => {
    auxReqRef.current++;
    setCopyAuxLoading(false);
    setCopyOpen(false);
  };

  const closeObjTagsModal = () => {
    auxReqRef.current++;
    setObjTagsLoading(false);
    setObjTagsOpen(false);
  };

  useEffect(() => {
    reqRef.current++;
    lifecycleReqRef.current++;
    versionsReqRef.current++;
    multipartReqRef.current++;
    auxReqRef.current++;
    setDetail(null);
    setObjects([]);
    setObjectsFilter('');
    setVersions([]);
    setVersionsError(null);
    setMultipartUploads([]);
    setMultipartError(null);
    setLifecycleRules([]);
    setDenied(null);
    setLoadError(null);
    setUploadOpen(false);
    setPreviewObj(null);
    setCopyOpen(false);
    setCopyAuxLoading(false);
    setCopyBuckets([]);
    setObjTagsOpen(false);
    setObjTagsLoading(false);
    setObjTags([]);
    setLifecycleOpen(false);
  }, [bucket, region, activePrincipal.arn]);

  const loadLifecycle = async (targetBucket: string, parentReqId?: number) => {
    const lcReqId = ++lifecycleReqRef.current;
    setLifecycleLoading(true);
    try {
      const res = await api.get<{ rules: S3LifecycleRule[] }>(
        `/api/services/s3/buckets/${encodeURIComponent(targetBucket)}/lifecycle`
      );
      if (lcReqId !== lifecycleReqRef.current) return;
      if (parentReqId !== undefined && parentReqId !== reqRef.current) return;
      setLifecycleRules(res.rules || []);
    } catch (e: unknown) {
      if (lcReqId !== lifecycleReqRef.current) return;
      if (parentReqId !== undefined && parentReqId !== reqRef.current) return;
      if (isAccessDeniedError(e) && e.denied) setDenied(e.denied);
      else setLifecycleRules([]);
    } finally {
      if (
        lcReqId === lifecycleReqRef.current &&
        (parentReqId === undefined || parentReqId === reqRef.current)
      ) {
        setLifecycleLoading(false);
      }
    }
  };

  const loadVersions = async (targetBucket: string, prefix = versionsPrefix) => {
    const vReqId = ++versionsReqRef.current;
    setVersionsLoading(true);
    setVersionsError(null);
    try {
      const res = await api.get<{ versions: S3ObjectVersionItem[] }>(
        `/api/services/s3/buckets/${encodeURIComponent(targetBucket)}/versions?prefix=${encodeURIComponent(prefix)}`
      );
      if (vReqId !== versionsReqRef.current) return;
      setVersions(res.versions || []);
    } catch (e: unknown) {
      if (vReqId !== versionsReqRef.current) return;
      setVersions([]);
      if (isAccessDeniedError(e)) {
        if (e.denied) setDenied(e.denied);
        setVersionsError(e.message || 'Access denied listing object versions.');
      } else {
        setVersionsError(getErrorMessage(e, 'Failed to list object versions.'));
      }
    } finally {
      if (vReqId === versionsReqRef.current) setVersionsLoading(false);
    }
  };

  const loadMultipartUploads = async (targetBucket: string, parentReqId?: number) => {
    const mpReqId = ++multipartReqRef.current;
    setMultipartLoading(true);
    setMultipartError(null);
    try {
      const res = await api.get<{ uploads: S3MultipartUploadItem[] }>(
        `/api/services/s3/buckets/${encodeURIComponent(targetBucket)}/multipart-uploads`
      );
      if (mpReqId !== multipartReqRef.current) return;
      if (parentReqId !== undefined && parentReqId !== reqRef.current) return;
      setMultipartUploads(res.uploads || []);
    } catch (e: unknown) {
      if (mpReqId !== multipartReqRef.current) return;
      if (parentReqId !== undefined && parentReqId !== reqRef.current) return;
      setMultipartUploads([]);
      if (isAccessDeniedError(e)) {
        if (e.denied) setDenied(e.denied);
        setMultipartError(e.message || 'Access denied listing multipart uploads.');
      } else {
        setMultipartError(getErrorMessage(e, 'Failed to list multipart uploads.'));
      }
    } finally {
      if (
        mpReqId === multipartReqRef.current &&
        (parentReqId === undefined || parentReqId === reqRef.current)
      ) {
        setMultipartLoading(false);
      }
    }
  };

  const loadAll = async () => {
    if (!bucket) return;
    const reqId = ++reqRef.current;
    const encodedBucket = encodeURIComponent(bucket);
    setDenied(null);
    setLoadError(null);
    let skipExtras = false;
    try {
      const d = await api.get<S3BucketDetail>(`/api/services/s3/buckets/${encodedBucket}`);
      if (reqId !== reqRef.current) return;
      setDetail(d);
      setBpa(d.publicAccessBlock);
      setPolicyJson(
        d.bucketPolicy
          ? JSON.stringify(d.bucketPolicy, null, 2)
          : JSON.stringify(
              {
                Version: '2012-10-17',
                Statement: [
                  {
                    Sid: 'ScopedRead',
                    Effect: 'Allow',
                    Principal: { AWS: 'arn:aws:iam::123456789012:root' },
                    Action: 's3:GetObject',
                    Resource: `arn:aws:s3:::${bucket}/*`,
                  },
                ],
              },
              null,
              2
            )
      );
    } catch (e: unknown) {
      if (reqId !== reqRef.current) return;
      setDetail(null);
      if (isAccessDeniedError(e)) {
        skipExtras = true;
        if (e.denied) setDenied(e.denied);
        else setLoadError(e.message || `Access denied reading bucket "${bucket}".`);
      } else {
        const msg = getErrorMessage(e, `Failed to load bucket "${bucket}".`);
        setLoadError(msg);
        addFlash({ type: 'error', content: msg });
        if (msg.includes('404')) skipExtras = true;
      }
    }
    try {
      const o = await api.get<{ objects: S3ObjectItem[] }>(
        `/api/services/s3/buckets/${encodedBucket}/objects`
      );
      if (reqId !== reqRef.current) return;
      setObjects(o.objects || []);
    } catch (e: unknown) {
      if (reqId !== reqRef.current) return;
      if (isAccessDeniedError(e) && e.denied) setDenied(e.denied);
      else
        addFlash({
          type: 'error',
          content: getErrorMessage(e, `Failed to list objects in "${bucket}".`),
        });
    }
    if (skipExtras) {
      setLifecycleRules([]);
      setLifecycleLoading(false);
      setMultipartUploads([]);
      setMultipartLoading(false);
      return;
    }
    await Promise.all([loadLifecycle(bucket, reqId), loadMultipartUploads(bucket, reqId)]);
    if (showVersions && reqId === reqRef.current) {
      await loadVersions(bucket, versionsPrefix);
    }
  };

  useEffect(() => {
    loadAll();
  }, [bucket, region, activePrincipal.arn, refreshNonce]);

  useEffect(() => {
    if (!bucket || !showVersions) return;
    loadVersions(bucket, versionsPrefix);
  }, [bucket, showVersions]);

  const openCopyModal = async (sourceKey: string) => {
    if (!bucket) return;
    const reqId = ++auxReqRef.current;
    const lastSlash = sourceKey.lastIndexOf('/');
    const defaultDestKey =
      lastSlash >= 0 && lastSlash < sourceKey.length - 1
        ? `${sourceKey.slice(0, lastSlash + 1)}copy-of-${sourceKey.slice(lastSlash + 1)}`
        : `copy-of-${sourceKey}`;
    setCopySourceKey(sourceKey);
    setCopyDestBucket(bucket);
    setCopyDestKey(defaultDestKey);
    setCopyBuckets([]);
    setCopyAuxLoading(true);
    setCopyOpen(true);

    try {
      const res = await api.get<{ buckets: S3BucketSummary[] }>('/api/services/s3/buckets');
      if (reqId !== auxReqRef.current) return;
      setCopyBuckets(res.buckets || []);
    } catch (e: unknown) {
      if (reqId !== auxReqRef.current) return;
      if (isAccessDeniedError(e)) {
        closeCopyModal();
        if (e.denied) setDenied(e.denied);
        else addFlash({ type: 'error', header: 'Access denied', content: e.message });
      } else {
        addFlash({
          type: 'warning',
          header: 'Bucket list unavailable',
          content: getErrorMessage(e, 'Could not list destination buckets.'),
        });
      }
    } finally {
      if (reqId === auxReqRef.current) setCopyAuxLoading(false);
    }
  };

  const handleCopyObject = async () => {
    if (!bucket || !copyDestBucket || !copyDestKey.trim() || copyDestKeyError) return;
    setCopying(true);
    setDenied(null);
    try {
      await api.post(`/api/services/s3/buckets/${encodeURIComponent(copyDestBucket)}/copy`, {
        sourceBucket: bucket,
        sourceKey: copySourceKey,
        destinationKey: copyDestKey.trim(),
      });
      closeCopyModal();
      addFlash({
        type: 'success',
        header: 'Object copied',
        content: `Copied s3://${bucket}/${copySourceKey} to s3://${copyDestBucket}/${copyDestKey.trim()}.`,
      });
      if (copyDestBucket === bucket) {
        loadAll();
      }
    } catch (e: unknown) {
      if (isAccessDeniedError(e)) {
        closeCopyModal();
        if (e.denied) setDenied(e.denied);
        else addFlash({ type: 'error', header: 'Access denied', content: e.message });
      } else {
        addFlash({
          type: 'error',
          header: 'Copy object failed',
          content: getErrorMessage(e),
        });
      }
    } finally {
      setCopying(false);
    }
  };

  const openObjTagsModal = async (key: string) => {
    if (!bucket) return;
    const reqId = ++auxReqRef.current;
    setObjTagsKey(key);
    setObjTags([]);
    setNewObjTagKey('');
    setNewObjTagValue('');
    setObjTagsLoading(true);
    setObjTagsOpen(true);

    try {
      const res = await api.get<S3TagsResponse>(
        `/api/services/s3/buckets/${encodeURIComponent(bucket)}/object/tags?key=${encodeURIComponent(key)}`
      );
      if (reqId !== auxReqRef.current) return;
      setObjTags(res.tags || []);
    } catch (e: unknown) {
      if (reqId !== auxReqRef.current) return;
      if (isAccessDeniedError(e)) {
        closeObjTagsModal();
        if (e.denied) setDenied(e.denied);
        else addFlash({ type: 'error', header: 'Access denied', content: e.message });
      } else {
        addFlash({
          type: 'error',
          header: 'Failed to load object tags',
          content: getErrorMessage(e),
        });
      }
    } finally {
      if (reqId === auxReqRef.current) setObjTagsLoading(false);
    }
  };

  const handleSaveObjTags = async () => {
    if (!bucket || !objTagsKey || !areObjTagsValid) return;
    setObjTagsSaving(true);
    setDenied(null);
    try {
      await api.put(
        `/api/services/s3/buckets/${encodeURIComponent(bucket)}/object/tags`,
        { key: objTagsKey, tags: objTags }
      );
      closeObjTagsModal();
      addFlash({
        type: 'success',
        header: 'Object tags saved',
        content: `Updated tags for "${objTagsKey}".`,
      });
    } catch (e: unknown) {
      if (isAccessDeniedError(e)) {
        closeObjTagsModal();
        if (e.denied) setDenied(e.denied);
        else addFlash({ type: 'error', header: 'Access denied', content: e.message });
      } else {
        addFlash({
          type: 'error',
          header: 'Failed to save object tags',
          content: getErrorMessage(e),
        });
      }
    } finally {
      setObjTagsSaving(false);
    }
  };

  const handlePreviewObject = async (key: string) => {
    if (!bucket) return;
    try {
      const p = await api.get<S3ObjectPreview>(
        `/api/services/s3/buckets/${encodeURIComponent(bucket)}/object?key=${encodeURIComponent(key)}`
      );
      setPreviewObj(p);
    } catch (e: unknown) {
      if (isAccessDeniedError(e) && e.denied) setDenied(e.denied);
      else addFlash({ type: 'error', content: getErrorMessage(e) });
    }
  };

  const handleDeleteObject = async (key: string) => {
    if (!bucket) return;
    try {
      await api.delete(
        `/api/services/s3/buckets/${encodeURIComponent(bucket)}/object?key=${encodeURIComponent(key)}`
      );
      addFlash({ type: 'success', content: `Deleted ${key}` });
      loadAll();
    } catch (e: unknown) {
      if (isAccessDeniedError(e) && e.denied) setDenied(e.denied);
      else addFlash({ type: 'error', content: getErrorMessage(e) });
    }
  };

  if (!bucket) {
    return (
      <ContentLayout header={<Header variant="h1">S3 Bucket</Header>}>
        <Alert type="error" header="Missing bucket name">
          No bucket name was provided in the URL.
        </Alert>
      </ContentLayout>
    );
  }

  const encodedBucket = encodeURIComponent(bucket);

  if (!detail) {
    return (
      <ContentLayout
        header={
          <Header
            variant="h1"
            actions={<Button onClick={() => navigate('/s3/buckets')}>All buckets</Button>}
          >
            {bucket}
          </Header>
        }
      >
        <SpaceBetween size="m">
          {denied ? (
            <AccessDeniedAlert denied={denied} />
          ) : loadError ? (
            <Alert
              type="error"
              header="Failed to load bucket"
              action={<Button onClick={loadAll}>Retry</Button>}
            >
              {loadError}
            </Alert>
          ) : (
            <Box>Loading bucket...</Box>
          )}
        </SpaceBetween>
      </ContentLayout>
    );
  }

  const filteredObjects = objects.filter((o) => {
    const q = objectsFilter.trim().toLowerCase();
    if (!q) return true;
    return o.key.toLowerCase().includes(q) || (o.storageClass || '').toLowerCase().includes(q);
  });

  const copyBucketOptions = (
    copyBuckets.some((b) => b.name === bucket)
      ? copyBuckets
      : [{ name: bucket, region: detail.region, arn: detail.arn, creationDate: '', accessSummary: detail.accessSummary, hasPublicPolicy: detail.hasPublicPolicy, bpaAllEnabled: false }, ...copyBuckets]
  ).map((b) => ({
    label: b.name,
    value: b.name,
    description: b.region,
  }));

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={detail.arn}
          actions={
            <SpaceBetween direction="horizontal" size="xs">
              <Button onClick={() => navigate('/s3/buckets')}>All buckets</Button>
              <Button
                onClick={async () => {
                  try {
                    await api.delete(`/api/services/s3/buckets/${encodedBucket}?force=true`);
                    addFlash({ type: 'success', content: `Deleted bucket ${bucket}.` });
                    navigate('/s3/buckets');
                    bumpRefresh();
                  } catch (e: unknown) {
                    if (isAccessDeniedError(e) && e.denied) setDenied(e.denied);
                    else addFlash({ type: 'error', content: getErrorMessage(e) });
                  }
                }}
              >
                Delete bucket
              </Button>
            </SpaceBetween>
          }
        >
          {detail.name}
        </Header>
      }
    >
      <SpaceBetween size="l">
        {denied && <AccessDeniedAlert denied={denied} />}
        {detail.accessSummary === 'Public' && (
          <Alert type="warning" header="Publicly Accessible Bucket">
            This bucket currently has an unrestricted public bucket policy and RestrictPublicBuckets
            is disabled.
          </Alert>
        )}
        <Tabs
          tabs={[
            {
              id: 'objects',
              label: `Objects (${showVersions ? versions.length : objects.length})`,
              content: (
                <SpaceBetween size="l">
                  {showVersions ? (
                    <Table
                      loading={versionsLoading}
                      wrapLines
                      header={
                        <Header
                          variant="h2"
                          counter={`(${versions.length})`}
                          actions={
                            <SpaceBetween direction="horizontal" size="xs">
                              <Toggle
                                checked={showVersions}
                                onChange={({ detail: d }) => setShowVersions(d.checked)}
                              >
                                Show versions
                              </Toggle>
                              <Button
                                iconName="refresh"
                                ariaLabel="Refresh versions"
                                onClick={() => loadVersions(bucket, versionsPrefix)}
                              />
                              <Button variant="primary" onClick={() => setUploadOpen(true)}>
                                Upload object
                              </Button>
                            </SpaceBetween>
                          }
                        >
                          Object versions
                        </Header>
                      }
                      filter={
                        <SpaceBetween direction="horizontal" size="xs">
                          <Input
                            value={versionsPrefix}
                            onChange={({ detail: d }) => setVersionsPrefix(d.value)}
                            placeholder="Filter by key prefix..."
                          />
                          <Button onClick={() => loadVersions(bucket, versionsPrefix)}>
                            Apply prefix
                          </Button>
                        </SpaceBetween>
                      }
                      items={versions}
                      columnDefinitions={[
                        {
                          id: 'key',
                          header: 'Key',
                          width: 190,
                          minWidth: 140,
                          cell: (v) =>
                            v.isDeleteMarker ? (
                              <span style={{ wordBreak: 'break-word' }}>{v.key}</span>
                            ) : (
                              <Link onFollow={() => handlePreviewObject(v.key)}>{v.key}</Link>
                            ),
                        },
                        {
                          id: 'type',
                          header: 'Type',
                          width: 118,
                          cell: (v) =>
                            v.isDeleteMarker ? (
                              <Badge color="red">Delete marker</Badge>
                            ) : (
                              <Badge color="grey">Object</Badge>
                            ),
                        },
                        {
                          id: 'versionId',
                          header: 'Version ID',
                          width: 138,
                          cell: (v) => (
                            <code
                              title={v.versionId || 'null'}
                              style={{
                                display: 'inline-block',
                                maxWidth: '100%',
                                overflow: 'hidden',
                                textOverflow: 'ellipsis',
                                whiteSpace: 'nowrap',
                                verticalAlign: 'bottom',
                              }}
                            >
                              {v.versionId || 'null'}
                            </code>
                          ),
                        },
                        {
                          id: 'isLatest',
                          header: 'Is latest',
                          width: 96,
                          cell: (v) => (
                            <StatusIndicator type={v.isLatest ? 'success' : 'info'}>
                              {v.isLatest ? 'Latest' : 'Previous'}
                            </StatusIndicator>
                          ),
                        },
                        {
                          id: 'size',
                          header: 'Size',
                          width: 82,
                          cell: (v) => (v.isDeleteMarker ? '-' : formatBytes(v.size)),
                        },
                        {
                          id: 'modified',
                          header: 'Last modified',
                          width: 162,
                          cell: (v) => (
                            <span title={v.lastModified}>
                              {formatCompactTimestamp(v.lastModified)}
                            </span>
                          ),
                        },
                        {
                          id: 'storageClass',
                          header: 'Storage class',
                          width: 114,
                          cell: (v) => v.storageClass || '-',
                        },
                        {
                          id: 'actions',
                          header: 'Actions',
                          width: 102,
                          cell: (v) =>
                            v.isDeleteMarker ? (
                              '-'
                            ) : (
                              <SpaceBetween direction="horizontal" size="xs">
                                <Button
                                  variant="inline-link"
                                  onClick={() => openCopyModal(v.key)}
                                >
                                  Copy
                                </Button>
                                <Button
                                  variant="inline-link"
                                  onClick={() => openObjTagsModal(v.key)}
                                >
                                  Tags
                                </Button>
                              </SpaceBetween>
                            ),
                        },
                      ]}
                      empty={
                        versionsError ? (
                          <Alert type="error" header="Failed to load versions">
                            {versionsError}
                          </Alert>
                        ) : (
                          'No object versions found for this bucket.'
                        )
                      }
                    />
                  ) : (
                    <Table
                      header={
                        <Header
                          variant="h2"
                          counter={
                            objectsFilter.trim()
                              ? `(${filteredObjects.length}/${objects.length})`
                              : `(${objects.length})`
                          }
                          actions={
                            <SpaceBetween direction="horizontal" size="xs">
                              <Toggle
                                checked={showVersions}
                                onChange={({ detail: d }) => setShowVersions(d.checked)}
                              >
                                Show versions
                              </Toggle>
                              <Button
                                iconName="refresh"
                                ariaLabel="Refresh objects"
                                onClick={loadAll}
                              />
                              <Button variant="primary" onClick={() => setUploadOpen(true)}>
                                Upload object
                              </Button>
                            </SpaceBetween>
                          }
                        >
                          Objects
                        </Header>
                      }
                      filter={
                        <TextFilter
                          filteringText={objectsFilter}
                          onChange={({ detail: d }) => setObjectsFilter(d.filteringText)}
                          filteringPlaceholder="Find objects by key"
                        />
                      }
                      items={filteredObjects}
                      columnDefinitions={[
                        {
                          id: 'key',
                          header: 'Key',
                          cell: (o) => (
                            <Link onFollow={() => handlePreviewObject(o.key)}>{o.key}</Link>
                          ),
                        },
                        { id: 'size', header: 'Size', cell: (o) => formatBytes(o.size) },
                        { id: 'modified', header: 'Last modified', cell: (o) => o.lastModified },
                        {
                          id: 'storageClass',
                          header: 'Storage class',
                          cell: (o) => o.storageClass || 'STANDARD',
                        },
                        {
                          id: 'actions',
                          header: 'Actions',
                          cell: (o) => (
                            <SpaceBetween direction="horizontal" size="xs">
                              <Button variant="inline-link" onClick={() => openCopyModal(o.key)}>
                                Copy
                              </Button>
                              <Button
                                variant="inline-link"
                                onClick={() => openObjTagsModal(o.key)}
                              >
                                Tags
                              </Button>
                              <Button
                                variant="inline-link"
                                onClick={() => handleDeleteObject(o.key)}
                              >
                                Delete
                              </Button>
                            </SpaceBetween>
                          ),
                        },
                      ]}
                      empty={
                        objectsFilter.trim()
                          ? `No objects match "${objectsFilter.trim()}".`
                          : 'No objects in this bucket.'
                      }
                    />
                  )}

                  {/* Compact Multipart uploads container */}
                  <Table
                    loading={multipartLoading}
                    header={
                      <Header
                        variant="h3"
                        counter={`(${multipartUploads.length})`}
                        description="In-progress multipart uploads that have not yet been completed or aborted."
                        actions={
                          <Button
                            iconName="refresh"
                            ariaLabel="Refresh multipart uploads"
                            onClick={() => loadMultipartUploads(bucket)}
                          />
                        }
                      >
                        Multipart uploads
                      </Header>
                    }
                    items={multipartUploads}
                    columnDefinitions={[
                      { id: 'key', header: 'Key', cell: (u) => u.key },
                      {
                        id: 'uploadId',
                        header: 'Upload ID',
                        cell: (u) => <code>{u.uploadId}</code>,
                      },
                      { id: 'initiated', header: 'Initiated', cell: (u) => u.initiated },
                      {
                        id: 'storageClass',
                        header: 'Storage class',
                        cell: (u) => u.storageClass || 'STANDARD',
                      },
                    ]}
                    empty={
                      multipartError ? (
                        <Alert type="error" header="Failed to load multipart uploads">
                          {multipartError}
                        </Alert>
                      ) : (
                        'No incomplete multipart uploads.'
                      )
                    }
                  />
                </SpaceBetween>
              ),
            },
            {
              id: 'permissions',
              label: 'Permissions',
              content: (
                <SpaceBetween size="l">
                  <Container
                    header={<Header variant="h2">Block Public Access (bucket settings)</Header>}
                  >
                    <SpaceBetween size="s">
                      <StatusIndicator
                        type={
                          bpa.BlockPublicAcls &&
                          bpa.IgnorePublicAcls &&
                          bpa.BlockPublicPolicy &&
                          bpa.RestrictPublicBuckets
                            ? 'success'
                            : 'warning'
                        }
                      >
                        {bpa.BlockPublicAcls &&
                        bpa.IgnorePublicAcls &&
                        bpa.BlockPublicPolicy &&
                        bpa.RestrictPublicBuckets
                          ? 'On — All four settings enabled'
                          : 'Off / Partial — Review settings below'}
                      </StatusIndicator>
                      <Checkbox
                        checked={bpa.BlockPublicAcls}
                        onChange={({ detail: d }) => setBpa({ ...bpa, BlockPublicAcls: d.checked })}
                      >
                        Block public access to buckets and objects granted through new ACLs
                        (BlockPublicAcls)
                      </Checkbox>
                      <Checkbox
                        checked={bpa.IgnorePublicAcls}
                        onChange={({ detail: d }) =>
                          setBpa({ ...bpa, IgnorePublicAcls: d.checked })
                        }
                      >
                        Block public access to buckets and objects granted through any ACLs
                        (IgnorePublicAcls)
                      </Checkbox>
                      <Checkbox
                        checked={bpa.BlockPublicPolicy}
                        onChange={({ detail: d }) =>
                          setBpa({ ...bpa, BlockPublicPolicy: d.checked })
                        }
                      >
                        Block public access to buckets and objects granted through new public bucket
                        policies (BlockPublicPolicy)
                      </Checkbox>
                      <Checkbox
                        checked={bpa.RestrictPublicBuckets}
                        onChange={({ detail: d }) =>
                          setBpa({ ...bpa, RestrictPublicBuckets: d.checked })
                        }
                      >
                        Block public and cross-account access through any public bucket policy
                        (RestrictPublicBuckets)
                      </Checkbox>
                      <SpaceBetween direction="horizontal" size="xs">
                        <Button
                          onClick={() =>
                            setBpa({
                              BlockPublicAcls: true,
                              IgnorePublicAcls: true,
                              BlockPublicPolicy: true,
                              RestrictPublicBuckets: true,
                            })
                          }
                        >
                          Enable all 4
                        </Button>
                        <Button
                          variant="primary"
                          onClick={async () => {
                            try {
                              await api.put(
                                `/api/services/s3/buckets/${encodedBucket}/public-access-block`,
                                bpa
                              );
                              addFlash({
                                type: 'success',
                                content: 'Updated S3 Block Public Access settings.',
                              });
                              loadAll();
                            } catch (e: unknown) {
                              if (isAccessDeniedError(e) && e.denied) setDenied(e.denied);
                              else addFlash({ type: 'error', content: getErrorMessage(e) });
                            }
                          }}
                        >
                          Save Block Public Access
                        </Button>
                      </SpaceBetween>
                    </SpaceBetween>
                  </Container>

                  <Container
                    header={
                      <Header
                        variant="h2"
                        actions={
                          detail.bucketPolicy && (
                            <Button
                              onClick={async () => {
                                setDenied(null);
                                try {
                                  await api.delete(
                                    `/api/services/s3/buckets/${encodedBucket}/policy`
                                  );
                                  addFlash({ type: 'success', content: 'Deleted bucket policy.' });
                                  loadAll();
                                } catch (e: unknown) {
                                  if (isAccessDeniedError(e) && e.denied) setDenied(e.denied);
                                  else addFlash({ type: 'error', content: getErrorMessage(e) });
                                }
                              }}
                            >
                              Delete policy
                            </Button>
                          )
                        }
                      >
                        Bucket Policy (JSON)
                      </Header>
                    }
                  >
                    <SpaceBetween size="s">
                      <JsonPolicyEditor value={policyJson} onChange={setPolicyJson} height="280px" />
                      <Button
                        variant="primary"
                        onClick={async () => {
                          setDenied(null);
                          let parsed: Record<string, unknown>;
                          try {
                            const val: unknown = JSON.parse(policyJson);
                            if (typeof val !== 'object' || val === null || Array.isArray(val)) {
                              throw new Error('Bucket policy must be a JSON object.');
                            }
                            parsed = val as Record<string, unknown>;
                          } catch (e: unknown) {
                            addFlash({
                              type: 'error',
                              header: 'Invalid JSON',
                              content: getErrorMessage(e, 'Bucket policy must be valid JSON.'),
                            });
                            return;
                          }
                          try {
                            await api.put(`/api/services/s3/buckets/${encodedBucket}/policy`, {
                              policy: parsed,
                            });
                            addFlash({ type: 'success', content: 'Saved bucket policy.' });
                            loadAll();
                          } catch (e: unknown) {
                            if (isAccessDeniedError(e) && e.denied) setDenied(e.denied);
                            else addFlash({ type: 'error', content: getErrorMessage(e) });
                          }
                        }}
                      >
                        Save Bucket Policy
                      </Button>
                    </SpaceBetween>
                  </Container>

                  <BucketPermissionsExtras
                    bucket={bucket}
                    region={region}
                    principalArn={activePrincipal.arn}
                    refreshNonce={refreshNonce}
                    onDenied={(d) => setDenied(d)}
                    onFlash={addFlash}
                  />
                </SpaceBetween>
              ),
            },
            {
              id: 'properties',
              label: 'Properties',
              content: (
                <SpaceBetween size="l">
                  <Container header={<Header variant="h2">Bucket overview</Header>}>
                    <SpaceBetween size="m">
                      <KeyValuePairs
                        columns={3}
                        items={[
                          { label: 'AWS Region', value: detail.region },
                          { label: 'Amazon Resource Name (ARN)', value: <code>{detail.arn}</code> },
                          {
                            label: 'Default Encryption',
                            value: detail.encryption?.SSEAlgorithm || 'AES256',
                          },
                          { label: 'Access Summary', value: detail.accessSummary },
                        ]}
                      />
                      <Toggle
                        checked={detail.versioning === 'Enabled'}
                        onChange={async ({ detail: d }) => {
                          setDenied(null);
                          try {
                            await api.put(`/api/services/s3/buckets/${encodedBucket}/versioning`, {
                              enabled: d.checked,
                            });
                            addFlash({
                              type: 'success',
                              content: `Bucket versioning ${d.checked ? 'enabled' : 'suspended'}.`,
                            });
                            loadAll();
                          } catch (e: unknown) {
                            if (isAccessDeniedError(e) && e.denied) setDenied(e.denied);
                            else addFlash({ type: 'error', content: getErrorMessage(e) });
                          }
                        }}
                      >
                        Bucket Versioning ({detail.versioning})
                      </Toggle>
                    </SpaceBetween>
                  </Container>

                  <BucketPropertiesExtras
                    bucket={bucket}
                    region={region}
                    principalArn={activePrincipal.arn}
                    refreshNonce={refreshNonce}
                    onDenied={(d) => setDenied(d)}
                    onFlash={addFlash}
                  />
                </SpaceBetween>
              ),
            },
            {
              id: 'management',
              label: `Management (${lifecycleRules.length})`,
              content: (
                <Table
                  loading={lifecycleLoading}
                  header={
                    <Header
                      variant="h2"
                      counter={`(${lifecycleRules.length})`}
                      description="Define lifecycle rules to expire objects automatically after a configured number of days."
                      actions={
                        <SpaceBetween direction="horizontal" size="xs">
                          <Button
                            iconName="refresh"
                            ariaLabel="Refresh lifecycle rules"
                            onClick={() => loadLifecycle(bucket)}
                          />
                          <Button
                            variant="primary"
                            onClick={() => {
                              setRuleId('');
                              setRulePrefix('');
                              setRuleStatus('Enabled');
                              setRuleDays('30');
                              setLifecycleOpen(true);
                            }}
                          >
                            Create lifecycle rule
                          </Button>
                        </SpaceBetween>
                      }
                    >
                      Lifecycle rules
                    </Header>
                  }
                  items={lifecycleRules}
                  columnDefinitions={[
                    { id: 'id', header: 'Lifecycle rule name', cell: (r) => r.ID || '-' },
                    {
                      id: 'status',
                      header: 'Status',
                      cell: (r) => (
                        <StatusIndicator type={r.Status === 'Enabled' ? 'success' : 'stopped'}>
                          {r.Status}
                        </StatusIndicator>
                      ),
                    },
                    {
                      id: 'prefix',
                      header: 'Scope / Prefix',
                      cell: (r) => {
                        const p = r.Filter?.Prefix ?? r.Prefix ?? '';
                        return p ? <code>{p}</code> : 'Whole bucket';
                      },
                    },
                    {
                      id: 'expiration',
                      header: 'Expiration',
                      cell: (r) =>
                        r.Expiration?.Days !== undefined
                          ? `${r.Expiration.Days} day(s)`
                          : r.Expiration?.Date || '-',
                    },
                    {
                      id: 'actions',
                      header: 'Actions',
                      cell: (r) => (
                        <Button
                          variant="inline-link"
                          onClick={async () => {
                            setDenied(null);
                            const remaining = lifecycleRules.filter((item) => item !== r);
                            try {
                              if (remaining.length === 0) {
                                await api.delete(
                                  `/api/services/s3/buckets/${encodedBucket}/lifecycle`
                                );
                              } else {
                                await api.put(
                                  `/api/services/s3/buckets/${encodedBucket}/lifecycle`,
                                  {
                                    rules: remaining,
                                  }
                                );
                              }
                              addFlash({
                                type: 'success',
                                content: `Deleted lifecycle rule "${r.ID || 'rule'}".`,
                              });
                              loadLifecycle(bucket);
                            } catch (e: unknown) {
                              if (isAccessDeniedError(e) && e.denied) setDenied(e.denied);
                              else
                                addFlash({
                                  type: 'error',
                                  content: getErrorMessage(e, 'Failed to delete lifecycle rule.'),
                                });
                            }
                          }}
                        >
                          Delete
                        </Button>
                      ),
                    },
                  ]}
                  empty="No lifecycle rules configured for this bucket."
                />
              ),
            },
          ]}
        />
      </SpaceBetween>

      {/* Lifecycle modal */}
      <Modal
        visible={lifecycleOpen}
        onDismiss={() => setLifecycleOpen(false)}
        header="Create lifecycle rule"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button variant="link" onClick={() => setLifecycleOpen(false)}>
                Cancel
              </Button>
              <Button
                variant="primary"
                loading={lifecycleSaving}
                disabled={!ruleId.trim() || !isRuleDaysValid}
                onClick={async () => {
                  if (!isRuleDaysValid) return;
                  setDenied(null);
                  const newRule: S3LifecycleRule = {
                    ID: ruleId.trim(),
                    Status: ruleStatus,
                    Filter: { Prefix: rulePrefix.trim() },
                    Expiration: { Days: parsedRuleDays },
                  };
                  setLifecycleSaving(true);
                  try {
                    await api.put(`/api/services/s3/buckets/${encodedBucket}/lifecycle`, {
                      rules: [...lifecycleRules, newRule],
                    });
                    addFlash({
                      type: 'success',
                      content: `Created lifecycle rule "${newRule.ID}".`,
                    });
                    setLifecycleOpen(false);
                    loadLifecycle(bucket);
                  } catch (e: unknown) {
                    if (isAccessDeniedError(e)) {
                      setLifecycleOpen(false);
                      if (e.denied) setDenied(e.denied);
                      else addFlash({ type: 'error', header: 'Access denied', content: e.message });
                    } else {
                      addFlash({
                        type: 'error',
                        content: getErrorMessage(e, 'Failed to save lifecycle rule.'),
                      });
                    }
                  } finally {
                    setLifecycleSaving(false);
                  }
                }}
              >
                Create rule
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="m">
          <FormField label="Lifecycle rule name (ID)">
            <Input
              value={ruleId}
              onChange={({ detail: d }) => setRuleId(d.value)}
              placeholder="e.g., expire-logs-30d"
            />
          </FormField>
          <FormField
            label="Prefix filter (optional)"
            description="Leave empty to apply to all objects in the bucket."
          >
            <Input
              value={rulePrefix}
              onChange={({ detail: d }) => setRulePrefix(d.value)}
              placeholder="e.g., logs/"
            />
          </FormField>
          <FormField label="Status">
            <Toggle
              checked={ruleStatus === 'Enabled'}
              onChange={({ detail: d }) => setRuleStatus(d.checked ? 'Enabled' : 'Disabled')}
            >
              {ruleStatus}
            </Toggle>
          </FormField>
          <FormField
            label="Expire current versions of objects (days)"
            errorText={
              ruleDays.trim() !== '' && !isRuleDaysValid
                ? 'Enter a positive whole number of days (1 or greater).'
                : undefined
            }
          >
            <Input
              type="number"
              value={ruleDays}
              onChange={({ detail: d }) => setRuleDays(d.value)}
              placeholder="30"
            />
          </FormField>
        </SpaceBetween>
      </Modal>

      {/* Upload modal */}
      <Modal
        visible={uploadOpen}
        onDismiss={() => setUploadOpen(false)}
        header="Upload Object"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button variant="link" onClick={() => setUploadOpen(false)}>
                Cancel
              </Button>
              <Button
                variant="primary"
                loading={uploading}
                disabled={!newKey.trim()}
                onClick={async () => {
                  setDenied(null);
                  setUploading(true);
                  try {
                    await api.post(`/api/services/s3/buckets/${encodedBucket}/objects`, {
                      key: newKey.trim(),
                      content: newContent,
                      contentType: newKey.endsWith('.json') ? 'application/json' : 'text/plain',
                    });
                    addFlash({ type: 'success', content: `Uploaded ${newKey}` });
                    setNewKey('');
                    setNewContent('');
                    setUploadOpen(false);
                    loadAll();
                  } catch (e: unknown) {
                    if (isAccessDeniedError(e)) {
                      setUploadOpen(false);
                      if (e.denied) setDenied(e.denied);
                      else addFlash({ type: 'error', header: 'Access denied', content: e.message });
                    } else {
                      addFlash({ type: 'error', content: getErrorMessage(e) });
                    }
                  } finally {
                    setUploading(false);
                  }
                }}
              >
                Upload
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="m">
          <FormField label="Object key (path)">
            <Input
              value={newKey}
              onChange={({ detail: d }) => setNewKey(d.value)}
              placeholder="folder/example.txt"
            />
          </FormField>
          <FormField label="Content">
            <Textarea
              value={newContent}
              onChange={({ detail: d }) => setNewContent(d.value)}
              rows={8}
            />
          </FormField>
        </SpaceBetween>
      </Modal>

      {/* Copy modal */}
      <Modal
        visible={copyOpen}
        onDismiss={closeCopyModal}
        header={`Copy object: ${copySourceKey}`}
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button variant="link" onClick={closeCopyModal}>
                Cancel
              </Button>
              <Button
                variant="primary"
                loading={copying}
                disabled={
                  copyAuxLoading || !copyDestBucket || !copyDestKey.trim() || Boolean(copyDestKeyError)
                }
                onClick={handleCopyObject}
              >
                Copy object
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        {copyAuxLoading ? (
          <Box padding="m" textAlign="center">
            <Spinner /> Loading destination buckets...
          </Box>
        ) : (
          <SpaceBetween size="m">
            <FormField label="Source">
              <code>
                s3://{bucket}/{copySourceKey}
              </code>
            </FormField>
            <FormField label="Destination bucket">
              <Select
                selectedOption={copyBucketOptions.find((o) => o.value === copyDestBucket) || null}
                onChange={({ detail: d }) => setCopyDestBucket(d.selectedOption.value || bucket)}
                options={copyBucketOptions}
                filteringType="auto"
              />
            </FormField>
            <FormField
              label="Destination key"
              description="Cannot contain '\\' or '..' path segments."
              errorText={copyDestKeyError}
            >
              <Input
                value={copyDestKey}
                onChange={({ detail: d }) => setCopyDestKey(d.value)}
                placeholder="folder/copied-file.txt"
              />
            </FormField>
          </SpaceBetween>
        )}
      </Modal>

      {/* Object tags modal */}
      <Modal
        visible={objTagsOpen}
        onDismiss={closeObjTagsModal}
        header={`Object tags: ${objTagsKey}`}
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button variant="link" onClick={closeObjTagsModal}>
                Cancel
              </Button>
              <Button
                variant="primary"
                loading={objTagsSaving}
                disabled={objTagsLoading || !areObjTagsValid}
                onClick={handleSaveObjTags}
              >
                Save tags
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        {objTagsLoading ? (
          <Box padding="m" textAlign="center">
            <Spinner /> Loading object tags...
          </Box>
        ) : (
          <SpaceBetween size="m">
            <Table
              header={
                <Header
                  variant="h3"
                  counter={`(${objTags.length}/10)`}
                  description="Maximum 10 object tags (key 1–128 chars, value ≤256 chars)."
                >
                  Tags
                </Header>
              }
              items={objTags}
              trackBy="Key"
              columnDefinitions={[
                { id: 'key', header: 'Key', cell: (t) => <code>{t.Key}</code> },
                { id: 'value', header: 'Value', cell: (t) => t.Value },
                {
                  id: 'actions',
                  header: 'Actions',
                  cell: (t) => (
                    <Button
                      variant="inline-link"
                      onClick={() => setObjTags((prev) => prev.filter((item) => item.Key !== t.Key))}
                    >
                      Remove
                    </Button>
                  ),
                },
              ]}
              empty="No tags on this object."
            />

            <div
              style={{
                display: 'grid',
                gridTemplateColumns: '1fr 1fr auto',
                gap: '0.75rem',
                alignItems: 'end',
              }}
            >
              <FormField label="Key" errorText={newObjTagKeyError}>
                <Input
                  value={newObjTagKey}
                  onChange={({ detail: d }) => setNewObjTagKey(d.value)}
                  placeholder="Classification"
                />
              </FormField>
              <FormField label="Value" errorText={newObjTagValueError}>
                <Input
                  value={newObjTagValue}
                  onChange={({ detail: d }) => setNewObjTagValue(d.value)}
                  placeholder="internal"
                />
              </FormField>
              <Button
                disabled={
                  !trimmedObjTagKey || Boolean(newObjTagKeyError) || Boolean(newObjTagValueError)
                }
                onClick={() => {
                  if (!trimmedObjTagKey || newObjTagKeyError || newObjTagValueError) return;
                  setObjTags((prev) => [
                    ...prev.filter((item) => item.Key !== trimmedObjTagKey),
                    { Key: trimmedObjTagKey, Value: trimmedObjTagValue },
                  ]);
                  setNewObjTagKey('');
                  setNewObjTagValue('');
                }}
              >
                Add tag
              </Button>
            </div>
          </SpaceBetween>
        )}
      </Modal>

      {/* Preview modal */}
      <Modal
        visible={!!previewObj}
        onDismiss={() => setPreviewObj(null)}
        size="large"
        header={`Object Preview: ${previewObj?.key || ''}`}
      >
        {previewObj && (
          <SpaceBetween size="s">
            <KeyValuePairs
              columns={2}
              items={[
                { label: 'Content-Type', value: previewObj.contentType },
                { label: 'Size', value: `${previewObj.size} bytes` },
              ]}
            />
            {previewObj.textPreview !== null ? (
              <pre className="sim-code-block">{previewObj.textPreview}</pre>
            ) : (
              <Box>Binary object (safe preview disabled). Use Download via API/CLI.</Box>
            )}
          </SpaceBetween>
        )}
      </Modal>
    </ContentLayout>
  );
}
