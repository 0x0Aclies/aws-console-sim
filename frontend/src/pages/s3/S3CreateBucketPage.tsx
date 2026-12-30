import { useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Checkbox from '@cloudscape-design/components/checkbox';
import ColumnLayout from '@cloudscape-design/components/column-layout';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import Form from '@cloudscape-design/components/form';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import Link from '@cloudscape-design/components/link';
import Modal from '@cloudscape-design/components/modal';
import Popover from '@cloudscape-design/components/popover';
import RadioGroup from '@cloudscape-design/components/radio-group';
import SpaceBetween from '@cloudscape-design/components/space-between';
import { useNavigate } from 'react-router-dom';
import { api } from '../../api/client';
import type {
  AccessDeniedDetail,
  S3OwnershipConfig,
  S3PublicAccessBlockConfig,
  S3Tag,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { REGIONS } from '../../constants/services';
import { useConsole } from '../../state/ConsoleContext';
import {
  BUCKET_NAME_REGEX,
  copyToClipboard,
  getErrorMessage,
  isAccessDeniedError,
} from './s3Utils';

type AclMode = 'disabled' | 'enabled';
type AclOwnershipChoice = 'BucketOwnerPreferred' | 'ObjectWriter';
type VersioningChoice = 'Disabled' | 'Enabled';
type EncryptionChoice = 'AES256' | 'aws:kms';

interface TagRow {
  id: string;
  key: string;
  value: string;
}

interface PartialFailure {
  setting: string;
  message: string;
  isAccessDenied: boolean;
}

interface CreateBucketResponse {
  name: string;
  arn: string;
  region: string;
}

const IPV4_REGEX = /^\d{1,3}(\.\d{1,3}){3}$/;
const KMS_KEY_ID_REGEX =
  /^(?:[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|alias\/[a-zA-Z0-9/_-]{1,256}|arn:aws:kms:[a-z0-9-]+:[0-9]{12}:(?:key|alias)\/[a-zA-Z0-9/_-]{1,256})$/;
const MAX_BUCKET_TAGS = 50;

const DEFAULT_BPA: S3PublicAccessBlockConfig = {
  BlockPublicAcls: true,
  IgnorePublicAcls: true,
  BlockPublicPolicy: true,
  RestrictPublicBuckets: true,
};

function validateBucketName(raw: string): string | undefined {
  const name = raw.trim();
  if (!name) return 'Bucket name is required.';
  if (name.length < 3 || name.length > 63) {
    return 'Bucket name must be between 3 and 63 characters long.';
  }
  if (/[A-Z]/.test(name)) {
    return 'Bucket name must not contain uppercase characters.';
  }
  if (name.includes('_')) {
    return 'Bucket name must not contain underscores.';
  }
  if (name.includes('..')) {
    return 'Bucket name must not contain two adjacent periods.';
  }
  if (/[^a-z0-9.-]/.test(name)) {
    return 'Bucket name can contain only lowercase letters, numbers, dots (.), and hyphens (-).';
  }
  if (!/^[a-z0-9]/.test(name) || !/[a-z0-9]$/.test(name)) {
    return 'Bucket name must begin and end with a letter or number.';
  }
  if (IPV4_REGEX.test(name)) {
    return 'Bucket name must not be formatted as an IP address (for example, 192.168.5.4).';
  }
  if (!BUCKET_NAME_REGEX.test(name)) {
    return 'Bucket name must be 3–63 characters, start and end with a lowercase letter or number, and contain only lowercase letters, numbers, dots, or hyphens.';
  }
  return undefined;
}

function validateKmsKeyId(raw: string): string | undefined {
  const value = raw.trim();
  if (!value) return undefined;
  if (value.includes('..') || !KMS_KEY_ID_REGEX.test(value)) {
    return 'Enter a valid KMS key UUID, alias/<name>, or arn:aws:kms:<region>:<account>:(key|alias)/<id>.';
  }
  return undefined;
}

function shellQuote(value: string): string {
  if (/^[a-zA-Z0-9._:/@=-]+$/.test(value)) return value;
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

export default function S3CreateBucketPage() {
  const navigate = useNavigate();
  const { region, activePrincipal, endpointUrl, addFlash, bumpRefresh } = useConsole();

  const [bucketName, setBucketName] = useState('');
  const [bucketNameTouched, setBucketNameTouched] = useState(false);
  const [attemptedSubmit, setAttemptedSubmit] = useState(false);

  const [aclMode, setAclMode] = useState<AclMode>('disabled');
  const [aclOwnership, setAclOwnership] = useState<AclOwnershipChoice>('BucketOwnerPreferred');

  const [bpa, setBpa] = useState<S3PublicAccessBlockConfig>(DEFAULT_BPA);
  const [versioning, setVersioning] = useState<VersioningChoice>('Disabled');

  const [tags, setTags] = useState<TagRow[]>([]);
  const nextTagIdRef = useRef(1);

  const [encryptionType, setEncryptionType] = useState<EncryptionChoice>('AES256');
  const [kmsKeyId, setKmsKeyId] = useState('');
  const [bucketKeyEnabled, setBucketKeyEnabled] = useState(true);

  const [submitting, setSubmitting] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [createdBucketName, setCreatedBucketName] = useState<string | null>(null);
  const [partialFailures, setPartialFailures] = useState<PartialFailure[]>([]);
  const [previewCodeOpen, setPreviewCodeOpen] = useState(false);

  const genRef = useRef(0);

  useEffect(() => {
    genRef.current += 1;
    setSubmitting(false);
    setDenied(null);
    setSubmitError(null);
    setCreatedBucketName(null);
    setPartialFailures([]);
  }, [region, activePrincipal.arn]);

  const regionLabel = useMemo(() => {
    const match = REGIONS.find((r) => r.code === region);
    return match ? `${match.name} (${match.code})` : region;
  }, [region]);

  const trimmedBucketName = bucketName.trim();
  const bucketNameError = useMemo(() => validateBucketName(bucketName), [bucketName]);
  const showBucketNameError = bucketNameTouched || attemptedSubmit || bucketName.length > 0;

  const effectiveOwnership: S3OwnershipConfig['objectOwnership'] =
    aclMode === 'disabled' ? 'BucketOwnerEnforced' : aclOwnership;

  const bpaValues = [
    bpa.BlockPublicAcls,
    bpa.IgnorePublicAcls,
    bpa.BlockPublicPolicy,
    bpa.RestrictPublicBuckets,
  ];
  const checkedBpaCount = bpaValues.filter(Boolean).length;
  const allBpaEnabled = checkedBpaCount === 4;
  const bpaIndeterminate = checkedBpaCount > 0 && checkedBpaCount < 4;

  const tagValidation = useMemo(() => {
    const keyErrors: Record<string, string> = {};
    const valueErrors: Record<string, string> = {};
    const seen = new Set<string>();
    let hasError = false;

    for (const row of tags) {
      const k = row.key.trim();
      if (!k) {
        if (attemptedSubmit || row.value.trim().length > 0 || tags.length > 0) {
          keyErrors[row.id] = 'Tag key is required.';
          hasError = true;
        }
      } else if (k.length > 128) {
        keyErrors[row.id] = 'Tag key must be 128 characters or fewer.';
        hasError = true;
      } else if (seen.has(k)) {
        keyErrors[row.id] = `Duplicate tag key "${k}".`;
        hasError = true;
      } else {
        seen.add(k);
      }

      if (row.value.length > 256) {
        valueErrors[row.id] = 'Tag value must be 256 characters or fewer.';
        hasError = true;
      }
    }

    if (tags.length > MAX_BUCKET_TAGS) {
      hasError = true;
    }

    return { keyErrors, valueErrors, hasError };
  }, [tags, attemptedSubmit]);

  const kmsKeyError = useMemo(
    () => (encryptionType === 'aws:kms' ? validateKmsKeyId(kmsKeyId) : undefined),
    [encryptionType, kmsKeyId]
  );

  const isFormValid = !bucketNameError && !tagValidation.hasError && !kmsKeyError;

  const previewCliCode = useMemo(() => {
    const targetName = trimmedBucketName || 'my-example-bucket';
    const quotedBucket = shellQuote(targetName);
    const ep = shellQuote(endpointUrl);
    const lines: string[] = [];

    const createParts = [
      `aws --endpoint-url ${ep} s3api create-bucket`,
      `--bucket ${quotedBucket}`,
      `--region ${shellQuote(region)}`,
    ];
    if (region !== 'us-east-1') {
      createParts.push(
        `--create-bucket-configuration LocationConstraint=${shellQuote(region)}`
      );
    }
    if (effectiveOwnership !== 'BucketOwnerEnforced') {
      createParts.push(`--object-ownership ${effectiveOwnership}`);
    }
    lines.push(createParts.join(' \\\n  '));

    lines.push(
      [
        `aws --endpoint-url ${ep} s3api put-public-access-block`,
        `--bucket ${quotedBucket}`,
        `--public-access-block-configuration BlockPublicAcls=${bpa.BlockPublicAcls},IgnorePublicAcls=${bpa.IgnorePublicAcls},BlockPublicPolicy=${bpa.BlockPublicPolicy},RestrictPublicBuckets=${bpa.RestrictPublicBuckets}`,
      ].join(' \\\n  ')
    );

    if (versioning === 'Enabled') {
      lines.push(
        [
          `aws --endpoint-url ${ep} s3api put-bucket-versioning`,
          `--bucket ${quotedBucket}`,
          `--versioning-configuration Status=Enabled`,
        ].join(' \\\n  ')
      );
    }

    const validTags = tags
      .filter((t) => t.key.trim().length > 0)
      .map((t) => ({ Key: t.key.trim(), Value: t.value }));
    if (validTags.length > 0) {
      const tagJson = JSON.stringify({ TagSet: validTags });
      lines.push(
        [
          `aws --endpoint-url ${ep} s3api put-bucket-tagging`,
          `--bucket ${quotedBucket}`,
          `--tagging ${shellQuote(tagJson)}`,
        ].join(' \\\n  ')
      );
    }

    const defaultEncryption: Record<string, string> = { SSEAlgorithm: encryptionType };
    if (encryptionType === 'aws:kms' && kmsKeyId.trim()) {
      defaultEncryption.KMSMasterKeyID = kmsKeyId.trim();
    }
    const encRule: Record<string, unknown> = {
      ApplyServerSideEncryptionByDefault: defaultEncryption,
      BucketKeyEnabled: bucketKeyEnabled,
    };
    const encJson = JSON.stringify({ Rules: [encRule] });
    lines.push(
      [
        `# Note: local simulator persists SSEAlgorithm and KMSMasterKeyID; BucketKeyEnabled is preview-only`,
        [
          `aws --endpoint-url ${ep} s3api put-bucket-encryption`,
          `--bucket ${quotedBucket}`,
          `--server-side-encryption-configuration ${shellQuote(encJson)}`,
        ].join(' \\\n  '),
      ].join('\n')
    );

    return lines.join('\n\n');
  }, [
    trimmedBucketName,
    endpointUrl,
    region,
    effectiveOwnership,
    bpa,
    versioning,
    tags,
    encryptionType,
    kmsKeyId,
    bucketKeyEnabled,
  ]);

  const handleToggleAllBpa = (checked: boolean) => {
    setBpa({
      BlockPublicAcls: checked,
      IgnorePublicAcls: checked,
      BlockPublicPolicy: checked,
      RestrictPublicBuckets: checked,
    });
  };

  const handleAddTag = () => {
    if (tags.length >= MAX_BUCKET_TAGS) return;
    const id = `tag-${nextTagIdRef.current++}`;
    setTags((prev) => [...prev, { id, key: '', value: '' }]);
  };

  const handleUpdateTag = (id: string, field: 'key' | 'value', nextValue: string) => {
    setTags((prev) => prev.map((row) => (row.id === id ? { ...row, [field]: nextValue } : row)));
  };

  const handleRemoveTag = (id: string) => {
    setTags((prev) => prev.filter((row) => row.id !== id));
  };

  const handleCopyCli = async () => {
    try {
      await copyToClipboard(previewCliCode);
      addFlash({ type: 'info', content: 'Copied AWS CLI commands to clipboard.' });
    } catch (e: unknown) {
      addFlash({
        type: 'error',
        header: 'Copy failed',
        content: getErrorMessage(e, 'Could not copy CLI commands.'),
      });
    }
  };

  const handleCreate = async () => {
    setAttemptedSubmit(true);
    setBucketNameTouched(true);
    if (!isFormValid || submitting) return;

    const gen = genRef.current;
    setDenied(null);
    setSubmitError(null);
    setCreatedBucketName(null);
    setPartialFailures([]);
    setSubmitting(true);

    const encodedName = encodeURIComponent(trimmedBucketName);
    let createdName = trimmedBucketName;

    try {
      const created = await api.post<CreateBucketResponse>('/api/services/s3/buckets', {
        name: trimmedBucketName,
        region,
        blockPublicAccess: allBpaEnabled,
        versioning: versioning === 'Enabled',
      });
      if (gen !== genRef.current) return;
      createdName = created.name || trimmedBucketName;
    } catch (e: unknown) {
      if (gen !== genRef.current) return;
      setSubmitting(false);
      if (isAccessDeniedError(e)) {
        if (e.denied) setDenied(e.denied);
        else setSubmitError(e.message || 'Access denied creating S3 bucket.');
      } else {
        setSubmitError(getErrorMessage(e, 'Failed to create bucket.'));
      }
      return;
    }

    // Apply secondary settings that are not covered by POST /buckets
    const postCreateTasks: { setting: string; run: () => Promise<unknown> }[] = [];

    if (!allBpaEnabled) {
      postCreateTasks.push({
        setting: 'Block Public Access',
        run: () =>
          api.put(`/api/services/s3/buckets/${encodeURIComponent(createdName)}/public-access-block`, bpa),
      });
    }

    if (effectiveOwnership !== 'BucketOwnerEnforced') {
      postCreateTasks.push({
        setting: `Object Ownership (${effectiveOwnership})`,
        run: () =>
          api.put(`/api/services/s3/buckets/${encodeURIComponent(createdName)}/ownership`, {
            objectOwnership: effectiveOwnership,
          }),
      });
    }

    const validTags: S3Tag[] = tags.map((row) => ({
      Key: row.key.trim(),
      Value: row.value,
    }));
    if (validTags.length > 0) {
      postCreateTasks.push({
        setting: `Tags (${validTags.length})`,
        run: () =>
          api.put(`/api/services/s3/buckets/${encodeURIComponent(createdName)}/tags`, {
            tags: validTags,
          }),
      });
    }

    if (encryptionType === 'aws:kms') {
      const trimmedKms = kmsKeyId.trim();
      postCreateTasks.push({
        setting: 'Default encryption (SSE-KMS)',
        run: () =>
          api.put(`/api/services/s3/buckets/${encodeURIComponent(createdName)}/encryption`, {
            sseAlgorithm: 'aws:kms',
            ...(trimmedKms ? { kmsMasterKeyId: trimmedKms } : {}),
          }),
      });
    }

    const failures: PartialFailure[] = [];
    let firstDenied: AccessDeniedDetail | null = null;

    if (postCreateTasks.length > 0) {
      const results = await Promise.allSettled(postCreateTasks.map((t) => t.run()));
      if (gen !== genRef.current) return;

      results.forEach((result, idx) => {
        if (result.status === 'rejected') {
          const reason: unknown = result.reason;
          const accessDenied = isAccessDeniedError(reason);
          if (accessDenied && reason.denied && !firstDenied) {
            firstDenied = reason.denied;
          }
          failures.push({
            setting: postCreateTasks[idx].setting,
            message: getErrorMessage(
              reason,
              accessDenied ? 'Access denied.' : 'Request failed.'
            ),
            isAccessDenied: accessDenied,
          });
        }
      });
    }

    if (gen !== genRef.current) return;
    setSubmitting(false);
    bumpRefresh();

    if (failures.length > 0) {
      setCreatedBucketName(createdName);
      setPartialFailures(failures);
      if (firstDenied) {
        setDenied(firstDenied);
      }
      addFlash({
        type: 'warning',
        header: `Bucket "${createdName}" created with warnings`,
        content: `Failed to apply: ${failures.map((f) => f.setting).join(', ')}. Review details on this page.`,
      });
      return;
    }

    addFlash({
      type: 'success',
      header: `Successfully created bucket "${createdName}"`,
      content: (
        <SpaceBetween direction="horizontal" size="xs">
          <span>
            Created <code>s3://{createdName}</code> in {region}.
          </span>
          <Link onFollow={() => navigate(`/s3/buckets/${encodedName}`)}>View details</Link>
        </SpaceBetween>
      ),
    });
    navigate('/s3/buckets');
  };

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description="General purpose buckets are containers for objects stored in Amazon S3."
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="s3" size={28} />
            <span>Create bucket</span>
          </span>
        </Header>
      }
    >
      <Form
        actions={
          <SpaceBetween direction="horizontal" size="xs">
            <Button
              variant="link"
              wrapText={false}
              onClick={() => navigate('/s3/buckets')}
            >
              Cancel
            </Button>
            <Button wrapText={false} onClick={() => setPreviewCodeOpen(true)}>
              Preview code
            </Button>
            <Button
              variant="primary"
              loading={submitting}
              disabled={submitting || !isFormValid}
              wrapText={false}
              onClick={handleCreate}
            >
              Create bucket
            </Button>
          </SpaceBetween>
        }
      >
        <SpaceBetween size="l">
          {denied && <AccessDeniedAlert denied={denied} />}

          {submitError && (
            <Alert
              type="error"
              header="Unable to create bucket"
              dismissible
              onDismiss={() => setSubmitError(null)}
            >
              {submitError}
            </Alert>
          )}

          {createdBucketName && partialFailures.length > 0 && (
            <Alert
              type="warning"
              header={`Bucket "${createdBucketName}" was created, but some settings failed to apply`}
              action={
                <Button
                  wrapText={false}
                  onClick={() =>
                    navigate(`/s3/buckets/${encodeURIComponent(createdBucketName)}`)
                  }
                >
                  View bucket
                </Button>
              }
            >
              <SpaceBetween size="xs">
                <Box variant="p">
                  The base bucket exists in <code>{region}</code>, but the following post-create
                  configuration calls failed:
                </Box>
                <ul style={{ margin: 0, paddingLeft: '1.25rem' }}>
                  {partialFailures.map((f) => (
                    <li key={f.setting}>
                      <strong>{f.setting}:</strong>{' '}
                      {f.isAccessDenied ? '[403 AccessDenied] ' : ''}
                      {f.message}
                    </li>
                  ))}
                </ul>
                <Box variant="small" color="text-body-secondary">
                  Open the bucket&apos;s Permissions or Properties tabs to retry these settings
                  with the required IAM permissions.
                </Box>
              </SpaceBetween>
            </Alert>
          )}

          {/* 1. General configuration */}
          <Container header={<Header variant="h2">General configuration</Header>}>
            <SpaceBetween size="m">
              <FormField
                label="AWS Region"
                description="Buckets are created in the currently active console Region. Switch Regions in the top navigation bar to create a bucket elsewhere."
              >
                <Box fontWeight="bold" padding={{ vertical: 'xxxs' }}>
                  {regionLabel}
                </Box>
              </FormField>

              <FormField
                label="Bucket type"
                description="Choose the storage configuration for your bucket."
              >
                <div
                  className="sim-radio-card-grid"
                  role="radiogroup"
                  aria-label="Bucket type"
                >
                  <button
                    type="button"
                    role="radio"
                    aria-checked={true}
                    className="sim-radio-card is-selected"
                  >
                    <span className="sim-radio-dot" aria-hidden="true" />
                    <span className="sim-radio-card-body">
                      <span className="sim-radio-card-title">General purpose</span>
                      <span className="sim-radio-card-desc">
                        Recommended for most use cases and access patterns. Supports all storage
                        classes and live IAM/bucket policies.
                      </span>
                    </span>
                  </button>
                  <button
                    type="button"
                    role="radio"
                    aria-checked={false}
                    disabled
                    className="sim-radio-card"
                  >
                    <span className="sim-radio-dot" aria-hidden="true" />
                    <span className="sim-radio-card-body">
                      <span className="sim-radio-card-title">
                        Directory <Badge color="grey">Not simulated</Badge>
                      </span>
                      <span className="sim-radio-card-desc">
                        Directory buckets (S3 Express One Zone) are not simulated locally.
                      </span>
                    </span>
                  </button>
                </div>
              </FormField>

              <FormField
                label="Bucket name"
                description="Bucket name must be unique within the global namespace."
                constraintText={
                  <span>
                    Must be 3–63 characters, lowercase letters, numbers, dots (.), or hyphens (-).{' '}
                    <Popover
                      dismissButton={true}
                      position="top"
                      size="medium"
                      triggerType="custom"
                      header="Bucket naming rules"
                      content={
                        <ul style={{ margin: 0, paddingLeft: '1.25rem' }}>
                          <li>Must be between 3 and 63 characters long.</li>
                          <li>
                            Can consist only of lowercase letters, numbers, dots (.), and hyphens
                            (-).
                          </li>
                          <li>Must begin and end with a letter or number.</li>
                          <li>Must not contain two adjacent periods (..).</li>
                          <li>Must not contain uppercase letters or underscores (_).</li>
                          <li>Must not be formatted as an IPv4 address (e.g., 192.168.5.4).</li>
                        </ul>
                      }
                    >
                      <Button variant="inline-link">See rules for bucket naming</Button>
                    </Popover>
                  </span>
                }
                errorText={showBucketNameError ? bucketNameError : undefined}
              >
                <Input
                  value={bucketName}
                  onChange={({ detail }) => setBucketName(detail.value)}
                  onBlur={() => setBucketNameTouched(true)}
                  placeholder="my-aws-bucket"
                  autoComplete={false}
                  spellcheck={false}
                />
              </FormField>
            </SpaceBetween>
          </Container>

          {/* 2. Object Ownership */}
          <Container
            header={
              <Header
                variant="h2"
                description="Control ownership of objects written to this bucket from other AWS accounts and the use of access control lists (ACLs)."
              >
                Object Ownership
              </Header>
            }
          >
            <SpaceBetween size="m">
              <div
                className="sim-radio-card-grid"
                role="radiogroup"
                aria-label="Object Ownership"
              >
                <button
                  type="button"
                  role="radio"
                  aria-checked={aclMode === 'disabled'}
                  className={`sim-radio-card${aclMode === 'disabled' ? ' is-selected' : ''}`}
                  onClick={() => setAclMode('disabled')}
                >
                  <span className="sim-radio-dot" aria-hidden="true" />
                  <span className="sim-radio-card-body">
                    <span className="sim-radio-card-title">
                      ACLs disabled (recommended)
                    </span>
                    <span className="sim-radio-card-desc">
                      <code>BucketOwnerEnforced</code> — All objects in this bucket are owned by
                      this account. Access is specified using policies only.
                    </span>
                  </span>
                </button>
                <button
                  type="button"
                  role="radio"
                  aria-checked={aclMode === 'enabled'}
                  className={`sim-radio-card${aclMode === 'enabled' ? ' is-selected' : ''}`}
                  onClick={() => setAclMode('enabled')}
                >
                  <span className="sim-radio-dot" aria-hidden="true" />
                  <span className="sim-radio-card-body">
                    <span className="sim-radio-card-title">ACLs enabled</span>
                    <span className="sim-radio-card-desc">
                      <code>BucketOwnerPreferred</code> or <code>ObjectWriter</code> — Objects in
                      this bucket can be owned by other AWS accounts and managed via ACLs.
                    </span>
                  </span>
                </button>
              </div>

              {aclMode === 'enabled' && (
                <>
                  <FormField label="Object Ownership setting">
                    <RadioGroup
                      value={aclOwnership}
                      onChange={({ detail }) =>
                        setAclOwnership(
                          detail.value === 'ObjectWriter'
                            ? 'ObjectWriter'
                            : 'BucketOwnerPreferred'
                        )
                      }
                      items={[
                        {
                          value: 'BucketOwnerPreferred',
                          label: 'Bucket owner preferred',
                          description:
                            'Objects uploaded with the bucket-owner-full-control ACL are owned by this account.',
                        },
                        {
                          value: 'ObjectWriter',
                          label: 'Object writer',
                          description:
                            'The AWS account that uploads an object owns it and can control access via ACLs.',
                        },
                      ]}
                    />
                  </FormField>
                  <Alert type="info" header="Consider using ACLs disabled instead">
                    Modern S3 buckets typically disable ACLs and control access solely with IAM
                    and bucket policies. This setting is applied via{' '}
                    <code>PutBucketOwnershipControls</code> after bucket creation.
                  </Alert>
                </>
              )}
            </SpaceBetween>
          </Container>

          {/* 3. Block Public Access */}
          <Container
            header={
              <Header
                variant="h2"
                description="Public access is granted to buckets and objects through access control lists (ACLs), bucket policies, access point policies, or all."
              >
                Block Public Access settings for this bucket
              </Header>
            }
          >
            <SpaceBetween size="m">
              <Checkbox
                checked={allBpaEnabled}
                indeterminate={bpaIndeterminate}
                onChange={({ detail }) => handleToggleAllBpa(detail.checked)}
                description="Turning on this setting is the same as turning on all four settings below. Each of the following settings are independent of one another."
              >
                <b>Block all public access</b>
              </Checkbox>

              <Box margin={{ left: 'l' }}>
                <SpaceBetween size="s">
                  <Checkbox
                    checked={bpa.BlockPublicAcls}
                    onChange={({ detail }) =>
                      setBpa((prev) => ({ ...prev, BlockPublicAcls: detail.checked }))
                    }
                    description="BlockPublicAcls — S3 will block public access permissions applied to newly added buckets or objects, and prevent creation of new public access ACLs."
                  >
                    Block public access to buckets and objects granted through <i>new</i> access
                    control lists (ACLs)
                  </Checkbox>
                  <Checkbox
                    checked={bpa.IgnorePublicAcls}
                    onChange={({ detail }) =>
                      setBpa((prev) => ({ ...prev, IgnorePublicAcls: detail.checked }))
                    }
                    description="IgnorePublicAcls — S3 will ignore all ACLs that grant public access to buckets and objects."
                  >
                    Block public access to buckets and objects granted through <i>any</i> access
                    control lists (ACLs)
                  </Checkbox>
                  <Checkbox
                    checked={bpa.BlockPublicPolicy}
                    onChange={({ detail }) =>
                      setBpa((prev) => ({ ...prev, BlockPublicPolicy: detail.checked }))
                    }
                    description="BlockPublicPolicy — S3 will reject calls to PUT Bucket policy if the specified bucket policy allows public access."
                  >
                    Block public access to buckets and objects granted through <i>new</i> public
                    bucket or access point policies
                  </Checkbox>
                  <Checkbox
                    checked={bpa.RestrictPublicBuckets}
                    onChange={({ detail }) =>
                      setBpa((prev) => ({ ...prev, RestrictPublicBuckets: detail.checked }))
                    }
                    description="RestrictPublicBuckets — S3 will restrict access to a bucket with a public policy to only AWS service principals and authorized users."
                  >
                    Block public and cross-account access to buckets and objects through{' '}
                    <i>any</i> public bucket or access point policies
                  </Checkbox>
                </SpaceBetween>
              </Box>

              {!allBpaEnabled && (
                <Alert
                  type="warning"
                  header="Turning off block all public access might result in this bucket and the objects within becoming public"
                >
                  AWS recommends that you turn on Block all public access unless public access is
                  strictly required for specific, verified use cases.
                </Alert>
              )}
            </SpaceBetween>
          </Container>

          {/* 4. Bucket Versioning */}
          <Container
            header={
              <Header
                variant="h2"
                description="Versioning is a means of keeping multiple variants of an object in the same bucket. You can use versioning to preserve, retrieve, and restore every version of every object."
              >
                Bucket Versioning
              </Header>
            }
          >
            <FormField label="Bucket Versioning">
              <RadioGroup
                value={versioning}
                onChange={({ detail }) =>
                  setVersioning(detail.value === 'Enabled' ? 'Enabled' : 'Disabled')
                }
                items={[
                  { value: 'Disabled', label: 'Disable' },
                  { value: 'Enabled', label: 'Enable' },
                ]}
              />
            </FormField>
          </Container>

          {/* 5. Tags - optional */}
          <Container
            header={
              <Header
                variant="h2"
                counter={`(${tags.length}/${MAX_BUCKET_TAGS})`}
                description="You can use bucket tags to track storage costs and organize your buckets."
              >
                Tags - optional
              </Header>
            }
          >
            <SpaceBetween size="m">
              {tags.length === 0 ? (
                <Box color="text-body-secondary">No tags associated with the bucket.</Box>
              ) : (
                <SpaceBetween size="s">
                  {tags.map((row, idx) => (
                    <div
                      key={row.id}
                      style={{
                        display: 'grid',
                        gridTemplateColumns: 'minmax(0, 1fr) minmax(0, 1fr) auto',
                        gap: '12px',
                        alignItems: 'start',
                      }}
                    >
                      <FormField
                        label={idx === 0 ? 'Key' : undefined}
                        errorText={tagValidation.keyErrors[row.id]}
                      >
                        <Input
                          value={row.key}
                          ariaLabel={`Tag ${idx + 1} key`}
                          onChange={({ detail }) =>
                            handleUpdateTag(row.id, 'key', detail.value)
                          }
                          placeholder="Environment"
                        />
                      </FormField>
                      <FormField
                        label={idx === 0 ? 'Value - optional' : undefined}
                        errorText={tagValidation.valueErrors[row.id]}
                      >
                        <Input
                          value={row.value}
                          ariaLabel={`Tag ${idx + 1} value`}
                          onChange={({ detail }) =>
                            handleUpdateTag(row.id, 'value', detail.value)
                          }
                          placeholder="dev"
                        />
                      </FormField>
                      <Box padding={{ top: idx === 0 ? 'l' : 'n' }}>
                        <Button
                          wrapText={false}
                          onClick={() => handleRemoveTag(row.id)}
                          ariaLabel={`Remove tag ${idx + 1}`}
                        >
                          Remove
                        </Button>
                      </Box>
                    </div>
                  ))}
                </SpaceBetween>
              )}

              <SpaceBetween direction="horizontal" size="s" alignItems="center">
                <Button
                  wrapText={false}
                  disabled={tags.length >= MAX_BUCKET_TAGS}
                  onClick={handleAddTag}
                >
                  Add new tag
                </Button>
                <Box variant="small" color="text-body-secondary">
                  {tags.length >= MAX_BUCKET_TAGS
                    ? `Maximum of ${MAX_BUCKET_TAGS} tags reached.`
                    : `You can add up to ${MAX_BUCKET_TAGS - tags.length} more tags.`}
                </Box>
              </SpaceBetween>
            </SpaceBetween>
          </Container>

          {/* 6. Default encryption */}
          <Container
            header={
              <Header
                variant="h2"
                description="Server-side encryption is automatically applied to new objects stored in this bucket."
              >
                Default encryption
              </Header>
            }
          >
            <SpaceBetween size="m">
              <FormField label="Encryption type">
                <RadioGroup
                  value={encryptionType}
                  onChange={({ detail }) =>
                    setEncryptionType(detail.value === 'aws:kms' ? 'aws:kms' : 'AES256')
                  }
                  items={[
                    {
                      value: 'AES256',
                      label: 'Server-side encryption with Amazon S3 managed keys (SSE-S3)',
                      description: 'Algorithm: AES256 (default for new buckets).',
                    },
                    {
                      value: 'aws:kms',
                      label:
                        'Server-side encryption with AWS Key Management Service keys (SSE-KMS)',
                      description:
                        'Algorithm: aws:kms. Applied via PutBucketEncryption after bucket creation.',
                    },
                  ]}
                />
              </FormField>

              {encryptionType === 'aws:kms' && (
                <FormField
                  label="AWS KMS key ARN or ID - optional"
                  description="Leave blank to use the default aws/s3 KMS key."
                  errorText={kmsKeyError}
                >
                  <Input
                    value={kmsKeyId}
                    onChange={({ detail }) => setKmsKeyId(detail.value)}
                    placeholder={`arn:aws:kms:${region}:123456789012:key/...`}
                    spellcheck={false}
                  />
                </FormField>
              )}

              <FormField
                label="Bucket Key"
                description="Reduces encryption costs by decreasing calls to AWS KMS. Note: the local simulator backend persists SSEAlgorithm and optional KMSMasterKeyID; Bucket Key is shown for AWS Console fidelity and CLI preview only."
              >
                <RadioGroup
                  value={bucketKeyEnabled ? 'enabled' : 'disabled'}
                  onChange={({ detail }) =>
                    setBucketKeyEnabled(detail.value === 'enabled')
                  }
                  items={[
                    { value: 'disabled', label: 'Disable' },
                    { value: 'enabled', label: 'Enable' },
                  ]}
                />
              </FormField>

              <ColumnLayout columns={2} variant="text-grid">
                <div>
                  <Box variant="awsui-key-label">Effective algorithm</Box>
                  <div>{encryptionType === 'aws:kms' ? 'SSE-KMS (aws:kms)' : 'SSE-S3 (AES256)'}</div>
                </div>
                <div>
                  <Box variant="awsui-key-label">Effective Object Ownership</Box>
                  <div>
                    <code>{effectiveOwnership}</code>
                  </div>
                </div>
              </ColumnLayout>
            </SpaceBetween>
          </Container>
        </SpaceBetween>
      </Form>

      <Modal
        visible={previewCodeOpen}
        onDismiss={() => setPreviewCodeOpen(false)}
        size="large"
        header="Preview AWS CLI code"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button wrapText={false} onClick={handleCopyCli}>
                Copy code
              </Button>
              <Button
                variant="primary"
                wrapText={false}
                onClick={() => setPreviewCodeOpen(false)}
              >
                Close
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="s">
          <Box variant="small" color="text-body-secondary">
            Generated AWS CLI commands for the local simulator endpoint (
            <code>{endpointUrl}</code>).
          </Box>
          <pre className="sim-code-block">{previewCliCode}</pre>
        </SpaceBetween>
      </Modal>
    </ContentLayout>
  );
}
