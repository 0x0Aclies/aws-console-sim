import { useEffect, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Checkbox from '@cloudscape-design/components/checkbox';
import Container from '@cloudscape-design/components/container';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import KeyValuePairs from '@cloudscape-design/components/key-value-pairs';
import RadioGroup from '@cloudscape-design/components/radio-group';
import Select from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Spinner from '@cloudscape-design/components/spinner';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table from '@cloudscape-design/components/table';
import Toggle from '@cloudscape-design/components/toggle';
import { api } from '../../api/client';
import type {
  AccessDeniedDetail,
  S3AccelerateConfig,
  S3BucketSummary,
  S3EncryptionConfig,
  S3LoggingConfig,
  S3RequestPaymentConfig,
  S3Tag,
  S3TagsResponse,
  S3WebsiteConfig,
} from '../../api/types';
import type { FlashItem } from '../../state/ConsoleContext';
import {
  copyToClipboard,
  getErrorMessage,
  isAccessDeniedError,
  validateRelativeObjectPath,
} from './s3Utils';

interface BucketPropertiesExtrasProps {
  bucket: string;
  region: string;
  principalArn: string;
  refreshNonce: number;
  onDenied: (denied: AccessDeniedDetail) => void;
  onFlash: (item: Omit<FlashItem, 'id'>) => void;
}

export default function BucketPropertiesExtras({
  bucket,
  region,
  principalArn,
  refreshNonce,
  onDenied,
  onFlash,
}: BucketPropertiesExtrasProps) {
  const encodedBucket = encodeURIComponent(bucket);

  const [loading, setLoading] = useState(false);
  const [sectionErrors, setSectionErrors] = useState<string[]>([]);

  // Encryption
  const [sseAlgorithm, setSseAlgorithm] = useState<'AES256' | 'aws:kms'>('AES256');
  const [kmsMasterKeyId, setKmsMasterKeyId] = useState('');
  const [savingEncryption, setSavingEncryption] = useState(false);

  // Tags
  const [tags, setTags] = useState<S3Tag[]>([]);
  const [newTagKey, setNewTagKey] = useState('');
  const [newTagValue, setNewTagValue] = useState('');
  const [savingTags, setSavingTags] = useState(false);

  // Logging
  const [loggingEnabled, setLoggingEnabled] = useState(false);
  const [logTargetBucket, setLogTargetBucket] = useState('');
  const [logTargetPrefix, setLogTargetPrefix] = useState('');
  const [grantLogDeliveryAcl, setGrantLogDeliveryAcl] = useState(true);
  const [availableBuckets, setAvailableBuckets] = useState<S3BucketSummary[]>([]);
  const [savingLogging, setSavingLogging] = useState(false);

  // Website
  const [websiteEnabled, setWebsiteEnabled] = useState(false);
  const [indexDocument, setIndexDocument] = useState('index.html');
  const [errorDocument, setErrorDocument] = useState('');
  const [websiteEndpoint, setWebsiteEndpoint] = useState<string | null>(null);
  const [savingWebsite, setSavingWebsite] = useState(false);

  // Transfer acceleration
  const [accelerateStatus, setAccelerateStatus] = useState<'Enabled' | 'Suspended'>('Suspended');
  const [savingAccelerate, setSavingAccelerate] = useState(false);

  // Requester pays
  const [payer, setPayer] = useState<'BucketOwner' | 'Requester'>('BucketOwner');
  const [savingPayer, setSavingPayer] = useState(false);

  const reqRef = useRef(0);

  useEffect(() => {
    reqRef.current++;
    setSectionErrors([]);
    setSseAlgorithm('AES256');
    setKmsMasterKeyId('');
    setTags([]);
    setNewTagKey('');
    setNewTagValue('');
    setLoggingEnabled(false);
    setLogTargetBucket('');
    setLogTargetPrefix('');
    setAvailableBuckets([]);
    setWebsiteEnabled(false);
    setIndexDocument('index.html');
    setErrorDocument('');
    setWebsiteEndpoint(null);
    setAccelerateStatus('Suspended');
    setPayer('BucketOwner');
  }, [bucket, region, principalArn]);

  const loadAll = async () => {
    const reqId = ++reqRef.current;
    setLoading(true);
    setSectionErrors([]);

    const [encRes, tagsRes, logRes, webRes, accRes, payRes, bktsRes] = await Promise.allSettled([
      api.get<S3EncryptionConfig>(`/api/services/s3/buckets/${encodedBucket}/encryption`),
      api.get<S3TagsResponse>(`/api/services/s3/buckets/${encodedBucket}/tags`),
      api.get<S3LoggingConfig>(`/api/services/s3/buckets/${encodedBucket}/logging`),
      api.get<S3WebsiteConfig>(`/api/services/s3/buckets/${encodedBucket}/website`),
      api.get<S3AccelerateConfig>(`/api/services/s3/buckets/${encodedBucket}/accelerate`),
      api.get<S3RequestPaymentConfig>(`/api/services/s3/buckets/${encodedBucket}/request-payment`),
      api.get<{ buckets: S3BucketSummary[] }>('/api/services/s3/buckets'),
    ]);
    if (reqId !== reqRef.current) return;

    const errs: string[] = [];

    const handleFailure = (label: string, reason: unknown) => {
      if (isAccessDeniedError(reason)) {
        if (reason.denied) onDenied(reason.denied);
        errs.push(`${label}: ${reason.message || 'Access denied'}`);
      } else {
        errs.push(`${label}: ${getErrorMessage(reason)}`);
      }
    };

    if (encRes.status === 'fulfilled') {
      setSseAlgorithm(encRes.value.sseAlgorithm === 'aws:kms' ? 'aws:kms' : 'AES256');
      setKmsMasterKeyId(encRes.value.kmsMasterKeyId || '');
    } else {
      handleFailure('Default encryption', encRes.reason);
    }

    if (tagsRes.status === 'fulfilled') {
      setTags(tagsRes.value.tags || []);
    } else {
      handleFailure('Bucket tags', tagsRes.reason);
    }

    if (logRes.status === 'fulfilled') {
      setLoggingEnabled(Boolean(logRes.value.enabled));
      setLogTargetBucket(logRes.value.targetBucket || '');
      setLogTargetPrefix(logRes.value.targetPrefix || '');
    } else {
      handleFailure('Server access logging', logRes.reason);
    }

    if (webRes.status === 'fulfilled') {
      setWebsiteEnabled(Boolean(webRes.value.enabled));
      setIndexDocument(webRes.value.indexDocument || 'index.html');
      setErrorDocument(webRes.value.errorDocument || '');
      setWebsiteEndpoint(webRes.value.endpoint || null);
    } else {
      handleFailure('Static website hosting', webRes.reason);
    }

    if (accRes.status === 'fulfilled') {
      setAccelerateStatus(accRes.value.status === 'Enabled' ? 'Enabled' : 'Suspended');
    } else {
      handleFailure('Transfer acceleration', accRes.reason);
    }

    if (payRes.status === 'fulfilled') {
      setPayer(payRes.value.payer === 'Requester' ? 'Requester' : 'BucketOwner');
    } else {
      handleFailure('Requester pays', payRes.reason);
    }

    if (bktsRes.status === 'fulfilled') {
      setAvailableBuckets(bktsRes.value.buckets || []);
    } else if (isAccessDeniedError(bktsRes.reason) && bktsRes.reason.denied) {
      onDenied(bktsRes.reason.denied);
    }

    setSectionErrors(errs);
    setLoading(false);
  };

  useEffect(() => {
    loadAll();
  }, [bucket, region, principalArn, refreshNonce]);

  const handleSaveEncryption = async () => {
    setSavingEncryption(true);
    try {
      const payload: { sseAlgorithm: 'AES256' | 'aws:kms'; kmsMasterKeyId?: string } = {
        sseAlgorithm,
        ...(sseAlgorithm === 'aws:kms' && kmsMasterKeyId.trim()
          ? { kmsMasterKeyId: kmsMasterKeyId.trim() }
          : {}),
      };
      const res = await api.put<S3EncryptionConfig>(
        `/api/services/s3/buckets/${encodedBucket}/encryption`,
        payload
      );
      setSseAlgorithm(res.sseAlgorithm === 'aws:kms' ? 'aws:kms' : 'AES256');
      setKmsMasterKeyId(res.kmsMasterKeyId || '');
      onFlash({ type: 'success', content: 'Updated default encryption settings.' });
    } catch (e: unknown) {
      if (isAccessDeniedError(e) && e.denied) onDenied(e.denied);
      else onFlash({ type: 'error', header: 'Encryption update failed', content: getErrorMessage(e) });
    } finally {
      setSavingEncryption(false);
    }
  };

  const trimmedNewTagKey = newTagKey.trim();
  const trimmedNewTagValue = newTagValue.trim();
  const isReplacingTag = tags.some((t) => t.Key === trimmedNewTagKey);
  const newTagKeyError =
    trimmedNewTagKey.length > 128
      ? 'Tag key must be 128 characters or fewer.'
      : tags.length >= 50 && trimmedNewTagKey.length > 0 && !isReplacingTag
      ? 'Maximum of 50 bucket tags allowed.'
      : undefined;
  const newTagValueError =
    trimmedNewTagValue.length > 256 ? 'Tag value must be 256 characters or fewer.' : undefined;
  const areTagsValid =
    tags.length <= 50 &&
    tags.every((t) => t.Key.length >= 1 && t.Key.length <= 128 && t.Value.length <= 256);

  const indexDocError = websiteEnabled
    ? validateRelativeObjectPath(indexDocument, 'Index document', true, 256)
    : undefined;
  const errorDocError = websiteEnabled
    ? validateRelativeObjectPath(errorDocument, 'Error document', false, 256)
    : undefined;

  const handleAddTag = () => {
    if (!trimmedNewTagKey || newTagKeyError || newTagValueError) return;
    setTags((prev) => {
      const filtered = prev.filter((t) => t.Key !== trimmedNewTagKey);
      return [...filtered, { Key: trimmedNewTagKey, Value: trimmedNewTagValue }];
    });
    setNewTagKey('');
    setNewTagValue('');
  };

  const handleSaveTags = async () => {
    if (!areTagsValid) return;
    setSavingTags(true);
    try {
      if (tags.length === 0) {
        await api.delete(`/api/services/s3/buckets/${encodedBucket}/tags`);
        onFlash({ type: 'success', content: 'Cleared all bucket tags.' });
      } else {
        const res = await api.put<S3TagsResponse>(
          `/api/services/s3/buckets/${encodedBucket}/tags`,
          { tags }
        );
        setTags(res.tags || tags);
        onFlash({ type: 'success', content: 'Saved bucket tags.' });
      }
    } catch (e: unknown) {
      if (isAccessDeniedError(e) && e.denied) onDenied(e.denied);
      else onFlash({ type: 'error', header: 'Failed to save tags', content: getErrorMessage(e) });
    } finally {
      setSavingTags(false);
    }
  };

  const handleDeleteAllTags = async () => {
    setSavingTags(true);
    try {
      await api.delete(`/api/services/s3/buckets/${encodedBucket}/tags`);
      setTags([]);
      onFlash({ type: 'success', content: 'Deleted all bucket tags.' });
    } catch (e: unknown) {
      if (isAccessDeniedError(e) && e.denied) onDenied(e.denied);
      else onFlash({ type: 'error', header: 'Failed to delete tags', content: getErrorMessage(e) });
    } finally {
      setSavingTags(false);
    }
  };

  const handleSaveLogging = async () => {
    setSavingLogging(true);
    try {
      const payload = loggingEnabled
        ? {
            enabled: true,
            targetBucket: logTargetBucket,
            ...(logTargetPrefix.trim() ? { targetPrefix: logTargetPrefix.trim() } : {}),
            grantLogDeliveryAcl: Boolean(grantLogDeliveryAcl),
          }
        : { enabled: false, grantLogDeliveryAcl: false };
      const res = await api.put<S3LoggingConfig>(
        `/api/services/s3/buckets/${encodedBucket}/logging`,
        payload
      );
      setLoggingEnabled(Boolean(res.enabled));
      setLogTargetBucket(res.targetBucket || '');
      setLogTargetPrefix(res.targetPrefix || '');
      onFlash({
        type: 'success',
        content: `Server access logging ${res.enabled ? 'enabled' : 'disabled'}.`,
      });
    } catch (e: unknown) {
      if (isAccessDeniedError(e) && e.denied) onDenied(e.denied);
      else onFlash({ type: 'error', header: 'Logging update failed', content: getErrorMessage(e) });
    } finally {
      setSavingLogging(false);
    }
  };

  const handleSaveWebsite = async () => {
    if (websiteEnabled && (indexDocError || errorDocError)) return;
    setSavingWebsite(true);
    try {
      if (!websiteEnabled) {
        await api.delete(`/api/services/s3/buckets/${encodedBucket}/website`);
        setWebsiteEndpoint(null);
        onFlash({ type: 'success', content: 'Disabled static website hosting.' });
      } else {
        const payload = {
          indexDocument: indexDocument.trim() || 'index.html',
          ...(errorDocument.trim() ? { errorDocument: errorDocument.trim() } : {}),
        };
        const res = await api.put<S3WebsiteConfig>(
          `/api/services/s3/buckets/${encodedBucket}/website`,
          payload
        );
        setWebsiteEnabled(Boolean(res.enabled));
        setIndexDocument(res.indexDocument || 'index.html');
        setErrorDocument(res.errorDocument || '');
        setWebsiteEndpoint(res.endpoint || null);
        onFlash({ type: 'success', content: 'Saved static website hosting configuration.' });
      }
    } catch (e: unknown) {
      if (isAccessDeniedError(e) && e.denied) onDenied(e.denied);
      else onFlash({ type: 'error', header: 'Website hosting update failed', content: getErrorMessage(e) });
    } finally {
      setSavingWebsite(false);
    }
  };

  const handleToggleAccelerate = async (enabled: boolean) => {
    setSavingAccelerate(true);
    try {
      const res = await api.put<S3AccelerateConfig>(
        `/api/services/s3/buckets/${encodedBucket}/accelerate`,
        { enabled }
      );
      setAccelerateStatus(res.status === 'Enabled' ? 'Enabled' : 'Suspended');
      onFlash({
        type: 'success',
        content: `Transfer acceleration ${res.status === 'Enabled' ? 'enabled' : 'suspended'}.`,
      });
    } catch (e: unknown) {
      if (isAccessDeniedError(e) && e.denied) onDenied(e.denied);
      else
        onFlash({
          type: 'error',
          header: 'Transfer acceleration update failed',
          content: getErrorMessage(e),
        });
    } finally {
      setSavingAccelerate(false);
    }
  };

  const handleSavePayer = async () => {
    setSavingPayer(true);
    try {
      const res = await api.put<S3RequestPaymentConfig>(
        `/api/services/s3/buckets/${encodedBucket}/request-payment`,
        { payer }
      );
      setPayer(res.payer === 'Requester' ? 'Requester' : 'BucketOwner');
      onFlash({
        type: 'success',
        content: `Requester pays set to ${res.payer === 'Requester' ? 'Requester' : 'Bucket owner'}.`,
      });
    } catch (e: unknown) {
      if (isAccessDeniedError(e) && e.denied) onDenied(e.denied);
      else
        onFlash({
          type: 'error',
          header: 'Requester pays update failed',
          content: getErrorMessage(e),
        });
    } finally {
      setSavingPayer(false);
    }
  };

  const bucketOptions = availableBuckets.map((b) => ({
    label: b.name,
    value: b.name,
    description: b.region,
  }));

  return (
    <SpaceBetween size="l">
      {sectionErrors.length > 0 && (
        <Alert
          type="warning"
          header="Some bucket properties could not be loaded"
          action={<Button onClick={loadAll}>Retry</Button>}
        >
          <ul style={{ margin: 0, paddingLeft: '1.25rem' }}>
            {sectionErrors.map((err, idx) => (
              <li key={idx}>{err}</li>
            ))}
          </ul>
        </Alert>
      )}

      {loading && (
        <Box padding="s">
          <Spinner /> Loading bucket properties...
        </Box>
      )}

      {/* Default encryption */}
      <Container
        header={
          <Header
            variant="h2"
            description="Server-side encryption automatically encrypts new objects uploaded to this bucket."
            actions={
              <Button iconName="refresh" ariaLabel="Refresh properties" onClick={loadAll} />
            }
          >
            Default encryption
          </Header>
        }
      >
        <SpaceBetween size="m">
          <FormField label="Encryption type">
            <RadioGroup
              value={sseAlgorithm}
              onChange={({ detail }) =>
                setSseAlgorithm(detail.value === 'aws:kms' ? 'aws:kms' : 'AES256')
              }
              items={[
                {
                  value: 'AES256',
                  label: 'Server-side encryption with Amazon S3 managed keys (SSE-S3)',
                  description: 'Algorithm: AES256',
                },
                {
                  value: 'aws:kms',
                  label: 'Server-side encryption with AWS Key Management Service keys (SSE-KMS)',
                  description: 'Algorithm: aws:kms',
                },
              ]}
            />
          </FormField>
          {sseAlgorithm === 'aws:kms' && (
            <FormField
              label="AWS KMS key ID or ARN (optional)"
              description="Leave blank to use the default aws/s3 KMS key."
            >
              <Input
                value={kmsMasterKeyId}
                onChange={({ detail }) => setKmsMasterKeyId(detail.value)}
                placeholder="arn:aws:kms:us-east-1:123456789012:key/..."
              />
            </FormField>
          )}
          <Button variant="primary" loading={savingEncryption} onClick={handleSaveEncryption}>
            Save encryption
          </Button>
        </SpaceBetween>
      </Container>

      {/* Bucket tags */}
      <Container
        header={
          <Header
            variant="h2"
            counter={`(${tags.length}/50)`}
            description="Tags are key-value pairs for categorizing and organizing S3 buckets (max 50 tags, key 1–128 chars, value ≤256 chars)."
            actions={
              <SpaceBetween direction="horizontal" size="xs">
                <Button disabled={tags.length === 0 || savingTags} onClick={handleDeleteAllTags}>
                  Delete all tags
                </Button>
                <Button
                  variant="primary"
                  loading={savingTags}
                  disabled={!areTagsValid}
                  onClick={handleSaveTags}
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
        <SpaceBetween size="m">
          <Table
            items={tags}
            trackBy="Key"
            columnDefinitions={[
              {
                id: 'key',
                header: 'Key',
                cell: (t) => <code>{t.Key}</code>,
              },
              {
                id: 'value',
                header: 'Value',
                cell: (t) => t.Value,
              },
              {
                id: 'actions',
                header: 'Actions',
                cell: (t) => (
                  <Button
                    variant="inline-link"
                    onClick={() => setTags((prev) => prev.filter((item) => item.Key !== t.Key))}
                  >
                    Remove
                  </Button>
                ),
              },
            ]}
            empty="No bucket tags configured. Add a tag below and save changes."
          />

          <div
            style={{
              display: 'grid',
              gridTemplateColumns: '1fr 1fr auto',
              gap: '0.75rem',
              alignItems: 'end',
            }}
          >
            <FormField label="Key" errorText={newTagKeyError}>
              <Input
                value={newTagKey}
                onChange={({ detail }) => setNewTagKey(detail.value)}
                placeholder="Environment"
              />
            </FormField>
            <FormField label="Value" errorText={newTagValueError}>
              <Input
                value={newTagValue}
                onChange={({ detail }) => setNewTagValue(detail.value)}
                placeholder="dev"
              />
            </FormField>
            <Button
              disabled={!trimmedNewTagKey || Boolean(newTagKeyError) || Boolean(newTagValueError)}
              onClick={handleAddTag}
            >
              Add tag
            </Button>
          </div>
        </SpaceBetween>
      </Container>

      {/* Server access logging */}
      <Container
        header={
          <Header
            variant="h2"
            description="Deliver detailed access logs for requests made to this bucket to a target bucket."
          >
            Server access logging
          </Header>
        }
      >
        <SpaceBetween size="m">
          <Toggle
            checked={loggingEnabled}
            onChange={({ detail }) => setLoggingEnabled(detail.checked)}
          >
            {loggingEnabled ? 'Enable server access logging' : 'Disable server access logging'}
          </Toggle>

          {loggingEnabled && (
            <>
              <FormField label="Target bucket">
                <Select
                  selectedOption={bucketOptions.find((o) => o.value === logTargetBucket) || null}
                  onChange={({ detail }) => setLogTargetBucket(detail.selectedOption.value || '')}
                  options={bucketOptions}
                  placeholder={
                    availableBuckets.length === 0 ? 'No buckets available' : 'Choose target bucket'
                  }
                  filteringType="auto"
                />
              </FormField>
              <FormField label="Target prefix (optional)" description="e.g., logs/">
                <Input
                  value={logTargetPrefix}
                  onChange={({ detail }) => setLogTargetPrefix(detail.value)}
                  placeholder="logs/"
                />
              </FormField>
              <Checkbox
                checked={grantLogDeliveryAcl}
                onChange={({ detail }) => setGrantLogDeliveryAcl(detail.checked)}
              >
                Grant log delivery ACL on target bucket
              </Checkbox>
            </>
          )}

          <Button
            variant="primary"
            loading={savingLogging}
            disabled={loggingEnabled && !logTargetBucket}
            onClick={handleSaveLogging}
          >
            Save logging
          </Button>
        </SpaceBetween>
      </Container>

      {/* Static website hosting */}
      <Container
        header={
          <Header
            variant="h2"
            description="Host a static website directly from this bucket with an index and optional error document."
          >
            Static website hosting
          </Header>
        }
      >
        <SpaceBetween size="m">
          <Toggle
            checked={websiteEnabled}
            onChange={({ detail }) => setWebsiteEnabled(detail.checked)}
          >
            {websiteEnabled ? 'Enable static website hosting' : 'Disable static website hosting'}
          </Toggle>

          {websiteEnabled && (
            <>
              <FormField
                label="Index document"
                description="e.g., index.html (max 256 chars, no '\\' or '..' segments)"
                errorText={indexDocError}
              >
                <Input
                  value={indexDocument}
                  onChange={({ detail }) => setIndexDocument(detail.value)}
                  placeholder="index.html"
                />
              </FormField>
              <FormField
                label="Error document (optional)"
                description="e.g., error.html (max 256 chars, no '\\' or '..' segments)"
                errorText={errorDocError}
              >
                <Input
                  value={errorDocument}
                  onChange={({ detail }) => setErrorDocument(detail.value)}
                  placeholder="error.html"
                />
              </FormField>
              {websiteEndpoint && (
                <KeyValuePairs
                  columns={1}
                  items={[
                    {
                      label: 'Bucket website endpoint',
                      value: (
                        <SpaceBetween direction="horizontal" size="xs">
                          <code>{websiteEndpoint}</code>
                          <Button
                            iconName="copy"
                            variant="inline-icon"
                            ariaLabel="Copy website endpoint"
                            onClick={async () => {
                              try {
                                await copyToClipboard(websiteEndpoint);
                                onFlash({ type: 'info', content: 'Copied website endpoint.' });
                              } catch (e: unknown) {
                                onFlash({
                                  type: 'error',
                                  header: 'Copy failed',
                                  content: getErrorMessage(e),
                                });
                              }
                            }}
                          />
                        </SpaceBetween>
                      ),
                    },
                  ]}
                />
              )}
            </>
          )}

          <Button
            variant="primary"
            loading={savingWebsite}
            disabled={websiteEnabled && (Boolean(indexDocError) || Boolean(errorDocError))}
            onClick={handleSaveWebsite}
          >
            {websiteEnabled ? 'Save website hosting' : 'Disable website hosting'}
          </Button>
        </SpaceBetween>
      </Container>

      {/* Transfer acceleration */}
      <Container
        header={
          <Header
            variant="h2"
            description="Accelerate transfers of files over long distances between clients and this bucket."
          >
            Transfer acceleration
          </Header>
        }
      >
        <SpaceBetween size="s">
          <StatusIndicator type={accelerateStatus === 'Enabled' ? 'success' : 'stopped'}>
            {accelerateStatus}
          </StatusIndicator>
          <Toggle
            checked={accelerateStatus === 'Enabled'}
            disabled={savingAccelerate}
            onChange={({ detail }) => handleToggleAccelerate(detail.checked)}
          >
            Transfer acceleration ({accelerateStatus})
          </Toggle>
        </SpaceBetween>
      </Container>

      {/* Requester pays */}
      <Container
        header={
          <Header
            variant="h2"
            description="Control whether the bucket owner or the requester pays for requests and data transfer."
          >
            Requester pays
          </Header>
        }
      >
        <SpaceBetween size="m">
          <RadioGroup
            value={payer}
            onChange={({ detail }) =>
              setPayer(detail.value === 'Requester' ? 'Requester' : 'BucketOwner')
            }
            items={[
              {
                value: 'BucketOwner',
                label: 'Disabled (BucketOwner)',
                description: 'The bucket owner pays for requests and data transfers.',
              },
              {
                value: 'Requester',
                label: 'Enabled (Requester)',
                description: 'The requester pays for requests and data transfers.',
              },
            ]}
          />
          <Button variant="primary" loading={savingPayer} onClick={handleSavePayer}>
            Save requester pays
          </Button>
        </SpaceBetween>
      </Container>
    </SpaceBetween>
  );
}
