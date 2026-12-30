import { useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Container from '@cloudscape-design/components/container';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import RadioGroup from '@cloudscape-design/components/radio-group';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Spinner from '@cloudscape-design/components/spinner';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import { api } from '../../api/client';
import type {
  AccessDeniedDetail,
  S3CorsConfig,
  S3OwnershipConfig,
} from '../../api/types';
import JsonPolicyEditor from '../../components/JsonPolicyEditor';
import type { FlashItem } from '../../state/ConsoleContext';
import { VALID_CORS_METHODS, getErrorMessage, isAccessDeniedError } from './s3Utils';

function validateCorsJson(json: string): {
  rules: Record<string, unknown>[] | null;
  error: string | null;
} {
  let parsed: unknown;
  try {
    parsed = JSON.parse(json);
  } catch (e: unknown) {
    return {
      rules: null,
      error: getErrorMessage(e, 'CORS configuration must be valid JSON.'),
    };
  }

  let rules: unknown[];
  if (Array.isArray(parsed)) {
    rules = parsed;
  } else if (
    typeof parsed === 'object' &&
    parsed !== null &&
    'rules' in parsed &&
    Array.isArray((parsed as { rules: unknown }).rules)
  ) {
    rules = (parsed as { rules: unknown[] }).rules;
  } else {
    return {
      rules: null,
      error: 'JSON must be an object with a "rules" array (or a JSON array of rules).',
    };
  }

  if (rules.length < 1 || rules.length > 100) {
    return {
      rules: null,
      error: 'CORS configuration must contain between 1 and 100 rules.',
    };
  }

  for (let i = 0; i < rules.length; i += 1) {
    const rule = rules[i];
    if (typeof rule !== 'object' || rule === null || Array.isArray(rule)) {
      return { rules: null, error: `CORS rule #${i + 1} must be an object.` };
    }
    const r = rule as Record<string, unknown>;
    const methods = r.AllowedMethods;
    if (
      !Array.isArray(methods) ||
      methods.length === 0 ||
      !methods.every((m) => typeof m === 'string' && VALID_CORS_METHODS.has(m.toUpperCase()))
    ) {
      return {
        rules: null,
        error: `CORS rule #${i + 1} AllowedMethods must be a non-empty list of GET, PUT, HEAD, POST, or DELETE.`,
      };
    }
    const origins = r.AllowedOrigins;
    if (
      !Array.isArray(origins) ||
      origins.length === 0 ||
      !origins.every((o) => typeof o === 'string' && o.trim().length > 0)
    ) {
      return {
        rules: null,
        error: `CORS rule #${i + 1} AllowedOrigins must be a non-empty list of non-empty origin strings.`,
      };
    }
  }

  return { rules: rules as Record<string, unknown>[], error: null };
}

interface BucketPermissionsExtrasProps {
  bucket: string;
  region: string;
  principalArn: string;
  refreshNonce: number;
  onDenied: (denied: AccessDeniedDetail) => void;
  onFlash: (item: Omit<FlashItem, 'id'>) => void;
}

const SAMPLE_CORS = {
  rules: [
    {
      AllowedHeaders: ['*'],
      AllowedMethods: ['GET', 'HEAD'],
      AllowedOrigins: ['*'],
      ExposeHeaders: ['ETag'],
      MaxAgeSeconds: 3000,
    },
  ],
};

export default function BucketPermissionsExtras({
  bucket,
  region,
  principalArn,
  refreshNonce,
  onDenied,
  onFlash,
}: BucketPermissionsExtrasProps) {
  const encodedBucket = encodeURIComponent(bucket);

  const [loading, setLoading] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);

  // Ownership
  const [objectOwnership, setObjectOwnership] =
    useState<S3OwnershipConfig['objectOwnership']>('BucketOwnerEnforced');
  const [savingOwnership, setSavingOwnership] = useState(false);

  // CORS
  const [corsRulesCount, setCorsRulesCount] = useState(0);
  const [corsJson, setCorsJson] = useState(JSON.stringify({ rules: [] }, null, 2));
  const [corsDirty, setCorsDirty] = useState(false);
  const [savingCors, setSavingCors] = useState(false);
  const [deletingCors, setDeletingCors] = useState(false);

  const reqRef = useRef(0);

  useEffect(() => {
    reqRef.current++;
    setLoadError(null);
    setObjectOwnership('BucketOwnerEnforced');
    setCorsRulesCount(0);
    setCorsJson(JSON.stringify({ rules: [] }, null, 2));
    setCorsDirty(false);
  }, [bucket, region, principalArn]);

  const loadAll = async () => {
    const reqId = ++reqRef.current;
    setLoading(true);
    setLoadError(null);

    const [ownRes, corsRes] = await Promise.allSettled([
      api.get<S3OwnershipConfig>(`/api/services/s3/buckets/${encodedBucket}/ownership`),
      api.get<S3CorsConfig>(`/api/services/s3/buckets/${encodedBucket}/cors`),
    ]);
    if (reqId !== reqRef.current) return;

    const errs: string[] = [];

    if (ownRes.status === 'fulfilled') {
      const val = ownRes.value.objectOwnership;
      if (
        val === 'BucketOwnerEnforced' ||
        val === 'BucketOwnerPreferred' ||
        val === 'ObjectWriter'
      ) {
        setObjectOwnership(val);
      }
    } else if (isAccessDeniedError(ownRes.reason)) {
      if (ownRes.reason.denied) onDenied(ownRes.reason.denied);
      errs.push(`Object Ownership: ${ownRes.reason.message || 'Access denied'}`);
    } else {
      errs.push(`Object Ownership: ${getErrorMessage(ownRes.reason)}`);
    }

    if (corsRes.status === 'fulfilled') {
      const rules = corsRes.value.rules || [];
      setCorsRulesCount(rules.length);
      setCorsJson(JSON.stringify({ rules }, null, 2));
      setCorsDirty(false);
    } else if (isAccessDeniedError(corsRes.reason)) {
      if (corsRes.reason.denied) onDenied(corsRes.reason.denied);
      errs.push(`CORS: ${corsRes.reason.message || 'Access denied'}`);
    } else {
      errs.push(`CORS: ${getErrorMessage(corsRes.reason)}`);
    }

    setLoadError(errs.length > 0 ? errs.join(' | ') : null);
    setLoading(false);
  };

  useEffect(() => {
    loadAll();
  }, [bucket, region, principalArn, refreshNonce]);

  const handleSaveOwnership = async () => {
    setSavingOwnership(true);
    try {
      const res = await api.put<S3OwnershipConfig>(
        `/api/services/s3/buckets/${encodedBucket}/ownership`,
        { objectOwnership }
      );
      setObjectOwnership(res.objectOwnership || objectOwnership);
      onFlash({
        type: 'success',
        content: `Object Ownership updated to ${res.objectOwnership || objectOwnership}.`,
      });
    } catch (e: unknown) {
      if (isAccessDeniedError(e) && e.denied) onDenied(e.denied);
      else
        onFlash({
          type: 'error',
          header: 'Object Ownership update failed',
          content: getErrorMessage(e),
        });
    } finally {
      setSavingOwnership(false);
    }
  };

  const corsValidation = useMemo(() => validateCorsJson(corsJson), [corsJson]);

  const handleSaveCors = async () => {
    if (!corsValidation.rules || corsValidation.error) {
      onFlash({
        type: 'error',
        header: 'Invalid CORS configuration',
        content: corsValidation.error || 'CORS configuration must contain 1–100 valid rules.',
      });
      return;
    }
    const rules = corsValidation.rules;

    setSavingCors(true);
    try {
      const res = await api.put<S3CorsConfig>(`/api/services/s3/buckets/${encodedBucket}/cors`, {
        rules,
      });
      const savedRules = res.rules || rules;
      setCorsRulesCount(savedRules.length);
      setCorsJson(JSON.stringify({ rules: savedRules }, null, 2));
      setCorsDirty(false);
      onFlash({
        type: 'success',
        content: `Saved CORS configuration (${savedRules.length} rule${savedRules.length === 1 ? '' : 's'}).`,
      });
    } catch (e: unknown) {
      if (isAccessDeniedError(e) && e.denied) onDenied(e.denied);
      else onFlash({ type: 'error', header: 'Failed to save CORS', content: getErrorMessage(e) });
    } finally {
      setSavingCors(false);
    }
  };

  const handleDeleteCors = async () => {
    setDeletingCors(true);
    try {
      await api.delete(`/api/services/s3/buckets/${encodedBucket}/cors`);
      setCorsRulesCount(0);
      setCorsJson(JSON.stringify({ rules: [] }, null, 2));
      setCorsDirty(false);
      onFlash({ type: 'success', content: 'Deleted CORS configuration.' });
    } catch (e: unknown) {
      if (isAccessDeniedError(e) && e.denied) onDenied(e.denied);
      else onFlash({ type: 'error', header: 'Failed to delete CORS', content: getErrorMessage(e) });
    } finally {
      setDeletingCors(false);
    }
  };

  return (
    <SpaceBetween size="l">
      {loadError && (
        <Alert
          type="warning"
          header="Some permission settings could not be loaded"
          action={<Button onClick={loadAll}>Retry</Button>}
        >
          {loadError}
        </Alert>
      )}

      {loading && (
        <Box padding="s">
          <Spinner /> Loading ownership and CORS settings...
        </Box>
      )}

      {/* Object Ownership */}
      <Container
        header={
          <Header
            variant="h2"
            description="Control ownership of objects written to this bucket from other AWS accounts and the use of access control lists (ACLs)."
            actions={
              <Button iconName="refresh" ariaLabel="Refresh ownership and CORS" onClick={loadAll} />
            }
          >
            Object Ownership
          </Header>
        }
      >
        <SpaceBetween size="m">
          <RadioGroup
            value={objectOwnership}
            onChange={({ detail }) =>
              setObjectOwnership(detail.value as S3OwnershipConfig['objectOwnership'])
            }
            items={[
              {
                value: 'BucketOwnerEnforced',
                label: 'ACLs disabled (BucketOwnerEnforced) — recommended',
                description:
                  'All objects in this bucket are owned by this account. Access is specified using policies only.',
              },
              {
                value: 'BucketOwnerPreferred',
                label: 'ACLs enabled (BucketOwnerPreferred)',
                description:
                  'Objects uploaded with the bucket-owner-full-control ACL are owned by this account.',
              },
              {
                value: 'ObjectWriter',
                label: 'ACLs enabled (ObjectWriter)',
                description:
                  'The AWS account that uploads an object owns it and can control access via ACLs.',
              },
            ]}
          />
          <Button variant="primary" loading={savingOwnership} onClick={handleSaveOwnership}>
            Save Object Ownership
          </Button>
        </SpaceBetween>
      </Container>

      {/* CORS configuration */}
      <Container
        header={
          <Header
            variant="h2"
            description="Cross-origin resource sharing (CORS) defines a way for client web applications loaded in one domain to interact with resources in this bucket."
            actions={
              <SpaceBetween direction="horizontal" size="xs">
                <Button
                  onClick={() => {
                    setCorsJson(JSON.stringify(SAMPLE_CORS, null, 2));
                    setCorsDirty(true);
                  }}
                >
                  Load sample rule
                </Button>
                {corsRulesCount > 0 && (
                  <Button loading={deletingCors} onClick={handleDeleteCors}>
                    Delete CORS
                  </Button>
                )}
              </SpaceBetween>
            }
          >
            Cross-origin resource sharing (CORS)
          </Header>
        }
      >
        <SpaceBetween size="s">
          <StatusIndicator type={corsRulesCount > 0 ? 'success' : 'info'}>
            {corsRulesCount > 0
              ? `${corsRulesCount} CORS rule${corsRulesCount === 1 ? '' : 's'} configured`
              : 'No CORS rules configured'}
          </StatusIndicator>
          <FormField
            description='Specify 1–100 rules with valid AllowedMethods (GET, PUT, HEAD, POST, DELETE) and non-empty AllowedOrigins.'
            errorText={corsDirty || corsRulesCount > 0 ? corsValidation.error || undefined : undefined}
          >
            <JsonPolicyEditor
              value={corsJson}
              onChange={(val) => {
                setCorsJson(val);
                setCorsDirty(true);
              }}
              height="240px"
              label='CORS configuration (JSON object with "rules" array)'
            />
          </FormField>
          <Button
            variant="primary"
            loading={savingCors}
            disabled={Boolean(corsValidation.error)}
            onClick={handleSaveCors}
          >
            Save CORS
          </Button>
        </SpaceBetween>
      </Container>
    </SpaceBetween>
  );
}
