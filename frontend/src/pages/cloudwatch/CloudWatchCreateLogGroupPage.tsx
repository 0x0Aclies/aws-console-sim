import { useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Autosuggest from '@cloudscape-design/components/autosuggest';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import Form from '@cloudscape-design/components/form';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import Select from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import { useNavigate } from 'react-router-dom';
import { api, ApiError } from '../../api/client';
import type { AccessDeniedDetail, CwTagItem } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';
import {
  getErrorMessage,
  isAccessDeniedError,
  RETENTION_OPTIONS,
  sanitizeTags,
} from './cloudwatchUtils';
import {
  type EditableTag,
  TagEditorRows,
  validateEditableTags,
} from './TagEditor';

const LOG_GROUP_NAME_RE = /^[.\-_/#A-Za-z0-9]{1,512}$/;
const KMS_KEY_ID_RE =
  /^(?:[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|alias\/[a-zA-Z0-9/_-]{1,256}|arn:aws:kms:[a-z0-9-]+:[0-9]{12}:(?:key|alias)\/[a-zA-Z0-9/_-]{1,256})$/;

interface KmsKeySummary {
  keyId: string;
  arn: string;
  description?: string;
  aliases?: string[];
  keyState?: string;
}

interface CreateLogGroupPayload {
  logGroupName: string;
  retentionInDays: number | null;
  kmsKeyId?: string;
  tags?: CwTagItem[];
}

interface CreateLogGroupResponse {
  created?: boolean;
  logGroupName?: string;
  arn?: string;
  retentionInDays?: number | null;
  kmsKeyId?: string;
  tags?: CwTagItem[];
}

function isForbiddenError(err: unknown): boolean {
  return (isAccessDeniedError(err) && Boolean(err.denied)) || (err instanceof ApiError && err.status === 403);
}

function validateLogGroupName(raw: string): string | undefined {
  const trimmed = raw.trim();
  if (!trimmed) {
    return 'Log group name is required.';
  }
  if (trimmed.length > 512) {
    return 'Log group name must be 512 characters or fewer.';
  }
  if (!LOG_GROUP_NAME_RE.test(trimmed)) {
    return 'Allowed characters are a-z, A-Z, 0-9, "_", "-", "/", ".", and "#".';
  }
  return undefined;
}

function validateKmsKeyId(raw: string): string | undefined {
  const trimmed = raw.trim();
  if (!trimmed) {
    return undefined;
  }
  if (trimmed.length > 256) {
    return 'KMS key identifier must be 256 characters or fewer.';
  }
  if (trimmed.includes('..') || !KMS_KEY_ID_RE.test(trimmed)) {
    return 'Enter a valid KMS key UUID, alias/<name>, or arn:aws:kms:<region>:<account>:(key|alias)/<id>.';
  }
  return undefined;
}

export default function CloudWatchCreateLogGroupPage() {
  const { region, activePrincipal, addFlash, bumpRefresh } = useConsole();
  const navigate = useNavigate();

  const ctxGenRef = useRef(0);

  const [logGroupName, setLogGroupName] = useState('');
  const [retentionValue, setRetentionValue] = useState('');
  const [kmsKeyId, setKmsKeyId] = useState('');
  const [kmsKeys, setKmsKeys] = useState<KmsKeySummary[]>([]);
  const [tags, setTags] = useState<EditableTag[]>([]);

  const [showValidation, setShowValidation] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [submitError, setSubmitError] = useState<string | null>(null);

  useEffect(() => {
    const gen = ++ctxGenRef.current;
    setDenied(null);
    setSubmitError(null);
    setSubmitting(false);

    // Best-effort lookup for KMS key suggestions; manual ARN/ID/alias entry always works.
    api
      .get<{ keys?: KmsKeySummary[] }>('/api/services/kms/keys')
      .then((res) => {
        if (gen !== ctxGenRef.current) return;
        setKmsKeys(Array.isArray(res.keys) ? res.keys : []);
      })
      .catch(() => {
        if (gen !== ctxGenRef.current) return;
        setKmsKeys([]);
      });
  }, [region, activePrincipal.arn]);

  const nameError = useMemo(() => validateLogGroupName(logGroupName), [logGroupName]);
  const kmsKeyError = useMemo(() => validateKmsKeyId(kmsKeyId), [kmsKeyId]);
  const tagValidation = useMemo(() => validateEditableTags(tags), [tags]);

  const kmsOptions = useMemo(
    () =>
      kmsKeys.map((k) => {
        const aliasPart = k.aliases && k.aliases.length > 0 ? k.aliases.join(', ') : '';
        const descParts = [aliasPart, k.description, k.keyState].filter(Boolean);
        return {
          value: k.arn,
          label: k.arn,
          description: descParts.length > 0 ? descParts.join(' — ') : k.keyId,
        };
      }),
    [kmsKeys]
  );

  const selectedRetention =
    RETENTION_OPTIONS.find((o) => o.value === retentionValue) || RETENTION_OPTIONS[0];

  const handleSubmit = async () => {
    setShowValidation(true);
    if (nameError || kmsKeyError || tagValidation.errors.length > 0) {
      return;
    }

    const gen = ctxGenRef.current;
    const trimmedName = logGroupName.trim();
    const trimmedKmsKeyId = kmsKeyId.trim();
    const retentionInDays = retentionValue ? Number(retentionValue) : null;
    const cleanTags = sanitizeTags(tags);

    const payload: CreateLogGroupPayload = {
      logGroupName: trimmedName,
      retentionInDays,
    };
    if (trimmedKmsKeyId) {
      payload.kmsKeyId = trimmedKmsKeyId;
    }
    if (cleanTags.length > 0) {
      payload.tags = cleanTags;
    }

    setSubmitting(true);
    setDenied(null);
    setSubmitError(null);

    try {
      const created = await api.post<CreateLogGroupResponse>(
        '/api/services/cloudwatch/log-groups',
        payload
      );
      if (gen !== ctxGenRef.current) return;

      const extras: string[] = [];
      if (retentionInDays) {
        extras.push(`${retentionInDays}-day retention`);
      } else {
        extras.push('Never expire');
      }
      if (created?.kmsKeyId || trimmedKmsKeyId) {
        extras.push('KMS encryption configured');
      }
      if (cleanTags.length > 0) {
        extras.push(`${cleanTags.length} tag(s)`);
      }

      addFlash({
        type: 'success',
        header: 'Log group created',
        content: created?.arn
          ? `${trimmedName} (${created.arn}) — ${extras.join(', ')}.`
          : `${trimmedName} created in ${region} (${extras.join(', ')}).`,
      });
      bumpRefresh();
      navigate('/cloudwatch/logs');
    } catch (err: unknown) {
      if (gen !== ctxGenRef.current) return;
      if (isForbiddenError(err)) {
        if (isAccessDeniedError(err) && err.denied) {
          setDenied(err.denied);
        } else {
          setSubmitError(getErrorMessage(err, 'Access denied while creating log group.'));
        }
      } else {
        setSubmitError(getErrorMessage(err, 'Failed to create log group.'));
      }
    } finally {
      if (gen === ctxGenRef.current) {
        setSubmitting(false);
      }
    }
  };

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Create a CloudWatch Logs log group backed by Moto with IAM enforcement.`}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="cloudwatch" size={28} />
            <span>Create log group</span>
          </span>
        </Header>
      }
    >
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void handleSubmit();
        }}
      >
        <Form
          actions={
            <SpaceBetween direction="horizontal" size="xs">
              <Button
                variant="link"
                wrapText={false}
                disabled={submitting}
                onClick={() => navigate('/cloudwatch/logs')}
              >
                Cancel
              </Button>
              <Button
                variant="primary"
                formAction="submit"
                wrapText={false}
                loading={submitting}
              >
                Create
              </Button>
            </SpaceBetween>
          }
        >
          <SpaceBetween size="l">
            {denied && <AccessDeniedAlert denied={denied} />}
            {submitError && (
              <Alert
                type="error"
                header="Could not create log group"
                dismissible
                onDismiss={() => setSubmitError(null)}
              >
                {submitError}
              </Alert>
            )}

            <Container
              header={
                <Header
                  variant="h2"
                  description="Specify the log group name, retention policy, and optional KMS encryption key."
                >
                  Log group details
                </Header>
              }
            >
              <SpaceBetween size="m">
                <FormField
                  label="Log group name"
                  description="For example: /aws/lambda/my-function, /aws/ecs/service, or /app/api."
                  constraintText="1–512 characters. Valid characters: a-z, A-Z, 0-9, '_', '-', '/', '.', and '#'."
                  errorText={
                    showValidation || logGroupName.length > 0 ? nameError : undefined
                  }
                >
                  <Input
                    value={logGroupName}
                    disabled={submitting}
                    placeholder="/aws/app/service"
                    onChange={({ detail }) => setLogGroupName(detail.value)}
                  />
                </FormField>

                <FormField
                  label="Retention setting"
                  description="How long log events are retained in CloudWatch Logs."
                >
                  <Select
                    selectedOption={selectedRetention}
                    disabled={submitting}
                    onChange={({ detail }) =>
                      setRetentionValue(detail.selectedOption.value || '')
                    }
                    options={RETENTION_OPTIONS}
                  />
                </FormField>

                <FormField
                  label="Log class"
                  description="Log class determines supported CloudWatch Logs features and pricing tier."
                >
                  <SpaceBetween direction="horizontal" size="xs" alignItems="center">
                    <Badge color="blue">Standard</Badge>
                    <Box variant="small" color="text-body-secondary">
                      Local sandbox uses the Standard log class. Infrequent Access is not modeled
                      by <code>POST /api/services/cloudwatch/log-groups</code>.
                    </Box>
                  </SpaceBetween>
                </FormField>

                <FormField
                  label="KMS key ARN / ID - optional"
                  description="Optional AWS KMS key to associate with this log group for encryption at rest."
                  constraintText="Accepts a KMS key UUID, alias/<name>, or arn:aws:kms:<region>:<account>:(key|alias)/<id>."
                  errorText={
                    showValidation || kmsKeyId.trim().length > 0 ? kmsKeyError : undefined
                  }
                >
                  <Autosuggest
                    value={kmsKeyId}
                    disabled={submitting}
                    options={kmsOptions}
                    placeholder="arn:aws:kms:us-east-1:123456789012:key/... or alias/my-key"
                    enteredTextLabel={(value) => `Use KMS key "${value}"`}
                    empty={
                      kmsKeys.length === 0
                        ? 'No KMS keys listed. You can enter a key ARN, UUID, or alias directly.'
                        : 'No matching KMS keys'
                    }
                    onChange={({ detail }) => setKmsKeyId(detail.value)}
                  />
                </FormField>
              </SpaceBetween>
            </Container>

            <Container
              header={
                <Header
                  variant="h2"
                  description="Add key-value metadata to organize your log group. Tags are saved atomically with log group creation (requires logs:TagLogGroup)."
                >
                  Tags - optional
                </Header>
              }
            >
              <TagEditorRows tags={tags} onChange={setTags} disabled={submitting} />
            </Container>
          </SpaceBetween>
        </Form>
      </form>
    </ContentLayout>
  );
}
