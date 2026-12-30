import { useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Checkbox from '@cloudscape-design/components/checkbox';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import Form from '@cloudscape-design/components/form';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import Select, { type SelectProps } from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Textarea from '@cloudscape-design/components/textarea';
import Tiles from '@cloudscape-design/components/tiles';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type { AccessDeniedDetail, KmsKeyItem } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';

type ParameterType = 'String' | 'StringList' | 'SecureString';
type ParameterTier = 'Standard' | 'Advanced';

const MANUAL_KMS_VALUE = '__manual__';
const PARAM_NAME_RE = /^[a-zA-Z0-9_.\-/]+$/;
const MAX_PARAM_NAME_LEN = 1011;
const MAX_DESC_LEN = 1024;

interface PutParameterPayload {
  name: string;
  value: string;
  type: ParameterType;
  tier: ParameterTier;
  description: string;
  overwrite: boolean;
  keyId: string | null;
}

interface PutParameterResponse {
  name: string;
  arn: string;
  type: string;
  version: number;
  tier: string;
}

function getErrorMessage(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message) return err.message;
  return fallback;
}

function validateParameterName(raw: string): string | undefined {
  const value = raw.trim();
  if (!value) {
    return 'Parameter name is required.';
  }
  if (value.length > MAX_PARAM_NAME_LEN) {
    return `Parameter name must be ${MAX_PARAM_NAME_LEN} characters or fewer.`;
  }
  if (!PARAM_NAME_RE.test(value)) {
    return 'Parameter name can contain only letters (A–Z, a–z), numbers (0–9), periods (.), hyphens (-), underscores (_), and forward slashes (/).';
  }
  if (value.includes('//')) {
    return 'Parameter name cannot contain consecutive slashes (//).';
  }
  if (value.length > 1 && value.endsWith('/')) {
    return 'Parameter name cannot end with a trailing slash (/).';
  }
  if (/^\/?(?:aws|ssm)(?:\/|$)/i.test(value)) {
    return 'Parameter name cannot begin with the reserved prefixes "aws" or "ssm".';
  }
  return undefined;
}

export default function SsmCreateParameterPage() {
  const { region, activePrincipal, addFlash, bumpRefresh } = useConsole();
  const navigate = useNavigate();

  const ctxGenRef = useRef(0);

  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [tier, setTier] = useState<ParameterTier>('Standard');
  const [paramType, setParamType] = useState<ParameterType>('String');
  const [kmsSelection, setKmsSelection] = useState('');
  const [manualKmsKey, setManualKmsKey] = useState('');
  const [kmsKeys, setKmsKeys] = useState<KmsKeyItem[]>([]);
  const [kmsLoadNote, setKmsLoadNote] = useState<string | null>(null);
  const [value, setValue] = useState('');
  const [maskSecret, setMaskSecret] = useState(true);
  const [overwrite, setOverwrite] = useState(false);

  const [showValidation, setShowValidation] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [submitError, setSubmitError] = useState<string | null>(null);

  useEffect(() => {
    const gen = ++ctxGenRef.current;
    setDenied(null);
    setSubmitError(null);
    setSubmitting(false);
    setKmsLoadNote(null);

    api
      .get<{ keys: KmsKeyItem[] }>('/api/services/kms/keys')
      .then((res) => {
        if (gen !== ctxGenRef.current) return;
        setKmsKeys(res.keys || []);
      })
      .catch(() => {
        if (gen !== ctxGenRef.current) return;
        setKmsKeys([]);
        setKmsLoadNote(
          'Could not list KMS keys for the current principal. Leave default or enter a key ID/ARN manually.'
        );
      });
  }, [region, activePrincipal.arn]);

  const trimmedName = name.trim();
  const nameError = useMemo(() => validateParameterName(name), [name]);
  const descError = useMemo(() => {
    if (description.length > MAX_DESC_LEN) {
      return `Description must be ${MAX_DESC_LEN} characters or fewer.`;
    }
    return undefined;
  }, [description]);
  const valueError = useMemo(() => {
    if (!value) {
      return 'Parameter value is required.';
    }
    return undefined;
  }, [value]);

  const effectiveKeyId = useMemo(() => {
    if (paramType !== 'SecureString') return null;
    if (kmsSelection === MANUAL_KMS_VALUE) {
      const m = manualKmsKey.trim();
      return m || null;
    }
    const sel = kmsSelection.trim();
    return sel || null;
  }, [paramType, kmsSelection, manualKmsKey]);

  const kmsError = useMemo(() => {
    if (paramType !== 'SecureString' || kmsSelection !== MANUAL_KMS_VALUE) return undefined;
    if (!manualKmsKey.trim()) {
      return 'Enter a KMS key ID, alias, or ARN, or select a key from the dropdown.';
    }
    return undefined;
  }, [paramType, kmsSelection, manualKmsKey]);

  const kmsOptions = useMemo<SelectProps.Option[]>(
    () => [
      {
        label: 'alias/aws/ssm (default)',
        value: '',
        description: 'AWS managed SSM parameter encryption key.',
      },
      ...kmsKeys.map((k) => ({
        label: k.aliases[0] || k.keyId,
        value: k.keyId,
        description: k.description || k.arn,
      })),
      {
        label: 'Enter KMS key ID, alias, or ARN manually',
        value: MANUAL_KMS_VALUE,
        description: 'Type a custom KMS key ID, alias, or ARN.',
      },
    ],
    [kmsKeys]
  );

  const selectedKmsOption = useMemo<SelectProps.Option | null>(() => {
    const match = kmsOptions.find((opt) => opt.value === kmsSelection);
    if (match) return match;
    if (kmsSelection) return { label: kmsSelection, value: kmsSelection };
    return kmsOptions[0] || null;
  }, [kmsOptions, kmsSelection]);

  const stringListCount = useMemo(() => {
    if (paramType !== 'StringList' || !value.trim()) return 0;
    return value.split(',').filter((part) => part.trim().length > 0).length;
  }, [paramType, value]);

  const hasValidationErrors = Boolean(nameError || descError || valueError || kmsError);

  const handleSubmit = async () => {
    setShowValidation(true);
    if (hasValidationErrors) {
      return;
    }

    const gen = ctxGenRef.current;
    const payload: PutParameterPayload = {
      name: trimmedName,
      value,
      type: paramType,
      tier,
      description: description.trim(),
      overwrite,
      keyId: effectiveKeyId,
    };

    setSubmitting(true);
    setDenied(null);
    setSubmitError(null);

    try {
      const created = await api.put<PutParameterResponse>(
        '/api/services/ssm/parameters',
        payload
      );
      if (gen !== ctxGenRef.current) return;

      addFlash({
        type: 'success',
        header: 'Parameter created',
        content: created.arn
          ? `Created ${created.type} parameter ${created.name} (version ${created.version}, ${created.arn}).`
          : `Created ${created.type} parameter ${created.name} (version ${created.version}).`,
      });
      bumpRefresh();
      navigate('/ssm/parameters');
    } catch (err: unknown) {
      if (gen !== ctxGenRef.current) return;
      if (err instanceof ApiError && err.status === 403) {
        if (err.denied) {
          setDenied(err.denied);
        } else {
          setSubmitError(getErrorMessage(err, 'Access denied while creating parameter.'));
        }
      } else {
        setSubmitError(getErrorMessage(err, 'Failed to create parameter.'));
      }
    } finally {
      if (gen === ctxGenRef.current) {
        setSubmitting(false);
      }
    }
  };

  const arnPreviewName = trimmedName.startsWith('/') ? trimmedName.slice(1) : trimmedName;

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Hierarchical Parameter Store with masked SecureString values and live kms:Decrypt enforcement.`}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="ssm" size={28} />
            <span>Create parameter</span>
            <Badge color="green">Live</Badge>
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
                onClick={() => navigate('/ssm/parameters')}
              >
                Cancel
              </Button>
              <Button
                variant="primary"
                formAction="submit"
                wrapText={false}
                loading={submitting}
              >
                Create parameter
              </Button>
            </SpaceBetween>
          }
        >
          <SpaceBetween size="l">
            {denied && <AccessDeniedAlert denied={denied} />}
            {submitError && (
              <Alert
                type="error"
                header="Could not create parameter"
                dismissible
                onDismiss={() => setSubmitError(null)}
              >
                {submitError}
              </Alert>
            )}

            <Container header={<Header variant="h2">Parameter details</Header>}>
              <SpaceBetween size="m">
                <FormField
                  label="Name"
                  description="Use forward slashes to organize parameters into hierarchies (for example, /app/prod/db-host)."
                  constraintText="Maximum 1,011 characters. Allowed: letters, numbers, periods (.), hyphens (-), underscores (_), and forward slashes (/)."
                  errorText={showValidation || name.length > 0 ? nameError : undefined}
                >
                  <Input
                    value={name}
                    disabled={submitting}
                    placeholder="/app/prod/db-host"
                    onChange={({ detail }) => setName(detail.value)}
                  />
                </FormField>

                <Box fontSize="body-s" color="text-body-secondary">
                  Parameter ARN preview:{' '}
                  <code>
                    arn:aws:ssm:{region}:123456789012:parameter/
                    {arnPreviewName || '<parameter-name>'}
                  </code>
                </Box>

                <FormField
                  label="Description - optional"
                  description="Information you provide to describe the purpose of this parameter."
                  constraintText={`${description.length}/${MAX_DESC_LEN} characters`}
                  errorText={descError}
                >
                  <Textarea
                    rows={2}
                    value={description}
                    disabled={submitting}
                    placeholder="Database hostname for the production application tier"
                    onChange={({ detail }) => setDescription(detail.value)}
                  />
                </FormField>

                <FormField
                  label="Tier"
                  description="Choose Standard for most parameters or Advanced if required for larger values."
                >
                  <Tiles
                    name="ssm-parameter-tier"
                    value={tier}
                    onChange={({ detail }) => {
                      if (detail.value === 'Standard' || detail.value === 'Advanced') {
                        setTier(detail.value);
                      }
                    }}
                    items={[
                      {
                        value: 'Standard',
                        label: 'Standard',
                        description: 'Default tier for parameters up to 4 KB.',
                      },
                      {
                        value: 'Advanced',
                        label: 'Advanced',
                        description: 'Supports larger parameter values up to 8 KB.',
                      },
                    ]}
                  />
                </FormField>

                <FormField
                  label="Type"
                  description="Choose the data format and encryption behavior for the parameter value."
                >
                  <Tiles
                    name="ssm-parameter-type"
                    value={paramType}
                    onChange={({ detail }) => {
                      if (
                        detail.value === 'String' ||
                        detail.value === 'StringList' ||
                        detail.value === 'SecureString'
                      ) {
                        setParamType(detail.value);
                      }
                    }}
                    items={[
                      {
                        value: 'String',
                        label: 'String',
                        description: 'Plaintext text such as a hostname, URL, or configuration value.',
                      },
                      {
                        value: 'StringList',
                        label: 'StringList',
                        description: 'Comma-separated list of values (for example, us-east-1a,us-east-1b).',
                      },
                      {
                        value: 'SecureString',
                        label: 'SecureString',
                        description:
                          'Encrypted with KMS. Masked on display and enforces kms:Decrypt when decrypting CMK values.',
                      },
                    ]}
                  />
                </FormField>

                {paramType === 'SecureString' && (
                  <SpaceBetween size="s">
                    <FormField
                      label="KMS key ID"
                      description="Select the AWS managed key or a customer managed key (CMK) to test kms:Decrypt enforcement."
                    >
                      <Select
                        selectedOption={selectedKmsOption}
                        disabled={submitting}
                        options={kmsOptions}
                        filteringType="auto"
                        placeholder="Select a KMS key"
                        onChange={({ detail }) =>
                          setKmsSelection(detail.selectedOption.value ?? '')
                        }
                      />
                    </FormField>
                    {kmsSelection === MANUAL_KMS_VALUE && (
                      <FormField
                        label="Manual KMS key ID, alias, or ARN"
                        errorText={showValidation ? kmsError : undefined}
                      >
                        <Input
                          value={manualKmsKey}
                          disabled={submitting}
                          placeholder={`alias/my-ssm-key or arn:aws:kms:${region}:123456789012:key/...`}
                          onChange={({ detail }) => setManualKmsKey(detail.value)}
                        />
                      </FormField>
                    )}
                    {kmsLoadNote && (
                      <Box fontSize="body-s" color="text-body-secondary">
                        {kmsLoadNote}
                      </Box>
                    )}
                  </SpaceBetween>
                )}

                <FormField
                  label="Value"
                  description={
                    paramType === 'StringList'
                      ? 'Separate each list entry with a comma (,).'
                      : paramType === 'SecureString'
                      ? 'Sensitive value stored encrypted and excluded from CloudTrail event logs.'
                      : 'Enter the configuration value for this parameter.'
                  }
                  constraintText={
                    paramType === 'StringList'
                      ? `${stringListCount} non-empty item(s) • ${value.length} characters`
                      : `${value.length} characters`
                  }
                  errorText={showValidation ? valueError : undefined}
                >
                  <SpaceBetween size="xs">
                    {paramType === 'SecureString' && (
                      <Checkbox
                        checked={maskSecret}
                        disabled={submitting}
                        onChange={({ detail }) => setMaskSecret(detail.checked)}
                      >
                        Mask value while typing
                      </Checkbox>
                    )}
                    {paramType === 'SecureString' && maskSecret ? (
                      <Input
                        type="password"
                        value={value}
                        disabled={submitting}
                        placeholder="Enter sensitive parameter value"
                        onChange={({ detail }) => setValue(detail.value)}
                      />
                    ) : (
                      <Textarea
                        rows={4}
                        value={value}
                        disabled={submitting}
                        placeholder={
                          paramType === 'StringList'
                            ? 'item1,item2,item3'
                            : paramType === 'SecureString'
                            ? 'Enter sensitive parameter value'
                            : 'db.prod.internal'
                        }
                        onChange={({ detail }) => setValue(detail.value)}
                      />
                    )}
                  </SpaceBetween>
                </FormField>

                <Checkbox
                  checked={overwrite}
                  disabled={submitting}
                  onChange={({ detail }) => setOverwrite(detail.checked)}
                >
                  Overwrite existing parameter (creates a new version if a parameter with this name
                  already exists)
                </Checkbox>

                <Alert type="info" header="Sandbox endpoint scope">
                  <code>PUT /api/services/ssm/parameters</code> persists <code>name</code>,{' '}
                  <code>value</code>, <code>type</code>, <code>tier</code>, <code>description</code>,{' '}
                  <code>overwrite</code>, and optional <code>keyId</code> (for{' '}
                  <code>SecureString</code>). Parameter <strong>data type</strong> (such as{' '}
                  <code>aws:ec2:image</code>), <strong>parameter policies</strong>, and{' '}
                  <strong>tags</strong> are not accepted on creation here.
                </Alert>
              </SpaceBetween>
            </Container>
          </SpaceBetween>
        </Form>
      </form>
    </ContentLayout>
  );
}
