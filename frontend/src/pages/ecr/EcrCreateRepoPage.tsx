import { useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import Form from '@cloudscape-design/components/form';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import Select, { type SelectProps } from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Tiles from '@cloudscape-design/components/tiles';
import Toggle from '@cloudscape-design/components/toggle';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type { AccessDeniedDetail, EcrRepository, KmsKeyItem } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';

type VisibilitySetting = 'private' | 'public';
type TagMutability = 'MUTABLE' | 'IMMUTABLE';
type EncryptionType = 'AES256' | 'KMS';

const MANUAL_KMS_VALUE = '__manual__';
const ECR_REPO_NAME_RE =
  /^(?:[a-z0-9]+(?:[._-][a-z0-9]+)*\/)*[a-z0-9]+(?:[._-][a-z0-9]+)*$/;

interface CreateRepositoryPayload {
  repositoryName: string;
  imageTagMutability: TagMutability;
  scanOnPush: boolean;
  encryptionType: EncryptionType;
  kmsKey?: string;
}

function getErrorMessage(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message) return err.message;
  return fallback;
}

function encodeRepoPath(repoName: string): string {
  return repoName
    .split('/')
    .filter(Boolean)
    .map((seg) => encodeURIComponent(seg))
    .join('/');
}

function validateRepositoryName(raw: string): string | undefined {
  const value = raw.trim();
  if (!value) {
    return 'Repository name is required.';
  }
  if (value.includes('\\') || value.includes('..')) {
    return 'Repository name cannot contain backslashes or ".." segments.';
  }
  if (value.startsWith('/') || value.endsWith('/') || value.includes('//')) {
    return 'Repository name cannot start or end with "/" or contain consecutive slashes.';
  }
  if (value.length < 2 || value.length > 256) {
    return 'Repository name must be between 2 and 256 characters long.';
  }
  if (/[A-Z]/.test(value)) {
    return 'Repository name must use lowercase letters only.';
  }
  if (!ECR_REPO_NAME_RE.test(value)) {
    return 'Must start with a lowercase letter or number and contain only lowercase letters, numbers, hyphens (-), underscores (_), periods (.), and forward slashes (/) for namespaces.';
  }
  return undefined;
}

export default function EcrCreateRepoPage() {
  const { region, activePrincipal, addFlash, bumpRefresh } = useConsole();
  const navigate = useNavigate();

  const ctxGenRef = useRef(0);

  const [visibility, setVisibility] = useState<VisibilitySetting>('private');
  const [repositoryName, setRepositoryName] = useState('');
  const [mutability, setMutability] = useState<TagMutability>('MUTABLE');
  const [scanOnPush, setScanOnPush] = useState(true);
  const [encryptionType, setEncryptionType] = useState<EncryptionType>('AES256');
  const [kmsSelection, setKmsSelection] = useState('');
  const [manualKmsKey, setManualKmsKey] = useState('');
  const [kmsKeys, setKmsKeys] = useState<KmsKeyItem[]>([]);
  const [kmsLoadNote, setKmsLoadNote] = useState<string | null>(null);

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

  const trimmedName = repositoryName.trim();
  const nameError = useMemo(
    () => validateRepositoryName(repositoryName),
    [repositoryName]
  );

  const effectiveKmsKey = useMemo(() => {
    if (encryptionType !== 'KMS') return '';
    if (kmsSelection === MANUAL_KMS_VALUE) return manualKmsKey.trim();
    return kmsSelection.trim();
  }, [encryptionType, kmsSelection, manualKmsKey]);

  const kmsError = useMemo(() => {
    if (encryptionType !== 'KMS' || kmsSelection !== MANUAL_KMS_VALUE) return undefined;
    if (!manualKmsKey.trim()) {
      return 'Enter a KMS key ID, alias, or ARN, or select a key from the dropdown.';
    }
    return undefined;
  }, [encryptionType, kmsSelection, manualKmsKey]);

  const kmsOptions = useMemo<SelectProps.Option[]>(
    () => [
      {
        label: 'AWS managed key (alias/aws/ecr default)',
        value: '',
        description: 'Omits kmsKey so Moto uses the default encryption configuration.',
      },
      ...kmsKeys.map((k) => ({
        label: k.aliases[0] || k.keyId,
        value: k.arn,
        description: k.description || k.arn,
      })),
      {
        label: 'Enter KMS key ID, alias, or ARN manually',
        value: MANUAL_KMS_VALUE,
        description: 'Type a custom key identifier or ARN.',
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

  const hasValidationErrors = Boolean(nameError || kmsError);

  const handleSubmit = async () => {
    setShowValidation(true);
    if (hasValidationErrors) {
      return;
    }

    const gen = ctxGenRef.current;
    const payload: CreateRepositoryPayload = {
      repositoryName: trimmedName,
      imageTagMutability: mutability,
      scanOnPush,
      encryptionType,
    };
    if (encryptionType === 'KMS' && effectiveKmsKey) {
      payload.kmsKey = effectiveKmsKey;
    }

    setSubmitting(true);
    setDenied(null);
    setSubmitError(null);

    try {
      const created = await api.post<EcrRepository>(
        '/api/services/ecr/repositories',
        payload
      );
      if (gen !== ctxGenRef.current) return;

      addFlash({
        type: 'success',
        header: 'Repository created',
        content: created.repositoryUri
          ? `Created repository ${created.repositoryName} (${created.repositoryUri}).`
          : `Created repository ${created.repositoryName} in ${region}.`,
      });
      bumpRefresh();
      navigate(`/ecr/repositories/${encodeRepoPath(created.repositoryName)}`);
    } catch (err: unknown) {
      if (gen !== ctxGenRef.current) return;
      if (err instanceof ApiError && err.status === 403) {
        if (err.denied) {
          setDenied(err.denied);
        } else {
          setSubmitError(getErrorMessage(err, 'Access denied while creating repository.'));
        }
      } else {
        setSubmitError(getErrorMessage(err, 'Failed to create repository.'));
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
          description={`Region: ${region} — Private ECR repository metadata and IAM policy simulation.`}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="ecr" size={28} />
            <span>Create repository</span>
            <Badge color="blue">Modeled</Badge>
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
                onClick={() => navigate('/ecr/repositories')}
              >
                Cancel
              </Button>
              <Button
                variant="primary"
                formAction="submit"
                wrapText={false}
                loading={submitting}
              >
                Create repository
              </Button>
            </SpaceBetween>
          }
        >
          <SpaceBetween size="l">
            <Alert type="info" header="Modeled registry — no live Docker daemon">
              Repositories, synthetic image manifests, and IAM repository policies are stored
              locally in Moto with live IAM enforcement and CloudTrail auditing. There is no live
              Docker registry daemon accepting <code>docker push/pull</code> requests.
            </Alert>

            {denied && <AccessDeniedAlert denied={denied} />}
            {submitError && (
              <Alert
                type="error"
                header="Could not create repository"
                dismissible
                onDismiss={() => setSubmitError(null)}
              >
                {submitError}
              </Alert>
            )}

            <Container header={<Header variant="h2">General settings</Header>}>
              <SpaceBetween size="m">
                <FormField
                  label="Visibility settings"
                  description="Choose the access visibility for this repository."
                >
                  <Tiles
                    name="ecr-visibility"
                    value={visibility}
                    onChange={({ detail }) => {
                      if (detail.value === 'private') {
                        setVisibility('private');
                      }
                    }}
                    items={[
                      {
                        value: 'private',
                        label: 'Private',
                        description:
                          'Access is managed by IAM policies and repository resource policies.',
                      },
                      {
                        value: 'public',
                        label: 'Public (not modeled)',
                        description:
                          'ECR Public Gallery is not emulated locally; only private regional repositories are supported.',
                        disabled: true,
                      },
                    ]}
                  />
                </FormField>

                <FormField
                  label="Repository name"
                  description="Provide a name for your repository. Use forward slashes (/) for nested namespaces such as team/web-api."
                  constraintText="2–256 characters. Lowercase letters, numbers, hyphens (-), underscores (_), periods (.), and forward slashes (/)."
                  errorText={
                    showValidation || repositoryName.length > 0 ? nameError : undefined
                  }
                >
                  <Input
                    value={repositoryName}
                    disabled={submitting}
                    placeholder="team/web-api"
                    onChange={({ detail }) => setRepositoryName(detail.value)}
                  />
                </FormField>

                <Box fontSize="body-s" color="text-body-secondary">
                  Repository URI preview:{' '}
                  <code>
                    123456789012.dkr.ecr.{region}.amazonaws.com/
                    {trimmedName || '<repository-name>'}
                  </code>
                </Box>

                <FormField
                  label="Tag immutability"
                  description="Configure whether image tags can be overwritten after push."
                >
                  <Tiles
                    name="ecr-tag-mutability"
                    value={mutability}
                    onChange={({ detail }) => {
                      if (detail.value === 'MUTABLE' || detail.value === 'IMMUTABLE') {
                        setMutability(detail.value);
                      }
                    }}
                    items={[
                      {
                        value: 'MUTABLE',
                        label: 'Mutable',
                        description: 'Image tags can be overwritten by subsequent pushes.',
                      },
                      {
                        value: 'IMMUTABLE',
                        label: 'Immutable',
                        description: 'Prevents existing image tags from being overwritten.',
                      },
                    ]}
                  />
                </FormField>
              </SpaceBetween>
            </Container>

            <Container header={<Header variant="h2">Image scan settings</Header>}>
              <SpaceBetween size="s">
                <FormField
                  label="Scan on push"
                  description="Automatically scan images when pushed to this repository."
                >
                  <Toggle
                    checked={scanOnPush}
                    disabled={submitting}
                    onChange={({ detail }) => setScanOnPush(detail.checked)}
                  >
                    {scanOnPush ? 'Enabled' : 'Disabled'}
                  </Toggle>
                </FormField>
                <Box fontSize="body-s" color="text-body-secondary">
                  Stored as <code>imageScanningConfiguration.scanOnPush</code> metadata in Moto. No
                  live vulnerability scanner runs because there is no Docker daemon.
                </Box>
              </SpaceBetween>
            </Container>

            <Container header={<Header variant="h2">Encryption settings</Header>}>
              <SpaceBetween size="m">
                <FormField
                  label="Encryption type"
                  description="Select how images stored in this repository are configured to be encrypted at rest."
                >
                  <Tiles
                    name="ecr-encryption-type"
                    value={encryptionType}
                    onChange={({ detail }) => {
                      if (detail.value === 'AES256' || detail.value === 'KMS') {
                        setEncryptionType(detail.value);
                      }
                    }}
                    items={[
                      {
                        value: 'AES256',
                        label: 'AES-256 (default)',
                        description: 'Default encryption managed by Amazon ECR.',
                      },
                      {
                        value: 'KMS',
                        label: 'AWS KMS encryption',
                        description:
                          'Record an AWS KMS customer managed key (CMK) reference in repository metadata.',
                      },
                    ]}
                  />
                </FormField>

                {encryptionType === 'KMS' && (
                  <SpaceBetween size="s">
                    <FormField
                      label="AWS KMS key"
                      description="Choose a KMS key from this region or enter a key ID, alias, or ARN manually."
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
                          placeholder={`arn:aws:kms:${region}:123456789012:key/... or alias/my-ecr-key`}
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

                <Alert type="info" header="Sandbox encryption note">
                  <code>POST /api/services/ecr/repositories</code> persists{' '}
                  <code>encryptionType</code> (<code>AES256</code> or <code>KMS</code>) and
                  optional <code>kmsKey</code> as metadata on the repository record. Because no
                  live Docker registry daemon runs locally, no container image layers are
                  encrypted with KMS.
                </Alert>
              </SpaceBetween>
            </Container>
          </SpaceBetween>
        </Form>
      </form>
    </ContentLayout>
  );
}
