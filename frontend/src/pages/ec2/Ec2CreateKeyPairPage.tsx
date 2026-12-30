import { useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import Form from '@cloudscape-design/components/form';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import KeyValuePairs from '@cloudscape-design/components/key-value-pairs';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Tiles from '@cloudscape-design/components/tiles';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type { AccessDeniedDetail } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';

type KeyTypeValue = 'rsa' | 'ed25519';
type KeyFormatValue = 'pem' | 'ppk';

interface TagDraft {
  id: number;
  key: string;
  value: string;
}

interface CreatedKeyPairResult {
  keyName: string;
  keyMaterial: string;
  fingerprint: string;
  requestedType: KeyTypeValue;
  requestedFormat: KeyFormatValue;
}

const MAX_KEY_NAME_LENGTH = 255;
const MAX_TAGS = 50;
const MAX_TAG_KEY_LENGTH = 128;
const MAX_TAG_VALUE_LENGTH = 256;

const KEY_TYPE_ITEMS = [
  {
    value: 'rsa',
    label: 'RSA',
    description: 'RSA encrypted private and public key pair (widely compatible with SSH clients).',
  },
  {
    value: 'ed25519',
    label: 'ED25519',
    description: 'ED25519 encrypted private and public key pair (compact and modern).',
  },
];

const KEY_FORMAT_ITEMS = [
  {
    value: 'pem',
    label: '.pem',
    description: 'For use with OpenSSH.',
  },
  {
    value: 'ppk',
    label: '.ppk',
    description: 'For use with PuTTY (note: simulator backend returns PEM material).',
  },
];

function getErrorMessage(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message) return err.message;
  return fallback;
}

export default function Ec2CreateKeyPairPage() {
  const navigate = useNavigate();
  const { region, activePrincipal, addFlash, bumpRefresh } = useConsole();

  const [keyName, setKeyName] = useState('');
  const [keyType, setKeyType] = useState<KeyTypeValue>('rsa');
  const [keyFormat, setKeyFormat] = useState<KeyFormatValue>('pem');
  const [tags, setTags] = useState<TagDraft[]>([]);

  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [validationAttempted, setValidationAttempted] = useState(false);
  const [createdKey, setCreatedKey] = useState<CreatedKeyPairResult | null>(null);

  const genRef = useRef(0);
  const nextTagIdRef = useRef(1);

  useEffect(() => {
    genRef.current += 1;
    setDenied(null);
    setSubmitError(null);
  }, [region, activePrincipal.arn]);

  const nameValidation = useMemo(() => {
    const clean = keyName.trim();
    if (!clean) return 'Key pair name is required.';
    if (clean.length > MAX_KEY_NAME_LENGTH) {
      return `Key pair name must be ${MAX_KEY_NAME_LENGTH} characters or fewer.`;
    }
    if (keyName !== clean) {
      return 'Key pair name cannot have leading or trailing spaces.';
    }
    return null;
  }, [keyName]);

  const tagValidation = useMemo(() => {
    const rowErrors: Record<number, string> = {};
    const seenKeys = new Set<string>();
    let globalError: string | null = null;

    if (tags.length > MAX_TAGS) {
      globalError = `You can specify up to ${MAX_TAGS} tags.`;
    }

    for (const tag of tags) {
      const k = tag.key.trim();
      const v = tag.value;
      if (!k) {
        rowErrors[tag.id] = 'Tag key is required.';
      } else if (k.length > MAX_TAG_KEY_LENGTH) {
        rowErrors[tag.id] = `Tag key must be ${MAX_TAG_KEY_LENGTH} characters or fewer.`;
      } else if (seenKeys.has(k)) {
        rowErrors[tag.id] = `Duplicate tag key "${k}".`;
      } else if (v.length > MAX_TAG_VALUE_LENGTH) {
        rowErrors[tag.id] = `Tag value must be ${MAX_TAG_VALUE_LENGTH} characters or fewer.`;
      }
      if (k) seenKeys.add(k);
    }

    return { rowErrors, globalError, hasErrors: Boolean(globalError) || Object.keys(rowErrors).length > 0 };
  }, [tags]);

  const handleAddTag = () => {
    if (tags.length >= MAX_TAGS) return;
    const id = nextTagIdRef.current++;
    setTags((prev) => [...prev, { id, key: '', value: '' }]);
  };

  const handleDownloadKey = (result: CreatedKeyPairResult) => {
    const blob = new Blob([result.keyMaterial], { type: 'application/x-pem-file;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `${result.keyName}.pem`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
    addFlash({
      type: 'success',
      header: 'Private key downloaded',
      content: (
        <span>
          Downloaded <code>{result.keyName}.pem</code>. Keep this file private and set permissions (
          <code>chmod 400 {result.keyName}.pem</code>).
        </span>
      ),
    });
  };

  const handleCopyKey = async (result: CreatedKeyPairResult) => {
    try {
      if (!navigator.clipboard?.writeText) {
        throw new Error('Clipboard API is unavailable in this browser context.');
      }
      await navigator.clipboard.writeText(result.keyMaterial);
      addFlash({ type: 'info', content: 'Copied private key material to clipboard.' });
    } catch (e: unknown) {
      addFlash({
        type: 'error',
        header: 'Copy failed',
        content: getErrorMessage(e, 'Could not copy key material.'),
      });
    }
  };

  const handleSubmit = async () => {
    setValidationAttempted(true);
    setSubmitError(null);
    setDenied(null);

    if (nameValidation || tagValidation.hasErrors) {
      setSubmitError('Resolve the highlighted validation errors before creating the key pair.');
      return;
    }

    const gen = genRef.current;
    setSubmitting(true);
    try {
      const payload: {
        keyName: string;
        keyType: KeyTypeValue;
        tags?: Array<{ Key: string; Value: string }>;
      } = {
        keyName: keyName.trim(),
        keyType,
      };
      if (tags.length > 0) {
        payload.tags = tags.map((t) => ({ Key: t.key.trim(), Value: t.value }));
      }
      const res = await api.post<{ keyName: string; keyMaterial: string; fingerprint: string }>(
        '/api/services/ec2/key-pairs',
        payload
      );
      if (gen !== genRef.current) return;
      bumpRefresh();

      const result: CreatedKeyPairResult = {
        keyName: res.keyName,
        keyMaterial: res.keyMaterial || '',
        fingerprint: res.fingerprint || '',
        requestedType: keyType,
        requestedFormat: keyFormat,
      };
      setCreatedKey(result);

      addFlash({
        type: keyFormat === 'ppk' ? 'warning' : 'success',
        header: 'Key pair created',
        content: (
          <span>
            Created key pair <code>{res.keyName}</code> ({keyType.toUpperCase()}). Save the private
            key material now before leaving this page.
          </span>
        ),
      });
    } catch (e: unknown) {
      if (gen !== genRef.current) return;
      if (e instanceof ApiError && (e.status === 403 || Boolean(e.denied))) {
        if (e.denied) setDenied(e.denied);
        else setSubmitError(e.message);
      } else {
        setSubmitError(getErrorMessage(e, 'Failed to create key pair.'));
      }
    } finally {
      if (gen === genRef.current) setSubmitting(false);
    }
  };

  if (createdKey) {
    return (
      <ContentLayout
        header={
          <Header
            variant="h1"
            description={`Region: ${region} — Save your one-time private key material before leaving this page.`}
            actions={
              <SpaceBetween direction="horizontal" size="xs">
                {createdKey.keyMaterial && (
                  <>
                    <Button wrapText={false} onClick={() => void handleCopyKey(createdKey)}>
                      Copy
                    </Button>
                    <Button
                      iconName="download"
                      wrapText={false}
                      onClick={() => handleDownloadKey(createdKey)}
                    >
                      Download (.pem)
                    </Button>
                  </>
                )}
                <Button
                  variant="primary"
                  wrapText={false}
                  onClick={() => navigate('/ec2/key-pairs')}
                >
                  Done — Return to key pairs
                </Button>
              </SpaceBetween>
            }
          >
            <span className="sim-service-heading">
              <ServiceIcon serviceId="ec2" size={28} />
              <span>Key pair created: {createdKey.keyName}</span>
            </span>
          </Header>
        }
      >
        <SpaceBetween size="m">
          <Alert type="warning" header="Save this private key now">
            This private key material is displayed only once and cannot be retrieved again after you
            leave this page. Download or copy it to a secure location before clicking{' '}
            <strong>Done — Return to key pairs</strong>.
          </Alert>

          {createdKey.requestedFormat === 'ppk' && (
            <Alert type="info" header="Simulator backend note">
              You selected <code>.ppk</code>, but the simulator backend returns OpenSSH/PEM key
              material without PuTTY conversion. The Download button saves{' '}
              <code>{createdKey.keyName}.pem</code> honestly matching its PEM contents.
            </Alert>
          )}

          <Container header={<Header variant="h2">Key pair summary</Header>}>
            <KeyValuePairs
              columns={3}
              items={[
                { label: 'Key pair name', value: <code>{createdKey.keyName}</code> },
                { label: 'Key pair type', value: createdKey.requestedType.toUpperCase() },
                { label: 'Fingerprint', value: <code>{createdKey.fingerprint || '-'}</code> },
              ]}
            />
          </Container>

          <Container
            header={
              <Header
                variant="h2"
                description="Private key material (PEM format)."
                actions={
                  createdKey.keyMaterial ? (
                    <SpaceBetween direction="horizontal" size="xs">
                      <Button wrapText={false} onClick={() => void handleCopyKey(createdKey)}>
                        Copy
                      </Button>
                      <Button
                        iconName="download"
                        wrapText={false}
                        onClick={() => handleDownloadKey(createdKey)}
                      >
                        Download (.pem)
                      </Button>
                    </SpaceBetween>
                  ) : undefined
                }
              >
                Private key material
              </Header>
            }
          >
            {createdKey.keyMaterial ? (
              <pre className="sim-code-block">{createdKey.keyMaterial}</pre>
            ) : (
              <Alert type="warning" header="No private key returned">
                The backend did not include private key material in the response.
              </Alert>
            )}
          </Container>
        </SpaceBetween>
      </ContentLayout>
    );
  }

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Create an SSH key pair for securely connecting to your EC2 instances.`}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="ec2" size={28} />
            <span>Create key pair</span>
          </span>
        </Header>
      }
    >
      <Form
        actions={
          <SpaceBetween direction="horizontal" size="xs">
            <Button variant="link" wrapText={false} onClick={() => navigate('/ec2/key-pairs')}>
              Cancel
            </Button>
            <Button
              variant="primary"
              wrapText={false}
              loading={submitting}
              onClick={() => void handleSubmit()}
            >
              Create key pair
            </Button>
          </SpaceBetween>
        }
        errorText={submitError}
      >
        <SpaceBetween size="l">
          {denied && <AccessDeniedAlert denied={denied} />}

          <Container header={<Header variant="h2">Key pair</Header>}>
            <SpaceBetween size="l">
              <FormField
                label="Name"
                description="Choose a unique name for the key pair (up to 255 characters)."
                errorText={validationAttempted ? nameValidation : null}
              >
                <Input
                  value={keyName}
                  onChange={({ detail }) => {
                    setKeyName(detail.value);
                    if (submitError) setSubmitError(null);
                  }}
                  placeholder="e.g. my-app-keypair"
                />
              </FormField>

              <FormField
                label="Key pair type"
                description="Select the cryptographic algorithm for the key pair."
              >
                <Tiles
                  value={keyType}
                  onChange={({ detail }) => setKeyType(detail.value as KeyTypeValue)}
                  columns={2}
                  items={KEY_TYPE_ITEMS}
                />
              </FormField>

              <FormField
                label="Private key file format"
                description="Choose the format to save the private key for your SSH client."
              >
                <SpaceBetween size="s">
                  <Tiles
                    value={keyFormat}
                    onChange={({ detail }) => setKeyFormat(detail.value as KeyFormatValue)}
                    columns={2}
                    items={KEY_FORMAT_ITEMS}
                  />
                  {keyFormat === 'ppk' && (
                    <Alert type="info" header="PuTTY (.ppk) conversion unavailable locally">
                      The local endpoint <code>POST /api/services/ec2/key-pairs</code> returns
                      OpenSSH/PEM key material and does not convert keys to PuTTY <code>.ppk</code>{' '}
                      format. Downloading saves the file with a <code>.pem</code> extension so it
                      accurately reflects the file contents.
                    </Alert>
                  )}
                </SpaceBetween>
              </FormField>
            </SpaceBetween>
          </Container>

          <Container
            header={
              <Header
                variant="h2"
                counter={`(${tags.length}/${MAX_TAGS})`}
                description="Add tags to categorize and track this key pair."
              >
                Tags - optional
              </Header>
            }
          >
            <SpaceBetween size="s">
              {validationAttempted && tagValidation.globalError && (
                <Alert type="error">{tagValidation.globalError}</Alert>
              )}
              {tags.length === 0 ? (
                <Box color="text-body-secondary">No tags associated with the resource.</Box>
              ) : (
                <SpaceBetween size="xs">
                  {tags.map((tag) => {
                    const rowError = validationAttempted ? tagValidation.rowErrors[tag.id] : null;
                    return (
                      <FormField key={tag.id} errorText={rowError}>
                        <div
                          style={{
                            display: 'grid',
                            gridTemplateColumns: 'minmax(0, 1fr) minmax(0, 1fr) auto',
                            gap: 8,
                            alignItems: 'center',
                          }}
                        >
                          <Input
                            value={tag.key}
                            ariaLabel="Tag key"
                            placeholder="Key (e.g. Name)"
                            onChange={({ detail }) => {
                              setTags((prev) =>
                                prev.map((r) => (r.id === tag.id ? { ...r, key: detail.value } : r))
                              );
                              if (submitError) setSubmitError(null);
                            }}
                          />
                          <Input
                            value={tag.value}
                            ariaLabel="Tag value"
                            placeholder="Value - optional"
                            onChange={({ detail }) => {
                              setTags((prev) =>
                                prev.map((r) =>
                                  r.id === tag.id ? { ...r, value: detail.value } : r
                                )
                              );
                              if (submitError) setSubmitError(null);
                            }}
                          />
                          <Button
                            wrapText={false}
                            onClick={() => setTags((prev) => prev.filter((r) => r.id !== tag.id))}
                          >
                            Remove
                          </Button>
                        </div>
                      </FormField>
                    );
                  })}
                </SpaceBetween>
              )}
              <SpaceBetween direction="horizontal" size="s" alignItems="center">
                <Button
                  wrapText={false}
                  disabled={tags.length >= MAX_TAGS}
                  onClick={handleAddTag}
                >
                  Add new tag
                </Button>
                <Box fontSize="body-s" color="text-body-secondary">
                  You can add up to {MAX_TAGS - tags.length} more tag
                  {MAX_TAGS - tags.length === 1 ? '' : 's'}.
                </Box>
              </SpaceBetween>
            </SpaceBetween>
          </Container>
        </SpaceBetween>
      </Form>
    </ContentLayout>
  );
}
