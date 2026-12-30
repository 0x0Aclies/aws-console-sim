import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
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
import RadioGroup from '@cloudscape-design/components/radio-group';
import Select, { SelectProps } from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Spinner from '@cloudscape-design/components/spinner';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type { AccessDeniedDetail, Ec2SnapshotItem, Ec2VolumeItem } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';

interface TagDraft {
  id: number;
  key: string;
  value: string;
}

const MAX_DESC_LENGTH = 255;
const MAX_VOLUME_ID_LENGTH = 64;
const MAX_TAGS = 50;
const MAX_TAG_KEY_LENGTH = 128;
const MAX_TAG_VALUE_LENGTH = 256;

function getErrorMessage(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message) return err.message;
  return fallback;
}

export default function Ec2CreateSnapshotPage() {
  const navigate = useNavigate();
  const { region, activePrincipal, addFlash, bumpRefresh } = useConsole();

  const [resourceType, setResourceType] = useState<'volume'>('volume');
  const [volumeId, setVolumeId] = useState('');
  const [description, setDescription] = useState('');
  const [tags, setTags] = useState<TagDraft[]>([]);

  const [volumes, setVolumes] = useState<Ec2VolumeItem[]>([]);
  const [loadingVolumes, setLoadingVolumes] = useState(true);
  const [volumesError, setVolumesError] = useState<string | null>(null);

  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [validationAttempted, setValidationAttempted] = useState(false);

  const genRef = useRef(0);
  const nextTagIdRef = useRef(1);

  const loadVolumes = useCallback(async () => {
    const gen = ++genRef.current;
    setLoadingVolumes(true);
    setVolumesError(null);
    try {
      const res = await api.get<{ volumes: Ec2VolumeItem[] }>('/api/services/ec2/volumes');
      if (gen !== genRef.current) return;
      const list = Array.isArray(res.volumes) ? res.volumes : [];
      setVolumes(list);
      setVolumeId((prev) => (prev && list.some((v) => v.volumeId === prev) ? prev : list[0]?.volumeId || prev));
    } catch (e: unknown) {
      if (gen !== genRef.current) return;
      setVolumes([]);
      if (e instanceof ApiError && (e.status === 403 || Boolean(e.denied))) {
        if (e.denied) setDenied(e.denied);
        setVolumesError(e.message);
      } else {
        setVolumesError(getErrorMessage(e, 'Failed to load EBS volumes.'));
      }
    } finally {
      if (gen === genRef.current) setLoadingVolumes(false);
    }
  }, []);

  useEffect(() => {
    setDenied(null);
    setSubmitError(null);
    setVolumes([]);
    setVolumeId('');
    void loadVolumes();
    return () => {
      genRef.current += 1;
    };
  }, [region, activePrincipal.arn, loadVolumes]);

  const selectedVolume = useMemo(
    () => volumes.find((v) => v.volumeId === volumeId.trim()) ?? null,
    [volumes, volumeId]
  );

  const volumeOptions: SelectProps.Option[] = useMemo(
    () =>
      volumes.map((v) => ({
        label: `${v.volumeId} (${v.size} GiB, ${v.volumeType})`,
        value: v.volumeId,
        description: `AZ: ${v.availabilityZone} • State: ${v.state} • ${v.encrypted ? 'Encrypted' : 'Not encrypted'}`,
      })),
    [volumes]
  );

  const volumeValidation = useMemo(() => {
    const clean = volumeId.trim();
    if (!clean) return 'Select or enter a volume ID.';
    if (clean.length > MAX_VOLUME_ID_LENGTH) {
      return `Volume ID must be ${MAX_VOLUME_ID_LENGTH} characters or fewer.`;
    }
    return null;
  }, [volumeId]);

  const descriptionValidation = useMemo(() => {
    if (description.trim().length > MAX_DESC_LENGTH) {
      return `Description must be ${MAX_DESC_LENGTH} characters or fewer.`;
    }
    return null;
  }, [description]);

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

  const handleSubmit = async () => {
    setValidationAttempted(true);
    setSubmitError(null);
    setDenied(null);

    if (volumeValidation || descriptionValidation || tagValidation.hasErrors) {
      setSubmitError('Resolve the highlighted validation errors before creating the snapshot.');
      return;
    }

    const gen = genRef.current;
    setSubmitting(true);
    try {
      const payload: {
        volumeId: string;
        description: string;
        tags?: Array<{ Key: string; Value: string }>;
      } = {
        volumeId: volumeId.trim(),
        description: description.trim(),
      };
      if (tags.length > 0) {
        payload.tags = tags.map((t) => ({ Key: t.key.trim(), Value: t.value }));
      }
      const created = await api.post<Ec2SnapshotItem>('/api/services/ec2/snapshots', payload);
      if (gen !== genRef.current) return;
      addFlash({
        type: 'success',
        header: 'Snapshot created',
        content: (
          <span>
            Created snapshot <code>{created.snapshotId}</code> from volume{' '}
            <code>{created.volumeId}</code>
            {tags.length > 0 ? ` with ${tags.length} tag${tags.length === 1 ? '' : 's'}.` : '.'}
          </span>
        ),
      });
      bumpRefresh();
      navigate('/ec2/snapshots');
    } catch (e: unknown) {
      if (gen !== genRef.current) return;
      if (e instanceof ApiError && (e.status === 403 || Boolean(e.denied))) {
        if (e.denied) setDenied(e.denied);
        else setSubmitError(e.message);
      } else {
        setSubmitError(getErrorMessage(e, 'Failed to create snapshot.'));
      }
    } finally {
      if (gen === genRef.current) setSubmitting(false);
    }
  };

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Create a point-in-time backup snapshot of an Amazon EBS volume.`}
          actions={
            <Button
              iconName="refresh"
              wrapText={false}
              loading={loadingVolumes}
              onClick={() => void loadVolumes()}
            >
              Refresh volumes
            </Button>
          }
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="ec2" size={28} />
            <span>Create snapshot</span>
          </span>
        </Header>
      }
    >
      <Form
        actions={
          <SpaceBetween direction="horizontal" size="xs">
            <Button variant="link" wrapText={false} onClick={() => navigate('/ec2/snapshots')}>
              Cancel
            </Button>
            <Button
              variant="primary"
              wrapText={false}
              loading={submitting}
              onClick={() => void handleSubmit()}
            >
              Create snapshot
            </Button>
          </SpaceBetween>
        }
        errorText={submitError}
      >
        <SpaceBetween size="l">
          {denied && <AccessDeniedAlert denied={denied} />}

          <Container header={<Header variant="h2">Details</Header>}>
            <SpaceBetween size="m">
              <FormField
                label="Select resource type"
                description="Choose the source resource to back up."
              >
                <RadioGroup
                  value={resourceType}
                  onChange={({ detail }) => setResourceType(detail.value as 'volume')}
                  items={[
                    {
                      value: 'volume',
                      label: 'Volume',
                      description: 'Create a snapshot of a single EBS volume.',
                    },
                  ]}
                />
              </FormField>

              <FormField
                label="Volume ID"
                description="The snapshot inherits the encryption status of the selected volume."
                errorText={validationAttempted ? volumeValidation : null}
              >
                <SpaceBetween size="xs">
                  {volumesError && (
                    <Alert type="warning" header="Could not load EBS volumes">
                      {volumesError}
                    </Alert>
                  )}
                  {loadingVolumes ? (
                    <Box padding={{ vertical: 'xxs' }}>
                      <Spinner /> Loading EBS volumes in {region}...
                    </Box>
                  ) : volumeOptions.length > 0 ? (
                    <Select
                      selectedOption={volumeOptions.find((o) => o.value === volumeId) ?? null}
                      onChange={({ detail }) => {
                        setVolumeId(detail.selectedOption.value || '');
                        if (submitError) setSubmitError(null);
                      }}
                      options={volumeOptions}
                      placeholder="Select an EBS volume"
                      filteringType="auto"
                    />
                  ) : (
                    <SpaceBetween size="xs">
                      <Input
                        value={volumeId}
                        onChange={({ detail }) => {
                          setVolumeId(detail.value);
                          if (submitError) setSubmitError(null);
                        }}
                        placeholder="vol-..."
                      />
                      <Box fontSize="body-s" color="text-body-secondary">
                        No EBS volumes found in {region}. Enter a volume ID or{' '}
                        <Button
                          variant="inline-link"
                          wrapText={false}
                          onClick={() => navigate('/ec2/volumes/create')}
                        >
                          create a volume
                        </Button>{' '}
                        first.
                      </Box>
                    </SpaceBetween>
                  )}
                </SpaceBetween>
              </FormField>

              {selectedVolume && (
                <Container header={<Header variant="h3">Selected volume summary</Header>}>
                  <KeyValuePairs
                    columns={3}
                    items={[
                      { label: 'Volume ID', value: <code>{selectedVolume.volumeId}</code> },
                      {
                        label: 'Size & type',
                        value: `${selectedVolume.size} GiB (${selectedVolume.volumeType})`,
                      },
                      { label: 'Availability Zone', value: selectedVolume.availabilityZone },
                      {
                        label: 'State',
                        value: (
                          <StatusIndicator
                            type={selectedVolume.state === 'in-use' ? 'success' : 'info'}
                          >
                            {selectedVolume.state}
                          </StatusIndicator>
                        ),
                      },
                      {
                        label: 'Encryption',
                        value: selectedVolume.encrypted ? 'Encrypted' : 'Not encrypted',
                      },
                    ]}
                  />
                </Container>
              )}

              <FormField
                label="Description - optional"
                description="Up to 255 characters."
                errorText={validationAttempted ? descriptionValidation : null}
              >
                <Input
                  value={description}
                  onChange={({ detail }) => {
                    setDescription(detail.value);
                    if (submitError) setSubmitError(null);
                  }}
                  placeholder="e.g. Pre-maintenance backup"
                />
              </FormField>
            </SpaceBetween>
          </Container>

          <Container
            header={
              <Header
                variant="h2"
                counter={`(${tags.length}/${MAX_TAGS})`}
                description="Add tags to categorize and track this snapshot."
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
