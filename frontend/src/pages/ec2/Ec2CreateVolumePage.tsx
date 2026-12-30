import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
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
import Select, { SelectProps } from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Spinner from '@cloudscape-design/components/spinner';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type {
  AccessDeniedDetail,
  EbsEncryptionDefaultResponse,
  Ec2VolumeItem,
  KmsKeyItem,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';

interface AzItem {
  zoneName: string;
  zoneId?: string;
  state?: string;
}

interface AzResponse {
  region?: string;
  availabilityZones: AzItem[];
}

interface TagDraft {
  id: number;
  key: string;
  value: string;
}

type VolumeTypeValue = 'gp3' | 'gp2' | 'io1' | 'io2' | 'st1' | 'sc1';

interface VolumeTypeMeta {
  value: VolumeTypeValue;
  label: string;
  description: string;
  minSizeGiB: number;
  maxSizeGiB: number;
  supportsIops: boolean;
  minIops?: number;
  maxIops?: number;
  defaultIops?: string;
  supportsThroughput: boolean;
  minThroughput?: number;
  maxThroughput?: number;
  defaultThroughput?: string;
}

const VOLUME_TYPES: VolumeTypeMeta[] = [
  {
    value: 'gp3',
    label: 'General Purpose SSD (gp3)',
    description: 'Balanced price and performance with independent IOPS and throughput provisioning.',
    minSizeGiB: 1,
    maxSizeGiB: 16384,
    supportsIops: true,
    minIops: 3000,
    maxIops: 16000,
    defaultIops: '3000',
    supportsThroughput: true,
    minThroughput: 125,
    maxThroughput: 1000,
    defaultThroughput: '125',
  },
  {
    value: 'gp2',
    label: 'General Purpose SSD (gp2)',
    description: 'Previous-generation SSD volume with baseline IOPS scaled by volume size.',
    minSizeGiB: 1,
    maxSizeGiB: 16384,
    supportsIops: false,
    supportsThroughput: false,
  },
  {
    value: 'io1',
    label: 'Provisioned IOPS SSD (io1)',
    description: 'High-performance SSD volume for mission-critical, IOPS-intensive workloads.',
    minSizeGiB: 4,
    maxSizeGiB: 16384,
    supportsIops: true,
    minIops: 100,
    maxIops: 64000,
    defaultIops: '3000',
    supportsThroughput: false,
  },
  {
    value: 'io2',
    label: 'Provisioned IOPS SSD (io2)',
    description: 'Higher-durability Provisioned IOPS SSD for latency-sensitive databases.',
    minSizeGiB: 4,
    maxSizeGiB: 16384,
    supportsIops: true,
    minIops: 100,
    maxIops: 64000,
    defaultIops: '3000',
    supportsThroughput: false,
  },
  {
    value: 'st1',
    label: 'Throughput Optimized HDD (st1)',
    description: 'Low-cost HDD volume designed for frequently accessed, throughput-intensive workloads.',
    minSizeGiB: 125,
    maxSizeGiB: 16384,
    supportsIops: false,
    supportsThroughput: false,
  },
  {
    value: 'sc1',
    label: 'Cold HDD (sc1)',
    description: 'Lowest-cost HDD volume designed for less frequently accessed workloads.',
    minSizeGiB: 125,
    maxSizeGiB: 16384,
    supportsIops: false,
    supportsThroughput: false,
  },
];

const CUSTOM_KMS_VALUE = '__custom_kms__';
const MAX_VOLUME_TAGS = 50;
const MAX_TAG_KEY_LENGTH = 128;
const MAX_TAG_VALUE_LENGTH = 256;
const AZ_PATTERN = /^[a-z0-9-]+$/;

function getErrorMessage(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message) return err.message;
  return fallback;
}

function parseStrictOptionalInt(value: string): { valid: boolean; value?: number } {
  const trimmed = value.trim();
  if (!trimmed) return { valid: true, value: undefined };
  if (!/^\d+$/.test(trimmed)) return { valid: false };
  const parsed = Number.parseInt(trimmed, 10);
  if (!Number.isSafeInteger(parsed)) return { valid: false };
  return { valid: true, value: parsed };
}

function getVolumeTypeMeta(volumeType: VolumeTypeValue): VolumeTypeMeta {
  return VOLUME_TYPES.find((t) => t.value === volumeType) ?? VOLUME_TYPES[0];
}

export default function Ec2CreateVolumePage() {
  const navigate = useNavigate();
  const { region, activePrincipal, addFlash, bumpRefresh } = useConsole();

  const [volumeType, setVolumeType] = useState<VolumeTypeValue>('gp3');
  const [size, setSize] = useState('100');
  const [iops, setIops] = useState('3000');
  const [throughput, setThroughput] = useState('125');
  const [availabilityZone, setAvailabilityZone] = useState('');
  const [encryptChecked, setEncryptChecked] = useState(false);
  const [kmsSelection, setKmsSelection] = useState('');
  const [customKmsKey, setCustomKmsKey] = useState('');
  const [tags, setTags] = useState<TagDraft[]>([]);

  const [azs, setAzs] = useState<AzItem[]>([]);
  const [azLoading, setAzLoading] = useState(true);
  const [azError, setAzError] = useState<string | null>(null);

  const [defaultEncryption, setDefaultEncryption] = useState<boolean | null>(null);
  const [defaultEncLoading, setDefaultEncLoading] = useState(true);
  const [defaultEncError, setDefaultEncError] = useState<string | null>(null);

  const [kmsKeys, setKmsKeys] = useState<KmsKeyItem[]>([]);
  const [kmsLoading, setKmsLoading] = useState(true);
  const [kmsError, setKmsError] = useState<string | null>(null);

  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [validationAttempted, setValidationAttempted] = useState(false);

  const genRef = useRef(0);
  const nextTagIdRef = useRef(1);

  const typeMeta = useMemo(() => getVolumeTypeMeta(volumeType), [volumeType]);
  const encryptionForced = defaultEncryption === true;
  const effectiveEncrypted = encryptionForced ? true : encryptChecked;

  useEffect(() => {
    const gen = ++genRef.current;
    setDenied(null);
    setSubmitError(null);
    setAzError(null);
    setDefaultEncError(null);
    setKmsError(null);
    setAzLoading(true);
    setDefaultEncLoading(true);
    setKmsLoading(true);
    setAzs([]);
    setDefaultEncryption(null);
    setEncryptChecked(false);
    setKmsKeys([]);
    setAvailabilityZone('');
    setKmsSelection('');
    setCustomKmsKey('');

    Promise.allSettled([
      api.get<AzResponse>('/api/services/vpc/availability-zones'),
      api.get<EbsEncryptionDefaultResponse>('/api/services/ec2/ebs-encryption-default'),
      api.get<{ keys: KmsKeyItem[] }>('/api/services/kms/keys'),
    ]).then(([azRes, encRes, kmsRes]) => {
      if (gen !== genRef.current) return;

      if (azRes.status === 'fulfilled') {
        const zones = Array.isArray(azRes.value.availabilityZones)
          ? azRes.value.availabilityZones.filter((z) => Boolean(z.zoneName))
          : [];
        setAzs(zones);
        setAvailabilityZone(zones[0]?.zoneName || '');
      } else {
        const err: unknown = azRes.reason;
        if (err instanceof ApiError && err.status === 403 && err.denied) {
          setDenied(err.denied);
          setAzError(`Access denied (${err.denied.code}) while loading Availability Zones.`);
        } else {
          setAzError(getErrorMessage(err, 'Failed to load Availability Zones.'));
        }
      }
      setAzLoading(false);

      if (encRes.status === 'fulfilled') {
        const forced = Boolean(encRes.value.ebsEncryptionByDefault);
        setDefaultEncryption(forced);
        if (forced) setEncryptChecked(true);
      } else {
        const err: unknown = encRes.reason;
        if (err instanceof ApiError && err.status === 403 && err.denied) {
          setDefaultEncError(`Access denied (${err.denied.code}) checking regional encryption default.`);
        } else {
          setDefaultEncError(getErrorMessage(err, 'Unable to read regional EBS encryption default.'));
        }
      }
      setDefaultEncLoading(false);

      if (kmsRes.status === 'fulfilled') {
        setKmsKeys(Array.isArray(kmsRes.value.keys) ? kmsRes.value.keys : []);
      } else {
        const err: unknown = kmsRes.reason;
        if (err instanceof ApiError && err.status === 403 && err.denied) {
          setKmsError(`Access denied (${err.denied.code}) listing KMS keys. Enter a key ID or ARN manually if needed.`);
        } else {
          setKmsError(getErrorMessage(err, 'Unable to list KMS keys. Enter a key ID or ARN manually if needed.'));
        }
      }
      setKmsLoading(false);
    });
  }, [region, activePrincipal.arn]);

  const handleVolumeTypeChange = useCallback((nextType: VolumeTypeValue) => {
    const nextMeta = getVolumeTypeMeta(nextType);
    setVolumeType(nextType);
    if (nextMeta.supportsIops && nextMeta.defaultIops) {
      setIops((prev) => (prev.trim() ? prev : nextMeta.defaultIops || ''));
    }
    if (nextMeta.supportsThroughput && nextMeta.defaultThroughput) {
      setThroughput((prev) => (prev.trim() ? prev : nextMeta.defaultThroughput || ''));
    }
    setSubmitError(null);
  }, []);

  const azOptions: SelectProps.Option[] = useMemo(
    () =>
      azs.map((z) => ({
        label: z.zoneName,
        value: z.zoneName,
        description: [z.zoneId, z.state].filter(Boolean).join(' • ') || undefined,
      })),
    [azs]
  );

  const volumeTypeOptions: SelectProps.Option[] = useMemo(
    () =>
      VOLUME_TYPES.map((t) => ({
        label: t.label,
        value: t.value,
        description: t.description,
      })),
    []
  );

  const kmsOptions: SelectProps.Option[] = useMemo(() => {
    const base: SelectProps.Option[] = [
      {
        label: '(default) aws/ebs',
        value: '',
        description: 'Use the default AWS managed KMS key for EBS.',
      },
    ];
    for (const k of kmsKeys) {
      const aliasLabel = k.aliases?.length ? k.aliases[0] : k.keyId;
      base.push({
        label: aliasLabel,
        value: k.arn || k.keyId,
        description: k.description || k.keyId,
      });
    }
    base.push({
      label: 'Custom KMS key ID, alias, or ARN',
      value: CUSTOM_KMS_VALUE,
      description: 'Manually specify a KMS key identifier.',
    });
    return base;
  }, [kmsKeys]);

  const sizeValidation = useMemo(() => {
    const parsed = parseStrictOptionalInt(size);
    if (!parsed.valid || parsed.value === undefined) {
      return `Size must be an integer between ${typeMeta.minSizeGiB} and ${typeMeta.maxSizeGiB} GiB.`;
    }
    if (parsed.value < typeMeta.minSizeGiB || parsed.value > typeMeta.maxSizeGiB) {
      return `For ${typeMeta.value}, size must be between ${typeMeta.minSizeGiB} and ${typeMeta.maxSizeGiB} GiB.`;
    }
    return null;
  }, [size, typeMeta]);

  const iopsValidation = useMemo(() => {
    if (!typeMeta.supportsIops || typeMeta.minIops === undefined || typeMeta.maxIops === undefined) {
      return null;
    }
    const parsed = parseStrictOptionalInt(iops);
    if (!parsed.valid) {
      return `IOPS must be an integer between ${typeMeta.minIops} and ${typeMeta.maxIops}.`;
    }
    if (
      parsed.value !== undefined &&
      (parsed.value < typeMeta.minIops || parsed.value > typeMeta.maxIops)
    ) {
      return `For ${typeMeta.value}, IOPS must be between ${typeMeta.minIops} and ${typeMeta.maxIops}.`;
    }
    return null;
  }, [iops, typeMeta]);

  const throughputValidation = useMemo(() => {
    if (
      !typeMeta.supportsThroughput ||
      typeMeta.minThroughput === undefined ||
      typeMeta.maxThroughput === undefined
    ) {
      return null;
    }
    const parsed = parseStrictOptionalInt(throughput);
    if (!parsed.valid) {
      return `Throughput must be an integer between ${typeMeta.minThroughput} and ${typeMeta.maxThroughput} MiB/s.`;
    }
    if (
      parsed.value !== undefined &&
      (parsed.value < typeMeta.minThroughput || parsed.value > typeMeta.maxThroughput)
    ) {
      return `For ${typeMeta.value}, throughput must be between ${typeMeta.minThroughput} and ${typeMeta.maxThroughput} MiB/s.`;
    }
    return null;
  }, [throughput, typeMeta]);

  const azValidation = useMemo(() => {
    const clean = availabilityZone.trim();
    if (!clean) return 'Availability Zone is required.';
    if (!AZ_PATTERN.test(clean) || clean.length > 64) {
      return 'Availability Zone may only contain lowercase letters, digits, and hyphens (max 64 characters).';
    }
    return null;
  }, [availabilityZone]);

  const tagValidation = useMemo(() => {
    if (tags.length > MAX_VOLUME_TAGS) {
      return {
        globalError: `You can specify at most ${MAX_VOLUME_TAGS} tags.`,
        rowErrors: {} as Record<number, string>,
      };
    }
    const seenKeys = new Set<string>();
    const rowErrors: Record<number, string> = {};
    for (const row of tags) {
      const k = row.key.trim();
      const v = row.value.trim();
      if (!k) {
        rowErrors[row.id] = 'Tag key is required (remove empty rows before submitting).';
      } else if (k.length > MAX_TAG_KEY_LENGTH) {
        rowErrors[row.id] = `Tag key must be ${MAX_TAG_KEY_LENGTH} characters or fewer.`;
      } else if (seenKeys.has(k)) {
        rowErrors[row.id] = `Duplicate tag key "${k}". Tag keys must be unique.`;
      } else if (v.length > MAX_TAG_VALUE_LENGTH) {
        rowErrors[row.id] = `Tag value must be ${MAX_TAG_VALUE_LENGTH} characters or fewer.`;
      }
      if (k) seenKeys.add(k);
    }
    return { globalError: null as string | null, rowErrors };
  }, [tags]);

  const resolvedKmsKeyId = useMemo(() => {
    if (!effectiveEncrypted) return '';
    if (kmsSelection === CUSTOM_KMS_VALUE || kmsError) return customKmsKey.trim();
    return kmsSelection.trim();
  }, [effectiveEncrypted, kmsSelection, kmsError, customKmsKey]);

  const handleAddTag = () => {
    if (tags.length >= MAX_VOLUME_TAGS) return;
    const id = nextTagIdRef.current++;
    setTags((prev) => [...prev, { id, key: '', value: '' }]);
  };

  const handleSubmit = async () => {
    setValidationAttempted(true);
    setSubmitError(null);
    setDenied(null);

    const hasTagRowErrors = Object.keys(tagValidation.rowErrors).length > 0;
    if (
      sizeValidation ||
      iopsValidation ||
      throughputValidation ||
      azValidation ||
      tagValidation.globalError ||
      hasTagRowErrors
    ) {
      setSubmitError('Resolve the highlighted validation errors before creating the volume.');
      return;
    }

    const sizeParsed = parseStrictOptionalInt(size);
    const iopsParsed = typeMeta.supportsIops ? parseStrictOptionalInt(iops) : { valid: true, value: undefined };
    const tpParsed = typeMeta.supportsThroughput
      ? parseStrictOptionalInt(throughput)
      : { valid: true, value: undefined };

    if (!sizeParsed.valid || sizeParsed.value === undefined) {
      setSubmitError(`Size must be an integer between ${typeMeta.minSizeGiB} and ${typeMeta.maxSizeGiB} GiB.`);
      return;
    }

    const payload: {
      availabilityZone: string;
      volumeType: VolumeTypeValue;
      size: number;
      iops?: number;
      throughput?: number;
      encrypted: boolean;
      kmsKeyId?: string;
      tags?: { Key: string; Value: string }[];
    } = {
      availabilityZone: availabilityZone.trim(),
      volumeType,
      size: sizeParsed.value,
      encrypted: effectiveEncrypted,
    };

    if (iopsParsed.value !== undefined) payload.iops = iopsParsed.value;
    if (tpParsed.value !== undefined) payload.throughput = tpParsed.value;
    if (resolvedKmsKeyId) payload.kmsKeyId = resolvedKmsKeyId;
    if (tags.length > 0) {
      payload.tags = tags.map((t) => ({ Key: t.key.trim(), Value: t.value.trim() }));
    }

    const gen = genRef.current;
    setSubmitting(true);
    try {
      const created = await api.post<Ec2VolumeItem>('/api/services/ec2/volumes', payload);
      if (gen !== genRef.current) return;
      addFlash({
        type: 'success',
        header: 'Volume created',
        content: (
          <span>
            Created EBS volume <code>{created.volumeId}</code> ({created.size} GiB,{' '}
            {created.volumeType}) in <code>{created.availabilityZone}</code>.
          </span>
        ),
      });
      bumpRefresh();
      navigate('/ec2/volumes');
    } catch (e: unknown) {
      if (gen !== genRef.current) return;
      if (e instanceof ApiError && e.status === 403) {
        if (e.denied) setDenied(e.denied);
        else setSubmitError(e.message || 'Access denied creating EBS volume.');
      } else {
        setSubmitError(getErrorMessage(e, 'Failed to create EBS volume.'));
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
          description={`Region: ${region} — Create an Amazon EBS volume to attach to an EC2 instance in the same Availability Zone.`}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="ec2" size={28} />
            <span>Create volume</span>
          </span>
        </Header>
      }
    >
      <Form
        actions={
          <SpaceBetween direction="horizontal" size="xs">
            <Button
              wrapText={false}
              onClick={() => navigate('/ec2/volumes')}
              disabled={submitting}
            >
              Cancel
            </Button>
            <Button
              variant="primary"
              wrapText={false}
              loading={submitting}
              onClick={() => void handleSubmit()}
            >
              Create volume
            </Button>
          </SpaceBetween>
        }
        errorText={submitError}
      >
        <SpaceBetween size="l">
          {denied && <AccessDeniedAlert denied={denied} />}

          <Container header={<Header variant="h2">Volume settings</Header>}>
            <SpaceBetween size="m">
              <FormField
                label="Volume type"
                description="Choose the storage type that matches your workload performance and cost requirements."
              >
                <Select
                  selectedOption={
                    volumeTypeOptions.find((opt) => opt.value === volumeType) ?? volumeTypeOptions[0]
                  }
                  onChange={({ detail }) => {
                    const nextVal = (detail.selectedOption.value || 'gp3') as VolumeTypeValue;
                    handleVolumeTypeChange(nextVal);
                  }}
                  options={volumeTypeOptions}
                />
              </FormField>

              <ColumnLayout columns={typeMeta.supportsThroughput ? 3 : typeMeta.supportsIops ? 2 : 1}>
                <FormField
                  label="Size (GiB)"
                  constraintText={`Min: ${typeMeta.minSizeGiB} GiB, Max: ${typeMeta.maxSizeGiB} GiB`}
                  errorText={validationAttempted ? sizeValidation : null}
                >
                  <Input
                    type="number"
                    value={size}
                    onChange={({ detail }) => {
                      setSize(detail.value);
                      if (submitError) setSubmitError(null);
                    }}
                    placeholder={String(typeMeta.minSizeGiB)}
                  />
                </FormField>

                {typeMeta.supportsIops && (
                  <FormField
                    label="IOPS"
                    description="Optional override; leave blank for the default."
                    constraintText={`Range: ${typeMeta.minIops}–${typeMeta.maxIops} IOPS`}
                    errorText={validationAttempted ? iopsValidation : null}
                  >
                    <Input
                      type="number"
                      value={iops}
                      onChange={({ detail }) => {
                        setIops(detail.value);
                        if (submitError) setSubmitError(null);
                      }}
                      placeholder={typeMeta.defaultIops || '3000'}
                    />
                  </FormField>
                )}

                {typeMeta.supportsThroughput && (
                  <FormField
                    label="Throughput (MiB/s)"
                    description="Optional override for gp3 volumes."
                    constraintText={`Range: ${typeMeta.minThroughput}–${typeMeta.maxThroughput} MiB/s`}
                    errorText={validationAttempted ? throughputValidation : null}
                  >
                    <Input
                      type="number"
                      value={throughput}
                      onChange={({ detail }) => {
                        setThroughput(detail.value);
                        if (submitError) setSubmitError(null);
                      }}
                      placeholder={typeMeta.defaultThroughput || '125'}
                    />
                  </FormField>
                )}
              </ColumnLayout>

              <FormField
                label="Availability Zone"
                description="EBS volumes can only be attached to EC2 instances in the same Availability Zone."
                errorText={validationAttempted ? azValidation : null}
              >
                <SpaceBetween size="xs">
                  {azError && (
                    <Alert type="warning" header="Could not load Availability Zones">
                      {azError}
                    </Alert>
                  )}
                  {azLoading ? (
                    <Box padding={{ vertical: 'xxs' }}>
                      <Spinner /> Loading Availability Zones in {region}...
                    </Box>
                  ) : azOptions.length > 0 ? (
                    <Select
                      selectedOption={
                        azOptions.find((opt) => opt.value === availabilityZone) ?? null
                      }
                      onChange={({ detail }) => {
                        setAvailabilityZone(detail.selectedOption.value || '');
                        if (submitError) setSubmitError(null);
                      }}
                      options={azOptions}
                      placeholder="Select an Availability Zone"
                      empty={`No Availability Zones found in ${region}.`}
                    />
                  ) : (
                    <Input
                      value={availabilityZone}
                      onChange={({ detail }) => {
                        setAvailabilityZone(detail.value);
                        if (submitError) setSubmitError(null);
                      }}
                      placeholder={`${region}a`}
                    />
                  )}
                </SpaceBetween>
              </FormField>

              <FormField
                label="Encryption"
                description="Encrypt data at rest on this EBS volume using AWS KMS."
              >
                <SpaceBetween size="s">
                  {defaultEncLoading ? (
                    <StatusIndicator type="loading">
                      Checking regional EBS encryption default for {region}...
                    </StatusIndicator>
                  ) : defaultEncError ? (
                    <Alert type="warning" header="Regional encryption default unavailable">
                      {defaultEncError}
                    </Alert>
                  ) : encryptionForced ? (
                    <Alert type="info" header="EBS encryption by default is enabled">
                      Regional EBS encryption by default is enabled in <code>{region}</code>, so all
                      new volumes created in this region are encrypted automatically.
                    </Alert>
                  ) : null}

                  <Checkbox
                    checked={effectiveEncrypted}
                    disabled={encryptionForced}
                    onChange={({ detail }) => setEncryptChecked(detail.checked)}
                    description={
                      encryptionForced
                        ? `Required by regional EBS encryption by default in ${region}.`
                        : undefined
                    }
                  >
                    Encrypt this volume
                  </Checkbox>

                  {effectiveEncrypted && (
                    <SpaceBetween size="xs">
                      {kmsError && (
                        <Box fontSize="body-s" color="text-status-warning">
                          {kmsError}
                        </Box>
                      )}
                      {kmsLoading ? (
                        <StatusIndicator type="loading">Loading KMS keys...</StatusIndicator>
                      ) : !kmsError ? (
                        <FormField
                          label="KMS key"
                          description="Select a KMS key or leave as the default aws/ebs key."
                        >
                          <Select
                            selectedOption={
                              kmsOptions.find((opt) => opt.value === kmsSelection) ?? kmsOptions[0]
                            }
                            onChange={({ detail }) => {
                              setKmsSelection(detail.selectedOption.value || '');
                              if (submitError) setSubmitError(null);
                            }}
                            options={kmsOptions}
                            filteringType="auto"
                          />
                        </FormField>
                      ) : null}

                      {(kmsSelection === CUSTOM_KMS_VALUE || Boolean(kmsError)) && (
                        <FormField
                          label="KMS key ID, alias, or ARN (optional)"
                          description="Leave blank to use the default aws/ebs KMS key."
                        >
                          <Input
                            value={customKmsKey}
                            onChange={({ detail }) => {
                              setCustomKmsKey(detail.value);
                              if (submitError) setSubmitError(null);
                            }}
                            placeholder="alias/aws/ebs or arn:aws:kms:..."
                          />
                        </FormField>
                      )}
                    </SpaceBetween>
                  )}
                </SpaceBetween>
              </FormField>
            </SpaceBetween>
          </Container>

          <Container
            header={
              <Header
                variant="h2"
                counter={`(${tags.length}/${MAX_VOLUME_TAGS})`}
                description="Tags help you categorize and track your AWS resources. Each tag consists of a unique key and an optional value."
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
                <Box color="text-body-secondary">
                  No tags associated with the resource.
                </Box>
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
                            onClick={() =>
                              setTags((prev) => prev.filter((r) => r.id !== tag.id))
                            }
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
                  disabled={tags.length >= MAX_VOLUME_TAGS}
                  onClick={handleAddTag}
                >
                  Add new tag
                </Button>
                <Box fontSize="body-s" color="text-body-secondary">
                  You can add up to {MAX_VOLUME_TAGS - tags.length} more tag
                  {MAX_VOLUME_TAGS - tags.length === 1 ? '' : 's'}.
                </Box>
              </SpaceBetween>
            </SpaceBetween>
          </Container>
        </SpaceBetween>
      </Form>
    </ContentLayout>
  );
}
