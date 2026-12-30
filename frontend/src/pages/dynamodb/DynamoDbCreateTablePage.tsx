import { useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import ColumnLayout from '@cloudscape-design/components/column-layout';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import ExpandableSection from '@cloudscape-design/components/expandable-section';
import Form from '@cloudscape-design/components/form';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import RadioGroup from '@cloudscape-design/components/radio-group';
import Select from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Tiles from '@cloudscape-design/components/tiles';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type { AccessDeniedDetail, DynamoTableItem } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';

type KeyType = 'S' | 'N' | 'B';
type SettingsMode = 'default' | 'customize';
type BillingMode = 'PAY_PER_REQUEST' | 'PROVISIONED';
type ProjectionType = 'ALL' | 'KEYS_ONLY';

interface GsiDraft {
  id: string;
  indexName: string;
  pkName: string;
  pkType: KeyType;
  skName: string;
  skType: KeyType;
  projectionType: ProjectionType;
}

interface KeyDefPayload {
  name: string;
  type: KeyType;
}

interface GsiDefPayload {
  indexName: string;
  partitionKey: KeyDefPayload;
  sortKey?: KeyDefPayload;
  projectionType: ProjectionType;
}

interface DynamoTagItem {
  Key: string;
  Value: string;
}

interface EditableTagRow extends DynamoTagItem {
  id: string;
}

interface CreateTablePayload {
  tableName: string;
  partitionKey: KeyDefPayload;
  sortKey?: KeyDefPayload;
  billingMode: BillingMode;
  readCapacityUnits?: number;
  writeCapacityUnits?: number;
  globalSecondaryIndexes?: GsiDefPayload[];
  tags?: DynamoTagItem[];
}

const MAX_TAGS = 50;
const MAX_TAG_KEY_LEN = 128;
const MAX_TAG_VAL_LEN = 256;

const KEY_TYPE_OPTIONS: Array<{ label: string; value: KeyType }> = [
  { label: 'String (S)', value: 'S' },
  { label: 'Number (N)', value: 'N' },
  { label: 'Binary (B)', value: 'B' },
];

const PROJECTION_OPTIONS: Array<{ label: string; value: ProjectionType }> = [
  { label: 'All attributes (ALL)', value: 'ALL' },
  { label: 'Keys only (KEYS_ONLY)', value: 'KEYS_ONLY' },
];

const TABLE_NAME_RE = /^[A-Za-z0-9._-]+$/;

function getErrorMessage(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message) return err.message;
  return fallback;
}

function parsePositiveInt(raw: string): number | null {
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) return null;
  const n = Number(trimmed);
  if (!Number.isSafeInteger(n) || n < 1) return null;
  return n;
}

function validateTableName(raw: string): string | undefined {
  const trimmed = raw.trim();
  if (!trimmed) return 'Table name is required.';
  if (trimmed.length < 3 || trimmed.length > 255) {
    return 'Table name must be between 3 and 255 characters.';
  }
  if (!TABLE_NAME_RE.test(trimmed)) {
    return 'Table name can contain only letters, numbers, underscores (_), hyphens (-), and dots (.).';
  }
  return undefined;
}

function validateKeyName(raw: string, label: string): string | undefined {
  const trimmed = raw.trim();
  if (!trimmed) return `${label} is required.`;
  if (trimmed.length > 255) {
    return `${label} must be 255 characters or fewer.`;
  }
  return undefined;
}

function keyTypeOption(val: KeyType) {
  return KEY_TYPE_OPTIONS.find((opt) => opt.value === val) || KEY_TYPE_OPTIONS[0];
}

function projectionOption(val: ProjectionType) {
  return PROJECTION_OPTIONS.find((opt) => opt.value === val) || PROJECTION_OPTIONS[0];
}

export default function DynamoDbCreateTablePage() {
  const { region, activePrincipal, addFlash, bumpRefresh } = useConsole();
  const navigate = useNavigate();

  const ctxGenRef = useRef(0);
  const gsiCounterRef = useRef(1);
  const tagCounterRef = useRef(1);

  const [tableName, setTableName] = useState('');
  const [pkName, setPkName] = useState('id');
  const [pkType, setPkType] = useState<KeyType>('S');
  const [skName, setSkName] = useState('');
  const [skType, setSkType] = useState<KeyType>('S');

  const [settingsMode, setSettingsMode] = useState<SettingsMode>('default');
  const [billingMode, setBillingMode] = useState<BillingMode>('PAY_PER_REQUEST');
  const [rcu, setRcu] = useState('5');
  const [wcu, setWcu] = useState('5');
  const [gsis, setGsis] = useState<GsiDraft[]>([]);
  const [tags, setTags] = useState<EditableTagRow[]>([]);

  const [showValidation, setShowValidation] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [submitError, setSubmitError] = useState<string | null>(null);

  useEffect(() => {
    ctxGenRef.current += 1;
    setDenied(null);
    setSubmitError(null);
    setSubmitting(false);
  }, [region, activePrincipal.arn]);

  const effectiveBillingMode: BillingMode =
    settingsMode === 'default' ? 'PAY_PER_REQUEST' : billingMode;

  const tableNameError = useMemo(() => validateTableName(tableName), [tableName]);
  const pkNameError = useMemo(() => validateKeyName(pkName, 'Partition key'), [pkName]);
  const skNameError = useMemo(() => {
    const trimmedSk = skName.trim();
    if (!trimmedSk) return undefined;
    if (trimmedSk.length > 255) return 'Sort key must be 255 characters or fewer.';
    if (trimmedSk === pkName.trim()) {
      return 'Sort key name must be different from the partition key name.';
    }
    return undefined;
  }, [skName, pkName]);

  const parsedRcu = useMemo(() => parsePositiveInt(rcu), [rcu]);
  const parsedWcu = useMemo(() => parsePositiveInt(wcu), [wcu]);
  const rcuError = useMemo(() => {
    if (effectiveBillingMode !== 'PROVISIONED') return undefined;
    if (parsedRcu === null) return 'Read capacity units must be a whole number of at least 1.';
    return undefined;
  }, [effectiveBillingMode, parsedRcu]);
  const wcuError = useMemo(() => {
    if (effectiveBillingMode !== 'PROVISIONED') return undefined;
    if (parsedWcu === null) return 'Write capacity units must be a whole number of at least 1.';
    return undefined;
  }, [effectiveBillingMode, parsedWcu]);

  const gsiValidation = useMemo(() => {
    const errors: Record<string, { indexName?: string; pkName?: string; skName?: string }> = {};
    const seenIndexNames = new Set<string>();
    const attrTypes = new Map<string, KeyType>();

    const trimmedPk = pkName.trim();
    if (trimmedPk) attrTypes.set(trimmedPk, pkType);
    const trimmedSk = skName.trim();
    if (trimmedSk) attrTypes.set(trimmedSk, skType);

    let hasAnyError = false;
    for (const g of gsis) {
      const entry: { indexName?: string; pkName?: string; skName?: string } = {};
      const idxName = g.indexName.trim();
      if (!idxName) {
        entry.indexName = 'Index name is required.';
      } else if (idxName.length < 3 || idxName.length > 255 || !TABLE_NAME_RE.test(idxName)) {
        entry.indexName = 'Use 3–255 characters: letters, numbers, "_", "-", or ".".';
      } else if (seenIndexNames.has(idxName)) {
        entry.indexName = 'Index names must be unique.';
      } else {
        seenIndexNames.add(idxName);
      }

      const gPk = g.pkName.trim();
      if (!gPk) {
        entry.pkName = 'Index partition key is required.';
      } else if (attrTypes.has(gPk) && attrTypes.get(gPk) !== g.pkType) {
        entry.pkName = `Attribute "${gPk}" is already defined with type ${attrTypes.get(gPk)}.`;
      } else {
        attrTypes.set(gPk, g.pkType);
      }

      const gSk = g.skName.trim();
      if (gSk) {
        if (gSk === gPk) {
          entry.skName = 'Index sort key must differ from its partition key.';
        } else if (attrTypes.has(gSk) && attrTypes.get(gSk) !== g.skType) {
          entry.skName = `Attribute "${gSk}" is already defined with type ${attrTypes.get(gSk)}.`;
        } else {
          attrTypes.set(gSk, g.skType);
        }
      }

      if (entry.indexName || entry.pkName || entry.skName) {
        hasAnyError = true;
      }
      errors[g.id] = entry;
    }

    return { errors, hasAnyError };
  }, [gsis, pkName, pkType, skName, skType]);

  const addGsi = () => {
    const id = `gsi-${gsiCounterRef.current++}`;
    setGsis((prev) => [
      ...prev,
      {
        id,
        indexName: '',
        pkName: '',
        pkType: 'S',
        skName: '',
        skType: 'S',
        projectionType: 'ALL',
      },
    ]);
  };

  const updateGsi = (id: string, patch: Partial<GsiDraft>) => {
    setGsis((prev) => prev.map((g) => (g.id === id ? { ...g, ...patch } : g)));
  };

  const removeGsi = (id: string) => {
    setGsis((prev) => prev.filter((g) => g.id !== id));
  };

  const tagValidation = useMemo(() => {
    const rowErrors: Record<string, { key?: string; value?: string }> = {};
    const summaryErrors: string[] = [];
    if (tags.length > MAX_TAGS) {
      summaryErrors.push(`Maximum of ${MAX_TAGS} tags allowed (currently ${tags.length}).`);
    }
    const counts = new Map<string, number>();
    for (const t of tags) {
      const k = t.Key.trim();
      if (k) {
        counts.set(k, (counts.get(k) || 0) + 1);
      }
    }
    let hasBlank = false;
    let hasDup = false;
    let hasKeyTooLong = false;
    let hasValTooLong = false;
    for (const t of tags) {
      const entry: { key?: string; value?: string } = {};
      const k = t.Key.trim();
      if (!k) {
        entry.key = 'Tag key is required.';
        hasBlank = true;
      } else if (k.length > MAX_TAG_KEY_LEN) {
        entry.key = `Tag key must be ${MAX_TAG_KEY_LEN} characters or fewer.`;
        hasKeyTooLong = true;
      } else if ((counts.get(k) || 0) > 1) {
        entry.key = `Duplicate tag key "${k}".`;
        hasDup = true;
      }
      if (t.Value.length > MAX_TAG_VAL_LEN) {
        entry.value = `Tag value must be ${MAX_TAG_VAL_LEN} characters or fewer.`;
        hasValTooLong = true;
      }
      if (entry.key || entry.value) {
        rowErrors[t.id] = entry;
      }
    }
    if (hasBlank) summaryErrors.push('All tag rows must have a non-blank key (or be removed).');
    if (hasDup) summaryErrors.push('Tag keys must be unique.');
    if (hasKeyTooLong) summaryErrors.push(`Tag keys must be ${MAX_TAG_KEY_LEN} characters or fewer.`);
    if (hasValTooLong) summaryErrors.push(`Tag values must be ${MAX_TAG_VAL_LEN} characters or fewer.`);
    return {
      rowErrors,
      summaryErrors,
      hasAnyError: summaryErrors.length > 0,
    };
  }, [tags]);

  const addTag = () => {
    if (tags.length >= MAX_TAGS) return;
    const id = `tag-${tagCounterRef.current++}`;
    setTags((prev) => [...prev, { id, Key: '', Value: '' }]);
  };

  const updateTag = (id: string, patch: Partial<DynamoTagItem>) => {
    setTags((prev) => prev.map((t) => (t.id === id ? { ...t, ...patch } : t)));
  };

  const removeTag = (id: string) => {
    setTags((prev) => prev.filter((t) => t.id !== id));
  };

  const hasErrors = Boolean(
    tableNameError ||
      pkNameError ||
      skNameError ||
      rcuError ||
      wcuError ||
      (settingsMode === 'customize' && gsiValidation.hasAnyError) ||
      tagValidation.hasAnyError
  );

  const handleSubmit = async () => {
    setShowValidation(true);
    if (hasErrors) {
      return;
    }

    const gen = ctxGenRef.current;
    const payload: CreateTablePayload = {
      tableName: tableName.trim(),
      partitionKey: { name: pkName.trim(), type: pkType },
      billingMode: effectiveBillingMode,
    };
    if (skName.trim()) {
      payload.sortKey = { name: skName.trim(), type: skType };
    }
    if (effectiveBillingMode === 'PROVISIONED') {
      payload.readCapacityUnits = parsedRcu ?? 5;
      payload.writeCapacityUnits = parsedWcu ?? 5;
    }
    if (settingsMode === 'customize' && gsis.length > 0) {
      payload.globalSecondaryIndexes = gsis.map((g) => {
        const entry: GsiDefPayload = {
          indexName: g.indexName.trim(),
          partitionKey: { name: g.pkName.trim(), type: g.pkType },
          projectionType: g.projectionType,
        };
        if (g.skName.trim()) {
          entry.sortKey = { name: g.skName.trim(), type: g.skType };
        }
        return entry;
      });
    }
    if (tags.length > 0) {
      payload.tags = tags.map((t) => ({ Key: t.Key.trim(), Value: t.Value }));
    }

    setSubmitting(true);
    setDenied(null);
    setSubmitError(null);

    try {
      const created = await api.post<DynamoTableItem>('/api/services/dynamodb/tables', payload);
      if (gen !== ctxGenRef.current) return;

      addFlash({
        type: 'success',
        header: 'Table created',
        content: created.tableArn
          ? `Created DynamoDB table ${created.tableName} (${created.tableArn}).`
          : `Created DynamoDB table ${created.tableName} in ${region}.`,
      });
      bumpRefresh();
      navigate(`/dynamodb/tables/${encodeURIComponent(created.tableName)}`);
    } catch (err: unknown) {
      if (gen !== ctxGenRef.current) return;
      if (err instanceof ApiError && err.status === 403) {
        if (err.denied) {
          setDenied(err.denied);
        } else {
          setSubmitError(getErrorMessage(err, 'Access denied while creating table.'));
        }
      } else {
        setSubmitError(getErrorMessage(err, 'Failed to create table.'));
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
          description={`Region: ${region} — Live Moto-backed NoSQL tables with Scan, Query, PutItem, and DeleteItem.`}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="dynamodb" size={28} />
            <span>Create table</span>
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
                onClick={() => navigate('/dynamodb/tables')}
              >
                Cancel
              </Button>
              <Button
                variant="primary"
                formAction="submit"
                wrapText={false}
                loading={submitting}
              >
                Create table
              </Button>
            </SpaceBetween>
          }
        >
          <SpaceBetween size="l">
            {denied && <AccessDeniedAlert denied={denied} />}
            {submitError && (
              <Alert
                type="error"
                header="Could not create table"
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
                  description="Specify the table name and primary key schema."
                >
                  Table details
                </Header>
              }
            >
              <SpaceBetween size="m">
                <FormField
                  label="Table name"
                  description="This name identifies the table within the selected region."
                  constraintText="3–255 characters. Allowed: a-z, A-Z, 0-9, '_', '-', and '.'."
                  errorText={
                    showValidation || tableName.length > 0 ? tableNameError : undefined
                  }
                >
                  <Input
                    value={tableName}
                    disabled={submitting}
                    placeholder="orders-table"
                    onChange={({ detail }) => setTableName(detail.value)}
                  />
                </FormField>

                <ColumnLayout columns={2}>
                  <FormField
                    label="Partition key"
                    description="The partition key is part of the table's primary key."
                    constraintText="1–255 characters, case-sensitive."
                    errorText={showValidation ? pkNameError : undefined}
                  >
                    <Input
                      value={pkName}
                      disabled={submitting}
                      placeholder="id"
                      onChange={({ detail }) => setPkName(detail.value)}
                    />
                  </FormField>

                  <FormField
                    label="Partition key data type"
                    description="Attribute type for the partition key."
                  >
                    <Select
                      selectedOption={keyTypeOption(pkType)}
                      disabled={submitting}
                      options={KEY_TYPE_OPTIONS}
                      onChange={({ detail }) => {
                        const next = detail.selectedOption.value as KeyType | undefined;
                        if (next) setPkType(next);
                      }}
                    />
                  </FormField>

                  <FormField
                    label="Sort key - optional"
                    description="Allows multiple items with the same partition key value."
                    constraintText="Leave blank to use a simple partition-only primary key."
                    errorText={
                      showValidation || skName.trim().length > 0 ? skNameError : undefined
                    }
                  >
                    <Input
                      value={skName}
                      disabled={submitting}
                      placeholder="createdAt"
                      onChange={({ detail }) => setSkName(detail.value)}
                    />
                  </FormField>

                  <FormField
                    label="Sort key data type"
                    description="Used when a sort key name is entered."
                  >
                    <Select
                      selectedOption={keyTypeOption(skType)}
                      disabled={submitting || !skName.trim()}
                      options={KEY_TYPE_OPTIONS}
                      onChange={({ detail }) => {
                        const next = detail.selectedOption.value as KeyType | undefined;
                        if (next) setSkType(next);
                      }}
                    />
                  </FormField>
                </ColumnLayout>
              </SpaceBetween>
            </Container>

            <Container
              header={
                <Header
                  variant="h2"
                  description="Choose default on-demand settings or customize capacity mode and secondary indexes."
                >
                  Table settings
                </Header>
              }
            >
              <SpaceBetween size="m">
                <Tiles
                  columns={2}
                  value={settingsMode}
                  onChange={({ detail }) => {
                    if (submitting) return;
                    setSettingsMode(detail.value === 'customize' ? 'customize' : 'default');
                  }}
                  items={[
                    {
                      value: 'default',
                      label: 'Default settings',
                      description:
                        'Uses On-demand capacity mode (PAY_PER_REQUEST) with no secondary indexes.',
                    },
                    {
                      value: 'customize',
                      label: 'Customize settings',
                      description:
                        'Choose PAY_PER_REQUEST or PROVISIONED capacity (RCU/WCU) and optional global secondary indexes.',
                    },
                  ]}
                />

                {settingsMode === 'customize' && (
                  <SpaceBetween size="m">
                    <FormField
                      label="Read/write capacity settings"
                      description="Select the billing mode sent to POST /api/services/dynamodb/tables."
                    >
                      <RadioGroup
                        value={billingMode}
                        onChange={({ detail }) => {
                          if (submitting) return;
                          setBillingMode(
                            detail.value === 'PROVISIONED'
                              ? 'PROVISIONED'
                              : 'PAY_PER_REQUEST'
                          );
                        }}
                        items={[
                          {
                            value: 'PAY_PER_REQUEST',
                            label: 'On-demand (PAY_PER_REQUEST)',
                            description: 'No provisioned read/write capacity units required.',
                          },
                          {
                            value: 'PROVISIONED',
                            label: 'Provisioned (PROVISIONED)',
                            description:
                              'Specify read and write capacity units for the table (and any GSIs).',
                          },
                        ]}
                      />
                    </FormField>

                    {billingMode === 'PROVISIONED' && (
                      <ColumnLayout columns={2}>
                        <FormField
                          label="Read capacity units (RCU)"
                          constraintText="Minimum 1 unit."
                          errorText={rcuError}
                        >
                          <Input
                            type="number"
                            value={rcu}
                            disabled={submitting}
                            onChange={({ detail }) => setRcu(detail.value)}
                          />
                        </FormField>

                        <FormField
                          label="Write capacity units (WCU)"
                          constraintText="Minimum 1 unit."
                          errorText={wcuError}
                        >
                          <Input
                            type="number"
                            value={wcu}
                            disabled={submitting}
                            onChange={({ detail }) => setWcu(detail.value)}
                          />
                        </FormField>
                      </ColumnLayout>
                    )}

                    <ExpandableSection
                      variant="container"
                      headerText={`Global secondary indexes (${gsis.length}) - optional`}
                      headerDescription="Create GSIs alongside the table using key schema and projection type."
                      headerActions={
                        <Button
                          wrapText={false}
                          disabled={submitting}
                          onClick={(e) => {
                            e.stopPropagation();
                            addGsi();
                          }}
                        >
                          Create index
                        </Button>
                      }
                    >
                      {gsis.length === 0 ? (
                        <Box color="text-body-secondary">
                          No global secondary indexes added. Click <strong>Create index</strong>{' '}
                          to define one.
                        </Box>
                      ) : (
                        <SpaceBetween size="m">
                          {gsis.map((g, idx) => {
                            const gErr = gsiValidation.errors[g.id] || {};
                            return (
                              <Container
                                key={g.id}
                                header={
                                  <Header
                                    variant="h3"
                                    actions={
                                      <Button
                                        wrapText={false}
                                        disabled={submitting}
                                        onClick={() => removeGsi(g.id)}
                                      >
                                        Remove
                                      </Button>
                                    }
                                  >
                                    {`Global secondary index ${idx + 1}`}
                                  </Header>
                                }
                              >
                                <SpaceBetween size="s">
                                  <ColumnLayout columns={2}>
                                    <FormField
                                      label="Index name"
                                      errorText={showValidation ? gErr.indexName : undefined}
                                    >
                                      <Input
                                        value={g.indexName}
                                        disabled={submitting}
                                        placeholder="status-createdAt-index"
                                        onChange={({ detail }) =>
                                          updateGsi(g.id, { indexName: detail.value })
                                        }
                                      />
                                    </FormField>

                                    <FormField label="Attribute projections">
                                      <Select
                                        selectedOption={projectionOption(g.projectionType)}
                                        disabled={submitting}
                                        options={PROJECTION_OPTIONS}
                                        onChange={({ detail }) => {
                                          const next = detail.selectedOption.value as
                                            | ProjectionType
                                            | undefined;
                                          if (next) updateGsi(g.id, { projectionType: next });
                                        }}
                                      />
                                    </FormField>
                                  </ColumnLayout>

                                  <ColumnLayout columns={2}>
                                    <FormField
                                      label="Partition key"
                                      errorText={showValidation ? gErr.pkName : undefined}
                                    >
                                      <Input
                                        value={g.pkName}
                                        disabled={submitting}
                                        placeholder="status"
                                        onChange={({ detail }) =>
                                          updateGsi(g.id, { pkName: detail.value })
                                        }
                                      />
                                    </FormField>

                                    <FormField label="Partition key data type">
                                      <Select
                                        selectedOption={keyTypeOption(g.pkType)}
                                        disabled={submitting}
                                        options={KEY_TYPE_OPTIONS}
                                        onChange={({ detail }) => {
                                          const next = detail.selectedOption.value as
                                            | KeyType
                                            | undefined;
                                          if (next) updateGsi(g.id, { pkType: next });
                                        }}
                                      />
                                    </FormField>

                                    <FormField
                                      label="Sort key - optional"
                                      errorText={showValidation ? gErr.skName : undefined}
                                    >
                                      <Input
                                        value={g.skName}
                                        disabled={submitting}
                                        placeholder="createdAt"
                                        onChange={({ detail }) =>
                                          updateGsi(g.id, { skName: detail.value })
                                        }
                                      />
                                    </FormField>

                                    <FormField label="Sort key data type">
                                      <Select
                                        selectedOption={keyTypeOption(g.skType)}
                                        disabled={submitting || !g.skName.trim()}
                                        options={KEY_TYPE_OPTIONS}
                                        onChange={({ detail }) => {
                                          const next = detail.selectedOption.value as
                                            | KeyType
                                            | undefined;
                                          if (next) updateGsi(g.id, { skType: next });
                                        }}
                                      />
                                    </FormField>
                                  </ColumnLayout>
                                </SpaceBetween>
                              </Container>
                            );
                          })}
                        </SpaceBetween>
                      )}
                    </ExpandableSection>
                  </SpaceBetween>
                )}

                <Alert type="info" header="Sandbox endpoint scope">
                  <code>POST /api/services/dynamodb/tables</code> accepts{' '}
                  <code>tableName</code>, <code>partitionKey</code>, optional{' '}
                  <code>sortKey</code>, <code>billingMode</code> (<code>PAY_PER_REQUEST</code>{' '}
                  or <code>PROVISIONED</code>), <code>readCapacityUnits</code>,{' '}
                  <code>writeCapacityUnits</code>, optional{' '}
                  <code>globalSecondaryIndexes</code> (<code>ALL</code> or{' '}
                  <code>KEYS_ONLY</code> projections), and optional <code>tags</code> (up to{' '}
                  {MAX_TAGS}). <strong>Table class</strong>,{' '}
                  <strong>Local secondary indexes (LSI)</strong>,{' '}
                  <strong>Encryption at rest (custom KMS key)</strong>, and{' '}
                  <strong>Deletion protection</strong> are not accepted on creation here.
                </Alert>
              </SpaceBetween>
            </Container>

            <Container
              header={
                <Header
                  variant="h2"
                  description="Tags are key-value pairs attached to your DynamoDB table on creation (requires dynamodb:TagResource)."
                  actions={
                    <Button
                      wrapText={false}
                      disabled={submitting || tags.length >= MAX_TAGS}
                      onClick={addTag}
                    >
                      Add new tag
                    </Button>
                  }
                >
                  Tags - optional
                </Header>
              }
            >
              <SpaceBetween size="s">
                {showValidation && tagValidation.summaryErrors.length > 0 && (
                  <Alert type="error" header="Fix tag validation errors">
                    {tagValidation.summaryErrors.map((msg, idx) => (
                      <div key={idx}>{msg}</div>
                    ))}
                  </Alert>
                )}

                {tags.length === 0 ? (
                  <Box variant="small" color="text-body-secondary">
                    No tags added. Click <strong>Add new tag</strong> to attach key-value
                    metadata when creating the table.
                  </Box>
                ) : (
                  <SpaceBetween size="xs">
                    {tags.map((tag) => {
                      const rowErr = tagValidation.rowErrors[tag.id] || {};
                      return (
                        <div
                          key={tag.id}
                          style={{
                            display: 'grid',
                            gridTemplateColumns: 'minmax(160px, 1fr) minmax(160px, 1fr) auto',
                            gap: '8px',
                            alignItems: 'start',
                          }}
                        >
                          <FormField
                            label="Key"
                            errorText={showValidation ? rowErr.key : undefined}
                          >
                            <Input
                              value={tag.Key}
                              disabled={submitting}
                              invalid={showValidation && Boolean(rowErr.key)}
                              placeholder="Environment (1–128 chars)"
                              onChange={({ detail }) => updateTag(tag.id, { Key: detail.value })}
                            />
                          </FormField>
                          <FormField
                            label="Value - optional"
                            errorText={showValidation || tag.Value.length > MAX_TAG_VAL_LEN ? rowErr.value : undefined}
                          >
                            <Input
                              value={tag.Value}
                              disabled={submitting}
                              invalid={Boolean(rowErr.value)}
                              placeholder="production (0–256 chars)"
                              onChange={({ detail }) => updateTag(tag.id, { Value: detail.value })}
                            />
                          </FormField>
                          <Box margin={{ top: 'xl' }}>
                            <Button
                              wrapText={false}
                              disabled={submitting}
                              onClick={() => removeTag(tag.id)}
                            >
                              Remove
                            </Button>
                          </Box>
                        </div>
                      );
                    })}
                  </SpaceBetween>
                )}

                <Box variant="small" color="text-body-secondary">
                  {tags.length} / {MAX_TAGS} tags
                </Box>
              </SpaceBetween>
            </Container>
          </SpaceBetween>
        </Form>
      </form>
    </ContentLayout>
  );
}
