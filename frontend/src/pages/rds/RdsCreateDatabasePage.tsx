import { useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Checkbox from '@cloudscape-design/components/checkbox';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import ExpandableSection from '@cloudscape-design/components/expandable-section';
import Form from '@cloudscape-design/components/form';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import Multiselect, { type MultiselectProps } from '@cloudscape-design/components/multiselect';
import Select, { type SelectProps } from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Tiles from '@cloudscape-design/components/tiles';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type {
  AccessDeniedDetail,
  KmsKeyItem,
  RdsInstance,
  RdsParameterGroupItem,
  RdsSubnetGroupItem,
  SecurityGroupItem,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import { DbEngineLogo } from '../../components/BrandLogos';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';
import RdsTagEditor from './RdsTagEditor';
import { rowsToTags, validateTagRows, type EditableTagRow } from './rdsUtils';

type RdsEngine = 'postgres' | 'mysql' | 'mariadb';

interface EngineMeta {
  value: RdsEngine;
  label: string;
  description: string;
  defaultVersion: string;
  defaultPort: number;
  versions: string[];
}

const ENGINE_META: Record<RdsEngine, EngineMeta> = {
  postgres: {
    value: 'postgres',
    label: 'PostgreSQL',
    description: 'Open-source object-relational database (modeled default port 5432).',
    defaultVersion: '16.4',
    defaultPort: 5432,
    versions: ['16.4', '15.8', '14.13'],
  },
  mysql: {
    value: 'mysql',
    label: 'MySQL',
    description: 'Popular open-source relational database (modeled default port 3306).',
    defaultVersion: '8.0.39',
    defaultPort: 3306,
    versions: ['8.0.39', '8.0.36', '8.4.2'],
  },
  mariadb: {
    value: 'mariadb',
    label: 'MariaDB',
    description: 'Community-developed MySQL-compatible engine (modeled default port 3306).',
    defaultVersion: '10.11.8',
    defaultPort: 3306,
    versions: ['10.11.8', '10.6.18', '11.4.2'],
  },
};

const ENGINE_TILES = (Object.values(ENGINE_META) as EngineMeta[]).map((meta) => ({
  value: meta.value,
  label: (
    <span className="sim-logo-inline">
      <DbEngineLogo engineId={meta.value} size={28} />
      <span>{meta.label}</span>
    </span>
  ),
  description: meta.description,
}));

const CLASS_OPTIONS: SelectProps.Option[] = [
  { label: 'db.t3.micro', value: 'db.t3.micro', description: 'Burstable • 1 GiB RAM (simulator default)' },
  { label: 'db.t3.small', value: 'db.t3.small', description: 'Burstable • 2 GiB RAM' },
  { label: 'db.t3.medium', value: 'db.t3.medium', description: 'Burstable • 4 GiB RAM' },
  { label: 'db.r6g.large', value: 'db.r6g.large', description: 'Memory-optimized • 16 GiB RAM' },
];

const AVAILABILITY_TILES = [
  {
    value: 'single',
    label: 'Single-AZ DB instance',
    description: 'Creates a single modeled DB instance metadata record.',
  },
  {
    value: 'multi',
    label: 'Multi-AZ DB instance deployment',
    description: 'Sets the MultiAZ metadata flag on the instance (no standby VM is provisioned).',
  },
];

const PUBLIC_ACCESS_TILES = [
  {
    value: 'no',
    label: 'No',
    description: 'Recommended. Marks the instance as not publicly accessible.',
  },
  {
    value: 'yes',
    label: 'Yes',
    description: 'Sets the PubliclyAccessible metadata flag to true.',
  },
];

const DB_ID_RE = /^[a-zA-Z](?:[a-zA-Z0-9]|-(?!-)){0,62}$/;
const MIN_STORAGE_GIB = 5;
const MAX_STORAGE_GIB = 65536;
const MIN_PASSWORD_LEN = 8;
const MAX_PASSWORD_LEN = 128;

function getErrorMessage(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message) return err.message;
  return fallback;
}

function isForbidden(err: unknown): err is ApiError {
  return err instanceof ApiError && (err.status === 403 || Boolean(err.denied));
}

export default function RdsCreateDatabasePage() {
  const navigate = useNavigate();
  const { region, activePrincipal, addFlash, bumpRefresh } = useConsole();

  const ctxGenRef = useRef(0);

  // Engine & version
  const [engine, setEngine] = useState<RdsEngine>('postgres');
  const [engineVersion, setEngineVersion] = useState<string>(ENGINE_META.postgres.defaultVersion);

  // Settings
  const [dbId, setDbId] = useState('');
  const [masterUsername, setMasterUsername] = useState('dbadmin');
  const [masterPassword, setMasterPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');

  // Instance configuration & availability
  const [dbClass, setDbClass] = useState('db.t3.micro');
  const [multiAz, setMultiAz] = useState(false);

  // Storage & encryption
  const [allocatedStorage, setAllocatedStorage] = useState('20');
  const [storageEncrypted, setStorageEncrypted] = useState(true);
  const [kmsKeyId, setKmsKeyId] = useState('');
  const [manualKmsEntry, setManualKmsEntry] = useState(false);
  const [kmsKeys, setKmsKeys] = useState<KmsKeyItem[]>([]);
  const [kmsLoading, setKmsLoading] = useState(false);
  const [kmsLoadNote, setKmsLoadNote] = useState<string | null>(null);

  // Connectivity
  const [publiclyAccessible, setPubliclyAccessible] = useState(false);
  const [selectedSgs, setSelectedSgs] = useState<readonly MultiselectProps.Option[]>([]);
  const [manualSgMode, setManualSgMode] = useState(false);
  const [manualSgIds, setManualSgIds] = useState('');
  const [securityGroups, setSecurityGroups] = useState<SecurityGroupItem[]>([]);
  const [sgLoading, setSgLoading] = useState(false);
  const [sgLoadNote, setSgLoadNote] = useState<string | null>(null);
  const [portInput, setPortInput] = useState('');

  // Additional configuration
  const [dbName, setDbName] = useState('');
  const [subnetGroups, setSubnetGroups] = useState<RdsSubnetGroupItem[]>([]);
  const [subnetGroupName, setSubnetGroupName] = useState('');
  const [subnetGroupLoading, setSubnetGroupLoading] = useState(false);
  const [paramGroups, setParamGroups] = useState<RdsParameterGroupItem[]>([]);
  const [paramGroupName, setParamGroupName] = useState('');
  const [paramGroupLoading, setParamGroupLoading] = useState(false);
  const [backupRetention, setBackupRetention] = useState('7');
  const [deletionProtection, setDeletionProtection] = useState(false);
  const [tagRows, setTagRows] = useState<EditableTagRow[]>([]);
  const tagSeqRef = useRef(1);

  // Submission / errors
  const [validationAttempted, setValidationAttempted] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [submitError, setSubmitError] = useState<string | null>(null);

  const clearPasswords = () => {
    setMasterPassword('');
    setConfirmPassword('');
  };

  useEffect(() => {
    const gen = ++ctxGenRef.current;
    clearPasswords();
    setDenied(null);
    setSubmitError(null);
    setSubmitting(false);
    setSelectedSgs([]);
    setKmsKeyId('');
    setKmsLoadNote(null);
    setSgLoadNote(null);
    setKmsLoading(true);
    setSgLoading(true);
    setSubnetGroupLoading(true);
    setParamGroupLoading(true);
    setSubnetGroupName('');
    setParamGroupName('');

    api
      .get<{ subnetGroups: RdsSubnetGroupItem[] }>('/api/services/rds/subnet-groups')
      .then((res) => {
        if (gen !== ctxGenRef.current) return;
        setSubnetGroups(res.subnetGroups || []);
      })
      .catch(() => {
        if (gen !== ctxGenRef.current) return;
        setSubnetGroups([]);
      })
      .finally(() => {
        if (gen === ctxGenRef.current) setSubnetGroupLoading(false);
      });

    api
      .get<{ parameterGroups: RdsParameterGroupItem[] }>('/api/services/rds/parameter-groups')
      .then((res) => {
        if (gen !== ctxGenRef.current) return;
        setParamGroups(res.parameterGroups || []);
      })
      .catch(() => {
        if (gen !== ctxGenRef.current) return;
        setParamGroups([]);
      })
      .finally(() => {
        if (gen === ctxGenRef.current) setParamGroupLoading(false);
      });

    api
      .get<{ keys: KmsKeyItem[] }>('/api/services/kms/keys')
      .then((res) => {
        if (gen !== ctxGenRef.current) return;
        setKmsKeys(res.keys || []);
      })
      .catch((err: unknown) => {
        if (gen !== ctxGenRef.current) return;
        setKmsKeys([]);
        setManualKmsEntry(true);
        setKmsLoadNote(
          isForbidden(err)
            ? 'Could not list KMS keys (access denied). Leave blank for default aws/rds or enter a key ID/ARN manually.'
            : 'Could not list KMS keys. Leave blank for default aws/rds or enter a key ID/ARN manually.'
        );
      })
      .finally(() => {
        if (gen === ctxGenRef.current) setKmsLoading(false);
      });

    api
      .get<{ securityGroups: SecurityGroupItem[] }>('/api/services/vpc/security-groups')
      .then((res) => {
        if (gen !== ctxGenRef.current) return;
        setSecurityGroups(res.securityGroups || []);
      })
      .catch((err: unknown) => {
        if (gen !== ctxGenRef.current) return;
        setSecurityGroups([]);
        setManualSgMode(true);
        setSgLoadNote(
          isForbidden(err)
            ? 'Could not list VPC security groups (access denied). Enter IDs manually if needed.'
            : 'Could not list VPC security groups. Enter IDs manually if needed.'
        );
      })
      .finally(() => {
        if (gen === ctxGenRef.current) setSgLoading(false);
      });

    return () => {
      ctxGenRef.current += 1;
      clearPasswords();
    };
  }, [region, activePrincipal.arn]);

  const engineMeta = ENGINE_META[engine];

  const versionOptions: SelectProps.Option[] = useMemo(
    () =>
      engineMeta.versions.map((v) => ({
        label: v === engineMeta.defaultVersion ? `${v} (default)` : v,
        value: v,
      })),
    [engineMeta]
  );

  const kmsOptions: SelectProps.Option[] = useMemo(() => {
    const defaultOption: SelectProps.Option = {
      label: '(default) aws/rds',
      value: '',
      description: 'AWS-managed default RDS KMS key',
    };
    const keyOpts: SelectProps.Option[] = kmsKeys.map((k) => ({
      label: k.aliases.length > 0 ? `${k.aliases[0]} (${k.keyId.slice(0, 8)}…)` : k.keyId,
      value: k.arn,
      description: k.description || k.keyState,
    }));
    return [defaultOption, ...keyOpts];
  }, [kmsKeys]);

  const sgOptions: MultiselectProps.Option[] = useMemo(
    () =>
      securityGroups.map((sg) => ({
        label: sg.name && sg.name !== sg.groupId ? `${sg.name} (${sg.groupId})` : sg.groupId,
        value: sg.groupId,
        description: sg.vpcId ? `VPC: ${sg.vpcId} • ${sg.description || sg.groupName}` : sg.description,
      })),
    [securityGroups]
  );

  // Field validation
  const dbIdError = useMemo(() => {
    const clean = dbId.trim();
    if (!clean) return 'DB instance identifier is required.';
    if (clean.length > 63) return 'DB instance identifier must be 63 characters or fewer.';
    if (clean.endsWith('-')) return 'DB instance identifier cannot end with a hyphen.';
    if (!DB_ID_RE.test(clean)) {
      return 'Must start with a letter and contain only letters, digits, or single hyphens (no consecutive hyphens).';
    }
    return undefined;
  }, [dbId]);

  const masterUserError = useMemo(() => {
    const clean = masterUsername.trim();
    if (!clean) return 'Master username is required.';
    if (clean.length > 63) return 'Master username must be 63 characters or fewer.';
    return undefined;
  }, [masterUsername]);

  const passwordError = useMemo(() => {
    if (!masterPassword) return 'Master password is required.';
    if (masterPassword.length < MIN_PASSWORD_LEN) {
      return `Master password must be at least ${MIN_PASSWORD_LEN} characters.`;
    }
    if (masterPassword.length > MAX_PASSWORD_LEN) {
      return `Master password must be ${MAX_PASSWORD_LEN} characters or fewer.`;
    }
    return undefined;
  }, [masterPassword]);

  const confirmPasswordError = useMemo(() => {
    if (confirmPassword && confirmPassword !== masterPassword) {
      return 'Passwords do not match.';
    }
    if (validationAttempted && confirmPassword !== masterPassword) {
      return 'Confirm password must match the master password.';
    }
    return undefined;
  }, [confirmPassword, masterPassword, validationAttempted]);

  const storageError = useMemo(() => {
    const trimmed = allocatedStorage.trim();
    if (!trimmed) return 'Allocated storage is required.';
    const num = Number(trimmed);
    if (!Number.isInteger(num) || num < MIN_STORAGE_GIB || num > MAX_STORAGE_GIB) {
      return `Enter a whole number between ${MIN_STORAGE_GIB} and ${MAX_STORAGE_GIB} GiB.`;
    }
    return undefined;
  }, [allocatedStorage]);

  const portError = useMemo(() => {
    const trimmed = portInput.trim();
    if (!trimmed) return undefined;
    const num = Number(trimmed);
    if (!Number.isInteger(num) || num < 1 || num > 65535) {
      return 'Port must be a whole number between 1 and 65535.';
    }
    return undefined;
  }, [portInput]);

  const dbNameError = useMemo(() => {
    if (dbName.trim().length > 64) {
      return 'Initial database name must be 64 characters or fewer.';
    }
    return undefined;
  }, [dbName]);

  const retentionError = useMemo(() => {
    const trimmed = backupRetention.trim();
    if (!trimmed) return undefined;
    const num = Number(trimmed);
    if (!Number.isInteger(num) || num < 0 || num > 35) {
      return 'Backup retention period must be an integer between 0 and 35 days.';
    }
    return undefined;
  }, [backupRetention]);

  const tagValidation = useMemo(() => validateTagRows(tagRows), [tagRows]);

  const hasValidationErrors = Boolean(
    dbIdError ||
      masterUserError ||
      passwordError ||
      confirmPassword !== masterPassword ||
      storageError ||
      portError ||
      dbNameError ||
      retentionError ||
      !tagValidation.isValid
  );

  const handleEngineChange = (nextEngine: RdsEngine) => {
    setEngine(nextEngine);
    setEngineVersion(ENGINE_META[nextEngine].defaultVersion);
  };

  const handleCancel = () => {
    clearPasswords();
    navigate('/rds/databases');
  };

  const handleSubmit = async () => {
    setValidationAttempted(true);
    setDenied(null);
    setSubmitError(null);

    if (hasValidationErrors) {
      setSubmitError('Resolve the highlighted validation errors before creating the database.');
      return;
    }

    const gen = ctxGenRef.current;
    const sgIdsList = manualSgMode
      ? manualSgIds
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean)
      : selectedSgs
          .map((o) => o.value || '')
          .filter(Boolean);

    if (sgIdsList.length > 20) {
      setSubmitError('Select at most 20 VPC security groups.');
      return;
    }

    const payload: Record<string, unknown> = {
      dbInstanceIdentifier: dbId.trim(),
      engine,
      engineVersion,
      dbInstanceClass: dbClass,
      allocatedStorage: Number(allocatedStorage.trim()),
      masterUsername: masterUsername.trim(),
      masterUserPassword: masterPassword,
      publiclyAccessible,
      multiAz,
      storageEncrypted,
    };
    if (dbName.trim()) payload.dbName = dbName.trim();
    if (storageEncrypted && kmsKeyId.trim()) payload.kmsKeyId = kmsKeyId.trim();
    if (sgIdsList.length > 0) payload.vpcSecurityGroupIds = sgIdsList;
    if (portInput.trim()) payload.port = Number(portInput.trim());
    if (subnetGroupName.trim()) payload.dbSubnetGroupName = subnetGroupName.trim();
    if (paramGroupName.trim()) payload.dbParameterGroupName = paramGroupName.trim();
    if (backupRetention.trim()) payload.backupRetentionPeriod = Number(backupRetention.trim());
    payload.deletionProtection = deletionProtection;
    if (tagRows.length > 0) payload.tags = rowsToTags(tagRows);

    setSubmitting(true);
    try {
      const created = await api.post<RdsInstance>('/api/services/rds/instances', payload);
      if (gen !== ctxGenRef.current) return;
      clearPasswords();
      addFlash({
        type: 'success',
        header: 'Database created',
        content: (
          <span>
            Created modeled DB instance <code>{created.dbInstanceIdentifier}</code> (
            {created.engine} {created.engineVersion || ''}).
          </span>
        ),
      });
      bumpRefresh();
      navigate('/rds/databases');
    } catch (err: unknown) {
      if (gen !== ctxGenRef.current) return;
      if (isForbidden(err)) {
        if (err.denied) {
          setDenied(err.denied);
        } else {
          setSubmitError(getErrorMessage(err, 'Access denied while creating DB instance.'));
        }
      } else {
        setSubmitError(getErrorMessage(err, 'Failed to create database instance.'));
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
          description={`Region: ${region} — Configure a modeled Amazon RDS database instance backed by Moto.`}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="rds" size={28} />
            <span>Create database</span>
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
                onClick={handleCancel}
              >
                Cancel
              </Button>
              <Button
                variant="primary"
                formAction="submit"
                wrapText={false}
                loading={submitting}
              >
                Create database
              </Button>
            </SpaceBetween>
          }
        >
          <SpaceBetween size="l">
            <Alert type="info" header="Modeled simulation — metadata only">
              RDS instances are state-modeled with live IAM enforcement and CloudTrail auditing; no
              live database server process is launched. Passwords are never logged to CloudTrail and
              are cleared from browser state on completion, cancel, or region/principal switch.
              Automated backups, maintenance windows, Performance Insights, IAM DB authentication,
              storage autoscaling, and parameter/option groups are not modeled by{' '}
              <code>POST /api/services/rds/instances</code> and are omitted below.
            </Alert>

            {denied && <AccessDeniedAlert denied={denied} />}

            {submitError && (
              <Alert
                type="error"
                header="Could not create database"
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
                  description="Choose the database engine and version for this modeled DB instance."
                >
                  Engine options
                </Header>
              }
            >
              <SpaceBetween size="m">
                <FormField label="Engine type">
                  <Tiles
                    columns={3}
                    value={engine}
                    onChange={({ detail }) => handleEngineChange(detail.value as RdsEngine)}
                    items={ENGINE_TILES}
                  />
                </FormField>

                <FormField
                  label="Engine version"
                  description="Sent as engineVersion to the simulator backend."
                >
                  <Select
                    disabled={submitting}
                    selectedOption={
                      versionOptions.find((o) => o.value === engineVersion) || versionOptions[0]
                    }
                    onChange={({ detail }) => {
                      if (detail.selectedOption.value) setEngineVersion(detail.selectedOption.value);
                    }}
                    options={versionOptions}
                  />
                </FormField>
              </SpaceBetween>
            </Container>

            <Container
              header={
                <Header
                  variant="h2"
                  description="Set the DB instance identifier and synthetic master credentials."
                >
                  Settings
                </Header>
              }
            >
              <SpaceBetween size="m">
                <FormField
                  label="DB instance identifier"
                  description="Unique name for this DB instance in the current region."
                  constraintText="1–63 characters. Start with a letter; use letters, digits, or single hyphens."
                  errorText={validationAttempted || dbId.length > 0 ? dbIdError : undefined}
                >
                  <Input
                    value={dbId}
                    disabled={submitting}
                    placeholder="app-postgres-dev"
                    onChange={({ detail }) => {
                      setDbId(detail.value);
                      if (submitError) setSubmitError(null);
                    }}
                  />
                </FormField>

                <FormField
                  label="Master username"
                  description="Login ID for the master user metadata field."
                  constraintText="1–63 characters."
                  errorText={
                    validationAttempted || masterUsername.length > 0 ? masterUserError : undefined
                  }
                >
                  <Input
                    value={masterUsername}
                    disabled={submitting}
                    placeholder="dbadmin"
                    onChange={({ detail }) => {
                      setMasterUsername(detail.value);
                      if (submitError) setSubmitError(null);
                    }}
                  />
                </FormField>

                <FormField
                  label="Master password (synthetic)"
                  description="Never logged to CloudTrail. Cleared on submit success, cancel, or context change."
                  constraintText="8–128 characters."
                  errorText={
                    validationAttempted || masterPassword.length > 0 ? passwordError : undefined
                  }
                >
                  <Input
                    type="password"
                    autoComplete="new-password"
                    value={masterPassword}
                    disabled={submitting}
                    placeholder="Enter synthetic password (min 8 characters)"
                    onChange={({ detail }) => {
                      setMasterPassword(detail.value);
                      if (submitError) setSubmitError(null);
                    }}
                  />
                </FormField>

                <FormField
                  label="Confirm master password"
                  errorText={confirmPasswordError}
                >
                  <Input
                    type="password"
                    autoComplete="new-password"
                    value={confirmPassword}
                    disabled={submitting}
                    placeholder="Re-enter synthetic password"
                    onChange={({ detail }) => {
                      setConfirmPassword(detail.value);
                      if (submitError) setSubmitError(null);
                    }}
                  />
                </FormField>
              </SpaceBetween>
            </Container>

            <Container
              header={
                <Header
                  variant="h2"
                  description="Select compute/memory class metadata and availability mode."
                >
                  Instance configuration
                </Header>
              }
            >
              <SpaceBetween size="m">
                <FormField label="DB instance class">
                  <Select
                    disabled={submitting}
                    selectedOption={
                      CLASS_OPTIONS.find((o) => o.value === dbClass) || CLASS_OPTIONS[0]
                    }
                    onChange={({ detail }) => {
                      if (detail.selectedOption.value) setDbClass(detail.selectedOption.value);
                    }}
                    options={CLASS_OPTIONS}
                  />
                </FormField>

                <FormField
                  label="Availability & durability"
                  description="Controls the MultiAZ flag stored on the modeled instance."
                >
                  <Tiles
                    columns={2}
                    value={multiAz ? 'multi' : 'single'}
                    onChange={({ detail }) => setMultiAz(detail.value === 'multi')}
                    items={AVAILABILITY_TILES}
                  />
                </FormField>
              </SpaceBetween>
            </Container>

            <Container
              header={
                <Header
                  variant="h2"
                  description="Configure allocated storage size and encryption metadata."
                >
                  Storage
                </Header>
              }
            >
              <SpaceBetween size="m">
                <FormField
                  label="Allocated storage (GiB)"
                  constraintText={`Integer between ${MIN_STORAGE_GIB} and ${MAX_STORAGE_GIB} GiB.`}
                  errorText={validationAttempted || allocatedStorage.length > 0 ? storageError : undefined}
                >
                  <Input
                    type="number"
                    inputMode="numeric"
                    value={allocatedStorage}
                    disabled={submitting}
                    onChange={({ detail }) => {
                      setAllocatedStorage(detail.value);
                      if (submitError) setSubmitError(null);
                    }}
                  />
                </FormField>

                <Checkbox
                  checked={storageEncrypted}
                  disabled={submitting}
                  onChange={({ detail }) => setStorageEncrypted(detail.checked)}
                >
                  Enable encryption at rest
                </Checkbox>

                {storageEncrypted && (
                  <SpaceBetween size="xs">
                    {kmsLoadNote && <Alert type="info">{kmsLoadNote}</Alert>}
                    {!manualKmsEntry && kmsKeys.length > 0 ? (
                      <FormField
                        label="AWS KMS key - optional"
                        description="Defaults to the AWS-managed aws/rds key when left unset."
                        secondaryControl={
                          <Button
                            wrapText={false}
                            disabled={submitting}
                            onClick={() => setManualKmsEntry(true)}
                          >
                            Enter ARN manually
                          </Button>
                        }
                      >
                        <Select
                          disabled={submitting}
                          statusType={kmsLoading ? 'loading' : 'finished'}
                          loadingText="Loading KMS keys..."
                          filteringType="auto"
                          selectedOption={
                            kmsOptions.find((o) => o.value === kmsKeyId) ||
                            (kmsKeyId ? { label: kmsKeyId, value: kmsKeyId } : kmsOptions[0])
                          }
                          onChange={({ detail }) =>
                            setKmsKeyId(detail.selectedOption.value || '')
                          }
                          options={kmsOptions}
                        />
                      </FormField>
                    ) : (
                      <FormField
                        label="KMS key ID or ARN - optional"
                        description="Leave blank to use the default aws/rds managed key."
                        secondaryControl={
                          kmsKeys.length > 0 ? (
                            <Button
                              wrapText={false}
                              disabled={submitting}
                              onClick={() => setManualKmsEntry(false)}
                            >
                              Choose from list
                            </Button>
                          ) : undefined
                        }
                      >
                        <Input
                          value={kmsKeyId}
                          disabled={submitting}
                          placeholder="Defaults to aws/rds"
                          onChange={({ detail }) => setKmsKeyId(detail.value)}
                        />
                      </FormField>
                    )}
                  </SpaceBetween>
                )}
              </SpaceBetween>
            </Container>

            <Container
              header={
                <Header
                  variant="h2"
                  description="Set public access metadata, security group associations, and optional port override."
                >
                  Connectivity
                </Header>
              }
            >
              <SpaceBetween size="m">
                <FormField label="Public access">
                  <Tiles
                    columns={2}
                    value={publiclyAccessible ? 'yes' : 'no'}
                    onChange={({ detail }) => setPubliclyAccessible(detail.value === 'yes')}
                    items={PUBLIC_ACCESS_TILES}
                  />
                </FormField>

                <SpaceBetween size="xs">
                  {sgLoadNote && <Alert type="info">{sgLoadNote}</Alert>}
                  {!manualSgMode && securityGroups.length > 0 ? (
                    <FormField
                      label="VPC security group(s) - optional"
                      description="Associate up to 20 security groups in this region."
                      secondaryControl={
                        <Button
                          wrapText={false}
                          disabled={submitting}
                          onClick={() => setManualSgMode(true)}
                        >
                          Enter IDs manually
                        </Button>
                      }
                    >
                      <Multiselect
                        disabled={submitting}
                        statusType={sgLoading ? 'loading' : 'finished'}
                        loadingText="Loading security groups..."
                        filteringType="auto"
                        selectedOptions={selectedSgs}
                        onChange={({ detail }) => setSelectedSgs(detail.selectedOptions)}
                        options={sgOptions}
                        placeholder="Choose security groups"
                        deselectAriaLabel={(option) => `Remove ${option.label || option.value || ''}`}
                      />
                    </FormField>
                  ) : (
                    <FormField
                      label="VPC security group IDs - optional"
                      description="Comma-separated list of security group IDs (up to 20)."
                      secondaryControl={
                        securityGroups.length > 0 ? (
                          <Button
                            wrapText={false}
                            disabled={submitting}
                            onClick={() => setManualSgMode(false)}
                          >
                            Choose from list
                          </Button>
                        ) : undefined
                      }
                    >
                      <Input
                        value={manualSgIds}
                        disabled={submitting}
                        placeholder="sg-xxxxxxxx, sg-yyyyyyyy"
                        onChange={({ detail }) => setManualSgIds(detail.value)}
                      />
                    </FormField>
                  )}
                </SpaceBetween>

                <FormField
                  label="Database port - optional"
                  description={`Leave blank to use the ${engineMeta.label} default port (${engineMeta.defaultPort}).`}
                  constraintText="Integer between 1 and 65535."
                  errorText={validationAttempted || portInput.length > 0 ? portError : undefined}
                >
                  <Input
                    type="number"
                    inputMode="numeric"
                    value={portInput}
                    disabled={submitting}
                    placeholder={String(engineMeta.defaultPort)}
                    onChange={({ detail }) => {
                      setPortInput(detail.value);
                      if (submitError) setSubmitError(null);
                    }}
                  />
                </FormField>
              </SpaceBetween>
            </Container>

            <ExpandableSection variant="container" headerText="Additional configuration" defaultExpanded>
              <SpaceBetween size="m">
                <FormField
                  label="Initial database name - optional"
                  description="If omitted, Amazon RDS does not create an initial database name metadata entry."
                  constraintText="Up to 64 characters."
                  errorText={validationAttempted || dbName.length > 0 ? dbNameError : undefined}
                >
                  <Input
                    value={dbName}
                    disabled={submitting}
                    placeholder="appdb"
                    onChange={({ detail }) => {
                      setDbName(detail.value);
                      if (submitError) setSubmitError(null);
                    }}
                  />
                </FormField>

                <FormField
                  label="DB subnet group - optional"
                  description="Loaded best-effort from /api/services/rds/subnet-groups."
                >
                  <Select
                    disabled={submitting}
                    statusType={subnetGroupLoading ? 'loading' : 'finished'}
                    loadingText="Loading subnet groups..."
                    selectedOption={
                      subnetGroupName
                        ? { label: subnetGroupName, value: subnetGroupName }
                        : { label: '(default)', value: '' }
                    }
                    onChange={({ detail }) =>
                      setSubnetGroupName(detail.selectedOption.value ?? '')
                    }
                    options={[
                      { label: '(default)', value: '' },
                      ...subnetGroups.map((sg) => ({
                        label: sg.dbSubnetGroupName,
                        value: sg.dbSubnetGroupName,
                        description: sg.vpcId ? `VPC: ${sg.vpcId}` : sg.description,
                      })),
                    ]}
                  />
                </FormField>

                <FormField
                  label="DB parameter group - optional"
                  description="Loaded best-effort from /api/services/rds/parameter-groups."
                >
                  <Select
                    disabled={submitting}
                    statusType={paramGroupLoading ? 'loading' : 'finished'}
                    loadingText="Loading parameter groups..."
                    selectedOption={
                      paramGroupName
                        ? { label: paramGroupName, value: paramGroupName }
                        : { label: '(default)', value: '' }
                    }
                    onChange={({ detail }) =>
                      setParamGroupName(detail.selectedOption.value ?? '')
                    }
                    options={[
                      { label: '(default)', value: '' },
                      ...paramGroups.map((pg) => ({
                        label: `${pg.dbParameterGroupName} (${pg.dbParameterGroupFamily})`,
                        value: pg.dbParameterGroupName,
                        description: pg.description,
                      })),
                    ]}
                  />
                </FormField>

                <FormField
                  label="Backup retention period (days)"
                  constraintText="Integer between 0 and 35 days (0 disables automated backup retention)."
                  errorText={
                    validationAttempted || backupRetention.length > 0 ? retentionError : undefined
                  }
                >
                  <Input
                    type="number"
                    inputMode="numeric"
                    value={backupRetention}
                    disabled={submitting}
                    onChange={({ detail }) => setBackupRetention(detail.value)}
                  />
                </FormField>

                <Checkbox
                  checked={deletionProtection}
                  disabled={submitting}
                  onChange={({ detail }) => setDeletionProtection(detail.checked)}
                >
                  Enable deletion protection
                </Checkbox>

                <FormField label="Tags - optional">
                  <SpaceBetween size="xs">
                    {validationAttempted && tagValidation.summaryErrors.length > 0 && (
                      <Alert type="error">{tagValidation.summaryErrors.join(' ')}</Alert>
                    )}
                    <RdsTagEditor
                      rows={tagRows}
                      onChange={setTagRows}
                      validation={tagValidation}
                      showValidation={validationAttempted}
                      disabled={submitting}
                      nextId={() => `create-db-tag-${tagSeqRef.current++}`}
                    />
                  </SpaceBetween>
                </FormField>

                <Box variant="small" color="text-body-secondary">
                  Local-mode note: Performance Insights, IAM DB authentication, maintenance windows,
                  and option groups are not modeled in Moto <code>5.2.7</code>.
                </Box>
              </SpaceBetween>
            </ExpandableSection>
          </SpaceBetween>
        </Form>
      </form>
    </ContentLayout>
  );
}
