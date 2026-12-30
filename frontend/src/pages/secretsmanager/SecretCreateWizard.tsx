import { useEffect, useState } from 'react';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Checkbox from '@cloudscape-design/components/checkbox';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import KeyValuePairs from '@cloudscape-design/components/key-value-pairs';
import SegmentedControl from '@cloudscape-design/components/segmented-control';
import Select from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Textarea from '@cloudscape-design/components/textarea';
import Wizard from '@cloudscape-design/components/wizard';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type { AccessDeniedDetail, KmsKeyItem } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import { useConsole } from '../../state/ConsoleContext';

export default function SecretCreateWizard() {
  const { region, addFlash, bumpRefresh } = useConsole();
  const navigate = useNavigate();

  const [step, setStep] = useState(0);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [submitting, setSubmitting] = useState(false);

  // Step 1: Secret type & value
  const [secretType, setSecretType] = useState<'database' | 'other'>('other');
  const [valueMode, setValueMode] = useState<'kv' | 'plaintext'>('kv');
  const [dbEngine, setDbEngine] = useState('postgresql');
  const [dbHost, setDbHost] = useState('db.internal.local');
  const [dbPort, setDbPort] = useState('5432');
  const [dbName, setDbName] = useState('appdb');
  const [dbUser, setDbUser] = useState('app_user');
  const [dbPassword, setDbPassword] = useState('');
  const [kvPairs, setKvPairs] = useState<{ key: string; value: string }[]>([
    { key: 'apiKey', value: '' },
  ]);
  const [plaintext, setPlaintext] = useState('');

  // Step 2: Secret metadata
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [kmsKeyId, setKmsKeyId] = useState('');
  const [kmsKeys, setKmsKeys] = useState<KmsKeyItem[]>([]);

  // Step 3: Rotation
  const [enableRotation, setEnableRotation] = useState(false);
  const [rotationDays, setRotationDays] = useState('30');

  useEffect(() => {
    api
      .get<{ keys: KmsKeyItem[] }>('/api/services/kms/keys')
      .then((res) => setKmsKeys(res.keys || []))
      .catch(() => {
        // Optional KMS key picker — default key still works
      });
  }, [region]);

  const buildPayload = () => {
    const base: Record<string, unknown> = {
      name: name.trim(),
      description: description.trim(),
    };
    if (kmsKeyId) base.kmsKeyId = kmsKeyId;

    if (secretType === 'database') {
      base.secretKeyValues = {
        engine: dbEngine,
        host: dbHost,
        port: Number(dbPort) || 5432,
        dbname: dbName,
        username: dbUser,
        password: dbPassword || 'synthetic-db-pass',
      };
    } else if (valueMode === 'kv') {
      const obj: Record<string, string> = {};
      kvPairs.forEach((p) => {
        if (p.key.trim()) obj[p.key.trim()] = p.value;
      });
      base.secretKeyValues = obj;
    } else {
      base.secretString = plaintext;
    }
    return base;
  };

  const handleSubmit = async () => {
    setDenied(null);
    setSubmitting(true);
    try {
      const created = await api.post<{ arn: string; name: string }>(
        '/api/services/secretsmanager/secrets',
        buildPayload()
      );
      if (enableRotation) {
        try {
          await api.post('/api/services/secretsmanager/secrets/rotate', {
            secretId: created.arn,
            automaticallyAfterDays: Number(rotationDays) || 30,
          });
        } catch (rotErr: any) {
          const reason =
            rotErr instanceof ApiError && rotErr.denied
              ? `${rotErr.denied.code}: ${rotErr.denied.message}`
              : rotErr?.message || 'Rotation setup failed';
          addFlash({
            type: 'warning',
            header: 'Secret stored, but rotation setup failed',
            content: `Stored secret ${created.name}, but simulated rotation could not be configured (${reason}).`,
          });
          bumpRefresh();
          navigate('/secretsmanager');
          return;
        }
      }
      addFlash({
        type: 'success',
        header: 'Secret stored',
        content: `Stored secret ${created.name}${enableRotation ? ' with simulated rotation schedule' : ''}.`,
      });
      bumpRefresh();
      navigate('/secretsmanager');
    } catch (e: any) {
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else addFlash({ type: 'error', header: 'Failed to store secret', content: e.message });
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Store a new encrypted secret in AWS Secrets Manager.`}
        >
          Store a new secret
        </Header>
      }
    >
      <SpaceBetween size="m">
        {denied && <AccessDeniedAlert denied={denied} />}

        <Wizard
          activeStepIndex={step}
          isLoadingNextStep={submitting}
          onNavigate={({ detail }) => setStep(detail.requestedStepIndex)}
          onCancel={() => navigate('/secretsmanager')}
          onSubmit={handleSubmit}
          i18nStrings={{
            stepNumberLabel: (n) => `Step ${n}`,
            collapsedStepsLabel: (n, total) => `Step ${n} of ${total}`,
            cancelButton: 'Cancel',
            previousButton: 'Previous',
            nextButton: 'Next',
            submitButton: 'Store',
          }}
          steps={[
            {
              title: 'Choose secret type',
              description: 'Select the type of secret you want to store and enter its value.',
              content: (
                <SpaceBetween size="l">
                  <Container header={<Header variant="h2">Secret type</Header>}>
                    <div className="sim-radio-card-grid">
                      <button
                        type="button"
                        className={`sim-radio-card ${secretType === 'database' ? 'is-selected' : ''}`}
                        onClick={() => setSecretType('database')}
                      >
                        <span className="sim-radio-dot" aria-hidden="true" />
                        <span className="sim-radio-card-body">
                          <span className="sim-radio-card-title">Credentials for database</span>
                          <span className="sim-radio-card-desc">
                            Store connection credentials (engine, host, port, database, username, password).
                          </span>
                        </span>
                      </button>

                      <button
                        type="button"
                        className={`sim-radio-card ${secretType === 'other' ? 'is-selected' : ''}`}
                        onClick={() => setSecretType('other')}
                      >
                        <span className="sim-radio-dot" aria-hidden="true" />
                        <span className="sim-radio-card-body">
                          <span className="sim-radio-card-title">Other type of secret</span>
                          <span className="sim-radio-card-desc">
                            Store API keys, OAuth tokens, JSON key/value pairs, or plaintext secrets.
                          </span>
                        </span>
                      </button>
                    </div>
                  </Container>

                  {secretType === 'database' ? (
                    <Container header={<Header variant="h2">Credentials</Header>}>
                      <SpaceBetween size="s">
                        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 120px', gap: 10 }}>
                          <FormField label="Engine">
                            <Select
                              selectedOption={{ label: dbEngine, value: dbEngine }}
                              onChange={({ detail }) => setDbEngine(detail.selectedOption.value || 'postgresql')}
                              options={['postgresql', 'mysql', 'mariadb', 'sqlserver', 'oracle'].map((e) => ({
                                label: e,
                                value: e,
                              }))}
                            />
                          </FormField>
                          <FormField label="Host">
                            <Input value={dbHost} onChange={({ detail }) => setDbHost(detail.value)} />
                          </FormField>
                          <FormField label="Port">
                            <Input value={dbPort} onChange={({ detail }) => setDbPort(detail.value)} />
                          </FormField>
                        </div>
                        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: 10 }}>
                          <FormField label="Database name">
                            <Input value={dbName} onChange={({ detail }) => setDbName(detail.value)} />
                          </FormField>
                          <FormField label="Username">
                            <Input value={dbUser} onChange={({ detail }) => setDbUser(detail.value)} />
                          </FormField>
                          <FormField label="Password">
                            <Input
                              type="password"
                              value={dbPassword}
                              onChange={({ detail }) => setDbPassword(detail.value)}
                              placeholder="synthetic-secret"
                            />
                          </FormField>
                        </div>
                      </SpaceBetween>
                    </Container>
                  ) : (
                    <Container
                      header={
                        <Header
                          variant="h2"
                          actions={
                            <SegmentedControl
                              selectedId={valueMode}
                              onChange={({ detail }) => setValueMode(detail.selectedId as 'kv' | 'plaintext')}
                              options={[
                                { text: 'Key/value', id: 'kv' },
                                { text: 'Plaintext', id: 'plaintext' },
                              ]}
                            />
                          }
                        >
                          Key/value pairs or plaintext
                        </Header>
                      }
                    >
                      {valueMode === 'kv' ? (
                        <SpaceBetween size="xs">
                          {kvPairs.map((pair, idx) => (
                            <div
                              key={idx}
                              style={{ display: 'grid', gridTemplateColumns: '1fr 1fr auto', gap: 8, alignItems: 'center' }}
                            >
                              <Input
                                value={pair.key}
                                placeholder="Key"
                                onChange={({ detail }) => {
                                  const next = [...kvPairs];
                                  next[idx] = { ...pair, key: detail.value };
                                  setKvPairs(next);
                                }}
                              />
                              <Input
                                value={pair.value}
                                placeholder="Value"
                                onChange={({ detail }) => {
                                  const next = [...kvPairs];
                                  next[idx] = { ...pair, value: detail.value };
                                  setKvPairs(next);
                                }}
                              />
                              <Button
                                disabled={kvPairs.length === 1}
                                onClick={() => setKvPairs(kvPairs.filter((_, i) => i !== idx))}
                              >
                                Remove
                              </Button>
                            </div>
                          ))}
                          <Box padding={{ top: 'xs' }}>
                            <Button
                              onClick={() => setKvPairs([...kvPairs, { key: '', value: '' }])}
                            >
                              + Add row
                            </Button>
                          </Box>
                        </SpaceBetween>
                      ) : (
                        <FormField label="Plaintext secret value">
                          <Textarea
                            rows={5}
                            value={plaintext}
                            onChange={({ detail }) => setPlaintext(detail.value)}
                            placeholder="Enter synthetic secret string"
                          />
                        </FormField>
                      )}
                    </Container>
                  )}
                </SpaceBetween>
              ),
            },
            {
              title: 'Configure secret',
              description: 'Name your secret and choose an optional KMS encryption key.',
              content: (
                <Container header={<Header variant="h2">Secret name and description</Header>}>
                  <SpaceBetween size="m">
                    <FormField
                      label="Secret name"
                      description="Example: prod/app/db-credentials"
                    >
                      <Input
                        value={name}
                        onChange={({ detail }) => setName(detail.value)}
                        placeholder="prod/service/api-key"
                      />
                    </FormField>
                    <FormField label="Description (optional)">
                      <Input
                        value={description}
                        onChange={({ detail }) => setDescription(detail.value)}
                        placeholder="Synthetic credentials for local simulation"
                      />
                    </FormField>
                    <FormField
                      label="Encryption key"
                      description="Select a KMS key or leave blank to use aws/secretsmanager."
                    >
                      <Select
                        selectedOption={
                          kmsKeyId
                            ? { label: kmsKeyId, value: kmsKeyId }
                            : { label: 'aws/secretsmanager (default)', value: '' }
                        }
                        onChange={({ detail }) => setKmsKeyId(detail.selectedOption.value || '')}
                        options={[
                          { label: 'aws/secretsmanager (default)', value: '' },
                          ...kmsKeys.map((k) => ({
                            label: k.aliases[0] || k.keyId,
                            value: k.arn,
                            description: k.description || k.keyId,
                          })),
                        ]}
                      />
                    </FormField>
                  </SpaceBetween>
                </Container>
              ),
            },
            {
              title: 'Configure rotation',
              description: 'Optional simulated automatic rotation schedule.',
              content: (
                <Container header={<Header variant="h2">Automatic rotation (simulated)</Header>}>
                  <SpaceBetween size="m">
                    <Checkbox
                      checked={enableRotation}
                      onChange={({ detail }) => setEnableRotation(detail.checked)}
                      description="Simulates AWSCURRENT / AWSPREVIOUS version rotation metadata with zero external Lambda invocation."
                    >
                      Enable simulated automatic rotation
                    </Checkbox>
                    {enableRotation && (
                      <FormField label="Rotate every (days)">
                        <Input
                          type="number"
                          value={rotationDays}
                          onChange={({ detail }) => setRotationDays(detail.value)}
                        />
                      </FormField>
                    )}
                  </SpaceBetween>
                </Container>
              ),
            },
            {
              title: 'Review & store',
              description: 'Confirm your secret settings before storing.',
              content: (
                <Container header={<Header variant="h2">Review</Header>}>
                  <KeyValuePairs
                    columns={2}
                    items={[
                      { label: 'Secret name', value: name || '— (required)' },
                      { label: 'Region', value: region },
                      {
                        label: 'Secret type',
                        value:
                          secretType === 'database'
                            ? `Database credentials (${dbEngine})`
                            : valueMode === 'kv'
                            ? `Key/value (${kvPairs.filter((p) => p.key.trim()).length} keys)`
                            : 'Plaintext',
                      },
                      { label: 'Encryption key', value: kmsKeyId || 'aws/secretsmanager (default)' },
                      {
                        label: 'Rotation',
                        value: enableRotation ? `Simulated every ${rotationDays} days` : 'Disabled',
                      },
                      { label: 'Description', value: description || '—' },
                    ]}
                  />
                </Container>
              ),
            },
          ]}
        />
      </SpaceBetween>
    </ContentLayout>
  );
}
