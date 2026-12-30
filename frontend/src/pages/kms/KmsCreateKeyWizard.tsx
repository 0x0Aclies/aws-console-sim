import { useEffect, useMemo, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import KeyValuePairs from '@cloudscape-design/components/key-value-pairs';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Wizard from '@cloudscape-design/components/wizard';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type { AccessDeniedDetail } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import JsonPolicyEditor from '../../components/JsonPolicyEditor';
import ServiceIcon from '../../components/ServiceIcon';
import { formatAccountId, useConsole } from '../../state/ConsoleContext';

const ALIAS_RE = /^alias\/[A-Za-z0-9/_-]+$/;

export default function KmsCreateKeyWizard() {
  const navigate = useNavigate();
  const { region, accountId, activePrincipal, addFlash, bumpRefresh } = useConsole();

  const [step, setStep] = useState(0);
  const [keyType] = useState<'symmetric'>('symmetric');
  const [keyUsage] = useState<'encrypt_decrypt'>('encrypt_decrypt');

  const [alias, setAlias] = useState('alias/my-app-key');
  const [description, setDescription] = useState('');

  const [policyJson, setPolicyJson] = useState(() =>
    JSON.stringify(
      {
        Version: '2012-10-17',
        Id: 'key-default-1',
        Statement: [
          {
            Sid: 'Enable IAM User Permissions',
            Effect: 'Allow',
            Principal: { AWS: `arn:aws:iam::${accountId}:root` },
            Action: 'kms:*',
            Resource: '*',
          },
        ],
      },
      null,
      2
    )
  );

  const [submitting, setSubmitting] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [stepError, setStepError] = useState<string | null>(null);

  useEffect(() => {
    setDenied(null);
    setStepError(null);
  }, [region, activePrincipal.arn]);

  const parsedPolicy = useMemo(() => {
    try {
      const p = JSON.parse(policyJson);
      if (typeof p === 'object' && p !== null && !Array.isArray(p)) return p;
      return null;
    } catch {
      return null;
    }
  }, [policyJson]);

  const normalizedAlias = alias.trim()
    ? alias.trim().startsWith('alias/')
      ? alias.trim()
      : `alias/${alias.trim()}`
    : '';
  const isAliasValid = !normalizedAlias || ALIAS_RE.test(normalizedAlias);

  const handleNavigate = (requested: number) => {
    setStepError(null);
    if (requested >= 2 && !isAliasValid) {
      setStepError('Alias must match alias/<name> using only letters, digits, /, _, or -.');
      return;
    }
    if (requested >= 3 && !parsedPolicy) {
      setStepError('Key policy must be valid JSON before proceeding.');
      return;
    }
    setStep(requested);
  };

  const handleSubmit = async () => {
    setStepError(null);
    setDenied(null);
    if (!isAliasValid) {
      setStep(1);
      setStepError('Alias must match alias/<name> using only letters, digits, /, _, or -.');
      return;
    }
    if (!parsedPolicy) {
      setStep(2);
      setStepError('Key policy must be valid JSON.');
      return;
    }
    setSubmitting(true);
    try {
      const created = await api.post<{ keyId: string; arn: string }>('/api/services/kms/keys', {
        alias: normalizedAlias,
        description: description.trim(),
        policy: parsedPolicy,
      });
      addFlash({
        type: 'success',
        header: 'KMS key created',
        content: `Created key ${normalizedAlias || created.keyId} in ${region}.`,
      });
      bumpRefresh();
      navigate('/kms');
    } catch (e: any) {
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else addFlash({ type: 'error', header: 'Failed to create KMS key', content: e?.message || 'Error' });
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Create a customer-managed AWS KMS key with alias and key policy.`}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="kms" size={28} />
            <span>Create key</span>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="m">
        {denied && <AccessDeniedAlert denied={denied} />}
        {stepError && <Alert type="error">{stepError}</Alert>}

        <Wizard
          activeStepIndex={step}
          isLoadingNextStep={submitting}
          onNavigate={({ detail }) => handleNavigate(detail.requestedStepIndex)}
          onCancel={() => navigate('/kms')}
          onSubmit={handleSubmit}
          i18nStrings={{
            stepNumberLabel: (n) => `Step ${n}`,
            collapsedStepsLabel: (n, total) => `Step ${n} of ${total}`,
            cancelButton: 'Cancel',
            previousButton: 'Previous',
            nextButton: 'Next',
            submitButton: 'Finish',
          }}
          steps={[
            {
              title: 'Configure key',
              description: 'Choose the key type and cryptographic usage.',
              content: (
                <SpaceBetween size="l">
                  <Container header={<Header variant="h2">Key type</Header>}>
                    <div className="sim-radio-card-grid">
                      <button type="button" className="sim-radio-card is-selected">
                        <span className="sim-radio-dot" aria-hidden="true" />
                        <span className="sim-radio-card-body">
                          <span className="sim-radio-card-title">Symmetric</span>
                          <span className="sim-radio-card-desc">
                            A single encryption key that is used for both encrypt and decrypt operations.
                          </span>
                        </span>
                      </button>

                      <button type="button" className="sim-radio-card" disabled>
                        <span className="sim-radio-dot" aria-hidden="true" />
                        <span className="sim-radio-card-body">
                          <span className="sim-radio-card-title">
                            <span>Asymmetric</span>
                            <span className="sim-preview-tag">Preview</span>
                          </span>
                          <span className="sim-radio-card-desc">
                            A public and private key pair for signing or asymmetric encryption (not modeled locally).
                          </span>
                        </span>
                      </button>
                    </div>
                  </Container>

                  <Container header={<Header variant="h2">Key usage</Header>}>
                    <div className="sim-radio-card-grid">
                      <button type="button" className="sim-radio-card is-selected">
                        <span className="sim-radio-dot" aria-hidden="true" />
                        <span className="sim-radio-card-body">
                          <span className="sim-radio-card-title">Encrypt and decrypt</span>
                          <span className="sim-radio-card-desc">
                            Encrypt and decrypt data using the symmetric KMS key.
                          </span>
                        </span>
                      </button>

                      <button type="button" className="sim-radio-card" disabled>
                        <span className="sim-radio-dot" aria-hidden="true" />
                        <span className="sim-radio-card-body">
                          <span className="sim-radio-card-title">
                            <span>Generate and verify MAC</span>
                            <span className="sim-preview-tag">Preview</span>
                          </span>
                          <span className="sim-radio-card-desc">
                            HMAC generation and verification (not modeled in this sandbox).
                          </span>
                        </span>
                      </button>
                    </div>
                  </Container>
                </SpaceBetween>
              ),
            },
            {
              title: 'Add labels',
              description: 'Provide a friendly alias and description for this key.',
              content: (
                <Container header={<Header variant="h2">Alias and description</Header>}>
                  <SpaceBetween size="m">
                    <FormField
                      label="Alias"
                      description="Prefix alias/ will be added automatically if omitted."
                      errorText={
                        alias.trim() && !isAliasValid
                          ? 'Use only letters, digits, /, _, or - (must match ^alias/[A-Za-z0-9/_-]+$).'
                          : undefined
                      }
                    >
                      <Input
                        value={alias}
                        onChange={({ detail }) => {
                          setAlias(detail.value);
                          if (stepError) setStepError(null);
                        }}
                        placeholder="alias/my-app-key"
                      />
                    </FormField>

                    <FormField label="Description (optional)">
                      <Input
                        value={description}
                        onChange={({ detail }) => setDescription(detail.value)}
                        placeholder="Symmetric encryption key for local sandbox testing"
                      />
                    </FormField>
                  </SpaceBetween>
                </Container>
              ),
            },
            {
              title: 'Edit key policy',
              description: 'Define the resource-based policy that governs access to this KMS key.',
              content: (
                <Container header={<Header variant="h2">Key policy (JSON)</Header>}>
                  <JsonPolicyEditor
                    value={policyJson}
                    onChange={setPolicyJson}
                    label="Default key policy"
                    height="320px"
                  />
                </Container>
              ),
            },
            {
              title: 'Review & finish',
              description: 'Confirm your KMS key settings and create the key.',
              content: (
                <SpaceBetween size="m">
                  <Container header={<Header variant="h2">Key configuration</Header>}>
                    <KeyValuePairs
                      columns={2}
                      items={[
                        { label: 'Region', value: <code>{region}</code> },
                        { label: 'Account ID', value: <code>{formatAccountId(accountId)}</code> },
                        { label: 'Key type', value: keyType === 'symmetric' ? 'Symmetric' : 'Asymmetric' },
                        {
                          label: 'Key usage',
                          value:
                            keyUsage === 'encrypt_decrypt'
                              ? 'ENCRYPT_DECRYPT'
                              : 'GENERATE_VERIFY_MAC',
                        },
                        { label: 'Alias', value: normalizedAlias || 'None' },
                        { label: 'Description', value: description.trim() || '-' },
                      ]}
                    />
                  </Container>

                  <Container header={<Header variant="h2">Key policy preview</Header>}>
                    <pre className="sim-log-pre">
                      {parsedPolicy ? JSON.stringify(parsedPolicy, null, 2) : 'Invalid JSON'}
                    </pre>
                  </Container>
                </SpaceBetween>
              ),
            },
          ]}
        />
      </SpaceBetween>
    </ContentLayout>
  );
}
