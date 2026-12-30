import { useCallback, useEffect, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Checkbox from '@cloudscape-design/components/checkbox';
import ColumnLayout from '@cloudscape-design/components/column-layout';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import Modal from '@cloudscape-design/components/modal';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Spinner from '@cloudscape-design/components/spinner';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import { api } from '../../api/client';
import type {
  AccessDeniedDetail,
  IamAccountAliasResponse,
  IamPasswordPolicy,
  IamPasswordPolicyResponse,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { formatAccountId, useConsole } from '../../state/ConsoleContext';
import {
  copyToClipboard,
  getErrorMessage,
  isAccessDeniedError,
  validateAccountAlias,
} from './iamUtils';

const DEFAULT_POLICY: IamPasswordPolicy = {
  MinimumPasswordLength: 8,
  RequireSymbols: false,
  RequireNumbers: false,
  RequireUppercaseCharacters: false,
  RequireLowercaseCharacters: false,
  AllowUsersToChangePassword: true,
  MaxPasswordAge: null,
  PasswordReusePrevention: null,
  HardExpiry: false,
};

export default function IamAccountSettingsPage() {
  const { accountId, activePrincipal, addFlash, refreshNonce, bumpRefresh } = useConsole();

  const [loading, setLoading] = useState(false);
  const [aliasDenied, setAliasDenied] = useState<AccessDeniedDetail | null>(null);
  const [policyDenied, setPolicyDenied] = useState<AccessDeniedDetail | null>(null);
  const [aliasError, setAliasError] = useState<string | null>(null);
  const [policyLoadError, setPolicyLoadError] = useState<string | null>(null);

  // Account alias state
  const [currentAlias, setCurrentAlias] = useState<string | null>(null);
  const [aliasInput, setAliasInput] = useState('');
  const [aliasValidation, setAliasValidation] = useState<string | undefined>(undefined);
  const [savingAlias, setSavingAlias] = useState(false);
  const [deleteAliasOpen, setDeleteAliasOpen] = useState(false);
  const [deletingAlias, setDeletingAlias] = useState(false);

  // Password policy state
  const [policyConfigured, setPolicyConfigured] = useState(false);
  const [minLength, setMinLength] = useState('8');
  const [requireSymbols, setRequireSymbols] = useState(false);
  const [requireNumbers, setRequireNumbers] = useState(false);
  const [requireUppercase, setRequireUppercase] = useState(false);
  const [requireLowercase, setRequireLowercase] = useState(false);
  const [allowUsersChange, setAllowUsersChange] = useState(true);
  const [maxPasswordAge, setMaxPasswordAge] = useState('');
  const [reusePrevention, setReusePrevention] = useState('');
  const [hardExpiry, setHardExpiry] = useState(false);
  const [policyFormError, setPolicyFormError] = useState<string | null>(null);
  const [savingPolicy, setSavingPolicy] = useState(false);
  const [resetPolicyOpen, setResetPolicyOpen] = useState(false);
  const [resettingPolicy, setResettingPolicy] = useState(false);

  const reqRef = useRef(0);

  const applyPolicyToForm = (policy: IamPasswordPolicy | null) => {
    const p = policy ?? DEFAULT_POLICY;
    setMinLength(String(p.MinimumPasswordLength ?? 8));
    setRequireSymbols(Boolean(p.RequireSymbols));
    setRequireNumbers(Boolean(p.RequireNumbers));
    setRequireUppercase(Boolean(p.RequireUppercaseCharacters));
    setRequireLowercase(Boolean(p.RequireLowercaseCharacters));
    setAllowUsersChange(Boolean(p.AllowUsersToChangePassword));
    setMaxPasswordAge(
      typeof p.MaxPasswordAge === 'number' && p.MaxPasswordAge > 0 ? String(p.MaxPasswordAge) : ''
    );
    setReusePrevention(
      typeof p.PasswordReusePrevention === 'number' && p.PasswordReusePrevention > 0
        ? String(p.PasswordReusePrevention)
        : ''
    );
    setHardExpiry(Boolean(p.HardExpiry));
  };

  // Clear state cleanly on principal switch
  useEffect(() => {
    reqRef.current += 1;
    setLoading(false);
    setSavingAlias(false);
    setDeletingAlias(false);
    setSavingPolicy(false);
    setResettingPolicy(false);
    setAliasDenied(null);
    setPolicyDenied(null);
    setAliasError(null);
    setPolicyLoadError(null);
    setAliasValidation(undefined);
    setPolicyFormError(null);
    setCurrentAlias(null);
    setAliasInput('');
    setPolicyConfigured(false);
    applyPolicyToForm(null);
    setDeleteAliasOpen(false);
    setResetPolicyOpen(false);
  }, [activePrincipal.arn]);

  const loadSettings = useCallback(async () => {
    const reqId = ++reqRef.current;
    setLoading(true);
    setAliasDenied(null);
    setPolicyDenied(null);
    setAliasError(null);
    setPolicyLoadError(null);
    setAliasValidation(undefined);
    setPolicyFormError(null);

    const [aliasRes, policyRes] = await Promise.allSettled([
      api.get<IamAccountAliasResponse>('/api/services/iam/account-alias'),
      api.get<IamPasswordPolicyResponse>('/api/services/iam/password-policy'),
    ]);

    if (reqId !== reqRef.current) return;

    if (aliasRes.status === 'fulfilled') {
      const alias = aliasRes.value.alias || (aliasRes.value.aliases?.[0] ?? null);
      setCurrentAlias(alias);
      setAliasInput(alias || '');
    } else {
      const err: unknown = aliasRes.reason;
      setCurrentAlias(null);
      if (isAccessDeniedError(err) && err.denied) {
        setAliasDenied(err.denied);
      } else {
        setAliasError(getErrorMessage(err, 'Failed to load account alias.'));
      }
    }

    if (policyRes.status === 'fulfilled') {
      setPolicyConfigured(Boolean(policyRes.value.configured));
      applyPolicyToForm(policyRes.value.policy);
    } else {
      const err: unknown = policyRes.reason;
      setPolicyConfigured(false);
      applyPolicyToForm(null);
      if (isAccessDeniedError(err) && err.denied) {
        setPolicyDenied(err.denied);
      } else {
        setPolicyLoadError(getErrorMessage(err, 'Failed to load password policy.'));
      }
    }

    setLoading(false);
  }, []);

  useEffect(() => {
    void loadSettings();
  }, [loadSettings, refreshNonce, activePrincipal.arn]);

  const handleSaveAlias = async () => {
    const err = validateAccountAlias(aliasInput);
    setAliasValidation(err);
    if (err) return;

    const reqId = reqRef.current;
    setSavingAlias(true);
    setAliasDenied(null);
    setAliasError(null);
    try {
      const trimmed = aliasInput.trim();
      await api.put('/api/services/iam/account-alias', { alias: trimmed });
      if (reqId !== reqRef.current) return;
      setSavingAlias(false);
      setCurrentAlias(trimmed);
      setAliasInput(trimmed);
      addFlash({
        type: 'success',
        header: 'Account alias updated',
        content: `Account alias set to "${trimmed}".`,
      });
      bumpRefresh();
    } catch (e: unknown) {
      if (reqId !== reqRef.current) return;
      if (isAccessDeniedError(e) && e.denied) {
        setAliasDenied(e.denied);
      } else {
        setAliasError(getErrorMessage(e, 'Failed to update account alias.'));
      }
    } finally {
      if (reqId === reqRef.current) setSavingAlias(false);
    }
  };

  const handleDeleteAlias = async () => {
    const reqId = reqRef.current;
    setDeletingAlias(true);
    setAliasDenied(null);
    setAliasError(null);
    try {
      await api.delete('/api/services/iam/account-alias');
      if (reqId !== reqRef.current) return;
      setDeletingAlias(false);
      setCurrentAlias(null);
      setAliasInput('');
      setDeleteAliasOpen(false);
      addFlash({
        type: 'success',
        header: 'Account alias deleted',
        content: 'Sign-in URL reverted to the synthetic account ID.',
      });
      bumpRefresh();
    } catch (e: unknown) {
      if (reqId !== reqRef.current) return;
      if (isAccessDeniedError(e) && e.denied) {
        setDeleteAliasOpen(false);
        setAliasDenied(e.denied);
      } else {
        setAliasError(getErrorMessage(e, 'Failed to delete account alias.'));
      }
    } finally {
      if (reqId === reqRef.current) setDeletingAlias(false);
    }
  };

  const handleSavePolicy = async () => {
    setPolicyFormError(null);
    setPolicyDenied(null);

    const parsedLen = Number(minLength);
    if (!Number.isInteger(parsedLen) || parsedLen < 6 || parsedLen > 128) {
      setPolicyFormError('Minimum password length must be a whole number between 6 and 128.');
      return;
    }

    const payload: IamPasswordPolicy = {
      MinimumPasswordLength: parsedLen,
      RequireSymbols: requireSymbols,
      RequireNumbers: requireNumbers,
      RequireUppercaseCharacters: requireUppercase,
      RequireLowercaseCharacters: requireLowercase,
      AllowUsersToChangePassword: allowUsersChange,
      HardExpiry: hardExpiry,
    };

    const trimmedAge = maxPasswordAge.trim();
    if (trimmedAge) {
      const parsedAge = Number(trimmedAge);
      if (!Number.isInteger(parsedAge) || parsedAge < 1 || parsedAge > 1095) {
        setPolicyFormError('Maximum password age must be a whole number between 1 and 1095 days.');
        return;
      }
      payload.MaxPasswordAge = parsedAge;
    }

    const trimmedReuse = reusePrevention.trim();
    if (trimmedReuse) {
      const parsedReuse = Number(trimmedReuse);
      if (!Number.isInteger(parsedReuse) || parsedReuse < 1 || parsedReuse > 24) {
        setPolicyFormError(
          'Password reuse prevention must be a whole number between 1 and 24 passwords.'
        );
        return;
      }
      payload.PasswordReusePrevention = parsedReuse;
    }

    const reqId = reqRef.current;
    setSavingPolicy(true);
    try {
      await api.put('/api/services/iam/password-policy', payload);
      if (reqId !== reqRef.current) return;
      setSavingPolicy(false);
      setPolicyConfigured(true);
      addFlash({
        type: 'success',
        header: 'Password policy saved',
        content: 'Updated the account IAM password policy.',
      });
      bumpRefresh();
    } catch (e: unknown) {
      if (reqId !== reqRef.current) return;
      if (isAccessDeniedError(e) && e.denied) {
        setPolicyDenied(e.denied);
      } else {
        setPolicyFormError(getErrorMessage(e, 'Failed to save password policy.'));
      }
    } finally {
      if (reqId === reqRef.current) setSavingPolicy(false);
    }
  };

  const handleResetPolicy = async () => {
    const reqId = reqRef.current;
    setResettingPolicy(true);
    setPolicyDenied(null);
    setPolicyFormError(null);
    try {
      await api.delete('/api/services/iam/password-policy');
      if (reqId !== reqRef.current) return;
      setResettingPolicy(false);
      setPolicyConfigured(false);
      applyPolicyToForm(null);
      setResetPolicyOpen(false);
      addFlash({
        type: 'success',
        header: 'Password policy reset',
        content: 'Deleted custom password policy and reverted to default settings.',
      });
      bumpRefresh();
    } catch (e: unknown) {
      if (reqId !== reqRef.current) return;
      if (isAccessDeniedError(e) && e.denied) {
        setResetPolicyOpen(false);
        setPolicyDenied(e.denied);
      } else {
        setPolicyFormError(getErrorMessage(e, 'Failed to reset password policy.'));
      }
    } finally {
      if (reqId === reqRef.current) setResettingPolicy(false);
    }
  };

  const signInUrl = `https://${currentAlias || accountId}.signin.aws.amazon.com/console`;

  const handleCopy = async (label: string, text: string) => {
    try {
      await copyToClipboard(text);
      addFlash({ type: 'info', content: `Copied ${label}.` });
    } catch (e: unknown) {
      addFlash({
        type: 'error',
        header: 'Copy failed',
        content: getErrorMessage(e, 'Could not copy value.'),
      });
    }
  };

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description="Global service — Manage your synthetic AWS account alias and IAM password policy."
          actions={
            <Button iconName="refresh" loading={loading} onClick={() => void loadSettings()}>
              Refresh
            </Button>
          }
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="iam" size={28} />
            <span>Account settings</span>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="l">
        {/* Account Alias Card */}
        <Container
          header={
            <Header
              variant="h2"
              description={`Account ID: ${formatAccountId(accountId)} — Customize the synthetic console sign-in URL.`}
              actions={
                currentAlias ? (
                  <Button onClick={() => setDeleteAliasOpen(true)}>Delete alias</Button>
                ) : undefined
              }
            >
              Account alias
            </Header>
          }
        >
          {loading ? (
            <Spinner />
          ) : (
            <SpaceBetween size="m">
              {aliasDenied && <AccessDeniedAlert denied={aliasDenied} />}
              {aliasError && <Alert type="error">{aliasError}</Alert>}

              <ColumnLayout columns={2} variant="text-grid">
                <div>
                  <Box variant="awsui-key-label">Current alias</Box>
                  <Box>
                    {currentAlias ? (
                      <strong>{currentAlias}</strong>
                    ) : (
                      <StatusIndicator type="info">Not configured</StatusIndicator>
                    )}
                  </Box>
                </div>
                <div>
                  <Box variant="awsui-key-label">Synthetic sign-in URL</Box>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                    <code style={{ fontSize: 12, wordBreak: 'break-all' }}>{signInUrl}</code>
                    <Button
                      variant="icon"
                      iconName="copy"
                      ariaLabel="Copy sign-in URL"
                      onClick={() => void handleCopy('sign-in URL', signInUrl)}
                    />
                  </div>
                </div>
              </ColumnLayout>

              <FormField
                label={currentAlias ? 'Update account alias' : 'Create account alias'}
                description="3–63 characters: lowercase letters, digits, and single hyphens. Must start and end with a letter or digit."
                errorText={aliasValidation}
              >
                <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'flex-start' }}>
                  <div style={{ flex: '1 1 280px', maxWidth: 420 }}>
                    <Input
                      value={aliasInput}
                      onChange={({ detail }) => {
                        setAliasInput(detail.value);
                        if (aliasValidation) setAliasValidation(undefined);
                      }}
                      placeholder="my-synthetic-org"
                    />
                  </div>
                  <Button
                    variant="primary"
                    loading={savingAlias}
                    onClick={() => void handleSaveAlias()}
                  >
                    Save alias
                  </Button>
                </div>
              </FormField>
            </SpaceBetween>
          )}
        </Container>

        {/* Password Policy Card */}
        <Container
          header={
            <Header
              variant="h2"
              description="Define complexity, rotation, and reuse requirements for IAM user console passwords."
              actions={
                <SpaceBetween direction="horizontal" size="xs">
                  <Button
                    disabled={!policyConfigured}
                    onClick={() => setResetPolicyOpen(true)}
                  >
                    Reset to default
                  </Button>
                  <Button
                    variant="primary"
                    loading={savingPolicy}
                    onClick={() => void handleSavePolicy()}
                  >
                    Save changes
                  </Button>
                </SpaceBetween>
              }
            >
              Password policy
            </Header>
          }
        >
          {loading ? (
            <Spinner />
          ) : (
            <SpaceBetween size="m">
              {policyDenied && <AccessDeniedAlert denied={policyDenied} />}
              {policyLoadError && <Alert type="error">{policyLoadError}</Alert>}
              {policyFormError && <Alert type="error">{policyFormError}</Alert>}

              <Box>
                {policyConfigured ? (
                  <StatusIndicator type="success">
                    Custom account password policy active
                  </StatusIndicator>
                ) : (
                  <StatusIndicator type="warning">
                    Using default policy (no custom password policy configured)
                  </StatusIndicator>
                )}
              </Box>

              <ColumnLayout columns={2} variant="text-grid">
                <FormField
                  label="Minimum password length"
                  description="Must be between 6 and 128 characters."
                >
                  <Input
                    type="number"
                    inputMode="numeric"
                    value={minLength}
                    onChange={({ detail }) => setMinLength(detail.value)}
                  />
                </FormField>

                <FormField
                  label="Password expiration (days)"
                  description="Optional (1–1095 days). Leave blank for no expiration."
                >
                  <Input
                    type="number"
                    inputMode="numeric"
                    value={maxPasswordAge}
                    onChange={({ detail }) => setMaxPasswordAge(detail.value)}
                    placeholder="Optional"
                  />
                </FormField>

                <FormField
                  label="Password reuse prevention"
                  description="Optional (1–24 previous passwords). Leave blank to disable."
                >
                  <Input
                    type="number"
                    inputMode="numeric"
                    value={reusePrevention}
                    onChange={({ detail }) => setReusePrevention(detail.value)}
                    placeholder="Optional"
                  />
                </FormField>
              </ColumnLayout>

              <FormField label="Password strength requirements">
                <SpaceBetween size="xs">
                  <Checkbox
                    checked={requireUppercase}
                    onChange={({ detail }) => setRequireUppercase(detail.checked)}
                  >
                    Require at least one uppercase letter (A–Z)
                  </Checkbox>
                  <Checkbox
                    checked={requireLowercase}
                    onChange={({ detail }) => setRequireLowercase(detail.checked)}
                  >
                    Require at least one lowercase letter (a–z)
                  </Checkbox>
                  <Checkbox
                    checked={requireNumbers}
                    onChange={({ detail }) => setRequireNumbers(detail.checked)}
                  >
                    Require at least one number (0–9)
                  </Checkbox>
                  <Checkbox
                    checked={requireSymbols}
                    onChange={({ detail }) => setRequireSymbols(detail.checked)}
                  >
                    Require at least one non-alphanumeric character (! @ # $ % ^ &amp; * ( ) _ + - = [ ] {'{ }'} | &apos;)
                  </Checkbox>
                  <Checkbox
                    checked={allowUsersChange}
                    onChange={({ detail }) => setAllowUsersChange(detail.checked)}
                  >
                    Allow users to change their own password
                  </Checkbox>
                  <Checkbox
                    checked={hardExpiry}
                    onChange={({ detail }) => setHardExpiry(detail.checked)}
                  >
                    Password expiration requires administrator reset (hard expiry)
                  </Checkbox>
                </SpaceBetween>
              </FormField>
            </SpaceBetween>
          )}
        </Container>
      </SpaceBetween>

      {/* Delete alias modal */}
      <Modal
        visible={deleteAliasOpen}
        onDismiss={() => setDeleteAliasOpen(false)}
        header="Delete account alias"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button variant="link" onClick={() => setDeleteAliasOpen(false)}>
                Cancel
              </Button>
              <Button
                variant="primary"
                loading={deletingAlias}
                onClick={() => void handleDeleteAlias()}
              >
                Delete alias
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <Box>
          Delete account alias <strong>{currentAlias}</strong>? The synthetic sign-in URL will
          revert to using account ID <code>{accountId}</code>.
        </Box>
      </Modal>

      {/* Reset password policy modal */}
      <Modal
        visible={resetPolicyOpen}
        onDismiss={() => setResetPolicyOpen(false)}
        header="Reset password policy to default"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button variant="link" onClick={() => setResetPolicyOpen(false)}>
                Cancel
              </Button>
              <Button
                variant="primary"
                loading={resettingPolicy}
                onClick={() => void handleResetPolicy()}
              >
                Reset policy
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <Box>
          This deletes the custom IAM account password policy and restores the default AWS IAM
          settings.
        </Box>
      </Modal>
    </ContentLayout>
  );
}
