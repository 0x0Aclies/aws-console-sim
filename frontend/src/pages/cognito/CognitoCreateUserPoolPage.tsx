import { useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Checkbox from '@cloudscape-design/components/checkbox';
import ColumnLayout from '@cloudscape-design/components/column-layout';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import KeyValuePairs from '@cloudscape-design/components/key-value-pairs';
import RadioGroup from '@cloudscape-design/components/radio-group';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Wizard from '@cloudscape-design/components/wizard';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type { AccessDeniedDetail, CognitoUserPool } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';

type PasswordMode = 'defaults' | 'custom';
type MfaMode = 'OFF' | 'OPTIONAL' | 'ON';

function getErrorMessage(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message) return err.message;
  return fallback;
}

export default function CognitoCreateUserPoolPage() {
  const navigate = useNavigate();
  const { region, activePrincipal, addFlash, bumpRefresh } = useConsole();

  const [step, setStep] = useState(0);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  // Step 1: Sign-in experience
  const [poolName, setPoolName] = useState('');
  // Modeled-only sign-in options (not accepted by local CreateUserPoolReq)
  const [signInUsername, setSignInUsername] = useState(true);
  const [signInEmail, setSignInEmail] = useState(false);
  const [signInPhone, setSignInPhone] = useState(false);

  // Step 2: Security requirements (PasswordPolicy IS sent to API; MFA is modeled preview)
  const [passwordMode, setPasswordMode] = useState<PasswordMode>('defaults');
  const [minLength, setMinLength] = useState('8');
  const [requireUpper, setRequireUpper] = useState(true);
  const [requireLower, setRequireLower] = useState(true);
  const [requireNumbers, setRequireNumbers] = useState(true);
  const [requireSymbols, setRequireSymbols] = useState(true);
  const [tempValidityDays, setTempValidityDays] = useState('7');
  const [mfaMode, setMfaMode] = useState<MfaMode>('OFF');

  // Step 3: Sign-up experience (autoVerifiedAttributes IS sent; self-registration is modeled preview)
  const [enableSelfSignUp, setEnableSelfSignUp] = useState(true);
  const [autoVerifyEmail, setAutoVerifyEmail] = useState(true);
  const [autoVerifyPhone, setAutoVerifyPhone] = useState(false);

  const contextGenRef = useRef(0);

  useEffect(() => {
    contextGenRef.current += 1;
    setDenied(null);
    setFormError(null);
    setSubmitting(false);
  }, [region, activePrincipal.arn]);

  const parsedMinLength = Number(minLength);
  const parsedTempDays = Number(tempValidityDays);

  const minLengthError =
    passwordMode === 'custom' &&
    (!Number.isInteger(parsedMinLength) || parsedMinLength < 6 || parsedMinLength > 99)
      ? 'Minimum length must be an integer between 6 and 99.'
      : undefined;

  const tempDaysError =
    passwordMode === 'custom' &&
    (!Number.isInteger(parsedTempDays) || parsedTempDays < 0 || parsedTempDays > 365)
      ? 'Temporary password validity must be an integer between 0 and 365 days.'
      : undefined;

  const autoVerifiedAttributes = useMemo(() => {
    const attrs: string[] = [];
    if (autoVerifyEmail) attrs.push('email');
    if (autoVerifyPhone) attrs.push('phone_number');
    return attrs;
  }, [autoVerifyEmail, autoVerifyPhone]);

  const signInOptionsSummary = useMemo(() => {
    const opts: string[] = [];
    if (signInUsername) opts.push('User name');
    if (signInEmail) opts.push('Email');
    if (signInPhone) opts.push('Phone number');
    return opts.length ? opts.join(', ') : 'None selected';
  }, [signInUsername, signInEmail, signInPhone]);

  const passwordPolicyPayload = useMemo(() => {
    if (passwordMode === 'defaults') {
      return {
        PasswordPolicy: {
          MinimumLength: 8,
          RequireUppercase: true,
          RequireLowercase: true,
          RequireNumbers: true,
          RequireSymbols: true,
          TemporaryPasswordValidityDays: 7,
        },
      };
    }
    return {
      PasswordPolicy: {
        MinimumLength: parsedMinLength,
        RequireUppercase: requireUpper,
        RequireLowercase: requireLower,
        RequireNumbers: requireNumbers,
        RequireSymbols: requireSymbols,
        TemporaryPasswordValidityDays: parsedTempDays,
      },
    };
  }, [
    passwordMode,
    parsedMinLength,
    requireUpper,
    requireLower,
    requireNumbers,
    requireSymbols,
    parsedTempDays,
  ]);

  const handleNavigate = (requestedStepIndex: number) => {
    setFormError(null);
    if (requestedStepIndex > step) {
      if (step === 0) {
        if (!poolName.trim()) {
          setFormError('User pool name is required.');
          return;
        }
        if (poolName.trim().length > 128) {
          setFormError('User pool name must be 128 characters or fewer.');
          return;
        }
      }
      if (step === 1 && passwordMode === 'custom') {
        if (!Number.isInteger(parsedMinLength) || parsedMinLength < 6 || parsedMinLength > 99) {
          setFormError('Password minimum length must be an integer between 6 and 99.');
          return;
        }
        if (!Number.isInteger(parsedTempDays) || parsedTempDays < 0 || parsedTempDays > 365) {
          setFormError('Temporary password validity must be an integer between 0 and 365 days.');
          return;
        }
      }
    }
    setStep(requestedStepIndex);
  };

  const handleSubmit = async () => {
    const trimmedName = poolName.trim();
    if (!trimmedName) {
      setFormError('User pool name is required.');
      setStep(0);
      return;
    }
    if (trimmedName.length > 128) {
      setFormError('User pool name must be 128 characters or fewer.');
      setStep(0);
      return;
    }
    if (passwordMode === 'custom') {
      if (!Number.isInteger(parsedMinLength) || parsedMinLength < 6 || parsedMinLength > 99) {
        setFormError('Password minimum length must be an integer between 6 and 99.');
        setStep(1);
        return;
      }
      if (!Number.isInteger(parsedTempDays) || parsedTempDays < 0 || parsedTempDays > 365) {
        setFormError('Temporary password validity must be an integer between 0 and 365 days.');
        setStep(1);
        return;
      }
    }

    const ctxGen = contextGenRef.current;
    setSubmitting(true);
    setDenied(null);
    setFormError(null);
    try {
      const created = await api.post<CognitoUserPool>('/api/services/cognito/pools', {
        poolName: trimmedName,
        autoVerifiedAttributes:
          autoVerifiedAttributes.length > 0 ? autoVerifiedAttributes : undefined,
        policies: passwordPolicyPayload,
      });
      if (ctxGen !== contextGenRef.current) return;
      addFlash({
        type: 'success',
        header: 'User pool created',
        content: `Created user pool ${created.name} (${created.id}).`,
      });
      bumpRefresh();
      navigate(`/cognito/user-pools/${encodeURIComponent(created.id)}`);
    } catch (e: unknown) {
      if (ctxGen !== contextGenRef.current) return;
      if (e instanceof ApiError && e.denied) {
        setDenied(e.denied);
      } else {
        setFormError(getErrorMessage(e, 'Failed to create user pool.'));
      }
    } finally {
      if (ctxGen === contextGenRef.current) {
        setSubmitting(false);
      }
    }
  };

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Configure authentication, password policy, and attribute verification for a new Amazon Cognito user pool.`}
          actions={
            <Button
              wrapText={false}
              onClick={() => navigate('/cognito/user-pools')}
            >
              Back to user pools
            </Button>
          }
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="cognito" size={28} />
            <span>Create user pool</span>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="m">
        {denied && <AccessDeniedAlert denied={denied} />}
        {formError && (
          <Alert type="error" header="Could not create user pool">
            {formError}
          </Alert>
        )}

        <Alert type="info" header="Local simulator contract">
          <code>POST /api/services/cognito/pools</code> persists <strong>poolName</strong>,{' '}
          <strong>policies.PasswordPolicy</strong>, and <strong>autoVerifiedAttributes</strong>.
          Sign-in identifier options, MFA configuration, and self-registration are shown as modeled
          AWS Console previews and are omitted from the API request.
        </Alert>

        <Wizard
          activeStepIndex={step}
          isLoadingNextStep={submitting}
          onNavigate={({ detail }) => handleNavigate(detail.requestedStepIndex)}
          onCancel={() => navigate('/cognito/user-pools')}
          onSubmit={() => void handleSubmit()}
          i18nStrings={{
            stepNumberLabel: (n) => `Step ${n}`,
            collapsedStepsLabel: (n, total) => `Step ${n} of ${total}`,
            cancelButton: 'Cancel',
            previousButton: 'Previous',
            nextButton: 'Next',
            submitButton: 'Create user pool',
          }}
          steps={[
            {
              title: 'Configure sign-in experience',
              description: 'Name the user pool and select how users sign in.',
              content: (
                <SpaceBetween size="m">
                  <Container header={<Header variant="h2">User pool identity</Header>}>
                    <FormField
                      label="User pool name"
                      constraintText="1–128 characters."
                    >
                      <Input
                        value={poolName}
                        onChange={({ detail }) => {
                          setPoolName(detail.value);
                          if (formError) setFormError(null);
                        }}
                        placeholder="app-users"
                      />
                    </FormField>
                  </Container>

                  <Container
                    header={
                      <Header
                        variant="h2"
                        description="Modeled preview only — omitted by the local CreateUserPool endpoint."
                        actions={<Badge color="grey">Not persisted</Badge>}
                      >
                        Cognito user pool sign-in options
                      </Header>
                    }
                  >
                    <SpaceBetween size="xs">
                      <Checkbox
                        checked={signInUsername}
                        onChange={({ detail }) => setSignInUsername(detail.checked)}
                      >
                        User name
                      </Checkbox>
                      <Checkbox
                        checked={signInEmail}
                        onChange={({ detail }) => setSignInEmail(detail.checked)}
                      >
                        Email
                      </Checkbox>
                      <Checkbox
                        checked={signInPhone}
                        onChange={({ detail }) => setSignInPhone(detail.checked)}
                      >
                        Phone number
                      </Checkbox>
                    </SpaceBetween>
                  </Container>
                </SpaceBetween>
              ),
            },
            {
              title: 'Configure security requirements',
              description: 'Define the password policy and review multi-factor authentication options.',
              content: (
                <SpaceBetween size="m">
                  <Container
                    header={
                      <Header
                        variant="h2"
                        description="Persisted via policies.PasswordPolicy on CreateUserPool."
                      >
                        Password policy
                      </Header>
                    }
                  >
                    <SpaceBetween size="m">
                      <RadioGroup
                        value={passwordMode}
                        onChange={({ detail }) => setPasswordMode(detail.value as PasswordMode)}
                        items={[
                          {
                            value: 'defaults',
                            label: 'Cognito defaults',
                            description:
                              'Minimum 8 characters, requires uppercase, lowercase, number, and special character; temp password valid 7 days.',
                          },
                          {
                            value: 'custom',
                            label: 'Custom',
                            description: 'Customize password length, complexity rules, and temporary password expiration.',
                          },
                        ]}
                      />

                      {passwordMode === 'custom' && (
                        <SpaceBetween size="m">
                          <ColumnLayout columns={2}>
                            <FormField
                              label="Password minimum length"
                              constraintText="Between 6 and 99 characters."
                              errorText={minLengthError}
                            >
                              <Input
                                type="number"
                                value={minLength}
                                onChange={({ detail }) => {
                                  setMinLength(detail.value);
                                  if (formError) setFormError(null);
                                }}
                              />
                            </FormField>

                            <FormField
                              label="Temporary password expiration (days)"
                              constraintText="Between 0 and 365 days."
                              errorText={tempDaysError}
                            >
                              <Input
                                type="number"
                                value={tempValidityDays}
                                onChange={({ detail }) => {
                                  setTempValidityDays(detail.value);
                                  if (formError) setFormError(null);
                                }}
                              />
                            </FormField>
                          </ColumnLayout>

                          <FormField label="Password requirements">
                            <ColumnLayout columns={2}>
                              <Checkbox
                                checked={requireNumbers}
                                onChange={({ detail }) => setRequireNumbers(detail.checked)}
                              >
                                Contains at least 1 number
                              </Checkbox>
                              <Checkbox
                                checked={requireSymbols}
                                onChange={({ detail }) => setRequireSymbols(detail.checked)}
                              >
                                Contains at least 1 special character
                              </Checkbox>
                              <Checkbox
                                checked={requireUpper}
                                onChange={({ detail }) => setRequireUpper(detail.checked)}
                              >
                                Contains at least 1 uppercase letter
                              </Checkbox>
                              <Checkbox
                                checked={requireLower}
                                onChange={({ detail }) => setRequireLower(detail.checked)}
                              >
                                Contains at least 1 lowercase letter
                              </Checkbox>
                            </ColumnLayout>
                          </FormField>
                        </SpaceBetween>
                      )}
                    </SpaceBetween>
                  </Container>

                  <Container
                    header={
                      <Header
                        variant="h2"
                        description="Modeled preview only — omitted by the local CreateUserPool endpoint."
                        actions={<Badge color="grey">Not persisted</Badge>}
                      >
                        Multi-factor authentication
                      </Header>
                    }
                  >
                    <RadioGroup
                      value={mfaMode}
                      onChange={({ detail }) => setMfaMode(detail.value as MfaMode)}
                      items={[
                        {
                          value: 'OFF',
                          label: 'No MFA',
                          description: 'Users sign in without a second factor.',
                        },
                        {
                          value: 'OPTIONAL',
                          label: 'Optional MFA',
                          description: 'Users can choose to enable MFA.',
                        },
                        {
                          value: 'ON',
                          label: 'Require MFA',
                          description: 'All users must configure and use MFA to sign in.',
                        },
                      ]}
                    />
                  </Container>
                </SpaceBetween>
              ),
            },
            {
              title: 'Configure sign-up experience',
              description: 'Choose self-registration preview and auto-verified user attributes.',
              content: (
                <SpaceBetween size="m">
                  <Container
                    header={
                      <Header
                        variant="h2"
                        description="Modeled preview only — omitted by the local CreateUserPool endpoint."
                        actions={<Badge color="grey">Not persisted</Badge>}
                      >
                        Self-service sign-up
                      </Header>
                    }
                  >
                    <Checkbox
                      checked={enableSelfSignUp}
                      onChange={({ detail }) => setEnableSelfSignUp(detail.checked)}
                    >
                      Enable self-registration
                    </Checkbox>
                  </Container>

                  <Container
                    header={
                      <Header
                        variant="h2"
                        description="Persisted via autoVerifiedAttributes on CreateUserPool."
                      >
                        Attribute verification
                      </Header>
                    }
                  >
                    <SpaceBetween size="xs">
                      <Checkbox
                        checked={autoVerifyEmail}
                        onChange={({ detail }) => setAutoVerifyEmail(detail.checked)}
                      >
                        Auto-verify email address (<code>email</code>)
                      </Checkbox>
                      <Checkbox
                        checked={autoVerifyPhone}
                        onChange={({ detail }) => setAutoVerifyPhone(detail.checked)}
                      >
                        Auto-verify phone number (<code>phone_number</code>)
                      </Checkbox>
                    </SpaceBetween>
                  </Container>
                </SpaceBetween>
              ),
            },
            {
              title: 'Review and create',
              description: 'Confirm which fields are sent to the API versus preview-only.',
              content: (
                <SpaceBetween size="m">
                  <Container header={<Header variant="h2">Sent to API (CreateUserPool)</Header>}>
                    <KeyValuePairs
                      columns={2}
                      items={[
                        { label: 'User pool name', value: poolName.trim() || '—' },
                        { label: 'Region', value: region },
                        {
                          label: 'Auto-verified attributes',
                          value: autoVerifiedAttributes.length
                            ? autoVerifiedAttributes.join(', ')
                            : 'None',
                        },
                        {
                          label: 'Password minimum length',
                          value: String(passwordPolicyPayload.PasswordPolicy.MinimumLength),
                        },
                        {
                          label: 'Complexity requirements',
                          value:
                            [
                              passwordPolicyPayload.PasswordPolicy.RequireUppercase
                                ? 'Uppercase'
                                : null,
                              passwordPolicyPayload.PasswordPolicy.RequireLowercase
                                ? 'Lowercase'
                                : null,
                              passwordPolicyPayload.PasswordPolicy.RequireNumbers
                                ? 'Numbers'
                                : null,
                              passwordPolicyPayload.PasswordPolicy.RequireSymbols
                                ? 'Symbols'
                                : null,
                            ]
                              .filter((x): x is string => Boolean(x))
                              .join(', ') || 'None',
                        },
                        {
                          label: 'Temp password validity',
                          value: `${passwordPolicyPayload.PasswordPolicy.TemporaryPasswordValidityDays} day(s)`,
                        },
                      ]}
                    />
                  </Container>

                  <Container
                    header={
                      <Header
                        variant="h2"
                        actions={<Badge color="grey">Not persisted</Badge>}
                      >
                        Modeled UI preview (not sent)
                      </Header>
                    }
                  >
                    <KeyValuePairs
                      columns={3}
                      items={[
                        { label: 'Sign-in options', value: signInOptionsSummary },
                        { label: 'MFA configuration', value: mfaMode },
                        {
                          label: 'Self-registration',
                          value: enableSelfSignUp ? 'Enabled' : 'Disabled',
                        },
                      ]}
                    />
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
