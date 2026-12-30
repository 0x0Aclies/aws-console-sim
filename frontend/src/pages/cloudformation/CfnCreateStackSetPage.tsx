import React, { Suspense, useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Checkbox from '@cloudscape-design/components/checkbox';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import KeyValuePairs from '@cloudscape-design/components/key-value-pairs';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Spinner from '@cloudscape-design/components/spinner';
import Table from '@cloudscape-design/components/table';
import Wizard from '@cloudscape-design/components/wizard';
import { Mode } from '@cloudscape-design/global-styles';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type { AccessDeniedDetail, CfnValidateTemplateResult } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';

const LazyAceEditor = React.lazy(() => import('../../components/AceEditorInner'));

const DEFAULT_STACKSET_TEMPLATE = `AWSTemplateFormatVersion: '2010-09-09'
Description: Baseline multi-account StackSet template
Resources:
  BaselineBucket:
    Type: AWS::S3::Bucket
    Properties:
      Tags:
        - Key: ManagedBy
          Value: CloudFormationStackSet
`;

const CFN_NAME_REGEX = /^[a-zA-Z][-a-zA-Z0-9]{0,127}$/;
const MAX_TEMPLATE_BYTES = 256 * 1024;

function getErrorMessage(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message) return err.message;
  return fallback;
}

export default function CfnCreateStackSetPage() {
  const navigate = useNavigate();
  const { region, mode, activePrincipal, addFlash, bumpRefresh } = useConsole();

  const [step, setStep] = useState(0);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  // Step 1: Template
  const [templateBody, setTemplateBody] = useState(DEFAULT_STACKSET_TEMPLATE);
  const [validating, setValidating] = useState(false);
  const [validation, setValidation] = useState<CfnValidateTemplateResult | null>(null);
  const [validationError, setValidationError] = useState<string | null>(null);

  // Step 2: Details
  const [stackSetName, setStackSetName] = useState('');
  const [description, setDescription] = useState('');

  // Step 3: Capabilities
  const [capIam, setCapIam] = useState(false);
  const [capNamedIam, setCapNamedIam] = useState(false);

  const contextGenRef = useRef(0);
  const validateReqRef = useRef(0);

  // Guard async requests & clear stale error states on region / principal change
  useEffect(() => {
    contextGenRef.current += 1;
    validateReqRef.current += 1;
    setDenied(null);
    setFormError(null);
    setValidationError(null);
    setValidating(false);
    setSubmitting(false);
  }, [region, activePrincipal.arn]);

  const isJson = templateBody.trim().startsWith('{');
  const templateBytes = useMemo(() => new Blob([templateBody]).size, [templateBody]);

  const nameInlineError =
    stackSetName.length > 0 && !CFN_NAME_REGEX.test(stackSetName.trim())
      ? 'Must start with a letter, contain only letters, numbers, and hyphens, and be 1–128 characters.'
      : undefined;

  const templateSizeError =
    templateBytes > MAX_TEMPLATE_BYTES
      ? `Template body exceeds the 256 KiB limit (${templateBytes.toLocaleString()} bytes).`
      : undefined;

  const capabilities = useMemo(
    () => [
      ...(capIam ? ['CAPABILITY_IAM'] : []),
      ...(capNamedIam ? ['CAPABILITY_NAMED_IAM'] : []),
    ],
    [capIam, capNamedIam]
  );

  const handleValidate = async () => {
    if (!templateBody.trim()) {
      setValidationError('Template body is required before validation.');
      return;
    }
    const reqId = ++validateReqRef.current;
    const ctxGen = contextGenRef.current;
    setDenied(null);
    setValidationError(null);
    setValidating(true);
    try {
      const res = await api.post<CfnValidateTemplateResult>(
        '/api/services/cloudformation/templates/validate',
        { templateBody }
      );
      if (ctxGen !== contextGenRef.current || reqId !== validateReqRef.current) return;
      setValidation(res);
    } catch (e: unknown) {
      if (ctxGen !== contextGenRef.current || reqId !== validateReqRef.current) return;
      setValidation(null);
      if (e instanceof ApiError && e.denied) {
        setDenied(e.denied);
      } else {
        setValidationError(getErrorMessage(e, 'Template validation request failed.'));
      }
    } finally {
      if (ctxGen === contextGenRef.current && reqId === validateReqRef.current) {
        setValidating(false);
      }
    }
  };

  const handleNavigate = (requestedStepIndex: number) => {
    setFormError(null);
    if (requestedStepIndex > step) {
      if (step === 0) {
        if (!templateBody.trim()) {
          setFormError('Template body is required.');
          return;
        }
        if (templateBytes > MAX_TEMPLATE_BYTES) {
          setFormError('Template body must be 256 KiB (262,144 bytes) or smaller.');
          return;
        }
      }
      if (step === 1) {
        const trimmedName = stackSetName.trim();
        if (!trimmedName) {
          setFormError('StackSet name is required.');
          return;
        }
        if (!CFN_NAME_REGEX.test(trimmedName)) {
          setFormError(
            'StackSet name must start with a letter, contain only letters, numbers, and hyphens, and be 1–128 characters.'
          );
          return;
        }
      }
    }
    setStep(requestedStepIndex);
  };

  const handleSubmit = async () => {
    const trimmedName = stackSetName.trim();
    if (!trimmedName) {
      setFormError('StackSet name is required.');
      setStep(1);
      return;
    }
    if (!CFN_NAME_REGEX.test(trimmedName)) {
      setFormError(
        'StackSet name must start with a letter, contain only letters, numbers, and hyphens, and be 1–128 characters.'
      );
      setStep(1);
      return;
    }
    if (!templateBody.trim()) {
      setFormError('Template body is required.');
      setStep(0);
      return;
    }
    if (new Blob([templateBody]).size > MAX_TEMPLATE_BYTES) {
      setFormError('Template body must be 256 KiB (262,144 bytes) or smaller.');
      setStep(0);
      return;
    }

    const ctxGen = contextGenRef.current;
    setSubmitting(true);
    setDenied(null);
    setFormError(null);
    try {
      await api.post<{ stackSetName: string; stackSetId: string }>(
        '/api/services/cloudformation/stacksets',
        {
          stackSetName: trimmedName,
          description: description.trim() || undefined,
          templateBody,
          capabilities,
        }
      );
      if (ctxGen !== contextGenRef.current) return;
      addFlash({
        type: 'success',
        header: 'StackSet created',
        content: `Created StackSet ${trimmedName}.`,
      });
      bumpRefresh();
      navigate('/cloudformation/stacksets');
    } catch (e: unknown) {
      if (ctxGen !== contextGenRef.current) return;
      if (e instanceof ApiError && e.denied) {
        setDenied(e.denied);
      } else {
        setFormError(getErrorMessage(e, 'Failed to create StackSet.'));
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
          description={`Region: ${region} — Define a reusable CloudFormation StackSet template definition.`}
          actions={
            <Button
              wrapText={false}
              onClick={() => navigate('/cloudformation/stacksets')}
            >
              Back to StackSets
            </Button>
          }
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="cloudformation" size={28} />
            <span>Create StackSet</span>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="m">
        {denied && <AccessDeniedAlert denied={denied} />}
        {formError && (
          <Alert type="error" header="Could not create StackSet">
            {formError}
          </Alert>
        )}

        <Wizard
          activeStepIndex={step}
          isLoadingNextStep={submitting}
          onNavigate={({ detail }) => handleNavigate(detail.requestedStepIndex)}
          onCancel={() => navigate('/cloudformation/stacksets')}
          onSubmit={() => void handleSubmit()}
          i18nStrings={{
            stepNumberLabel: (n) => `Step ${n}`,
            collapsedStepsLabel: (n, total) => `Step ${n} of ${total}`,
            cancelButton: 'Cancel',
            previousButton: 'Previous',
            nextButton: 'Next',
            submitButton: 'Submit',
          }}
          steps={[
            {
              title: 'Choose a template',
              description: 'Provide a CloudFormation YAML or JSON template and optionally validate it.',
              content: (
                <SpaceBetween size="m">
                  <Container header={<Header variant="h2">Permissions model</Header>}>
                    <Box>
                      <strong>Self-managed permissions (SELF_MANAGED)</strong> — default model used
                      by the local simulator <code>CreateStackSet</code> endpoint.
                    </Box>
                  </Container>

                  <Container
                    header={
                      <Header
                        variant="h2"
                        actions={
                          <SpaceBetween direction="horizontal" size="xs">
                            <Badge color="blue">{isJson ? 'JSON' : 'YAML'}</Badge>
                            <Button
                              wrapText={false}
                              loading={validating}
                              onClick={() => void handleValidate()}
                            >
                              Validate template
                            </Button>
                          </SpaceBetween>
                        }
                      >
                        Template body
                      </Header>
                    }
                  >
                    <FormField
                      constraintText={`Maximum size: 256 KiB (current: ${templateBytes.toLocaleString()} bytes).`}
                      errorText={templateSizeError}
                    >
                      <Suspense
                        fallback={
                          <Box padding="l" textAlign="center">
                            <Spinner /> Loading template editor...
                          </Box>
                        }
                      >
                        <LazyAceEditor
                          value={templateBody}
                          onChange={(val) => {
                            setTemplateBody(val);
                            setValidation(null);
                            setValidationError(null);
                            if (formError) setFormError(null);
                          }}
                          language={isJson ? 'json' : 'yaml'}
                          dark={mode === Mode.Dark}
                          height="340px"
                        />
                      </Suspense>
                    </FormField>
                  </Container>

                  {validationError && (
                    <Alert type="error" header="Template validation failed">
                      {validationError}
                    </Alert>
                  )}

                  {validation && validation.valid && (
                    <Alert
                      type="success"
                      header={`Template is valid (${validation.resourceCount ?? 0} resource(s))`}
                    >
                      <SpaceBetween size="xs">
                        {validation.description && <Box>{validation.description}</Box>}
                        {validation.resourceTypes.length > 0 && (
                          <SpaceBetween direction="horizontal" size="xxs">
                            {validation.resourceTypes.map((rt) => (
                              <Badge key={rt} color="grey">
                                {rt}
                              </Badge>
                            ))}
                          </SpaceBetween>
                        )}
                        {validation.warnings && validation.warnings.length > 0 && (
                          <Box variant="small" color="text-status-warning">
                            Warnings: {validation.warnings.join('; ')}
                          </Box>
                        )}
                      </SpaceBetween>
                    </Alert>
                  )}

                  {validation && !validation.valid && (
                    <Alert type="error" header="Template validation failed">
                      {validation.errors.join(' | ')}
                    </Alert>
                  )}
                </SpaceBetween>
              ),
            },
            {
              title: 'Specify StackSet details',
              description: 'Name the StackSet and add an optional description.',
              content: (
                <SpaceBetween size="m">
                  <Container header={<Header variant="h2">StackSet details</Header>}>
                    <SpaceBetween size="m">
                      <FormField
                        label="StackSet name"
                        constraintText="Must start with a letter and contain only letters, numbers, and hyphens (1–128 characters)."
                        errorText={nameInlineError}
                      >
                        <Input
                          value={stackSetName}
                          onChange={({ detail }) => {
                            setStackSetName(detail.value);
                            if (formError) setFormError(null);
                          }}
                          placeholder="org-baseline-security"
                        />
                      </FormField>

                      <FormField
                        label="StackSet description - optional"
                        constraintText={`${description.length}/1,024 characters.`}
                      >
                        <Input
                          value={description}
                          onChange={({ detail }) => setDescription(detail.value)}
                          placeholder="Baseline resources across accounts"
                        />
                      </FormField>
                    </SpaceBetween>
                  </Container>

                  {validation?.parameters && validation.parameters.length > 0 && (
                    <Container
                      header={
                        <Header
                          variant="h2"
                          description="Detected from template validation. Note: local POST /api/services/cloudformation/stacksets accepts stackSetName, description, templateBody, and capabilities (parameter overrides are not sent at create time)."
                        >
                          Detected template parameters ({validation.parameters.length})
                        </Header>
                      }
                    >
                      <Table
                        trackBy="parameterKey"
                        items={validation.parameters}
                        columnDefinitions={[
                          {
                            id: 'key',
                            header: 'Parameter key',
                            cell: (p) => <code>{p.parameterKey}</code>,
                          },
                          {
                            id: 'type',
                            header: 'Type',
                            cell: (p) => p.type,
                          },
                          {
                            id: 'default',
                            header: 'Default value',
                            cell: (p) =>
                              p.defaultValue !== undefined && p.defaultValue !== null
                                ? p.noEcho
                                  ? '********'
                                  : String(p.defaultValue)
                                : '—',
                          },
                          {
                            id: 'description',
                            header: 'Description',
                            cell: (p) => p.description || '—',
                          },
                        ]}
                      />
                    </Container>
                  )}
                </SpaceBetween>
              ),
            },
            {
              title: 'Configure StackSet options',
              description: 'Acknowledge IAM capabilities if required by your template.',
              content: (
                <Container header={<Header variant="h2">Capabilities</Header>}>
                  <SpaceBetween size="s">
                    <Checkbox
                      checked={capIam}
                      onChange={({ detail }) => setCapIam(detail.checked)}
                    >
                      I acknowledge that AWS CloudFormation might create IAM resources (
                      <code>CAPABILITY_IAM</code>)
                    </Checkbox>
                    <Checkbox
                      checked={capNamedIam}
                      onChange={({ detail }) => setCapNamedIam(detail.checked)}
                    >
                      I acknowledge that AWS CloudFormation might create IAM resources with custom
                      names (<code>CAPABILITY_NAMED_IAM</code>)
                    </Checkbox>
                  </SpaceBetween>
                </Container>
              ),
            },
            {
              title: 'Review',
              description: 'Verify your StackSet definition before submission.',
              content: (
                <Container header={<Header variant="h2">Review StackSet configuration</Header>}>
                  <KeyValuePairs
                    columns={2}
                    items={[
                      { label: 'StackSet name', value: stackSetName.trim() || '—' },
                      { label: 'Region', value: region },
                      { label: 'Description', value: description.trim() || '—' },
                      { label: 'Permission model', value: 'SELF_MANAGED' },
                      {
                        label: 'Template format',
                        value: `${isJson ? 'JSON' : 'YAML'} (${templateBytes.toLocaleString()} bytes)`,
                      },
                      {
                        label: 'Capabilities',
                        value: capabilities.length ? capabilities.join(', ') : 'None',
                      },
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
