import React, { Suspense, useState } from 'react';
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
import Wizard from '@cloudscape-design/components/wizard';
import { Mode } from '@cloudscape-design/global-styles';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type { AccessDeniedDetail, CfnValidateTemplateResult } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import { useConsole } from '../../state/ConsoleContext';

const LazyAceEditor = React.lazy(() => import('../../components/AceEditorInner'));

const STARTER_YAML = `AWSTemplateFormatVersion: '2010-09-09'
Description: Sample simulator stack with S3 bucket and SQS queue
Parameters:
  EnvName:
    Type: String
    Default: dev
    Description: Environment label for tagging
Resources:
  AppQueue:
    Type: AWS::SQS::Queue
    Properties:
      QueueName: !Sub "\${EnvName}-orders-queue"
  AppBucket:
    Type: AWS::S3::Bucket
    Properties:
      Tags:
        - Key: Environment
          Value: !Ref EnvName
Outputs:
  QueueUrl:
    Description: Provisioned SQS queue URL
    Value: !Ref AppQueue
  BucketName:
    Description: Provisioned S3 bucket name
    Value: !Ref AppBucket
`;

export default function StackCreateWizard() {
  const { region, mode, addFlash, bumpRefresh } = useConsole();
  const navigate = useNavigate();

  const [step, setStep] = useState(0);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [submitting, setSubmitting] = useState(false);

  // Step 1: Template
  const [templateBody, setTemplateBody] = useState(STARTER_YAML);
  const [validating, setValidating] = useState(false);
  const [validation, setValidation] = useState<CfnValidateTemplateResult | null>(null);

  // Step 2: Stack details
  const [stackName, setStackName] = useState('demo-app-stack');
  const [paramValues, setParamValues] = useState<Record<string, string>>({});

  // Step 3: Options
  const [tags, setTags] = useState<{ key: string; value: string }[]>([
    { key: 'Project', value: 'aws-console-sim' },
  ]);
  const [capIam, setCapIam] = useState(false);
  const [capNamedIam, setCapNamedIam] = useState(true);
  const [disableRollback, setDisableRollback] = useState(false);

  const isJson = templateBody.trim().startsWith('{');

  const handleValidate = async () => {
    setDenied(null);
    setValidating(true);
    try {
      const res = await api.post<CfnValidateTemplateResult>(
        '/api/services/cloudformation/templates/validate',
        { templateBody }
      );
      setValidation(res);
      if (res.valid) {
        const nextParams: Record<string, string> = { ...paramValues };
        res.parameters.forEach((p) => {
          if (nextParams[p.parameterKey] === undefined) {
            nextParams[p.parameterKey] = p.defaultValue !== undefined && p.defaultValue !== null ? String(p.defaultValue) : '';
          }
        });
        setParamValues(nextParams);
      }
    } catch (e: any) {
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else addFlash({ type: 'error', content: e.message });
    } finally {
      setValidating(false);
    }
  };

  const capabilities = [
    ...(capIam ? ['CAPABILITY_IAM'] : []),
    ...(capNamedIam ? ['CAPABILITY_NAMED_IAM'] : []),
  ];

  const handleSubmit = async () => {
    setDenied(null);
    setSubmitting(true);
    try {
      const paramsList = Object.entries(paramValues)
        .filter(([k]) => k.trim())
        .map(([parameterKey, parameterValue]) => ({ parameterKey, parameterValue }));
      const cleanTags = tags.filter((t) => t.key.trim());
      const res = await api.post<{ stackName: string; stackStatus: string }>(
        '/api/services/cloudformation/stacks',
        {
          stackName: stackName.trim(),
          templateBody,
          parameters: paramsList,
          capabilities,
          tags: cleanTags,
          disableRollback,
        }
      );
      addFlash({
        type: 'success',
        header: 'Stack created',
        content: `Created stack ${res.stackName} (${res.stackStatus}).`,
      });
      bumpRefresh();
      navigate(`/cloudformation/stacks/${encodeURIComponent(res.stackName)}`);
    } catch (e: any) {
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else addFlash({ type: 'error', header: 'Stack creation failed', content: e.message });
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Author or paste a YAML/JSON template, validate it against the backend, and deploy a stack.`}
        >
          Create stack
        </Header>
      }
    >
      <SpaceBetween size="m">
        {denied && <AccessDeniedAlert denied={denied} />}

        <Wizard
          activeStepIndex={step}
          isLoadingNextStep={submitting}
          onNavigate={({ detail }) => setStep(detail.requestedStepIndex)}
          onCancel={() => navigate('/cloudformation/stacks')}
          onSubmit={handleSubmit}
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
              title: 'Create stack',
              description: 'Provide a CloudFormation YAML or JSON template and validate it.',
              content: (
                <SpaceBetween size="m">
                  <Container
                    header={
                      <Header
                        variant="h2"
                        actions={
                          <SpaceBetween direction="horizontal" size="xs">
                            <Badge color="blue">{isJson ? 'JSON' : 'YAML'}</Badge>
                            <Button
                              loading={validating}
                              onClick={handleValidate}
                            >
                              Validate template
                            </Button>
                          </SpaceBetween>
                        }
                      >
                        Template source
                      </Header>
                    }
                  >
                    <Suspense
                      fallback={
                        <Box padding="l" textAlign="center">
                          <Spinner /> Loading YAML/JSON editor...
                        </Box>
                      }
                    >
                      <LazyAceEditor
                        value={templateBody}
                        onChange={(val) => {
                          setTemplateBody(val);
                          setValidation(null);
                        }}
                        language={isJson ? 'json' : 'yaml'}
                        dark={mode === Mode.Dark}
                        height="340px"
                      />
                    </Suspense>
                  </Container>

                  {validation && validation.valid && (
                    <Alert type="success" header={`Template is valid (${validation.resourceCount ?? 0} resource(s))`}>
                      <SpaceBetween size="xs">
                        {validation.description && <Box>{validation.description}</Box>}
                        {validation.resourceTypes.length > 0 && (
                          <SpaceBetween direction="horizontal" size="xxs">
                            {validation.resourceTypes.map((rt) => (
                              <Badge key={rt} color="grey">{rt}</Badge>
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
              title: 'Specify stack details',
              description: 'Name the stack and configure any declared template parameters.',
              content: (
                <Container header={<Header variant="h2">Stack name and parameters</Header>}>
                  <SpaceBetween size="m">
                    <FormField label="Stack name" description="Letters, digits, and hyphens only.">
                      <Input
                        value={stackName}
                        onChange={({ detail }) => setStackName(detail.value)}
                      />
                    </FormField>

                    {validation?.parameters && validation.parameters.length > 0 ? (
                      validation.parameters.map((p) => (
                        <FormField
                          key={p.parameterKey}
                          label={`${p.parameterKey} (${p.type})`}
                          description={p.description}
                        >
                          <Input
                            type={p.noEcho ? 'password' : 'text'}
                            value={paramValues[p.parameterKey] ?? ''}
                            onChange={({ detail }) =>
                              setParamValues((prev) => ({
                                ...prev,
                                [p.parameterKey]: detail.value,
                              }))
                            }
                          />
                        </FormField>
                      ))
                    ) : (
                      <Box variant="small" color="text-body-secondary">
                        Click <strong>Validate template</strong> in Step 1 to auto-detect template parameters, or continue with defaults.
                      </Box>
                    )}
                  </SpaceBetween>
                </Container>
              ),
            },
            {
              title: 'Configure stack options',
              description: 'Optional tags, rollback behavior, and IAM capabilities.',
              content: (
                <SpaceBetween size="m">
                  <Container header={<Header variant="h2">Tags</Header>}>
                    <SpaceBetween size="xs">
                      {tags.map((t, idx) => (
                        <div
                          key={idx}
                          style={{ display: 'grid', gridTemplateColumns: '1fr 1fr auto', gap: 8, alignItems: 'center' }}
                        >
                          <Input
                            value={t.key}
                            placeholder="Key"
                            onChange={({ detail }) => {
                              const next = [...tags];
                              next[idx] = { ...t, key: detail.value };
                              setTags(next);
                            }}
                          />
                          <Input
                            value={t.value}
                            placeholder="Value"
                            onChange={({ detail }) => {
                              const next = [...tags];
                              next[idx] = { ...t, value: detail.value };
                              setTags(next);
                            }}
                          />
                          <Button onClick={() => setTags(tags.filter((_, i) => i !== idx))}>
                            Remove
                          </Button>
                        </div>
                      ))}
                      <Box padding={{ top: 'xs' }}>
                        <Button onClick={() => setTags([...tags, { key: '', value: '' }])}>
                          + Add tag
                        </Button>
                      </Box>
                    </SpaceBetween>
                  </Container>

                  <Container header={<Header variant="h2">Capabilities &amp; stack failure options</Header>}>
                    <SpaceBetween size="s">
                      <Checkbox checked={capIam} onChange={({ detail }) => setCapIam(detail.checked)}>
                        I acknowledge CAPABILITY_IAM
                      </Checkbox>
                      <Checkbox checked={capNamedIam} onChange={({ detail }) => setCapNamedIam(detail.checked)}>
                        I acknowledge CAPABILITY_NAMED_IAM
                      </Checkbox>
                      <Checkbox
                        checked={disableRollback}
                        onChange={({ detail }) => setDisableRollback(detail.checked)}
                      >
                        Preserve successfully provisioned resources (disable rollback)
                      </Checkbox>
                    </SpaceBetween>
                  </Container>
                </SpaceBetween>
              ),
            },
            {
              title: 'Review and create',
              description: 'Confirm your stack configuration before submission.',
              content: (
                <Container header={<Header variant="h2">Review</Header>}>
                  <KeyValuePairs
                    columns={2}
                    items={[
                      { label: 'Stack name', value: stackName },
                      { label: 'Region', value: region },
                      { label: 'Template format', value: isJson ? 'JSON' : 'YAML' },
                      { label: 'Capabilities', value: capabilities.join(', ') || 'None' },
                      {
                        label: 'Parameters',
                        value:
                          Object.entries(paramValues)
                            .map(([k, v]) => {
                              const paramDef = validation?.parameters?.find(
                                (p) => p.parameterKey === k
                              );
                              return `${k}=${paramDef?.noEcho ? '********' : v}`;
                            })
                            .join(', ') || 'None',
                      },
                      {
                        label: 'Tags',
                        value:
                          tags
                            .filter((t) => t.key.trim())
                            .map((t) => `${t.key}=${t.value}`)
                            .join(', ') || 'None',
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
