import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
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
import Spinner from '@cloudscape-design/components/spinner';
import Table from '@cloudscape-design/components/table';
import TextFilter from '@cloudscape-design/components/text-filter';
import { useNavigate } from 'react-router-dom';
import { api } from '../../api/client';
import type {
  AccessDeniedDetail,
  IamRole,
  LambdaBlueprint,
  LambdaBlueprintsResponse,
  LambdaFunctionSummary,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import { RuntimeLogo } from '../../components/BrandLogos';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';
import {
  DEFAULT_LAMBDA_FILENAME_BY_RUNTIME,
  DEFAULT_LAMBDA_HANDLER_BY_RUNTIME,
  FUNCTION_NAME_REGEX,
  LAMBDA_ARCHITECTURES,
  LAMBDA_RUNTIMES,
  getErrorMessage,
  isAccessDeniedError,
} from './lambdaUtils';

type CreationMode = 'scratch' | 'blueprint' | 'container';

const DEFAULT_ROLE_PLACEHOLDER = 'arn:aws:iam::123456789012:role/lambda-exec-role';

export default function LambdaCreateFunctionWizard() {
  const navigate = useNavigate();
  const { region, activePrincipal, accountId, addFlash, bumpRefresh } = useConsole();

  const [creationMode, setCreationMode] = useState<CreationMode>('scratch');
  const [fnName, setFnName] = useState('');
  const [runtime, setRuntime] = useState('python3.12');
  const [architecture, setArchitecture] = useState<'x86_64' | 'arm64'>('x86_64');
  const [handler, setHandler] = useState('lambda_function.lambda_handler');
  const [description, setDescription] = useState('');
  const [timeout, setTimeoutVal] = useState('3');
  const [memorySize, setMemorySize] = useState('128');

  // Blueprint state
  const [blueprints, setBlueprints] = useState<LambdaBlueprint[]>([]);
  const [bpFilter, setBpFilter] = useState('');
  const [selectedBlueprint, setSelectedBlueprint] = useState<LambdaBlueprint | null>(null);
  const [bpLoading, setBpLoading] = useState(false);
  const [bpError, setBpError] = useState<string | null>(null);

  // IAM Execution role state (aux)
  const [roles, setRoles] = useState<IamRole[]>([]);
  const [roleArn, setRoleArn] = useState('');
  const [auxLoading, setAuxLoading] = useState(false);
  const [rolesError, setRolesError] = useState<string | null>(null);

  const [submitting, setSubmitting] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [formError, setFormError] = useState<string | null>(null);

  const reqRef = useRef(0);
  const auxReqRef = useRef(0);
  const contextGenRef = useRef(0);

  // Reset state cleanly on region / principal change
  useEffect(() => {
    contextGenRef.current += 1;
    reqRef.current += 1;
    auxReqRef.current += 1;
    setBlueprints([]);
    setSelectedBlueprint(null);
    setRoles([]);
    setRoleArn('');
    setBpError(null);
    setRolesError(null);
    setDenied(null);
    setFormError(null);
    setBpLoading(false);
    setAuxLoading(false);
    setSubmitting(false);
  }, [region, activePrincipal.arn]);

  const loadAuxData = useCallback(async () => {
    const bpReqId = ++reqRef.current;
    const roleReqId = ++auxReqRef.current;
    setBpLoading(true);
    setAuxLoading(true);
    setBpError(null);
    setRolesError(null);

    const bpPromise = api
      .get<LambdaBlueprintsResponse>('/api/services/lambda/blueprints')
      .then((res) => {
        if (bpReqId !== reqRef.current) return;
        setBlueprints(res.blueprints || []);
      })
      .catch((e: unknown) => {
        if (bpReqId !== reqRef.current) return;
        setBlueprints([]);
        setBpError(
          isAccessDeniedError(e) && e.denied
            ? `Access denied loading blueprints (${e.denied.code}).`
            : getErrorMessage(e, 'Failed to load blueprints.')
        );
      })
      .finally(() => {
        if (bpReqId === reqRef.current) setBpLoading(false);
      });

    const rolesPromise = api
      .get<{ roles: IamRole[] }>('/api/services/iam/roles')
      .then((res) => {
        if (roleReqId !== auxReqRef.current) return;
        const list = res.roles || [];
        setRoles(list);
        if (list.length > 0) {
          setRoleArn((prev) => prev || list[0].arn);
        }
      })
      .catch((e: unknown) => {
        if (roleReqId !== auxReqRef.current) return;
        setRoles([]);
        setRolesError(
          isAccessDeniedError(e)
            ? 'Unable to list IAM roles (iam:ListRoles denied). You can paste an execution role ARN manually.'
            : getErrorMessage(e, 'Could not load IAM roles. Enter a role ARN manually.')
        );
      })
      .finally(() => {
        if (roleReqId === auxReqRef.current) setAuxLoading(false);
      });

    await Promise.all([bpPromise, rolesPromise]);
  }, []);

  useEffect(() => {
    void loadAuxData();
  }, [loadAuxData, region, activePrincipal.arn]);

  const handleModeChange = (next: CreationMode) => {
    setCreationMode(next);
    setFormError(null);
    if (next !== 'blueprint') {
      setSelectedBlueprint(null);
    }
  };

  const handleRuntimeChange = (nextRuntime: string) => {
    setRuntime(nextRuntime);
    setHandler(DEFAULT_LAMBDA_HANDLER_BY_RUNTIME(nextRuntime));
  };

  const handleSelectBlueprint = (bp: LambdaBlueprint) => {
    setSelectedBlueprint(bp);
    setRuntime(bp.runtime);
    setHandler(bp.handler);
    if (!description.trim() && bp.description) {
      setDescription(bp.description);
    }
    setFormError(null);
  };

  const filteredBlueprints = useMemo(() => {
    const q = bpFilter.trim().toLowerCase();
    if (!q) return blueprints;
    return blueprints.filter(
      (bp) =>
        bp.name.toLowerCase().includes(q) ||
        bp.runtime.toLowerCase().includes(q) ||
        bp.description.toLowerCase().includes(q)
    );
  }, [blueprints, bpFilter]);

  const runtimeOptions = useMemo(
    () =>
      LAMBDA_RUNTIMES.map((r) => ({
        ...r,
        iconSvg: <RuntimeLogo runtime={r.value} size={16} />,
      })),
    []
  );

  const selectedRuntimeOption = useMemo(
    () =>
      runtimeOptions.find((r) => r.value === runtime) || {
        label: runtime,
        value: runtime,
        iconSvg: <RuntimeLogo runtime={runtime} size={16} />,
      },
    [runtimeOptions, runtime]
  );

  const roleOptions = useMemo(
    () =>
      roles.map((r) => ({
        label: r.roleName,
        value: r.arn,
        description: r.arn,
      })),
    [roles]
  );

  const trimmedName = fnName.trim();
  const nameError =
    trimmedName.length > 0 && !FUNCTION_NAME_REGEX.test(trimmedName)
      ? 'Use 1–64 characters: letters, numbers, hyphens (-), and underscores (_).'
      : undefined;

  const parsedTimeout = Number(timeout);
  const parsedMemory = Number(memorySize);

  const handleSubmit = async () => {
    setFormError(null);
    setDenied(null);

    if (creationMode === 'container') {
      setFormError(
        'Container image deployment is metadata-only in this Docker-free simulator. Select "Author from scratch" or "Use a blueprint" to create a function.'
      );
      return;
    }

    if (!FUNCTION_NAME_REGEX.test(trimmedName)) {
      setFormError('Enter a valid function name (1–64 chars: letters, digits, -, _).');
      return;
    }
    if (!roleArn.trim()) {
      setFormError('Select an existing IAM execution role or enter a synthetic role ARN.');
      return;
    }
    if (creationMode === 'blueprint' && !selectedBlueprint) {
      setFormError('Select a blueprint before creating the function.');
      return;
    }
    if (!Number.isFinite(parsedTimeout) || parsedTimeout < 1 || parsedTimeout > 900) {
      setFormError('Timeout must be between 1 and 900 seconds.');
      return;
    }
    if (!Number.isFinite(parsedMemory) || parsedMemory < 128 || parsedMemory > 10240) {
      setFormError('Memory must be between 128 and 10,240 MB.');
      return;
    }

    const ctxGen = contextGenRef.current;
    setSubmitting(true);
    try {
      const payload: {
        functionName: string;
        runtime: string;
        roleArn: string;
        handler: string;
        description: string;
        timeout: number;
        memorySize: number;
        architectures: Array<'x86_64' | 'arm64'>;
        filename?: string;
        code?: string;
      } = {
        functionName: trimmedName,
        runtime,
        roleArn: roleArn.trim(),
        handler: handler.trim() || DEFAULT_LAMBDA_HANDLER_BY_RUNTIME(runtime),
        description: description.trim(),
        timeout: Math.round(parsedTimeout),
        memorySize: Math.round(parsedMemory),
        architectures: [architecture],
      };

      if (creationMode === 'blueprint' && selectedBlueprint) {
        payload.filename =
          selectedBlueprint.filename || DEFAULT_LAMBDA_FILENAME_BY_RUNTIME(selectedBlueprint.runtime);
        payload.code = selectedBlueprint.code;
      }

      const created = await api.post<LambdaFunctionSummary>('/api/services/lambda/functions', payload);
      if (ctxGen !== contextGenRef.current) return;

      bumpRefresh();
      addFlash({
        type: 'success',
        header: 'Function created',
        content: `Successfully created Lambda function ${created.functionName} (${architecture}, ${runtime}) in ${region}.`,
      });
      navigate(`/lambda/functions/${encodeURIComponent(created.functionName)}`);
    } catch (e: unknown) {
      if (ctxGen !== contextGenRef.current) return;
      if (isAccessDeniedError(e) && e.denied) {
        setDenied(e.denied);
      } else {
        setFormError(getErrorMessage(e, 'Failed to create Lambda function.'));
        addFlash({
          type: 'error',
          header: 'Create function failed',
          content: getErrorMessage(e, 'Failed to create Lambda function.'),
        });
      }
    } finally {
      if (ctxGen === contextGenRef.current) {
        setSubmitting(false);
      }
    }
  };

  const cleanAccount = accountId.replace(/\D/g, '') || '123456789012';
  const predictedArn = `arn:aws:lambda:${region}:${cleanAccount}:function:${trimmedName || '<function-name>'}`;

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description="Choose a starting point and configure basic settings for your new Lambda function."
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="lambda" size={28} />
            <span>Create function</span>
            <Badge color="blue">Modeled</Badge>
          </span>
        </Header>
      }
    >
      <Form
        actions={
          <SpaceBetween direction="horizontal" size="xs">
            <Button onClick={() => navigate('/lambda/functions')}>Cancel</Button>
            <Button
              variant="primary"
              loading={submitting}
              disabled={
                creationMode === 'container' ||
                auxLoading ||
                (creationMode === 'blueprint' && bpLoading)
              }
              onClick={() => void handleSubmit()}
            >
              Create function
            </Button>
          </SpaceBetween>
        }
        errorText={formError}
      >
        <SpaceBetween size="m">
          {denied && <AccessDeniedAlert denied={denied} />}

          {/* 3-card Mode Selector */}
          <Container
            header={
              <Header
                variant="h2"
                description="Select how you want to create your simulated Lambda function."
              >
                Choose one of the following options to create your function
              </Header>
            }
          >
            <div className="sim-radio-card-grid-3" role="radiogroup" aria-label="Function creation mode">
              <button
                type="button"
                role="radio"
                aria-checked={creationMode === 'scratch'}
                className={`sim-radio-card ${creationMode === 'scratch' ? 'is-selected' : ''}`}
                onClick={() => handleModeChange('scratch')}
              >
                <span className="sim-radio-dot" aria-hidden="true" />
                <span className="sim-radio-card-body">
                  <span className="sim-radio-card-title">Author from scratch</span>
                  <span className="sim-radio-card-desc">
                    Start with a simple Hello World handler in Python or Node.js.
                  </span>
                </span>
              </button>

              <button
                type="button"
                role="radio"
                aria-checked={creationMode === 'blueprint'}
                className={`sim-radio-card ${creationMode === 'blueprint' ? 'is-selected' : ''}`}
                onClick={() => handleModeChange('blueprint')}
              >
                <span className="sim-radio-dot" aria-hidden="true" />
                <span className="sim-radio-card-body">
                  <span className="sim-radio-card-title">
                    Use a blueprint
                    <Badge color="blue">{blueprints.length}</Badge>
                  </span>
                  <span className="sim-radio-card-desc">
                    Build a Lambda application from sample code and configuration presets.
                  </span>
                </span>
              </button>

              <button
                type="button"
                role="radio"
                aria-checked={creationMode === 'container'}
                className={`sim-radio-card ${creationMode === 'container' ? 'is-selected' : ''}`}
                onClick={() => handleModeChange('container')}
              >
                <span className="sim-radio-dot" aria-hidden="true" />
                <span className="sim-radio-card-body">
                  <span className="sim-radio-card-title">
                    Container image
                    <Badge>Metadata note</Badge>
                  </span>
                  <span className="sim-radio-card-desc">
                    Docker image builds are not executed in this sandbox. Use Zip mode instead.
                  </span>
                </span>
              </button>
            </div>

            {creationMode === 'container' && (
              <Box margin={{ top: 'm' }}>
                <Alert type="info" header="Docker-free simulator — Zip packages only">
                  This local console simulator never spawns Docker containers or pulls container
                  images. To create and test a function with simulated invocations and AST checks,
                  choose <strong>Author from scratch</strong> or <strong>Use a blueprint</strong>.
                </Alert>
              </Box>
            )}
          </Container>

          {/* Blueprint Picker */}
          {creationMode === 'blueprint' && (
            <Container
              header={
                <Header
                  variant="h2"
                  counter={`(${blueprints.length})`}
                  description="Choose a starter template. Runtime, handler, and source code will be populated automatically."
                >
                  Blueprint
                </Header>
              }
            >
              <SpaceBetween size="s">
                {bpError && <Alert type="warning">{bpError}</Alert>}
                <Table
                  selectionType="single"
                  wrapLines
                  selectedItems={selectedBlueprint ? [selectedBlueprint] : []}
                  onSelectionChange={({ detail }) => {
                    const picked = detail.selectedItems[0];
                    if (picked) handleSelectBlueprint(picked);
                  }}
                  trackBy="id"
                  loading={bpLoading}
                  loadingText="Loading blueprints..."
                  filter={
                    <TextFilter
                      filteringText={bpFilter}
                      onChange={({ detail }) => setBpFilter(detail.filteringText)}
                      filteringPlaceholder="Filter blueprints by name or runtime"
                    />
                  }
                  items={filteredBlueprints}
                  columnDefinitions={[
                    {
                      id: 'name',
                      header: 'Blueprint name',
                      width: 210,
                      cell: (bp) => (
                        <strong style={{ overflowWrap: 'anywhere' }}>{bp.name}</strong>
                      ),
                    },
                    {
                      id: 'runtime',
                      header: 'Runtime',
                      width: 145,
                      cell: (bp) => (
                        <span className="sim-logo-inline">
                          <RuntimeLogo runtime={bp.runtime} size={18} />
                          <code>{bp.runtime}</code>
                        </span>
                      ),
                    },
                    {
                      id: 'handler',
                      header: 'Handler',
                      width: 220,
                      cell: (bp) => (
                        <code style={{ overflowWrap: 'anywhere' }}>{bp.handler}</code>
                      ),
                    },
                    {
                      id: 'description',
                      header: 'Description',
                      cell: (bp) => (
                        <span style={{ overflowWrap: 'anywhere' }}>{bp.description || '-'}</span>
                      ),
                    },
                  ]}
                  empty="No blueprints match the current filter."
                />

                {selectedBlueprint && (
                  <Alert type="success" header={`Selected blueprint: ${selectedBlueprint.name}`}>
                    File <code>{selectedBlueprint.filename}</code> will be seeded into the function
                    code editor on creation.
                  </Alert>
                )}
              </SpaceBetween>
            </Container>
          )}

          {/* Basic Information */}
          {creationMode !== 'container' && (
            <>
              <Container
                header={
                  <Header
                    variant="h2"
                    description="Specify the function name, runtime, and processor architecture."
                  >
                    Basic information
                  </Header>
                }
              >
                <SpaceBetween size="m">
                  <FormField
                    label="Function name"
                    description="Enter a name that describes the purpose of your function."
                    constraintText="1–64 characters. Allowed: a-z, A-Z, 0-9, hyphens (-), and underscores (_)."
                    errorText={nameError}
                  >
                    <Input
                      value={fnName}
                      onChange={({ detail }) => setFnName(detail.value)}
                      placeholder="my-function"
                    />
                  </FormField>

                  <Box fontSize="body-s" color="text-body-secondary">
                    Predicted ARN: <code style={{ overflowWrap: 'anywhere' }}>{predictedArn}</code>
                  </Box>

                  <ColumnLayout columns={2}>
                    <FormField
                      label="Runtime"
                      description="Choose the language runtime for your function."
                    >
                      <Select
                        selectedOption={selectedRuntimeOption}
                        onChange={({ detail }) =>
                          handleRuntimeChange(detail.selectedOption.value || 'python3.12')
                        }
                        options={runtimeOptions}
                      />
                    </FormField>

                    <FormField
                      label="Architecture"
                      description="Choose the instruction set architecture you want the function code to use."
                    >
                      <RadioGroup
                        value={architecture}
                        onChange={({ detail }) =>
                          setArchitecture(detail.value === 'arm64' ? 'arm64' : 'x86_64')
                        }
                        items={LAMBDA_ARCHITECTURES.map((a) => ({
                          value: a.value,
                          label: a.label,
                          description: a.description,
                        }))}
                      />
                    </FormField>
                  </ColumnLayout>

                  <FormField
                    label="Handler"
                    description="Module and function name invoked by Lambda."
                  >
                    <Input
                      value={handler}
                      onChange={({ detail }) => setHandler(detail.value)}
                      placeholder="lambda_function.lambda_handler"
                    />
                  </FormField>
                </SpaceBetween>
              </Container>

              {/* Permissions / Execution role */}
              <Container
                header={
                  <Header
                    variant="h2"
                    description="Define the IAM execution role that grants the function permission to access AWS services."
                  >
                    Permissions
                  </Header>
                }
              >
                <SpaceBetween size="s">
                  {auxLoading && (
                    <Box fontSize="body-s" color="text-body-secondary">
                      <Spinner /> Loading IAM execution roles...
                    </Box>
                  )}
                  {rolesError && <Alert type="info">{rolesError}</Alert>}
                  <FormField
                    label="Execution role"
                    description="Choose an existing IAM role from this account or paste a synthetic role ARN."
                  >
                    <SpaceBetween size="xs">
                      {roleOptions.length > 0 && (
                        <Select
                          selectedOption={roleOptions.find((o) => o.value === roleArn) || null}
                          onChange={({ detail }) => setRoleArn(detail.selectedOption.value || '')}
                          options={roleOptions}
                          placeholder="Choose an existing role"
                          filteringType="auto"
                          disabled={auxLoading}
                        />
                      )}
                      <Input
                        value={roleArn}
                        onChange={({ detail }) => setRoleArn(detail.value)}
                        placeholder={DEFAULT_ROLE_PLACEHOLDER}
                      />
                    </SpaceBetween>
                  </FormField>
                </SpaceBetween>
              </Container>

              {/* Optional settings */}
              <Container>
                <ExpandableSection
                  headerText="Additional configurations"
                  headerDescription="Optional description, timeout, and memory allocation."
                  defaultExpanded={false}
                >
                  <SpaceBetween size="m">
                    <FormField label="Description (optional)">
                      <Input
                        value={description}
                        onChange={({ detail }) => setDescription(detail.value)}
                        placeholder="Processes incoming events"
                      />
                    </FormField>
                    <ColumnLayout columns={2}>
                      <FormField
                        label="Timeout (seconds)"
                        constraintText="Between 1 and 900 seconds."
                      >
                        <Input
                          type="number"
                          value={timeout}
                          onChange={({ detail }) => setTimeoutVal(detail.value)}
                        />
                      </FormField>
                      <FormField
                        label="Memory (MB)"
                        constraintText="Between 128 and 10,240 MB."
                      >
                        <Input
                          type="number"
                          value={memorySize}
                          onChange={({ detail }) => setMemorySize(detail.value)}
                        />
                      </FormField>
                    </ColumnLayout>
                  </SpaceBetween>
                </ExpandableSection>
              </Container>
            </>
          )}
        </SpaceBetween>
      </Form>
    </ContentLayout>
  );
}
