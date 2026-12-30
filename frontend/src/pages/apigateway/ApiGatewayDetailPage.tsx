import { useEffect, useMemo, useState } from 'react';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import ColumnLayout from '@cloudscape-design/components/column-layout';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import KeyValuePairs from '@cloudscape-design/components/key-value-pairs';
import Modal from '@cloudscape-design/components/modal';
import Select from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Spinner from '@cloudscape-design/components/spinner';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table from '@cloudscape-design/components/table';
import Tabs from '@cloudscape-design/components/tabs';
import { useNavigate, useParams } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type {
  AccessDeniedDetail,
  ApiGatewayDetail,
  ApiGatewayTestInvokeResult,
  LambdaFunctionSummary,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import JsonPolicyEditor from '../../components/JsonPolicyEditor';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';

const HTTP_METHODS = ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'ANY'];
const INTEG_TYPES = [
  { label: 'MOCK', value: 'MOCK' },
  { label: 'Lambda Proxy (AWS_PROXY)', value: 'AWS_PROXY' },
  { label: 'Lambda (AWS)', value: 'AWS' },
  { label: 'HTTP Proxy (simulated)', value: 'HTTP_PROXY' },
];

const DEFAULT_MOCK_STATUS = '200';
const DEFAULT_MOCK_BODY = '{"message": "Hello from API Gateway MOCK"}';

export default function ApiGatewayDetailPage() {
  const { id = '' } = useParams();
  const apiId = decodeURIComponent(id);
  const navigate = useNavigate();
  const { region, addFlash, refreshNonce } = useConsole();

  const [detail, setDetail] = useState<ApiGatewayDetail | null>(null);
  const [lambdaFns, setLambdaFns] = useState<LambdaFunctionSummary[]>([]);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [loading, setLoading] = useState(false);
  const [activeTab, setActiveTab] = useState('resources');

  const [selectedResourceId, setSelectedResourceId] = useState<string>('');
  const [selectedMethod, setSelectedMethod] = useState<string>('');

  // Create resource modal
  const [resModalOpen, setResModalOpen] = useState(false);
  const [newPathPart, setNewPathPart] = useState('');

  // Create method modal
  const [methodModalOpen, setMethodModalOpen] = useState(false);
  const [newMethod, setNewMethod] = useState('GET');
  const [authType, setAuthType] = useState('NONE');

  // Integration state
  const [integType, setIntegType] = useState('MOCK');
  const [integUri, setIntegUri] = useState('');
  const [mockStatus, setMockStatus] = useState(DEFAULT_MOCK_STATUS);
  const [mockBody, setMockBody] = useState(DEFAULT_MOCK_BODY);
  const [savingInteg, setSavingInteg] = useState(false);

  // Test invoke state
  const [testBody, setTestBody] = useState('{\n  "hello": "world"\n}');
  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState<ApiGatewayTestInvokeResult | null>(null);

  // Deploy stage modal
  const [deployOpen, setDeployOpen] = useState(false);
  const [stageName, setStageName] = useState('dev');
  const [stageDesc, setStageDesc] = useState('');
  const [deploying, setDeploying] = useState(false);

  const load = async () => {
    setLoading(true);
    setDenied(null);
    try {
      const data = await api.get<ApiGatewayDetail>(`/api/services/apigateway/apis/${encodeURIComponent(apiId)}`);
      setDetail(data);
      if (data.resources.length > 0) {
        setSelectedResourceId((prev) =>
          data.resources.some((r) => r.id === prev) ? prev : data.resources[0].id
        );
      }
    } catch (e: any) {
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else addFlash({ type: 'error', header: 'Failed to load API', content: e.message });
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
    api
      .get<{ functions: LambdaFunctionSummary[] }>('/api/services/lambda/functions')
      .then((res) => setLambdaFns(res.functions))
      .catch(() => {});
  }, [apiId, region, refreshNonce]);

  const currentResource = useMemo(
    () => detail?.resources.find((r) => r.id === selectedResourceId) || null,
    [detail, selectedResourceId]
  );

  const currentMethodDetail = useMemo(
    () => (currentResource && selectedMethod ? currentResource.methods[selectedMethod] || null : null),
    [currentResource, selectedMethod]
  );

  useEffect(() => {
    const integ = currentMethodDetail?.methodIntegration;
    if (!integ) {
      setIntegType('MOCK');
      setIntegUri('');
      setMockStatus(DEFAULT_MOCK_STATUS);
      setMockBody(DEFAULT_MOCK_BODY);
      return;
    }
    setIntegType(integ.type || 'MOCK');
    setIntegUri(integ.uri || '');
    const respEntries = Object.entries(integ.integrationResponses || {});
    if (respEntries.length > 0) {
      const [statusKey, respVal] = respEntries[0];
      setMockStatus(statusKey || DEFAULT_MOCK_STATUS);
      const tpl = respVal?.responseTemplates?.['application/json'];
      setMockBody(typeof tpl === 'string' && tpl.length > 0 ? tpl : DEFAULT_MOCK_BODY);
    } else {
      setMockStatus(DEFAULT_MOCK_STATUS);
      setMockBody(DEFAULT_MOCK_BODY);
    }
  }, [currentMethodDetail]);

  const handleCreateResource = async () => {
    if (!currentResource || !newPathPart.trim()) return;
    setDenied(null);
    try {
      const created = await api.post<{ id: string; path: string }>(
        `/api/services/apigateway/apis/${encodeURIComponent(apiId)}/resources`,
        { parentId: currentResource.id, pathPart: newPathPart.trim() }
      );
      setResModalOpen(false);
      setNewPathPart('');
      addFlash({ type: 'success', content: `Created resource ${created.path}.` });
      setSelectedResourceId(created.id);
      setSelectedMethod('');
      load();
    } catch (e: any) {
      if (e instanceof ApiError && e.denied) {
        setResModalOpen(false);
        setDenied(e.denied);
      } else {
        addFlash({ type: 'error', header: 'Create resource failed', content: e.message });
      }
    }
  };

  const handleDeleteResource = async (rid: string, path: string) => {
    if (path === '/') return;
    setDenied(null);
    try {
      await api.delete(`/api/services/apigateway/apis/${encodeURIComponent(apiId)}/resources/${encodeURIComponent(rid)}`);
      addFlash({ type: 'success', content: `Deleted resource ${path}.` });
      setSelectedResourceId('');
      setSelectedMethod('');
      load();
    } catch (e: any) {
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else addFlash({ type: 'error', header: 'Delete resource failed', content: e.message });
    }
  };

  const handleCreateMethod = async () => {
    if (!currentResource) return;
    setDenied(null);
    try {
      await api.put(
        `/api/services/apigateway/apis/${encodeURIComponent(apiId)}/resources/${encodeURIComponent(currentResource.id)}/methods/${newMethod}`,
        { authorizationType: authType, statusCode: '200' }
      );
      setMethodModalOpen(false);
      setSelectedMethod(newMethod);
      addFlash({ type: 'success', content: `Created ${newMethod} method on ${currentResource.path}.` });
      load();
    } catch (e: any) {
      if (e instanceof ApiError && e.denied) {
        setMethodModalOpen(false);
        setDenied(e.denied);
      } else {
        addFlash({ type: 'error', header: 'Create method failed', content: e.message });
      }
    }
  };

  const handleSaveIntegration = async () => {
    if (!currentResource || !selectedMethod) return;
    setSavingInteg(true);
    setDenied(null);
    try {
      await api.put(
        `/api/services/apigateway/apis/${encodeURIComponent(apiId)}/resources/${encodeURIComponent(currentResource.id)}/methods/${selectedMethod}/integration`,
        {
          type: integType,
          uri: integType === 'MOCK' ? '' : integUri.trim(),
          statusCode: mockStatus || '200',
          responseBody: mockBody,
        }
      );
      addFlash({
        type: 'success',
        header: 'Integration saved',
        content: `Attached ${integType} integration to ${selectedMethod} ${currentResource.path}.`,
      });
      load();
    } catch (e: any) {
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else addFlash({ type: 'error', header: 'Save integration failed', content: e.message });
    } finally {
      setSavingInteg(false);
    }
  };

  const handleTestInvoke = async () => {
    if (!currentResource || !selectedMethod) return;
    setTesting(true);
    setDenied(null);
    try {
      let bodyParsed: unknown = null;
      if (selectedMethod !== 'GET' && selectedMethod !== 'DELETE' && testBody.trim()) {
        try {
          bodyParsed = JSON.parse(testBody);
        } catch {
          bodyParsed = testBody;
        }
      }
      const res = await api.post<ApiGatewayTestInvokeResult>(
        `/api/services/apigateway/apis/${encodeURIComponent(apiId)}/test-invoke`,
        {
          resourceId: currentResource.id,
          httpMethod: selectedMethod,
          body: bodyParsed,
        }
      );
      setTestResult(res);
    } catch (e: any) {
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else addFlash({ type: 'error', header: 'Test invoke failed', content: e.message });
    } finally {
      setTesting(false);
    }
  };

  const handleDeploy = async () => {
    if (!stageName.trim()) return;
    setDeploying(true);
    setDenied(null);
    try {
      const res = await api.post<{ invokeUrl: string; stageName: string }>(
        `/api/services/apigateway/apis/${encodeURIComponent(apiId)}/deployments`,
        { stageName: stageName.trim(), description: stageDesc.trim() }
      );
      setDeployOpen(false);
      setStageDesc('');
      addFlash({
        type: 'success',
        header: 'API deployed',
        content: `Stage "${res.stageName}" live at ${res.invokeUrl}`,
      });
      setActiveTab('stages');
      load();
    } catch (e: any) {
      if (e instanceof ApiError && e.denied) {
        setDeployOpen(false);
        setDenied(e.denied);
      } else {
        addFlash({ type: 'error', header: 'Deploy failed', content: e.message });
      }
    } finally {
      setDeploying(false);
    }
  };

  const handleDeleteApi = async () => {
    setDenied(null);
    try {
      await api.delete(`/api/services/apigateway/apis/${encodeURIComponent(apiId)}`);
      addFlash({ type: 'success', content: `Deleted API ${detail?.name || apiId}.` });
      navigate('/apigateway/apis');
    } catch (e: any) {
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else addFlash({ type: 'error', header: 'Delete API failed', content: e.message });
    }
  };

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={detail ? `API ID: ${detail.id} • Region: ${region}` : apiId}
          actions={
            <SpaceBetween direction="horizontal" size="xs">
              <Button iconName="refresh" onClick={load} />
              <Button onClick={handleDeleteApi}>Delete API</Button>
              <Button variant="primary" onClick={() => setDeployOpen(true)}>
                Deploy API
              </Button>
            </SpaceBetween>
          }
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="api-gateway" size={28} />
            <span>{detail?.name || apiId}</span>
            <Badge color="blue">Modeled</Badge>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="m">
        {denied && <AccessDeniedAlert denied={denied} />}

        {loading && !detail ? (
          <Box padding="l" textAlign="center">
            <Spinner /> Loading REST API...
          </Box>
        ) : detail ? (
          <Tabs
            activeTabId={activeTab}
            onChange={({ detail: d }) => setActiveTab(d.activeTabId)}
            tabs={[
              {
                id: 'resources',
                label: 'Resources',
                content: (
                  <div className="sim-apigw-split">
                    <Container
                      header={
                        <Header
                          variant="h2"
                          actions={
                            <SpaceBetween direction="horizontal" size="xs">
                              <Button disabled={!currentResource} onClick={() => setResModalOpen(true)}>
                                Create resource
                              </Button>
                              <Button
                                variant="primary"
                                disabled={!currentResource}
                                onClick={() => setMethodModalOpen(true)}
                              >
                                Create method
                              </Button>
                            </SpaceBetween>
                          }
                        >
                          Resources ({detail.resources.length})
                        </Header>
                      }
                    >
                      <SpaceBetween size="xs">
                        {detail.resources.map((r) => {
                          const methods = Object.keys(r.methods || {});
                          const isSelected = r.id === selectedResourceId;
                          return (
                            <div
                              key={r.id}
                              className="sim-resource-tree-row"
                              style={{
                                borderColor: isSelected ? 'var(--sim-text-link)' : undefined,
                              }}
                              onClick={() => {
                                setSelectedResourceId(r.id);
                                if (!r.methods[selectedMethod]) {
                                  setSelectedMethod(methods[0] || '');
                                  setTestResult(null);
                                }
                              }}
                            >
                              <div className="sim-resource-tree-path">
                                <span>{r.path}</span>
                                {r.path !== '/' && (
                                  <Button
                                    variant="inline-icon"
                                    iconName="remove"
                                    ariaLabel={`Delete resource ${r.path}`}
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      handleDeleteResource(r.id, r.path);
                                    }}
                                  />
                                )}
                              </div>
                              <div className="sim-resource-methods-row">
                                {methods.length === 0 ? (
                                  <Box variant="small" color="text-body-secondary">
                                    No methods
                                  </Box>
                                ) : (
                                  methods.map((m) => (
                                    <button
                                      type="button"
                                      key={m}
                                      className={`sim-method-chip-btn ${
                                        isSelected && selectedMethod === m ? 'is-selected' : ''
                                      }`}
                                      onClick={(e) => {
                                        e.stopPropagation();
                                        setSelectedResourceId(r.id);
                                        setSelectedMethod(m);
                                        setTestResult(null);
                                      }}
                                    >
                                      <span className={`sim-method-badge sim-method-${m}`}>{m}</span>
                                    </button>
                                  ))
                                )}
                              </div>
                            </div>
                          );
                        })}
                      </SpaceBetween>
                    </Container>

                    <SpaceBetween size="m">
                      {currentResource && selectedMethod && currentMethodDetail ? (
                        <>
                          <Container
                            header={
                              <Header
                                variant="h2"
                                description={`Resource ID: ${currentResource.id} • Auth: ${currentMethodDetail.authorizationType}`}
                                actions={
                                  <Button variant="primary" loading={savingInteg} onClick={handleSaveIntegration}>
                                    Save integration
                                  </Button>
                                }
                              >
                                <SpaceBetween direction="horizontal" size="xs" alignItems="center">
                                  <span className={`sim-method-badge sim-method-${selectedMethod}`}>
                                    {selectedMethod}
                                  </span>
                                  <span>{currentResource.path}</span>
                                </SpaceBetween>
                              </Header>
                            }
                          >
                            <SpaceBetween size="m">
                              <ColumnLayout columns={2}>
                                <FormField label="Integration type">
                                  <Select
                                    selectedOption={INTEG_TYPES.find((t) => t.value === integType) || INTEG_TYPES[0]}
                                    onChange={({ detail: d }) => setIntegType(d.selectedOption.value || 'MOCK')}
                                    options={INTEG_TYPES}
                                  />
                                </FormField>
                                {integType === 'MOCK' ? (
                                  <FormField label="MOCK status code">
                                    <Input value={mockStatus} onChange={({ detail: d }) => setMockStatus(d.value)} />
                                  </FormField>
                                ) : integType.startsWith('AWS') ? (
                                  <FormField label="Target Lambda function">
                                    <SpaceBetween size="xs">
                                      {lambdaFns.length > 0 && (
                                        <Select
                                          placeholder="Select Lambda function"
                                          selectedOption={
                                            lambdaFns
                                              .map((f) => ({ label: f.functionName, value: f.functionName }))
                                              .find((o) => integUri.includes(o.value)) || null
                                          }
                                          onChange={({ detail: d }) => setIntegUri(d.selectedOption.value || '')}
                                          options={lambdaFns.map((f) => ({
                                            label: f.functionName,
                                            value: f.functionName,
                                            description: f.functionArn,
                                          }))}
                                        />
                                      )}
                                      <Input
                                        value={integUri}
                                        onChange={({ detail: d }) => setIntegUri(d.value)}
                                        placeholder="function-name or ARN"
                                      />
                                    </SpaceBetween>
                                  </FormField>
                                ) : (
                                  <FormField label="Endpoint URI (simulated)">
                                    <Input
                                      value={integUri}
                                      onChange={({ detail: d }) => setIntegUri(d.value)}
                                      placeholder="https://example.invalid/api"
                                    />
                                  </FormField>
                                )}
                              </ColumnLayout>
                              {integType === 'MOCK' && (
                                <JsonPolicyEditor
                                  value={mockBody}
                                  onChange={setMockBody}
                                  label="MOCK Response Body (JSON)"
                                  height="120px"
                                />
                              )}
                            </SpaceBetween>
                          </Container>

                          <Container
                            header={
                              <Header
                                variant="h2"
                                actions={
                                  <Button
                                    variant="primary"
                                    loading={testing}
                                    disabled={!currentMethodDetail.methodIntegration}
                                    onClick={handleTestInvoke}
                                  >
                                    Test invoke
                                  </Button>
                                }
                              >
                                Test invoke
                              </Header>
                            }
                          >
                            <SpaceBetween size="m">
                              {selectedMethod !== 'GET' && selectedMethod !== 'DELETE' && (
                                <JsonPolicyEditor
                                  value={testBody}
                                  onChange={setTestBody}
                                  label="Request body"
                                  height="120px"
                                />
                              )}
                              {!currentMethodDetail.methodIntegration && (
                                <Box color="text-body-secondary">
                                  Save an integration above before running Test Invoke.
                                </Box>
                              )}
                              {testResult && (
                                <SpaceBetween size="s">
                                  <KeyValuePairs
                                    columns={4}
                                    items={[
                                      {
                                        label: 'Status',
                                        value: (
                                          <StatusIndicator type={testResult.status < 400 ? 'success' : 'error'}>
                                            {testResult.status}
                                          </StatusIndicator>
                                        ),
                                      },
                                      { label: 'Latency', value: `${testResult.latencyMs} ms` },
                                      { label: 'Integration', value: testResult.integrationType },
                                      { label: 'Path', value: <code>{testResult.httpMethod} {testResult.path}</code> },
                                    ]}
                                  />
                                  <FormField label="Response headers">
                                    <pre className="sim-log-pre">
                                      {JSON.stringify(testResult.headers, null, 2)}
                                    </pre>
                                  </FormField>
                                  <FormField label="Response body">
                                    <pre className="sim-log-pre">{testResult.body}</pre>
                                  </FormField>
                                  <FormField label="Execution log">
                                    <pre className="sim-log-pre">{testResult.log}</pre>
                                  </FormField>
                                </SpaceBetween>
                              )}
                            </SpaceBetween>
                          </Container>
                        </>
                      ) : (
                        <Container header={<Header variant="h2">Method configuration</Header>}>
                          <div className="sim-empty-centered">
                            <strong>Select or create a method</strong>
                            <Box color="text-body-secondary">
                              Select a resource path on the left and click a method badge or &quot;Create method&quot;.
                            </Box>
                          </div>
                        </Container>
                      )}
                    </SpaceBetween>
                  </div>
                ),
              },
              {
                id: 'stages',
                label: `Stages (${detail.stages.length})`,
                content: (
                  <Table
                    header={
                      <Header
                        variant="h2"
                        actions={
                          <Button variant="primary" onClick={() => setDeployOpen(true)}>
                            Create deployment
                          </Button>
                        }
                      >
                        Stages
                      </Header>
                    }
                    items={detail.stages}
                    trackBy="stageName"
                    columnDefinitions={[
                      { id: 'name', header: 'Stage name', cell: (s) => s.stageName },
                      { id: 'url', header: 'Invoke URL (synthetic)', cell: (s) => <code>{s.invokeUrl}</code> },
                      { id: 'dep', header: 'Deployment ID', cell: (s) => <code>{s.deploymentId || '-'}</code> },
                      { id: 'desc', header: 'Description', cell: (s) => s.description || '-' },
                      { id: 'created', header: 'Created', cell: (s) => s.createdDate || '-' },
                    ]}
                    empty={
                      <div className="sim-empty-centered">
                        <strong>No stages deployed</strong>
                        <Box color="text-body-secondary">Deploy your API to create a stage and invoke URL.</Box>
                        <Button variant="primary" onClick={() => setDeployOpen(true)}>
                          Deploy API
                        </Button>
                      </div>
                    }
                  />
                ),
              },
            ]}
          />
        ) : null}
      </SpaceBetween>

      <Modal
        visible={resModalOpen}
        onDismiss={() => setResModalOpen(false)}
        header="Create resource"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button onClick={() => setResModalOpen(false)}>Cancel</Button>
              <Button variant="primary" onClick={handleCreateResource}>
                Create resource
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="s">
          <FormField label="Parent path">
            <Input value={currentResource?.path || '/'} disabled />
          </FormField>
          <FormField label="Resource name" constraintText="e.g. orders or {id}">
            <Input value={newPathPart} onChange={({ detail: d }) => setNewPathPart(d.value)} placeholder="items" />
          </FormField>
        </SpaceBetween>
      </Modal>

      <Modal
        visible={methodModalOpen}
        onDismiss={() => setMethodModalOpen(false)}
        header={`Create method on ${currentResource?.path || '/'}`}
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button onClick={() => setMethodModalOpen(false)}>Cancel</Button>
              <Button variant="primary" onClick={handleCreateMethod}>
                Create method
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="s">
          <FormField label="HTTP method">
            <Select
              selectedOption={{ label: newMethod, value: newMethod }}
              onChange={({ detail: d }) => setNewMethod(d.selectedOption.value || 'GET')}
              options={HTTP_METHODS.map((m) => ({ label: m, value: m }))}
            />
          </FormField>
          <FormField label="Authorization">
            <Select
              selectedOption={{ label: authType, value: authType }}
              onChange={({ detail: d }) => setAuthType(d.selectedOption.value || 'NONE')}
              options={[
                { label: 'NONE', value: 'NONE' },
                { label: 'AWS_IAM', value: 'AWS_IAM' },
              ]}
            />
          </FormField>
        </SpaceBetween>
      </Modal>

      <Modal
        visible={deployOpen}
        onDismiss={() => setDeployOpen(false)}
        header="Deploy API"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button onClick={() => setDeployOpen(false)}>Cancel</Button>
              <Button variant="primary" loading={deploying} onClick={handleDeploy}>
                Deploy
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="s">
          <FormField label="Stage name">
            <Input value={stageName} onChange={({ detail: d }) => setStageName(d.value)} placeholder="prod" />
          </FormField>
          <FormField label="Deployment description (optional)">
            <Input value={stageDesc} onChange={({ detail: d }) => setStageDesc(d.value)} />
          </FormField>
        </SpaceBetween>
      </Modal>
    </ContentLayout>
  );
}
