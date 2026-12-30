import React, { Suspense, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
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
import { Mode } from '@cloudscape-design/global-styles';
import { useNavigate, useParams } from 'react-router-dom';
import { api } from '../../api/client';
import type {
  AccessDeniedDetail,
  LambdaAliasItem,
  LambdaAliasesResponse,
  LambdaFunctionDetail,
  LambdaInvocationItem,
  LambdaInvokeResult,
  LambdaVersionItem,
  LambdaVersionsResponse,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import JsonPolicyEditor from '../../components/JsonPolicyEditor';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';
import LambdaConfigExtras from './LambdaConfigExtras';
import {
  ALIAS_NAME_REGEX,
  LAMBDA_RUNTIMES,
  formatCodeSize,
  formatTimestamp,
  getErrorMessage,
  isAccessDeniedError,
  safeDecodeURIComponent,
} from './lambdaUtils';

const LazyAceEditor = React.lazy(() => import('../../components/AceEditorInner'));

export default function LambdaDetailPage() {
  const { name = '' } = useParams();
  const decodedName = safeDecodeURIComponent(name);
  const encodedName = encodeURIComponent(decodedName);
  const navigate = useNavigate();
  const { mode, region, activePrincipal, addFlash, refreshNonce } = useConsole();

  const [detail, setDetail] = useState<LambdaFunctionDetail | null>(null);
  const [invocations, setInvocations] = useState<LambdaInvocationItem[]>([]);
  const [versions, setVersions] = useState<LambdaVersionItem[]>([]);
  const [aliases, setAliases] = useState<LambdaAliasItem[]>([]);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [activeTab, setActiveTab] = useState('code');
  const [loading, setLoading] = useState(false);
  const [auxLoading, setAuxLoading] = useState(false);
  const [versionsError, setVersionsError] = useState<string | null>(null);
  const [versionsDenied, setVersionsDenied] = useState<AccessDeniedDetail | null>(null);
  const [aliasesError, setAliasesError] = useState<string | null>(null);
  const [aliasesDenied, setAliasesDenied] = useState<AccessDeniedDetail | null>(null);

  // Code state
  const [filename, setFilename] = useState('lambda_function.py');
  const [sourceCode, setSourceCode] = useState('');
  const [savingCode, setSavingCode] = useState(false);

  // Test state
  const [testPayload, setTestPayload] = useState('{\n  "key1": "value1",\n  "key2": "value2"\n}');
  const [invoking, setInvoking] = useState(false);
  const [invokeResult, setInvokeResult] = useState<LambdaInvokeResult | null>(null);

  // Config state
  const [cfgRole, setCfgRole] = useState('');
  const [cfgHandler, setCfgHandler] = useState('');
  const [cfgRuntime, setCfgRuntime] = useState('python3.12');
  const [cfgTimeout, setCfgTimeout] = useState('3');
  const [cfgMemory, setCfgMemory] = useState('128');
  const [cfgDesc, setCfgDesc] = useState('');
  const [cfgEnvJson, setCfgEnvJson] = useState('{}');
  const [savingCfg, setSavingCfg] = useState(false);

  // Publish version modal
  const [publishOpen, setPublishOpen] = useState(false);
  const [publishDesc, setPublishDesc] = useState('');
  const [publishing, setPublishing] = useState(false);

  // Alias create/edit modal
  const [aliasModalOpen, setAliasModalOpen] = useState(false);
  const [editingAlias, setEditingAlias] = useState<LambdaAliasItem | null>(null);
  const [aliasName, setAliasName] = useState('');
  const [aliasVersion, setAliasVersion] = useState('$LATEST');
  const [aliasDesc, setAliasDesc] = useState('');
  const [savingAlias, setSavingAlias] = useState(false);

  // Alias delete modal
  const [deleteAliasTarget, setDeleteAliasTarget] = useState<LambdaAliasItem | null>(null);
  const [deletingAlias, setDeletingAlias] = useState(false);

  // Function delete modal
  const [deleteFnModalOpen, setDeleteFnModalOpen] = useState(false);
  const [deletingFn, setDeletingFn] = useState(false);

  const contextGenRef = useRef(0);
  const reqRef = useRef(0);
  const auxReqRef = useRef(0);
  const invReqRef = useRef(0);

  // Clear state cleanly on function, region, or principal change
  useEffect(() => {
    contextGenRef.current += 1;
    reqRef.current += 1;
    auxReqRef.current += 1;
    invReqRef.current += 1;
    setDetail(null);
    setInvocations([]);
    setVersions([]);
    setAliases([]);
    setInvokeResult(null);
    setDenied(null);
    setVersionsError(null);
    setVersionsDenied(null);
    setAliasesError(null);
    setAliasesDenied(null);
    setLoading(false);
    setAuxLoading(false);
    setPublishOpen(false);
    setAliasModalOpen(false);
    setDeleteAliasTarget(null);
    setDeleteFnModalOpen(false);
    setDeletingFn(false);
    setSavingCode(false);
    setInvoking(false);
    setSavingCfg(false);
    setPublishing(false);
    setSavingAlias(false);
    setDeletingAlias(false);
  }, [decodedName, region, activePrincipal.arn]);

  const loadAux = useCallback(async () => {
    const ctxGen = contextGenRef.current;
    const auxId = ++auxReqRef.current;
    setAuxLoading(true);
    setVersionsError(null);
    setVersionsDenied(null);
    setAliasesError(null);
    setAliasesDenied(null);
    const [verRes, aliasRes] = await Promise.allSettled([
      api.get<LambdaVersionsResponse>(`/api/services/lambda/functions/${encodedName}/versions`),
      api.get<LambdaAliasesResponse>(`/api/services/lambda/functions/${encodedName}/aliases`),
    ]);
    if (ctxGen !== contextGenRef.current || auxId !== auxReqRef.current) return;

    if (verRes.status === 'fulfilled') {
      setVersions(verRes.value.versions || []);
    } else {
      setVersions([]);
      if (isAccessDeniedError(verRes.reason) && verRes.reason.denied) {
        setVersionsDenied(verRes.reason.denied);
      } else {
        setVersionsError(getErrorMessage(verRes.reason, 'Failed to load versions.'));
      }
    }

    if (aliasRes.status === 'fulfilled') {
      setAliases(aliasRes.value.aliases || []);
    } else {
      setAliases([]);
      if (isAccessDeniedError(aliasRes.reason) && aliasRes.reason.denied) {
        setAliasesDenied(aliasRes.reason.denied);
      } else {
        setAliasesError(getErrorMessage(aliasRes.reason, 'Failed to load aliases.'));
      }
    }
    setAuxLoading(false);
  }, [encodedName]);

  const loadInvocations = useCallback(async () => {
    const ctxGen = contextGenRef.current;
    const invId = ++invReqRef.current;
    try {
      const res = await api.get<{ invocations: LambdaInvocationItem[] }>(
        `/api/services/lambda/functions/${encodedName}/invocations?limit=20`
      );
      if (ctxGen !== contextGenRef.current || invId !== invReqRef.current) return;
      setInvocations(res.invocations || []);
    } catch (e: unknown) {
      if (ctxGen !== contextGenRef.current || invId !== invReqRef.current) return;
      if (isAccessDeniedError(e) && e.denied) {
        setDenied(e.denied);
      } else {
        addFlash({
          type: 'error',
          header: 'Failed to load invocation history',
          content: getErrorMessage(e, 'Failed to load invocation history.'),
        });
      }
    }
  }, [encodedName, addFlash]);

  const load = useCallback(async () => {
    const ctxGen = contextGenRef.current;
    const reqId = ++reqRef.current;
    setLoading(true);
    setDenied(null);
    try {
      const data = await api.get<LambdaFunctionDetail>(
        `/api/services/lambda/functions/${encodedName}`
      );
      if (ctxGen !== contextGenRef.current || reqId !== reqRef.current) return;
      setDetail(data);
      setFilename(data.codeSummary?.filename || 'lambda_function.py');
      setSourceCode(data.codeSummary?.sourceCode || '');
      setInvocations(data.recentInvocations || []);
      setCfgRole(data.role || '');
      setCfgHandler(data.handler || '');
      setCfgRuntime(data.runtime || 'python3.12');
      setCfgTimeout(String(data.timeout ?? 3));
      setCfgMemory(String(data.memorySize ?? 128));
      setCfgDesc(data.description || '');
      setCfgEnvJson(JSON.stringify(data.environment || {}, null, 2));
      void loadAux();
    } catch (e: unknown) {
      if (ctxGen !== contextGenRef.current || reqId !== reqRef.current) return;
      setDetail(null);
      if (isAccessDeniedError(e) && e.denied) {
        setDenied(e.denied);
      } else {
        addFlash({
          type: 'error',
          header: 'Failed to load function',
          content: getErrorMessage(e, 'Failed to load function details.'),
        });
      }
    } finally {
      if (ctxGen === contextGenRef.current && reqId === reqRef.current) {
        setLoading(false);
      }
    }
  }, [encodedName, addFlash, loadAux]);

  useEffect(() => {
    void load();
  }, [load, decodedName, region, activePrincipal.arn, refreshNonce]);

  const handleSaveCode = async () => {
    const ctxGen = contextGenRef.current;
    setSavingCode(true);
    setDenied(null);
    try {
      await api.put(`/api/services/lambda/functions/${encodedName}/code`, {
        code: sourceCode,
        filename: filename.trim() || 'lambda_function.py',
      });
      if (ctxGen !== contextGenRef.current) return;
      addFlash({
        type: 'success',
        header: 'Code deployed',
        content: `Saved ${filename} to ${decodedName}.`,
      });
      await load();
    } catch (e: unknown) {
      if (ctxGen !== contextGenRef.current) return;
      if (isAccessDeniedError(e) && e.denied) setDenied(e.denied);
      else
        addFlash({
          type: 'error',
          header: 'Deploy failed',
          content: getErrorMessage(e, 'Failed to save code.'),
        });
    } finally {
      if (ctxGen === contextGenRef.current) {
        setSavingCode(false);
      }
    }
  };

  const handleInvoke = async () => {
    const ctxGen = contextGenRef.current;
    setInvoking(true);
    setDenied(null);
    try {
      const payload: unknown = JSON.parse(testPayload || '{}');
      const res = await api.post<LambdaInvokeResult>(
        `/api/services/lambda/functions/${encodedName}/invoke`,
        { payload, invocationType: 'RequestResponse' }
      );
      if (ctxGen !== contextGenRef.current) return;
      setInvokeResult(res);
      addFlash({
        type: res.functionError ? 'warning' : 'success',
        header: res.functionError ? 'Simulated invocation error' : 'Invocation succeeded',
        content: `RequestId ${res.requestId} (${res.durationMs} ms, simulated).`,
      });
      await loadInvocations();
    } catch (e: unknown) {
      if (ctxGen !== contextGenRef.current) return;
      if (isAccessDeniedError(e) && e.denied) setDenied(e.denied);
      else
        addFlash({
          type: 'error',
          header: 'Invoke failed',
          content: getErrorMessage(e, 'Failed to invoke function.'),
        });
    } finally {
      if (ctxGen === contextGenRef.current) {
        setInvoking(false);
      }
    }
  };

  const handleSaveConfig = async () => {
    const ctxGen = contextGenRef.current;
    setSavingCfg(true);
    setDenied(null);
    try {
      const envParsed: unknown = JSON.parse(cfgEnvJson || '{}');
      await api.put(`/api/services/lambda/functions/${encodedName}/configuration`, {
        roleArn: cfgRole.trim(),
        handler: cfgHandler.trim(),
        runtime: cfgRuntime.trim(),
        timeout: Number(cfgTimeout) || 3,
        memorySize: Number(cfgMemory) || 128,
        description: cfgDesc,
        environment: envParsed,
      });
      if (ctxGen !== contextGenRef.current) return;
      addFlash({
        type: 'success',
        header: 'Configuration updated',
        content: `Updated ${decodedName}.`,
      });
      await load();
    } catch (e: unknown) {
      if (ctxGen !== contextGenRef.current) return;
      if (isAccessDeniedError(e) && e.denied) setDenied(e.denied);
      else
        addFlash({
          type: 'error',
          header: 'Update failed',
          content: getErrorMessage(e, 'Failed to update configuration.'),
        });
    } finally {
      if (ctxGen === contextGenRef.current) {
        setSavingCfg(false);
      }
    }
  };

  const handleConfirmDelete = async () => {
    const ctxGen = contextGenRef.current;
    setDeletingFn(true);
    setDenied(null);
    try {
      await api.delete(`/api/services/lambda/functions/${encodedName}`);
      if (ctxGen !== contextGenRef.current) return;
      setDeleteFnModalOpen(false);
      addFlash({ type: 'success', content: `Deleted function ${decodedName}.` });
      navigate('/lambda/functions');
    } catch (e: unknown) {
      if (ctxGen !== contextGenRef.current) return;
      setDeleteFnModalOpen(false);
      if (isAccessDeniedError(e) && e.denied) setDenied(e.denied);
      else
        addFlash({
          type: 'error',
          header: 'Delete failed',
          content: getErrorMessage(e, 'Failed to delete function.'),
        });
    } finally {
      if (ctxGen === contextGenRef.current) {
        setDeletingFn(false);
      }
    }
  };

  // Versions handlers
  const handlePublishVersion = async () => {
    const ctxGen = contextGenRef.current;
    setPublishing(true);
    setDenied(null);
    try {
      await api.post(`/api/services/lambda/functions/${encodedName}/versions`, {
        description: publishDesc.trim(),
      });
      if (ctxGen !== contextGenRef.current) return;
      setPublishOpen(false);
      setPublishDesc('');
      addFlash({
        type: 'success',
        header: 'Version published',
        content: `Published a new immutable version of ${decodedName}.`,
      });
      await loadAux();
    } catch (e: unknown) {
      if (ctxGen !== contextGenRef.current) return;
      if (isAccessDeniedError(e) && e.denied) {
        setPublishOpen(false);
        setDenied(e.denied);
      } else {
        addFlash({
          type: 'error',
          header: 'Publish version failed',
          content: getErrorMessage(e, 'Failed to publish version.'),
        });
      }
    } finally {
      if (ctxGen === contextGenRef.current) {
        setPublishing(false);
      }
    }
  };

  // Alias handlers
  const openCreateAlias = () => {
    setEditingAlias(null);
    setAliasName('');
    setAliasVersion(versions.length > 0 ? versions[versions.length - 1].version : '$LATEST');
    setAliasDesc('');
    setAliasModalOpen(true);
  };

  const openEditAlias = (alias: LambdaAliasItem) => {
    setEditingAlias(alias);
    setAliasName(alias.name);
    setAliasVersion(alias.functionVersion);
    setAliasDesc(alias.description || '');
    setAliasModalOpen(true);
  };

  const handleSaveAlias = async () => {
    const trimmedName = aliasName.trim();
    if (!editingAlias && !ALIAS_NAME_REGEX.test(trimmedName)) {
      addFlash({
        type: 'error',
        content: 'Alias name must be 1–128 characters: letters, numbers, hyphens, underscores.',
      });
      return;
    }
    if (!aliasVersion.trim()) {
      addFlash({ type: 'error', content: 'Select a target function version.' });
      return;
    }

    const ctxGen = contextGenRef.current;
    setSavingAlias(true);
    setDenied(null);
    try {
      if (editingAlias) {
        await api.put(
          `/api/services/lambda/functions/${encodedName}/aliases/${encodeURIComponent(editingAlias.name)}`,
          {
            functionVersion: aliasVersion.trim(),
            description: aliasDesc.trim(),
          }
        );
        if (ctxGen !== contextGenRef.current) return;
        addFlash({
          type: 'success',
          header: 'Alias updated',
          content: `Updated alias ${editingAlias.name} to version ${aliasVersion}.`,
        });
      } else {
        await api.post(`/api/services/lambda/functions/${encodedName}/aliases`, {
          name: trimmedName,
          functionVersion: aliasVersion.trim(),
          description: aliasDesc.trim(),
        });
        if (ctxGen !== contextGenRef.current) return;
        addFlash({
          type: 'success',
          header: 'Alias created',
          content: `Created alias ${trimmedName} pointing to version ${aliasVersion}.`,
        });
      }
      setAliasModalOpen(false);
      await loadAux();
    } catch (e: unknown) {
      if (ctxGen !== contextGenRef.current) return;
      if (isAccessDeniedError(e) && e.denied) {
        setAliasModalOpen(false);
        setDenied(e.denied);
      } else {
        addFlash({
          type: 'error',
          header: editingAlias ? 'Update alias failed' : 'Create alias failed',
          content: getErrorMessage(e, 'Failed to save alias.'),
        });
      }
    } finally {
      if (ctxGen === contextGenRef.current) {
        setSavingAlias(false);
      }
    }
  };

  const handleDeleteAlias = async () => {
    if (!deleteAliasTarget) return;
    const ctxGen = contextGenRef.current;
    setDeletingAlias(true);
    setDenied(null);
    try {
      await api.delete(
        `/api/services/lambda/functions/${encodedName}/aliases/${encodeURIComponent(deleteAliasTarget.name)}`
      );
      if (ctxGen !== contextGenRef.current) return;
      addFlash({
        type: 'success',
        header: 'Alias deleted',
        content: `Deleted alias ${deleteAliasTarget.name}.`,
      });
      setDeleteAliasTarget(null);
      await loadAux();
    } catch (e: unknown) {
      if (ctxGen !== contextGenRef.current) return;
      if (isAccessDeniedError(e) && e.denied) {
        setDeleteAliasTarget(null);
        setDenied(e.denied);
      } else {
        addFlash({
          type: 'error',
          header: 'Delete alias failed',
          content: getErrorMessage(e, 'Failed to delete alias.'),
        });
      }
    } finally {
      if (ctxGen === contextGenRef.current) {
        setDeletingAlias(false);
      }
    }
  };

  const runtimeLower = (cfgRuntime || detail?.runtime || '').toLowerCase();
  const codeEditorLanguage: 'python' | 'javascript' | 'text' = runtimeLower.startsWith('python')
    ? 'python'
    : runtimeLower.startsWith('nodejs')
      ? 'javascript'
      : 'text';

  const metrics = useMemo(() => {
    const total = invocations.length;
    const errors = invocations.filter((i) => i.isError).length;
    const avgDuration =
      total > 0
        ? invocations.reduce((sum, i) => sum + (Number(i.durationMs) || 0), 0) / total
        : 0;
    return {
      total,
      errors,
      avgDuration: avgDuration.toFixed(1),
    };
  }, [invocations]);

  const versionOptions = useMemo(() => {
    const list = versions.map((v) => ({
      label: v.version,
      value: v.version,
      description: v.description || formatTimestamp(v.lastModified),
    }));
    if (!list.some((item) => item.value === '$LATEST')) {
      list.unshift({ label: '$LATEST', value: '$LATEST', description: 'Unpublished latest code' });
    }
    return list;
  }, [versions]);

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={detail?.functionArn || `Region: ${region}`}
          actions={
            <SpaceBetween direction="horizontal" size="xs">
              <Button iconName="refresh" loading={loading} onClick={() => void load()} />
              <Button
                disabled={loading || auxLoading || !detail}
                onClick={() => setDeleteFnModalOpen(true)}
              >
                Delete
              </Button>
              <Button variant="primary" onClick={() => setActiveTab('test')}>
                Test invoke
              </Button>
            </SpaceBetween>
          }
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="lambda" size={28} />
            <span>{decodedName}</span>
            <Badge color="blue">Modeled</Badge>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="m">
        {denied && <AccessDeniedAlert denied={denied} />}

        {loading && !detail ? (
          <Box padding="l" textAlign="center">
            <Spinner /> Loading function details...
          </Box>
        ) : detail ? (
          <>
            <Container header={<Header variant="h2">Function overview</Header>}>
              <KeyValuePairs
                columns={4}
                items={[
                  {
                    label: 'State',
                    value: <StatusIndicator type="success">{detail.state || 'Active'}</StatusIndicator>,
                  },
                  {
                    label: 'Runtime / Architecture',
                    value: `${detail.runtime} (${(detail.architectures || ['x86_64']).join(', ')})`,
                  },
                  {
                    label: 'Handler',
                    value: (
                      <code
                        title={detail.handler}
                        style={{
                          display: 'block',
                          maxWidth: '100%',
                          overflowWrap: 'anywhere',
                          wordBreak: 'break-word',
                        }}
                      >
                        {detail.handler}
                      </code>
                    ),
                  },
                  {
                    label: 'Memory / Timeout',
                    value: `${detail.memorySize} MB / ${detail.timeout}s`,
                  },
                ]}
              />
            </Container>

            <Tabs
              activeTabId={activeTab}
              onChange={({ detail: d }) => setActiveTab(d.activeTabId)}
              tabs={[
                {
                  id: 'code',
                  label: 'Code',
                  content: (
                    <Container
                      header={
                        <Header
                          variant="h2"
                          description="Simulated inline source editor — AST syntax & handler check only (no Docker execution)."
                          actions={
                            <Button
                              variant="primary"
                              loading={savingCode}
                              disabled={loading || auxLoading}
                              onClick={() => void handleSaveCode()}
                            >
                              Save code
                            </Button>
                          }
                        >
                          Code source
                        </Header>
                      }
                    >
                      <SpaceBetween size="s">
                        <FormField label="Filename">
                          <Input value={filename} onChange={({ detail: d }) => setFilename(d.value)} />
                        </FormField>
                        <Suspense
                          fallback={
                            <Box padding="l" textAlign="center">
                              <Spinner /> Loading code editor...
                            </Box>
                          }
                        >
                          <LazyAceEditor
                            value={sourceCode}
                            onChange={setSourceCode}
                            dark={mode === Mode.Dark}
                            language={codeEditorLanguage}
                            height="340px"
                          />
                        </Suspense>
                      </SpaceBetween>
                    </Container>
                  ),
                },
                {
                  id: 'test',
                  label: 'Test',
                  content: (
                    <SpaceBetween size="m">
                      <Container
                        header={
                          <Header
                            variant="h2"
                            actions={
                              <Button
                                variant="primary"
                                loading={invoking}
                                disabled={loading || auxLoading}
                                onClick={() => void handleInvoke()}
                              >
                                Invoke
                              </Button>
                            }
                          >
                            Test event
                          </Header>
                        }
                      >
                        <SpaceBetween size="s">
                          <Alert type="info">
                            Simulated invocation validates Python AST syntax/handler signature and
                            produces synthetic CloudWatch-style execution logs. Pass{' '}
                            <code>{`{"_simulateError": "boom"}`}</code> to test error handling.
                          </Alert>
                          <JsonPolicyEditor
                            value={testPayload}
                            onChange={setTestPayload}
                            label="Event JSON"
                            height="180px"
                          />
                        </SpaceBetween>
                      </Container>

                      {invokeResult && (
                        <Container
                          header={
                            <Header
                              variant="h2"
                              actions={
                                <StatusIndicator
                                  type={invokeResult.functionError ? 'error' : 'success'}
                                >
                                  {invokeResult.functionError ? 'Error' : 'Succeeded'} (HTTP{' '}
                                  {invokeResult.statusCode})
                                </StatusIndicator>
                              }
                            >
                              Execution result
                            </Header>
                          }
                        >
                          <SpaceBetween size="m">
                            <KeyValuePairs
                              columns={4}
                              items={[
                                {
                                  label: 'Request ID',
                                  value: <code>{invokeResult.requestId}</code>,
                                },
                                { label: 'Duration', value: `${invokeResult.durationMs} ms` },
                                {
                                  label: 'Billed duration',
                                  value: `${invokeResult.billedDurationMs} ms`,
                                },
                                {
                                  label: 'Max memory used',
                                  value: `${invokeResult.maxMemoryUsed} / ${invokeResult.memorySize} MB`,
                                },
                              ]}
                            />
                            <FormField label="Response payload">
                              <pre className="sim-log-pre">
                                {JSON.stringify(invokeResult.payload, null, 2)}
                              </pre>
                            </FormField>
                            <FormField label="Log output">
                              <pre className="sim-log-pre">{invokeResult.logOutput}</pre>
                            </FormField>
                          </SpaceBetween>
                        </Container>
                      )}

                      <Table
                        header={
                          <Header
                            variant="h3"
                            counter={`(${invocations.length})`}
                            actions={
                              <Button iconName="refresh" onClick={() => void loadInvocations()} />
                            }
                          >
                            Invocation history
                          </Header>
                        }
                        items={invocations}
                        trackBy="requestId"
                        columnDefinitions={[
                          {
                            id: 'id',
                            header: 'Request ID',
                            cell: (i) => <code>{i.requestId}</code>,
                          },
                          {
                            id: 'status',
                            header: 'Status',
                            cell: (i) => (
                              <StatusIndicator type={i.isError ? 'error' : 'success'}>
                                {i.isError ? 'Error' : `HTTP ${i.statusCode}`}
                              </StatusIndicator>
                            ),
                          },
                          { id: 'dur', header: 'Duration', cell: (i) => `${i.durationMs} ms` },
                          {
                            id: 'time',
                            header: 'Timestamp',
                            cell: (i) => formatTimestamp(i.invokedAt || i.createdAt),
                          },
                        ]}
                        empty="No simulated invocations recorded yet."
                      />
                    </SpaceBetween>
                  ),
                },
                {
                  id: 'monitor',
                  label: 'Monitor',
                  content: (
                    <SpaceBetween size="m">
                      <Container
                        header={
                          <Header
                            variant="h2"
                            description="Compact simulated metrics computed from recent recorded invocations."
                            actions={
                              <Button
                                iconName="refresh"
                                onClick={() => void loadInvocations()}
                              >
                                Refresh
                              </Button>
                            }
                          >
                            Metrics summary
                          </Header>
                        }
                      >
                        <div
                          style={{
                            display: 'grid',
                            gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))',
                            gap: '12px',
                          }}
                        >
                          <div className="sim-kpi-tile" style={{ cursor: 'default' }}>
                            <Box fontSize="body-s" color="text-body-secondary">
                              Invocations
                            </Box>
                            <span className="sim-kpi-tile-num">{metrics.total}</span>
                            <Box fontSize="body-s" color="text-body-secondary">
                              Recent window
                            </Box>
                          </div>
                          <div className="sim-kpi-tile" style={{ cursor: 'default' }}>
                            <Box fontSize="body-s" color="text-body-secondary">
                              Errors
                            </Box>
                            <span
                              className={
                                metrics.errors > 0
                                  ? 'sim-kpi-tile-num is-alarm'
                                  : 'sim-kpi-tile-num is-ok'
                              }
                            >
                              {metrics.errors}
                            </span>
                            <Box fontSize="body-s" color="text-body-secondary">
                              {metrics.total > 0
                                ? `${((metrics.errors / metrics.total) * 100).toFixed(1)}% error rate`
                                : 'No errors recorded'}
                            </Box>
                          </div>
                          <div className="sim-kpi-tile" style={{ cursor: 'default' }}>
                            <Box fontSize="body-s" color="text-body-secondary">
                              Avg duration
                            </Box>
                            <span className="sim-kpi-tile-num">{metrics.avgDuration} ms</span>
                            <Box fontSize="body-s" color="text-body-secondary">
                              Simulated execution time
                            </Box>
                          </div>
                        </div>
                      </Container>

                      <Table
                        trackBy="requestId"
                        header={
                          <Header variant="h3" counter={`(${invocations.length})`}>
                            Recent execution log entries
                          </Header>
                        }
                        items={invocations}
                        columnDefinitions={[
                          {
                            id: 'requestId',
                            header: 'Request ID',
                            cell: (i) => <code>{i.requestId}</code>,
                          },
                          {
                            id: 'status',
                            header: 'Status',
                            cell: (i) => (
                              <StatusIndicator type={i.isError ? 'error' : 'success'}>
                                {i.isError ? 'Error' : `HTTP ${i.statusCode}`}
                              </StatusIndicator>
                            ),
                          },
                          {
                            id: 'duration',
                            header: 'Duration',
                            cell: (i) => `${i.durationMs} ms`,
                          },
                          {
                            id: 'timestamp',
                            header: 'Timestamp',
                            cell: (i) => formatTimestamp(i.invokedAt || i.createdAt),
                          },
                        ]}
                        empty="Run a test invocation to populate simulated metrics."
                      />
                    </SpaceBetween>
                  ),
                },
                {
                  id: 'config',
                  label: 'Configuration',
                  content: (
                    <SpaceBetween size="m">
                      <Container
                        header={
                          <Header
                            variant="h2"
                            actions={
                              <Button
                                variant="primary"
                                loading={savingCfg}
                                disabled={loading || auxLoading}
                                onClick={() => void handleSaveConfig()}
                              >
                                Save configuration
                              </Button>
                            }
                          >
                            General configuration &amp; environment
                          </Header>
                        }
                      >
                        <SpaceBetween size="m">
                          <ColumnLayout columns={2}>
                            <FormField label="Execution role ARN">
                              <Input
                                value={cfgRole}
                                onChange={({ detail: d }) => setCfgRole(d.value)}
                              />
                            </FormField>
                            <FormField label="Handler">
                              <Input
                                value={cfgHandler}
                                onChange={({ detail: d }) => setCfgHandler(d.value)}
                              />
                            </FormField>
                            <FormField label="Runtime">
                              <Select
                                selectedOption={
                                  LAMBDA_RUNTIMES.find((r) => r.value === cfgRuntime) || {
                                    label: cfgRuntime || 'Select runtime',
                                    value: cfgRuntime,
                                  }
                                }
                                onChange={({ detail: d }) =>
                                  setCfgRuntime(d.selectedOption.value || 'python3.12')
                                }
                                options={LAMBDA_RUNTIMES}
                              />
                            </FormField>
                            <FormField label="Description">
                              <Input
                                value={cfgDesc}
                                onChange={({ detail: d }) => setCfgDesc(d.value)}
                              />
                            </FormField>
                            <FormField label="Timeout (seconds)">
                              <Input
                                type="number"
                                value={cfgTimeout}
                                onChange={({ detail: d }) => setCfgTimeout(d.value)}
                              />
                            </FormField>
                            <FormField label="Memory (MB)">
                              <Input
                                type="number"
                                value={cfgMemory}
                                onChange={({ detail: d }) => setCfgMemory(d.value)}
                              />
                            </FormField>
                          </ColumnLayout>
                          <JsonPolicyEditor
                            value={cfgEnvJson}
                            onChange={setCfgEnvJson}
                            label="Environment variables (JSON key/value map)"
                            height="160px"
                          />
                        </SpaceBetween>
                      </Container>

                      <LambdaConfigExtras
                        functionName={decodedName}
                        onAccessDenied={(d) => setDenied(d)}
                      />
                    </SpaceBetween>
                  ),
                },
                {
                  id: 'versions',
                  label: 'Versions',
                  content: (
                    <SpaceBetween size="m">
                      {versionsDenied && <AccessDeniedAlert denied={versionsDenied} />}
                      <Table
                        trackBy="version"
                        wrapLines
                        loading={auxLoading}
                        header={
                          <Header
                            variant="h2"
                            counter={`(${versions.length})`}
                            description="Immutable snapshots of your function code and configuration."
                            actions={
                              <SpaceBetween direction="horizontal" size="xs">
                                <Button
                                  iconName="refresh"
                                  loading={auxLoading}
                                  onClick={() => void loadAux()}
                                />
                                <Button
                                  variant="primary"
                                  disabled={loading || auxLoading}
                                  onClick={() => {
                                    setPublishDesc('');
                                    setPublishOpen(true);
                                  }}
                                >
                                  Publish new version
                                </Button>
                              </SpaceBetween>
                            }
                          >
                            Versions
                          </Header>
                        }
                        items={versions}
                        columnDefinitions={[
                          {
                            id: 'version',
                            header: 'Version',
                            width: 90,
                            cell: (v) => <strong>{v.version}</strong>,
                          },
                          {
                            id: 'description',
                            header: 'Description',
                            width: 190,
                            cell: (v) => (
                              <span style={{ overflowWrap: 'anywhere' }}>
                                {v.description || '-'}
                              </span>
                            ),
                          },
                          {
                            id: 'runtime',
                            header: 'Runtime',
                            width: 120,
                            cell: (v) => v.runtime || '-',
                          },
                          {
                            id: 'handler',
                            header: 'Handler',
                            cell: (v) => (
                              <code style={{ overflowWrap: 'anywhere', wordBreak: 'break-word' }}>
                                {v.handler || '-'}
                              </code>
                            ),
                          },
                          {
                            id: 'codeSize',
                            header: 'Code size',
                            width: 105,
                            cell: (v) => formatCodeSize(v.codeSize || 0),
                          },
                          {
                            id: 'lastModified',
                            header: 'Last modified',
                            width: 170,
                            cell: (v) => formatTimestamp(v.lastModified),
                          },
                        ]}
                        empty={
                          versionsDenied ? (
                            'Permission denied listing versions.'
                          ) : versionsError ? (
                            <Alert type="warning">{versionsError}</Alert>
                          ) : (
                            'No published versions yet.'
                          )
                        }
                      />
                    </SpaceBetween>
                  ),
                },
                {
                  id: 'aliases',
                  label: 'Aliases',
                  content: (
                    <SpaceBetween size="m">
                      {aliasesDenied && <AccessDeniedAlert denied={aliasesDenied} />}
                      <Table
                        trackBy="name"
                        wrapLines
                        loading={auxLoading}
                        header={
                          <Header
                            variant="h2"
                            counter={`(${aliases.length})`}
                            description="Named pointers to specific published function versions."
                            actions={
                              <SpaceBetween direction="horizontal" size="xs">
                                <Button
                                  iconName="refresh"
                                  loading={auxLoading}
                                  onClick={() => void loadAux()}
                                />
                                <Button
                                  variant="primary"
                                  disabled={loading || auxLoading}
                                  onClick={openCreateAlias}
                                >
                                  Create alias
                                </Button>
                              </SpaceBetween>
                            }
                          >
                            Aliases
                          </Header>
                        }
                        items={aliases}
                        columnDefinitions={[
                          {
                            id: 'name',
                            header: 'Name',
                            width: 135,
                            cell: (a) => (
                              <strong style={{ overflowWrap: 'anywhere' }}>{a.name}</strong>
                            ),
                          },
                          {
                            id: 'version',
                            header: 'Version',
                            width: 90,
                            cell: (a) => <code>{a.functionVersion}</code>,
                          },
                          {
                            id: 'description',
                            header: 'Description',
                            width: 185,
                            cell: (a) => (
                              <span style={{ overflowWrap: 'anywhere' }}>
                                {a.description || '-'}
                              </span>
                            ),
                          },
                          {
                            id: 'arn',
                            header: 'Alias ARN',
                            cell: (a) => (
                              <code style={{ overflowWrap: 'anywhere', wordBreak: 'break-word' }}>
                                {a.aliasArn}
                              </code>
                            ),
                          },
                          {
                            id: 'actions',
                            header: 'Actions',
                            width: 175,
                            cell: (a) => (
                              <div style={{ whiteSpace: 'nowrap' }}>
                                <SpaceBetween direction="horizontal" size="xs">
                                  <Button
                                    disabled={loading || auxLoading}
                                    onClick={() => openEditAlias(a)}
                                  >
                                    Edit
                                  </Button>
                                  <Button
                                    disabled={loading || auxLoading}
                                    onClick={() => setDeleteAliasTarget(a)}
                                  >
                                    Delete
                                  </Button>
                                </SpaceBetween>
                              </div>
                            ),
                          },
                        ]}
                        empty={
                          aliasesDenied ? (
                            'Permission denied listing aliases.'
                          ) : aliasesError ? (
                            <Alert type="warning">{aliasesError}</Alert>
                          ) : (
                            'No aliases created for this function.'
                          )
                        }
                      />
                    </SpaceBetween>
                  ),
                },
              ]}
            />
          </>
        ) : (
          <Alert type="warning">Function {decodedName} could not be loaded.</Alert>
        )}
      </SpaceBetween>

      {/* Publish Version Modal */}
      <Modal
        visible={publishOpen}
        onDismiss={() => setPublishOpen(false)}
        header="Publish new version"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button onClick={() => setPublishOpen(false)}>Cancel</Button>
              <Button
                variant="primary"
                loading={publishing}
                disabled={loading || auxLoading}
                onClick={() => void handlePublishVersion()}
              >
                Publish
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="s">
          <Box>
            Publish a snapshot of <strong>$LATEST</strong> code and configuration for{' '}
            <strong>{decodedName}</strong>.
          </Box>
          <FormField label="Version description (optional)">
            <Input
              value={publishDesc}
              onChange={({ detail: d }) => setPublishDesc(d.value)}
              placeholder="Release v1.0"
            />
          </FormField>
        </SpaceBetween>
      </Modal>

      {/* Create / Edit Alias Modal */}
      <Modal
        visible={aliasModalOpen}
        onDismiss={() => setAliasModalOpen(false)}
        header={editingAlias ? `Edit alias: ${editingAlias.name}` : 'Create alias'}
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button onClick={() => setAliasModalOpen(false)}>Cancel</Button>
              <Button
                variant="primary"
                loading={savingAlias}
                disabled={loading || auxLoading}
                onClick={() => void handleSaveAlias()}
              >
                Save
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="m">
          <FormField
            label="Name"
            constraintText="1–128 characters: letters, numbers, hyphens, underscores."
          >
            <Input
              value={aliasName}
              disabled={Boolean(editingAlias)}
              onChange={({ detail: d }) => setAliasName(d.value)}
              placeholder="prod"
            />
          </FormField>
          <FormField label="Version">
            <Select
              selectedOption={
                versionOptions.find((opt) => opt.value === aliasVersion) || {
                  label: aliasVersion,
                  value: aliasVersion,
                }
              }
              onChange={({ detail: d }) => setAliasVersion(d.selectedOption.value || '$LATEST')}
              options={versionOptions}
            />
          </FormField>
          <FormField label="Description (optional)">
            <Input
              value={aliasDesc}
              onChange={({ detail: d }) => setAliasDesc(d.value)}
              placeholder="Production alias"
            />
          </FormField>
        </SpaceBetween>
      </Modal>

      {/* Delete Alias Modal */}
      <Modal
        visible={Boolean(deleteAliasTarget)}
        onDismiss={() => setDeleteAliasTarget(null)}
        header="Delete alias"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button onClick={() => setDeleteAliasTarget(null)}>Cancel</Button>
              <Button
                variant="primary"
                loading={deletingAlias}
                disabled={loading || auxLoading}
                onClick={() => void handleDeleteAlias()}
              >
                Delete
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        {deleteAliasTarget && (
          <Box>
            Delete alias <strong>{deleteAliasTarget.name}</strong> (pointing to version{' '}
            <code>{deleteAliasTarget.functionVersion}</code>)?
          </Box>
        )}
      </Modal>

      {/* Delete Function Confirmation Modal */}
      <Modal
        visible={deleteFnModalOpen}
        onDismiss={() => setDeleteFnModalOpen(false)}
        header={`Delete function ${decodedName}`}
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button onClick={() => setDeleteFnModalOpen(false)}>Cancel</Button>
              <Button
                variant="primary"
                loading={deletingFn}
                onClick={() => void handleConfirmDelete()}
              >
                Delete
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="s">
          <Box>
            Permanently delete Lambda function <strong>{decodedName}</strong> in{' '}
            <strong>{region}</strong>? This action cannot be undone.
          </Box>
          {detail?.functionArn && (
            <Box fontSize="body-s" color="text-body-secondary">
              ARN: <code style={{ overflowWrap: 'anywhere' }}>{detail.functionArn}</code>
            </Box>
          )}
        </SpaceBetween>
      </Modal>
    </ContentLayout>
  );
}
