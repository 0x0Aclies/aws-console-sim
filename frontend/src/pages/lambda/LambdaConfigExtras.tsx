import { useCallback, useEffect, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import ColumnLayout from '@cloudscape-design/components/column-layout';
import Container from '@cloudscape-design/components/container';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import KeyValuePairs from '@cloudscape-design/components/key-value-pairs';
import Modal from '@cloudscape-design/components/modal';
import RadioGroup from '@cloudscape-design/components/radio-group';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Spinner from '@cloudscape-design/components/spinner';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table from '@cloudscape-design/components/table';
import Toggle from '@cloudscape-design/components/toggle';
import { useNavigate } from 'react-router-dom';
import { api } from '../../api/client';
import type {
  AccessDeniedDetail,
  LambdaConcurrencyResponse,
  LambdaEventSourceMappingItem,
  LambdaEventSourceMappingsResponse,
  LambdaFunctionUrlResponse,
  LambdaPolicyResponse,
  LambdaPolicyStatement,
  LambdaTagItem,
  LambdaTagsResponse,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import { useConsole } from '../../state/ConsoleContext';
import {
  STATEMENT_ID_REGEX,
  copyToClipboard,
  extractCorsMethods,
  extractCorsOrigins,
  extractPolicyAction,
  extractPolicyPrincipal,
  extractPolicySourceArn,
  formatTimestamp,
  getErrorMessage,
  isAccessDeniedError,
  isMappingEnabled,
  parseCsvOrNewlineList,
} from './lambdaUtils';

interface LambdaConfigExtrasProps {
  functionName: string;
  onAccessDenied: (denied: AccessDeniedDetail) => void;
}

export default function LambdaConfigExtras({
  functionName,
  onAccessDenied,
}: LambdaConfigExtrasProps) {
  const navigate = useNavigate();
  const { region, activePrincipal, refreshNonce, addFlash } = useConsole();

  const [auxLoading, setAuxLoading] = useState(false);

  // Function URL state
  const [urlInfo, setUrlInfo] = useState<LambdaFunctionUrlResponse | null>(null);
  const [urlError, setUrlError] = useState<string | null>(null);
  const [urlDenied, setUrlDenied] = useState<AccessDeniedDetail | null>(null);
  const [urlModalOpen, setUrlModalOpen] = useState(false);
  const [urlAuthType, setUrlAuthType] = useState<'NONE' | 'AWS_IAM'>('AWS_IAM');
  const [urlCorsEnabled, setUrlCorsEnabled] = useState(false);
  const [urlCorsOrigins, setUrlCorsOrigins] = useState('*');
  const [urlCorsMethods, setUrlCorsMethods] = useState('GET, POST');
  const [savingUrl, setSavingUrl] = useState(false);
  const [deletingUrl, setDeletingUrl] = useState(false);

  // Resource-based policy state
  const [policyInfo, setPolicyInfo] = useState<LambdaPolicyResponse | null>(null);
  const [policyError, setPolicyError] = useState<string | null>(null);
  const [policyDenied, setPolicyDenied] = useState<AccessDeniedDetail | null>(null);
  const [stmtModalOpen, setStmtModalOpen] = useState(false);
  const [stmtId, setStmtId] = useState('');
  const [stmtAction, setStmtAction] = useState('lambda:InvokeFunction');
  const [stmtPrincipal, setStmtPrincipal] = useState('apigateway.amazonaws.com');
  const [stmtSourceArn, setStmtSourceArn] = useState('');
  const [savingStmt, setSavingStmt] = useState(false);
  const [deletingSid, setDeletingSid] = useState<string | null>(null);

  // Concurrency state
  const [concurrency, setConcurrency] = useState<number | null>(null);
  const [concurrencyError, setConcurrencyError] = useState<string | null>(null);
  const [concurrencyDenied, setConcurrencyDenied] = useState<AccessDeniedDetail | null>(null);
  const [concurrencyInput, setConcurrencyInput] = useState('');
  const [concurrencyInputError, setConcurrencyInputError] = useState<string | null>(null);
  const [savingConcurrency, setSavingConcurrency] = useState(false);
  const [deletingConcurrency, setDeletingConcurrency] = useState(false);

  // Tags state
  const [tags, setTags] = useState<LambdaTagItem[]>([]);
  const [tagsError, setTagsError] = useState<string | null>(null);
  const [tagsDenied, setTagsDenied] = useState<AccessDeniedDetail | null>(null);
  const [newTagKey, setNewTagKey] = useState('');
  const [newTagValue, setNewTagValue] = useState('');
  const [savingTags, setSavingTags] = useState(false);

  // Event source mappings summary
  const [esms, setEsms] = useState<LambdaEventSourceMappingItem[]>([]);
  const [esmError, setEsmError] = useState<string | null>(null);
  const [esmDenied, setEsmDenied] = useState<AccessDeniedDetail | null>(null);

  // Context generation & per-slice request tokens prevent stale updates after switch
  const contextGenRef = useRef(0);
  const auxReqRef = useRef(0);
  const urlReqRef = useRef(0);
  const policyReqRef = useRef(0);
  const concReqRef = useRef(0);
  const tagsReqRef = useRef(0);
  const esmReqRef = useRef(0);

  // Clear state cleanly on function, region, or principal change
  useEffect(() => {
    contextGenRef.current += 1;
    auxReqRef.current += 1;
    urlReqRef.current += 1;
    policyReqRef.current += 1;
    concReqRef.current += 1;
    tagsReqRef.current += 1;
    esmReqRef.current += 1;
    setUrlInfo(null);
    setPolicyInfo(null);
    setConcurrency(null);
    setConcurrencyInput('');
    setConcurrencyInputError(null);
    setTags([]);
    setEsms([]);
    setUrlError(null);
    setUrlDenied(null);
    setPolicyError(null);
    setPolicyDenied(null);
    setConcurrencyError(null);
    setConcurrencyDenied(null);
    setTagsError(null);
    setTagsDenied(null);
    setEsmError(null);
    setEsmDenied(null);
    setAuxLoading(false);
    setUrlModalOpen(false);
    setStmtModalOpen(false);
    setSavingUrl(false);
    setDeletingUrl(false);
    setSavingStmt(false);
    setDeletingSid(null);
    setSavingConcurrency(false);
    setDeletingConcurrency(false);
    setSavingTags(false);
  }, [functionName, region, activePrincipal.arn]);

  const encodedFn = encodeURIComponent(functionName);

  const loadUrl = useCallback(async () => {
    if (!functionName) return;
    const ctxGen = contextGenRef.current;
    const reqId = ++urlReqRef.current;
    setUrlError(null);
    setUrlDenied(null);
    try {
      const res = await api.get<LambdaFunctionUrlResponse>(
        `/api/services/lambda/functions/${encodedFn}/url`
      );
      if (ctxGen !== contextGenRef.current || reqId !== urlReqRef.current) return;
      setUrlInfo(res);
    } catch (e: unknown) {
      if (ctxGen !== contextGenRef.current || reqId !== urlReqRef.current) return;
      setUrlInfo(null);
      if (isAccessDeniedError(e) && e.denied) {
        setUrlDenied(e.denied);
      } else {
        setUrlError(getErrorMessage(e, 'Failed to load function URL.'));
      }
    }
  }, [encodedFn, functionName]);

  const loadPolicy = useCallback(async () => {
    if (!functionName) return;
    const ctxGen = contextGenRef.current;
    const reqId = ++policyReqRef.current;
    setPolicyError(null);
    setPolicyDenied(null);
    try {
      const res = await api.get<LambdaPolicyResponse>(
        `/api/services/lambda/functions/${encodedFn}/policy`
      );
      if (ctxGen !== contextGenRef.current || reqId !== policyReqRef.current) return;
      setPolicyInfo(res);
    } catch (e: unknown) {
      if (ctxGen !== contextGenRef.current || reqId !== policyReqRef.current) return;
      setPolicyInfo(null);
      if (isAccessDeniedError(e) && e.denied) {
        setPolicyDenied(e.denied);
      } else {
        setPolicyError(getErrorMessage(e, 'Failed to load resource-based policy.'));
      }
    }
  }, [encodedFn, functionName]);

  const loadConcurrency = useCallback(async () => {
    if (!functionName) return;
    const ctxGen = contextGenRef.current;
    const reqId = ++concReqRef.current;
    setConcurrencyError(null);
    setConcurrencyDenied(null);
    try {
      const res = await api.get<LambdaConcurrencyResponse>(
        `/api/services/lambda/functions/${encodedFn}/concurrency`
      );
      if (ctxGen !== contextGenRef.current || reqId !== concReqRef.current) return;
      const val = res.reservedConcurrentExecutions ?? null;
      setConcurrency(val);
      setConcurrencyInput(val !== null ? String(val) : '');
      setConcurrencyInputError(null);
    } catch (e: unknown) {
      if (ctxGen !== contextGenRef.current || reqId !== concReqRef.current) return;
      setConcurrency(null);
      if (isAccessDeniedError(e) && e.denied) {
        setConcurrencyDenied(e.denied);
      } else {
        setConcurrencyError(getErrorMessage(e, 'Failed to load reserved concurrency.'));
      }
    }
  }, [encodedFn, functionName]);

  const loadTags = useCallback(async () => {
    if (!functionName) return;
    const ctxGen = contextGenRef.current;
    const reqId = ++tagsReqRef.current;
    setTagsError(null);
    setTagsDenied(null);
    try {
      const res = await api.get<LambdaTagsResponse>(
        `/api/services/lambda/functions/${encodedFn}/tags`
      );
      if (ctxGen !== contextGenRef.current || reqId !== tagsReqRef.current) return;
      setTags(res.tags || []);
    } catch (e: unknown) {
      if (ctxGen !== contextGenRef.current || reqId !== tagsReqRef.current) return;
      setTags([]);
      if (isAccessDeniedError(e) && e.denied) {
        setTagsDenied(e.denied);
        setTagsError(e.denied.message || 'Access denied loading function tags.');
      } else {
        setTagsError(getErrorMessage(e, 'Failed to load function tags.'));
      }
    }
  }, [encodedFn, functionName]);

  const loadEsms = useCallback(async () => {
    if (!functionName) return;
    const ctxGen = contextGenRef.current;
    const reqId = ++esmReqRef.current;
    setEsmError(null);
    setEsmDenied(null);
    try {
      const res = await api.get<LambdaEventSourceMappingsResponse>(
        `/api/services/lambda/event-source-mappings?functionName=${encodedFn}`
      );
      if (ctxGen !== contextGenRef.current || reqId !== esmReqRef.current) return;
      setEsms(res.eventSourceMappings || []);
    } catch (e: unknown) {
      if (ctxGen !== contextGenRef.current || reqId !== esmReqRef.current) return;
      setEsms([]);
      if (isAccessDeniedError(e) && e.denied) {
        setEsmDenied(e.denied);
      } else {
        setEsmError(getErrorMessage(e, 'Failed to load event source mappings.'));
      }
    }
  }, [encodedFn, functionName]);

  const loadExtras = useCallback(async () => {
    if (!functionName) return;
    const ctxGen = contextGenRef.current;
    const reqId = ++auxReqRef.current;
    setAuxLoading(true);
    await Promise.all([loadUrl(), loadPolicy(), loadConcurrency(), loadTags(), loadEsms()]);
    if (ctxGen === contextGenRef.current && reqId === auxReqRef.current) {
      setAuxLoading(false);
    }
  }, [functionName, loadUrl, loadPolicy, loadConcurrency, loadTags, loadEsms]);

  useEffect(() => {
    void loadExtras();
  }, [loadExtras, refreshNonce, region, activePrincipal.arn]);

  // Function URL handlers
  const handleOpenUrlModal = () => {
    setUrlAuthType(urlInfo?.authType === 'NONE' ? 'NONE' : 'AWS_IAM');
    const existingOrigins = extractCorsOrigins(urlInfo?.cors);
    const existingMethods = extractCorsMethods(urlInfo?.cors);
    setUrlCorsEnabled(existingOrigins.length > 0 || existingMethods.length > 0);
    setUrlCorsOrigins(existingOrigins.length > 0 ? existingOrigins.join(', ') : '*');
    setUrlCorsMethods(existingMethods.length > 0 ? existingMethods.join(', ') : 'GET, POST');
    setUrlModalOpen(true);
  };

  const handleSaveUrl = async () => {
    const ctxGen = contextGenRef.current;
    setSavingUrl(true);
    try {
      const payload: {
        authType: 'NONE' | 'AWS_IAM';
        cors?: { AllowOrigins?: string[]; AllowMethods?: string[] };
      } = { authType: urlAuthType };
      if (urlCorsEnabled) {
        const origins = parseCsvOrNewlineList(urlCorsOrigins);
        const methods = parseCsvOrNewlineList(urlCorsMethods);
        payload.cors = {
          AllowOrigins: origins.length > 0 ? origins : ['*'],
          AllowMethods: methods.length > 0 ? methods : ['*'],
        };
      } else if (urlInfo?.configured) {
        // Explicitly send empty CORS object so backend clears previous CORS rules
        payload.cors = {};
      }
      await api.put<LambdaFunctionUrlResponse>(
        `/api/services/lambda/functions/${encodedFn}/url`,
        payload
      );
      if (ctxGen !== contextGenRef.current) return;
      setUrlModalOpen(false);
      addFlash({
        type: 'success',
        header: 'Function URL saved',
        content: `Configured ${urlAuthType} Function URL for ${functionName}.`,
      });
      await loadUrl();
    } catch (e: unknown) {
      if (ctxGen !== contextGenRef.current) return;
      if (isAccessDeniedError(e) && e.denied) {
        setUrlModalOpen(false);
        onAccessDenied(e.denied);
      } else {
        addFlash({
          type: 'error',
          header: 'Save function URL failed',
          content: getErrorMessage(e, 'Failed to save Function URL.'),
        });
      }
    } finally {
      if (ctxGen === contextGenRef.current) {
        setSavingUrl(false);
      }
    }
  };

  const handleDeleteUrl = async () => {
    const ctxGen = contextGenRef.current;
    setDeletingUrl(true);
    try {
      await api.delete(`/api/services/lambda/functions/${encodedFn}/url`);
      if (ctxGen !== contextGenRef.current) return;
      addFlash({
        type: 'success',
        header: 'Function URL deleted',
        content: `Removed Function URL from ${functionName}.`,
      });
      await loadUrl();
    } catch (e: unknown) {
      if (ctxGen !== contextGenRef.current) return;
      if (isAccessDeniedError(e) && e.denied) {
        onAccessDenied(e.denied);
      } else {
        addFlash({
          type: 'error',
          header: 'Delete function URL failed',
          content: getErrorMessage(e, 'Failed to delete Function URL.'),
        });
      }
    } finally {
      if (ctxGen === contextGenRef.current) {
        setDeletingUrl(false);
      }
    }
  };

  const handleCopyUrl = async () => {
    if (!urlInfo?.functionUrl) return;
    try {
      await copyToClipboard(urlInfo.functionUrl);
      addFlash({ type: 'info', content: 'Copied Function URL to clipboard.' });
    } catch (e: unknown) {
      addFlash({
        type: 'error',
        header: 'Copy failed',
        content: getErrorMessage(e, 'Copy failed.'),
      });
    }
  };

  // Resource-based policy handlers
  const handleOpenStmtModal = () => {
    setStmtId('');
    setStmtAction('lambda:InvokeFunction');
    setStmtPrincipal('apigateway.amazonaws.com');
    setStmtSourceArn('');
    setStmtModalOpen(true);
  };

  const handleAddStatement = async () => {
    const trimmedSid = stmtId.trim();
    if (!STATEMENT_ID_REGEX.test(trimmedSid)) {
      addFlash({
        type: 'error',
        content: 'Statement ID must be 1–100 characters: letters, numbers, hyphens, underscores.',
      });
      return;
    }
    if (!stmtAction.trim() || !stmtPrincipal.trim()) {
      addFlash({ type: 'error', content: 'Action and principal are required.' });
      return;
    }

    const ctxGen = contextGenRef.current;
    setSavingStmt(true);
    try {
      const body: {
        statementId: string;
        action: string;
        principal: string;
        sourceArn?: string;
      } = {
        statementId: trimmedSid,
        action: stmtAction.trim(),
        principal: stmtPrincipal.trim(),
      };
      if (stmtSourceArn.trim()) {
        body.sourceArn = stmtSourceArn.trim();
      }
      await api.post(`/api/services/lambda/functions/${encodedFn}/policy/statements`, body);
      if (ctxGen !== contextGenRef.current) return;
      setStmtModalOpen(false);
      addFlash({
        type: 'success',
        header: 'Permission statement added',
        content: `Added statement ${trimmedSid} to ${functionName}.`,
      });
      await loadPolicy();
    } catch (e: unknown) {
      if (ctxGen !== contextGenRef.current) return;
      if (isAccessDeniedError(e) && e.denied) {
        setStmtModalOpen(false);
        onAccessDenied(e.denied);
      } else {
        addFlash({
          type: 'error',
          header: 'Add permission failed',
          content: getErrorMessage(e, 'Failed to add policy statement.'),
        });
      }
    } finally {
      if (ctxGen === contextGenRef.current) {
        setSavingStmt(false);
      }
    }
  };

  const handleDeleteStatement = async (sid: string) => {
    const ctxGen = contextGenRef.current;
    setDeletingSid(sid);
    try {
      await api.delete(
        `/api/services/lambda/functions/${encodedFn}/policy/statements/${encodeURIComponent(sid)}`
      );
      if (ctxGen !== contextGenRef.current) return;
      addFlash({
        type: 'success',
        header: 'Permission statement removed',
        content: `Deleted statement ${sid} from ${functionName}.`,
      });
      await loadPolicy();
    } catch (e: unknown) {
      if (ctxGen !== contextGenRef.current) return;
      if (isAccessDeniedError(e) && e.denied) {
        onAccessDenied(e.denied);
      } else {
        addFlash({
          type: 'error',
          header: 'Remove statement failed',
          content: getErrorMessage(e, 'Failed to remove policy statement.'),
        });
      }
    } finally {
      if (ctxGen === contextGenRef.current) {
        setDeletingSid(null);
      }
    }
  };

  // Concurrency handlers
  const handleSaveConcurrency = async () => {
    const raw = concurrencyInput.trim();
    if (!raw) {
      setConcurrencyInputError('Enter an integer between 0 and 1000.');
      return;
    }
    const parsed = Number(raw);
    if (!Number.isInteger(parsed) || parsed < 0 || parsed > 1000) {
      setConcurrencyInputError('Reserved concurrency must be an integer between 0 and 1000.');
      return;
    }
    setConcurrencyInputError(null);

    const ctxGen = contextGenRef.current;
    setSavingConcurrency(true);
    try {
      await api.put<LambdaConcurrencyResponse>(
        `/api/services/lambda/functions/${encodedFn}/concurrency`,
        { reservedConcurrentExecutions: parsed }
      );
      if (ctxGen !== contextGenRef.current) return;
      addFlash({
        type: 'success',
        header: 'Concurrency updated',
        content: `Reserved concurrency set to ${parsed}.`,
      });
      await loadConcurrency();
    } catch (e: unknown) {
      if (ctxGen !== contextGenRef.current) return;
      if (isAccessDeniedError(e) && e.denied) {
        onAccessDenied(e.denied);
      } else {
        addFlash({
          type: 'error',
          header: 'Update concurrency failed',
          content: getErrorMessage(e, 'Failed to update reserved concurrency.'),
        });
      }
    } finally {
      if (ctxGen === contextGenRef.current) {
        setSavingConcurrency(false);
      }
    }
  };

  const handleDeleteConcurrency = async () => {
    const ctxGen = contextGenRef.current;
    setDeletingConcurrency(true);
    try {
      await api.delete(`/api/services/lambda/functions/${encodedFn}/concurrency`);
      if (ctxGen !== contextGenRef.current) return;
      addFlash({
        type: 'success',
        header: 'Reserved concurrency removed',
        content: `${functionName} now uses unreserved account concurrency.`,
      });
      await loadConcurrency();
    } catch (e: unknown) {
      if (ctxGen !== contextGenRef.current) return;
      if (isAccessDeniedError(e) && e.denied) {
        onAccessDenied(e.denied);
      } else {
        addFlash({
          type: 'error',
          header: 'Remove concurrency failed',
          content: getErrorMessage(e, 'Failed to remove reserved concurrency.'),
        });
      }
    } finally {
      if (ctxGen === contextGenRef.current) {
        setDeletingConcurrency(false);
      }
    }
  };

  // Tags handlers — locked whenever ListTags is loading or failed/denied so existing tags cannot be wiped
  const tagsDisabled = auxLoading || Boolean(tagsError) || Boolean(tagsDenied) || savingTags;

  const persistTags = async (nextTags: LambdaTagItem[], message: string): Promise<boolean> => {
    const ctxGen = contextGenRef.current;
    setSavingTags(true);
    try {
      await api.put<LambdaTagsResponse>(
        `/api/services/lambda/functions/${encodedFn}/tags`,
        { tags: nextTags }
      );
      if (ctxGen !== contextGenRef.current) return false;
      addFlash({ type: 'success', header: 'Tags updated', content: message });
      await loadTags();
      return true;
    } catch (e: unknown) {
      if (ctxGen !== contextGenRef.current) return false;
      if (isAccessDeniedError(e) && e.denied) {
        onAccessDenied(e.denied);
      } else {
        addFlash({
          type: 'error',
          header: 'Update tags failed',
          content: getErrorMessage(e, 'Failed to save tags.'),
        });
      }
      return false;
    } finally {
      if (ctxGen === contextGenRef.current) {
        setSavingTags(false);
      }
    }
  };

  const handleAddTag = async () => {
    if (tagsDisabled) return;
    const k = newTagKey.trim();
    if (!k) {
      addFlash({ type: 'error', content: 'Tag key is required.' });
      return;
    }
    const existingIdx = tags.findIndex((t) => t.Key === k);
    const nextTags =
      existingIdx >= 0
        ? tags.map((t, i) => (i === existingIdx ? { Key: k, Value: newTagValue } : t))
        : [...tags, { Key: k, Value: newTagValue }];
    const saved = await persistTags(nextTags, `Saved tag "${k}".`);
    if (saved) {
      setNewTagKey('');
      setNewTagValue('');
    }
  };

  const handleDeleteTag = async (key: string) => {
    if (tagsDisabled) return;
    const nextTags = tags.filter((t) => t.Key !== key);
    await persistTags(nextTags, `Removed tag "${key}".`);
  };

  const statements: LambdaPolicyStatement[] = policyInfo?.statements || [];
  const concurrencyReadFailed = Boolean(concurrencyError) || Boolean(concurrencyDenied);

  return (
    <SpaceBetween size="m">
      {auxLoading && (
        <Box fontSize="body-s" color="text-body-secondary">
          <Spinner /> Refreshing extended configuration...
        </Box>
      )}

      {/* 1. Function URL */}
      <Container
        header={
          <Header
            variant="h2"
            description="Dedicated HTTP(S) endpoint configured for this Lambda function."
            actions={
              <SpaceBetween direction="horizontal" size="xs">
                {urlInfo?.configured && urlInfo.functionUrl && (
                  <Button iconName="copy" onClick={() => void handleCopyUrl()}>
                    Copy URL
                  </Button>
                )}
                {urlInfo?.configured && (
                  <Button
                    loading={deletingUrl}
                    disabled={auxLoading || savingUrl}
                    onClick={() => void handleDeleteUrl()}
                  >
                    Delete
                  </Button>
                )}
                <Button
                  variant="primary"
                  disabled={auxLoading || deletingUrl || savingUrl || Boolean(urlDenied)}
                  onClick={handleOpenUrlModal}
                >
                  {urlInfo?.configured ? 'Edit' : 'Create function URL'}
                </Button>
              </SpaceBetween>
            }
          >
            Function URL
          </Header>
        }
      >
        {urlDenied ? (
          <AccessDeniedAlert denied={urlDenied} />
        ) : urlError ? (
          <Alert type="warning">{urlError}</Alert>
        ) : urlInfo?.configured && urlInfo.functionUrl ? (
          <KeyValuePairs
            columns={3}
            items={[
              {
                label: 'Function URL',
                value: (
                  <code style={{ overflowWrap: 'anywhere', wordBreak: 'break-word' }}>
                    {urlInfo.functionUrl}
                  </code>
                ),
              },
              {
                label: 'Auth type',
                value: (
                  <StatusIndicator type={urlInfo.authType === 'NONE' ? 'warning' : 'success'}>
                    {urlInfo.authType || 'AWS_IAM'}
                  </StatusIndicator>
                ),
              },
              {
                label: 'Created',
                value: formatTimestamp(urlInfo.creationTime),
              },
              {
                label: 'CORS allow origins',
                value: extractCorsOrigins(urlInfo.cors).join(', ') || '-',
              },
              {
                label: 'CORS allow methods',
                value: extractCorsMethods(urlInfo.cors).join(', ') || '-',
              },
            ]}
          />
        ) : (
          <Box color="text-body-secondary">No function URL is configured for this function.</Box>
        )}
      </Container>

      {/* 2. Resource-based policy statements */}
      {policyDenied ? (
        <Container
          header={
            <Header
              variant="h2"
              description="Permissions granting AWS services or accounts access to invoke this function."
              actions={
                <Button
                  variant="primary"
                  disabled={auxLoading || savingStmt}
                  onClick={handleOpenStmtModal}
                >
                  Add permissions
                </Button>
              }
            >
              Resource-based policy statements
            </Header>
          }
        >
          <AccessDeniedAlert denied={policyDenied} />
        </Container>
      ) : (
        <Table
          trackBy={(item) =>
            item.Sid || `${extractPolicyPrincipal(item)}-${extractPolicyAction(item)}`
          }
          wrapLines
          header={
            <Header
              variant="h2"
              counter={`(${statements.length})`}
              description="Permissions granting AWS services or accounts access to invoke this function."
              actions={
                <Button
                  variant="primary"
                  disabled={auxLoading || savingStmt}
                  onClick={handleOpenStmtModal}
                >
                  Add permissions
                </Button>
              }
            >
              Resource-based policy statements
            </Header>
          }
          items={statements}
          columnDefinitions={[
            {
              id: 'sid',
              header: 'Statement ID',
              width: 155,
              cell: (s) => (
                <code style={{ overflowWrap: 'anywhere', wordBreak: 'break-word' }}>
                  {s.Sid || '-'}
                </code>
              ),
            },
            {
              id: 'principal',
              header: 'Principal',
              width: 195,
              cell: (s) => (
                <span style={{ overflowWrap: 'anywhere', wordBreak: 'break-word' }}>
                  {extractPolicyPrincipal(s)}
                </span>
              ),
            },
            {
              id: 'action',
              header: 'Action',
              width: 170,
              cell: (s) => (
                <code style={{ overflowWrap: 'anywhere', wordBreak: 'break-word' }}>
                  {extractPolicyAction(s)}
                </code>
              ),
            },
            {
              id: 'sourceArn',
              header: 'Source ARN',
              cell: (s) => (
                <code style={{ overflowWrap: 'anywhere', wordBreak: 'break-word' }}>
                  {extractPolicySourceArn(s)}
                </code>
              ),
            },
            {
              id: 'actions',
              header: 'Actions',
              width: 140,
              cell: (s) =>
                s.Sid ? (
                  <div style={{ whiteSpace: 'nowrap' }}>
                    <Button
                      loading={deletingSid === s.Sid}
                      disabled={auxLoading || (deletingSid !== null && deletingSid !== s.Sid)}
                      onClick={() => void handleDeleteStatement(s.Sid!)}
                    >
                      Delete
                    </Button>
                  </div>
                ) : (
                  '-'
                ),
            },
          ]}
          empty={
            policyError ? (
              <Alert type="warning">{policyError}</Alert>
            ) : (
              'No resource-based policy statements attached.'
            )
          }
        />
      )}

      {/* 3. Reserved concurrency */}
      <Container
        header={
          <Header
            variant="h2"
            description="Guarantee a maximum number of concurrent executions dedicated to this function (0–1000)."
            actions={
              <SpaceBetween direction="horizontal" size="xs">
                {concurrency !== null && !concurrencyReadFailed && (
                  <Button
                    loading={deletingConcurrency}
                    disabled={auxLoading || savingConcurrency}
                    onClick={() => void handleDeleteConcurrency()}
                  >
                    Use unreserved concurrency
                  </Button>
                )}
                <Button
                  variant="primary"
                  loading={savingConcurrency}
                  disabled={auxLoading || concurrencyReadFailed || deletingConcurrency}
                  onClick={() => void handleSaveConcurrency()}
                >
                  Save concurrency
                </Button>
              </SpaceBetween>
            }
          >
            Concurrency
          </Header>
        }
      >
        {concurrencyDenied ? (
          <AccessDeniedAlert denied={concurrencyDenied} />
        ) : concurrencyError ? (
          <Alert type="warning">{concurrencyError}</Alert>
        ) : (
          <ColumnLayout columns={2}>
            <KeyValuePairs
              items={[
                {
                  label: 'Current mode',
                  value:
                    concurrency !== null ? (
                      <StatusIndicator type="info">
                        Reserved ({concurrency})
                      </StatusIndicator>
                    ) : (
                      <StatusIndicator type="success">
                        Unreserved account concurrency
                      </StatusIndicator>
                    ),
                },
              ]}
            />
            <FormField
              label="Reserved concurrent executions"
              constraintText="Integer from 0 (throttle all invocations) to 1000."
              errorText={concurrencyInputError ?? undefined}
            >
              <Input
                type="number"
                value={concurrencyInput}
                disabled={auxLoading || savingConcurrency || deletingConcurrency}
                onChange={({ detail }) => {
                  setConcurrencyInput(detail.value);
                  if (concurrencyInputError) setConcurrencyInputError(null);
                }}
                placeholder="e.g. 50"
              />
            </FormField>
          </ColumnLayout>
        )}
      </Container>

      {/* 4. Tags CRUD */}
      <Container
        header={
          <Header variant="h2" counter={`(${tags.length})`}>
            Tags
          </Header>
        }
      >
        <SpaceBetween size="m">
          {tagsDenied ? (
            <AccessDeniedAlert denied={tagsDenied} />
          ) : (
            tagsError && <Alert type="warning">{tagsError}</Alert>
          )}
          <Table
            trackBy="Key"
            wrapLines
            items={tags}
            columnDefinitions={[
              {
                id: 'key',
                header: 'Key',
                cell: (t) => <code style={{ overflowWrap: 'anywhere' }}>{t.Key}</code>,
              },
              {
                id: 'value',
                header: 'Value',
                cell: (t) => (
                  <span style={{ overflowWrap: 'anywhere' }}>{t.Value || '-'}</span>
                ),
              },
              {
                id: 'actions',
                header: 'Actions',
                width: 145,
                cell: (t) => (
                  <div style={{ whiteSpace: 'nowrap' }}>
                    <Button disabled={tagsDisabled} onClick={() => void handleDeleteTag(t.Key)}>
                      Remove
                    </Button>
                  </div>
                ),
              },
            ]}
            empty="No tags attached to this function."
          />
          <ColumnLayout columns={3}>
            <FormField label="New tag key">
              <Input
                value={newTagKey}
                disabled={tagsDisabled}
                onChange={({ detail }) => setNewTagKey(detail.value)}
                placeholder="Environment"
              />
            </FormField>
            <FormField label="New tag value">
              <Input
                value={newTagValue}
                disabled={tagsDisabled}
                onChange={({ detail }) => setNewTagValue(detail.value)}
                placeholder="staging"
              />
            </FormField>
            <Box padding={{ top: 'l' }}>
              <Button
                loading={savingTags}
                disabled={tagsDisabled}
                onClick={() => void handleAddTag()}
              >
                Add tag
              </Button>
            </Box>
          </ColumnLayout>
        </SpaceBetween>
      </Container>

      {/* 5. Event source mappings summary */}
      {esmDenied ? (
        <Container
          header={
            <Header
              variant="h2"
              description="Event sources currently polling and invoking this function."
              actions={
                <Button onClick={() => navigate('/lambda/event-source-mappings')}>
                  Manage event source mappings
                </Button>
              }
            >
              Event source mappings
            </Header>
          }
        >
          <AccessDeniedAlert denied={esmDenied} />
        </Container>
      ) : (
        <Table
          trackBy="uuid"
          wrapLines
          header={
            <Header
              variant="h2"
              counter={`(${esms.length})`}
              description="Event sources currently polling and invoking this function."
              actions={
                <Button onClick={() => navigate('/lambda/event-source-mappings')}>
                  Manage event source mappings
                </Button>
              }
            >
              Event source mappings
            </Header>
          }
          items={esms}
          columnDefinitions={[
            {
              id: 'eventSourceArn',
              header: 'Event source ARN',
              cell: (m) => (
                <code style={{ overflowWrap: 'anywhere', wordBreak: 'break-word' }}>
                  {m.eventSourceArn}
                </code>
              ),
            },
            {
              id: 'state',
              header: 'State',
              width: 115,
              cell: (m) => {
                const active = isMappingEnabled(m.state);
                return (
                  <StatusIndicator type={active ? 'success' : 'stopped'}>
                    {m.state}
                  </StatusIndicator>
                );
              },
            },
            {
              id: 'batchSize',
              header: 'Batch size',
              width: 95,
              cell: (m) => m.batchSize,
            },
            {
              id: 'lastModified',
              header: 'Last modified',
              width: 175,
              cell: (m) => formatTimestamp(m.lastModified),
            },
          ]}
          empty={
            esmError ? (
              <Alert type="warning">{esmError}</Alert>
            ) : (
              'No event source mappings attached to this function.'
            )
          }
        />
      )}

      {/* Function URL Modal */}
      <Modal
        visible={urlModalOpen}
        onDismiss={() => setUrlModalOpen(false)}
        header={urlInfo?.configured ? 'Edit function URL' : 'Create function URL'}
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button onClick={() => setUrlModalOpen(false)}>Cancel</Button>
              <Button
                variant="primary"
                loading={savingUrl}
                disabled={auxLoading}
                onClick={() => void handleSaveUrl()}
              >
                Save
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="m">
          <FormField label="Auth type">
            <RadioGroup
              value={urlAuthType}
              onChange={({ detail }) =>
                setUrlAuthType(detail.value === 'NONE' ? 'NONE' : 'AWS_IAM')
              }
              items={[
                {
                  value: 'AWS_IAM',
                  label: 'AWS_IAM',
                  description: 'Only authenticated IAM users and roles can invoke the URL.',
                },
                {
                  value: 'NONE',
                  label: 'NONE',
                  description: 'Public unauthenticated access (subject to resource-based policy).',
                },
              ]}
            />
          </FormField>

          <Toggle
            checked={urlCorsEnabled}
            onChange={({ detail }) => setUrlCorsEnabled(detail.checked)}
          >
            Configure cross-origin resource sharing (CORS)
          </Toggle>

          {urlCorsEnabled && (
            <SpaceBetween size="s">
              <FormField
                label="Allow origin"
                constraintText="Comma-separated list of origins, e.g. * or https://example.com"
              >
                <Input
                  value={urlCorsOrigins}
                  onChange={({ detail }) => setUrlCorsOrigins(detail.value)}
                />
              </FormField>
              <FormField
                label="Allow methods"
                constraintText="Comma-separated HTTP methods, e.g. GET, POST"
              >
                <Input
                  value={urlCorsMethods}
                  onChange={({ detail }) => setUrlCorsMethods(detail.value)}
                />
              </FormField>
            </SpaceBetween>
          )}
        </SpaceBetween>
      </Modal>

      {/* Add Resource-based Policy Statement Modal */}
      <Modal
        visible={stmtModalOpen}
        onDismiss={() => setStmtModalOpen(false)}
        header="Add permission statement"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button onClick={() => setStmtModalOpen(false)}>Cancel</Button>
              <Button
                variant="primary"
                loading={savingStmt}
                disabled={auxLoading}
                onClick={() => void handleAddStatement()}
              >
                Save
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="m">
          <FormField
            label="Statement ID"
            constraintText="1–100 characters: letters, numbers, hyphens, underscores."
          >
            <Input
              value={stmtId}
              onChange={({ detail }) => setStmtId(detail.value)}
              placeholder="AllowApiGatewayInvoke"
            />
          </FormField>
          <FormField label="Principal">
            <Input
              value={stmtPrincipal}
              onChange={({ detail }) => setStmtPrincipal(detail.value)}
              placeholder="apigateway.amazonaws.com"
            />
          </FormField>
          <FormField label="Action">
            <Input
              value={stmtAction}
              onChange={({ detail }) => setStmtAction(detail.value)}
              placeholder="lambda:InvokeFunction"
            />
          </FormField>
          <FormField label="Source ARN (optional)">
            <Input
              value={stmtSourceArn}
              onChange={({ detail }) => setStmtSourceArn(detail.value)}
              placeholder={`arn:aws:execute-api:${region}:123456789012:api-id/*/*`}
            />
          </FormField>
        </SpaceBetween>
      </Modal>
    </SpaceBetween>
  );
}
