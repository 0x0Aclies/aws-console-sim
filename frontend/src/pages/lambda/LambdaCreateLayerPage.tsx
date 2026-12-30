import React, { Suspense, useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Checkbox from '@cloudscape-design/components/checkbox';
import ColumnLayout from '@cloudscape-design/components/column-layout';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import Form from '@cloudscape-design/components/form';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import Multiselect, { type MultiselectProps } from '@cloudscape-design/components/multiselect';
import RadioGroup from '@cloudscape-design/components/radio-group';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Spinner from '@cloudscape-design/components/spinner';
import { Mode } from '@cloudscape-design/global-styles';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { api } from '../../api/client';
import type { AccessDeniedDetail, LambdaLayerVersionItem } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';
import {
  LAMBDA_RUNTIMES,
  LAYER_NAME_REGEX,
  getErrorMessage,
  isAccessDeniedError,
} from './lambdaUtils';

const LazyAceEditor = React.lazy(() => import('../../components/AceEditorInner'));

const MAX_LAYER_CODE_BYTES = 256 * 1024;
const MAX_FILENAME_CHARS = 128;

const RUNTIME_MULTI_OPTIONS: MultiselectProps.Option[] = LAMBDA_RUNTIMES.map((r) => ({
  label: r.label,
  value: r.value,
  description: r.description,
}));

const DEFAULT_LAYER_CODE = `# Shared helper module packaged in this Lambda layer
def greet(name="world"):
    return f"Hello, {name}!"
`;

type CodeEntryMode = 'inline' | 'file';

function detectEditorLanguage(
  filename: string
): 'python' | 'javascript' | 'json' | 'yaml' | 'text' {
  const lower = filename.trim().toLowerCase();
  if (lower.endsWith('.py')) return 'python';
  if (lower.endsWith('.js') || lower.endsWith('.mjs') || lower.endsWith('.cjs')) {
    return 'javascript';
  }
  if (lower.endsWith('.json')) return 'json';
  if (lower.endsWith('.yml') || lower.endsWith('.yaml')) return 'yaml';
  return 'text';
}

function validateFilename(raw: string): string | undefined {
  const trimmed = raw.trim();
  if (!trimmed) return undefined; // Backend defaults empty filename to helper.py
  if (trimmed.length > MAX_FILENAME_CHARS) {
    return `Filename exceeds maximum length of ${MAX_FILENAME_CHARS} characters.`;
  }
  if (trimmed.includes('\\') || trimmed.startsWith('/')) {
    return "Must be a relative POSIX path without leading '/' or '\\'.";
  }
  if (trimmed.split('/').some((part) => part === '..')) {
    return "Path traversal ('..') is not allowed.";
  }
  return undefined;
}

export default function LambdaCreateLayerPage() {
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const prefillName = (searchParams.get('layerName') || '').trim();

  const { region, mode, activePrincipal, addFlash, bumpRefresh } = useConsole();

  const [layerName, setLayerName] = useState(prefillName);
  const [description, setDescription] = useState('');
  const [codeEntryMode, setCodeEntryMode] = useState<CodeEntryMode>('inline');
  const [filename, setFilename] = useState('python/helpers.py');
  const [code, setCode] = useState(DEFAULT_LAYER_CODE);
  const [loadedFileNote, setLoadedFileNote] = useState<string | null>(null);
  const [fileReadError, setFileReadError] = useState<string | null>(null);

  const [compatibleRuntimes, setCompatibleRuntimes] = useState<readonly MultiselectProps.Option[]>([
    RUNTIME_MULTI_OPTIONS[0],
  ]);

  // Modeled-only AWS Console parity fields (not sent to local backend API)
  const [archX86, setArchX86] = useState(true);
  const [archArm64, setArchArm64] = useState(false);
  const [licenseInfo, setLicenseInfo] = useState('');

  const [submitting, setSubmitting] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [formError, setFormError] = useState<string | null>(null);

  const contextGenRef = useRef(0);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  // Sync query param prefill if user navigates between create / publish-version links
  useEffect(() => {
    if (prefillName) {
      setLayerName(prefillName);
    }
  }, [prefillName]);

  // Guard async requests & clear stale error banners on region / principal change
  useEffect(() => {
    contextGenRef.current += 1;
    setDenied(null);
    setFormError(null);
    setSubmitting(false);
  }, [region, activePrincipal.arn]);

  const codeBytes = useMemo(() => new Blob([code]).size, [code]);
  const editorLanguage = useMemo(() => detectEditorLanguage(filename), [filename]);

  const nameInlineError =
    layerName.length > 0 && !LAYER_NAME_REGEX.test(layerName.trim())
      ? 'Use 1–140 characters: letters, numbers, hyphens (-), and underscores (_).'
      : undefined;
  const filenameInlineError = validateFilename(filename);
  const codeSizeInlineError =
    codeBytes > MAX_LAYER_CODE_BYTES
      ? `Code size exceeds the 256 KB limit (${codeBytes.toLocaleString()} bytes).`
      : undefined;

  const handleFileSelected = (event: React.ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    setFileReadError(null);
    setLoadedFileNote(null);
    if (!file) return;

    if (file.name.toLowerCase().endsWith('.zip')) {
      setFileReadError(
        'Binary .zip archives cannot be uploaded to this local endpoint. Select a UTF-8 source file (for example .py, .js, .mjs, or .json) to load into the archive editor.'
      );
      event.target.value = '';
      return;
    }

    if (file.size > MAX_LAYER_CODE_BYTES) {
      setFileReadError(
        `File exceeds the 256 KB limit (${file.size.toLocaleString()} bytes).`
      );
      event.target.value = '';
      return;
    }

    const reader = new FileReader();
    reader.onload = () => {
      const content = typeof reader.result === 'string' ? reader.result : '';
      const safeName = file.name.replace(/\\/g, '/').replace(/^\/+/, '');
      const hasNodeExt =
        safeName.toLowerCase().endsWith('.js') ||
        safeName.toLowerCase().endsWith('.mjs') ||
        safeName.toLowerCase().endsWith('.cjs');
      setFilename(
        safeName.includes('/')
          ? safeName
          : hasNodeExt
          ? `nodejs/${safeName}`
          : `python/${safeName}`
      );
      setCode(content);
      setLoadedFileNote(`Loaded ${file.name} (${file.size.toLocaleString()} bytes) into the editor.`);
      setFormError(null);
    };
    reader.onerror = () => {
      setFileReadError(`Failed to read ${file.name}.`);
    };
    reader.readAsText(file, 'utf-8');
    event.target.value = '';
  };

  const handleSubmit = async () => {
    const trimmedName = layerName.trim();
    if (!LAYER_NAME_REGEX.test(trimmedName)) {
      setFormError(
        'Invalid layer name. Use 1–140 characters: letters, numbers, hyphens (-), and underscores (_).'
      );
      return;
    }
    if (description.trim().length > 256) {
      setFormError('Description must be 256 characters or fewer.');
      return;
    }
    const fnErr = validateFilename(filename);
    if (fnErr) {
      setFormError(fnErr);
      return;
    }
    if (new Blob([code]).size > MAX_LAYER_CODE_BYTES) {
      setFormError('Layer code exceeds the 256 KB (262,144 bytes) limit.');
      return;
    }

    const ctxGen = contextGenRef.current;
    setSubmitting(true);
    setDenied(null);
    setFormError(null);
    try {
      const created = await api.post<LambdaLayerVersionItem>('/api/services/lambda/layers', {
        layerName: trimmedName,
        description: description.trim(),
        compatibleRuntimes: compatibleRuntimes
          .map((opt) => opt.value)
          .filter((v): v is string => Boolean(v)),
        filename: filename.trim() || 'python/helpers.py',
        code,
      });
      if (ctxGen !== contextGenRef.current) return;
      addFlash({
        type: 'success',
        header: 'Layer version published',
        content: `Published ${trimmedName} version ${created.version}.`,
      });
      bumpRefresh();
      navigate('/lambda/layers');
    } catch (e: unknown) {
      if (ctxGen !== contextGenRef.current) return;
      if (isAccessDeniedError(e) && e.denied) {
        setDenied(e.denied);
      } else {
        setFormError(getErrorMessage(e, 'Failed to create layer version.'));
      }
    } finally {
      if (ctxGen === contextGenRef.current) {
        setSubmitting(false);
      }
    }
  };

  const isNewVersion = Boolean(prefillName);

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={
            isNewVersion
              ? `Publish a new immutable version of layer ${prefillName} in ${region}.`
              : `Create a reusable Lambda layer version in ${region}.`
          }
          actions={
            <Button
              wrapText={false}
              onClick={() => navigate('/lambda/layers')}
            >
              Back to layers
            </Button>
          }
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="lambda" size={28} />
            <span>{isNewVersion ? 'Create layer version' : 'Create layer'}</span>
            <Badge color="blue">Modeled</Badge>
          </span>
        </Header>
      }
    >
      <Form
        errorText={formError || undefined}
        actions={
          <SpaceBetween direction="horizontal" size="xs">
            <Button
              variant="link"
              wrapText={false}
              disabled={submitting}
              onClick={() => navigate('/lambda/layers')}
            >
              Cancel
            </Button>
            <Button
              variant="primary"
              wrapText={false}
              loading={submitting}
              onClick={() => void handleSubmit()}
            >
              Create
            </Button>
          </SpaceBetween>
        }
      >
        <SpaceBetween size="m">
          {denied && <AccessDeniedAlert denied={denied} />}

          <Alert type="info" header="Local simulator contract">
            <code>POST /api/services/lambda/layers</code> persists <strong>layerName</strong>,{' '}
            <strong>description</strong>, <strong>compatibleRuntimes</strong>, and a single UTF-8
            source file (<strong>filename</strong> + <strong>code</strong>, packaged into a ZIP
            server-side). Compatible architectures and license info are shown below for AWS Console
            parity only and are omitted from the API request.
          </Alert>

          <Container header={<Header variant="h2">Layer configuration</Header>}>
            <SpaceBetween size="m">
              <FormField
                label="Name"
                constraintText="1–140 characters. Allowed: a-z, A-Z, 0-9, -, _."
                errorText={nameInlineError}
              >
                <Input
                  value={layerName}
                  onChange={({ detail }) => {
                    setLayerName(detail.value);
                    if (formError) setFormError(null);
                  }}
                  placeholder="shared-python-utils"
                />
              </FormField>

              <FormField
                label="Description - optional"
                constraintText={`${description.length}/256 characters.`}
              >
                <Input
                  value={description}
                  onChange={({ detail }) => setDescription(detail.value)}
                  placeholder="Reusable helper utilities for Lambda functions"
                />
              </FormField>
            </SpaceBetween>
          </Container>

          <Container
            header={
              <Header
                variant="h2"
                description="Package a single UTF-8 helper module into the layer archive (maximum 256 KB)."
                actions={<Badge color="grey">{editorLanguage.toUpperCase()}</Badge>}
              >
                Layer content
              </Header>
            }
          >
            <SpaceBetween size="m">
              <FormField label="Code entry method">
                <RadioGroup
                  value={codeEntryMode}
                  onChange={({ detail }) => {
                    setCodeEntryMode(detail.value as CodeEntryMode);
                    setFileReadError(null);
                  }}
                  items={[
                    {
                      value: 'inline',
                      label: 'Edit inline code',
                      description: 'Author or paste helper module code directly in the editor below.',
                    },
                    {
                      value: 'file',
                      label: 'Load a UTF-8 source file into editor',
                      description:
                        'Reads a local text file (.py, .js, .mjs, .json, etc.) and packages it at the archive path below.',
                    },
                  ]}
                />
              </FormField>

              {codeEntryMode === 'file' && (
                <SpaceBetween size="xs">
                  <input
                    ref={fileInputRef}
                    type="file"
                    accept=".py,.js,.mjs,.cjs,.json,.yaml,.yml,.txt"
                    style={{ display: 'none' }}
                    onChange={handleFileSelected}
                  />
                  <SpaceBetween direction="horizontal" size="xs" alignItems="center">
                    <Button
                      iconName="upload"
                      wrapText={false}
                      onClick={() => fileInputRef.current?.click()}
                    >
                      Choose source file
                    </Button>
                    {loadedFileNote && (
                      <Box fontSize="body-s" color="text-status-success">
                        {loadedFileNote}
                      </Box>
                    )}
                  </SpaceBetween>
                  {fileReadError && (
                    <Alert type="warning" header="File not loaded">
                      {fileReadError}
                    </Alert>
                  )}
                </SpaceBetween>
              )}

              <FormField
                label="Archive filename"
                description="Relative POSIX path inside the layer ZIP (e.g., python/helpers.py or nodejs/utils.mjs)."
                errorText={filenameInlineError}
              >
                <Input
                  value={filename}
                  onChange={({ detail }) => {
                    setFilename(detail.value);
                    if (formError) setFormError(null);
                  }}
                  placeholder="python/helpers.py"
                />
              </FormField>

              <FormField
                label="Source code"
                constraintText={`Maximum size: 256 KB (current: ${codeBytes.toLocaleString()} bytes).`}
                errorText={codeSizeInlineError}
              >
                <Suspense
                  fallback={
                    <Box padding="l" textAlign="center">
                      <Spinner /> Loading code editor...
                    </Box>
                  }
                >
                  <LazyAceEditor
                    value={code}
                    onChange={(val) => {
                      setCode(val);
                      if (formError) setFormError(null);
                    }}
                    language={editorLanguage}
                    dark={mode === Mode.Dark}
                    height="300px"
                  />
                </Suspense>
              </FormField>
            </SpaceBetween>
          </Container>

          <Container header={<Header variant="h2">Compatibility</Header>}>
            <SpaceBetween size="m">
              <FormField
                label="Compatible architectures - optional"
                description="Modeled preview only — omitted by the local PublishLayerVersion endpoint."
                info={<Badge color="grey">Not persisted</Badge>}
              >
                <ColumnLayout columns={2}>
                  <Checkbox
                    checked={archX86}
                    onChange={({ detail }) => setArchX86(detail.checked)}
                  >
                    x86_64
                  </Checkbox>
                  <Checkbox
                    checked={archArm64}
                    onChange={({ detail }) => setArchArm64(detail.checked)}
                  >
                    arm64
                  </Checkbox>
                </ColumnLayout>
              </FormField>

              <FormField
                label="Compatible runtimes - optional"
                description="Choose up to 15 runtimes compatible with this layer."
              >
                <Multiselect
                  selectedOptions={compatibleRuntimes}
                  onChange={({ detail }) => setCompatibleRuntimes(detail.selectedOptions.slice(0, 15))}
                  options={RUNTIME_MULTI_OPTIONS}
                  placeholder="Choose compatible runtimes"
                  selectedAriaLabel="Selected runtimes"
                />
              </FormField>

              <FormField
                label="License info - optional"
                description="Modeled preview only — omitted by the local PublishLayerVersion endpoint."
                info={<Badge color="grey">Not persisted</Badge>}
              >
                <Input
                  value={licenseInfo}
                  onChange={({ detail }) => setLicenseInfo(detail.value)}
                  placeholder="MIT"
                />
              </FormField>
            </SpaceBetween>
          </Container>
        </SpaceBetween>
      </Form>
    </ContentLayout>
  );
}
