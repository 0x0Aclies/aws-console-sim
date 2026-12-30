import { useEffect, useMemo, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import KeyValuePairs from '@cloudscape-design/components/key-value-pairs';
import Select from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table from '@cloudscape-design/components/table';
import Wizard from '@cloudscape-design/components/wizard';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type { AccessDeniedDetail } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import JsonPolicyEditor from '../../components/JsonPolicyEditor';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';

const POLICY_NAME_RE = /^[\w+=,.@-]{1,128}$/;
const UNSUPPORTED_VISUAL_KEYS = [
  'Condition',
  'NotAction',
  'NotResource',
  'Principal',
  'NotPrincipal',
] as const;

interface VisualStatement {
  id: string;
  sid: string;
  effect: 'Allow' | 'Deny';
  actions: string;
  resource: string;
}

const SERVICE_PREFIXES = [
  { label: 'S3 (s3:*)', value: 's3:*' },
  { label: 'S3 Read (s3:GetObject, s3:ListBucket)', value: 's3:GetObject, s3:ListBucket' },
  { label: 'EC2 Read (ec2:Describe*)', value: 'ec2:Describe*' },
  { label: 'IAM Read (iam:List*, iam:Get*)', value: 'iam:List*, iam:Get*' },
  { label: 'KMS Crypto (kms:Encrypt, kms:Decrypt)', value: 'kms:Encrypt, kms:Decrypt' },
  { label: 'CloudWatch Logs (logs:CreateLogStream, logs:PutLogEvents)', value: 'logs:CreateLogStream, logs:PutLogEvents' },
];

function statementsToDoc(stmts: VisualStatement[]) {
  return {
    Version: '2012-10-17',
    Statement: stmts.map((s) => {
      const actionList = s.actions
        .split(',')
        .map((a) => a.trim())
        .filter(Boolean);
      const resourceList = s.resource
        .split(',')
        .map((r) => r.trim())
        .filter(Boolean);
      const entry: Record<string, unknown> = {
        Effect: s.effect,
        Action: actionList.length === 1 ? actionList[0] : actionList,
        Resource: resourceList.length === 1 ? resourceList[0] : resourceList,
      };
      if (s.sid.trim()) entry.Sid = s.sid.trim();
      return entry;
    }),
  };
}

type ParseVisualResult =
  | { ok: true; statements: VisualStatement[] }
  | { ok: false; reason: 'invalid' | 'unsupported'; fields?: string[] };

function parseStatementsFromJson(raw: string): ParseVisualResult {
  try {
    const doc = JSON.parse(raw);
    if (!doc || typeof doc !== 'object' || Array.isArray(doc)) {
      return { ok: false, reason: 'invalid' };
    }
    const list = Array.isArray(doc.Statement)
      ? doc.Statement
      : doc.Statement !== undefined
      ? [doc.Statement]
      : [];
    if (!Array.isArray(list) || list.length === 0) {
      return { ok: false, reason: 'invalid' };
    }
    const unsupportedFound = new Set<string>();
    const statements: VisualStatement[] = [];
    for (let idx = 0; idx < list.length; idx += 1) {
      const item = list[idx];
      if (!item || typeof item !== 'object' || Array.isArray(item)) {
        return { ok: false, reason: 'invalid' };
      }
      for (const key of UNSUPPORTED_VISUAL_KEYS) {
        if (Object.prototype.hasOwnProperty.call(item, key)) {
          unsupportedFound.add(key);
        }
      }
      statements.push({
        id: `stmt-${Date.now()}-${idx}`,
        sid: typeof item.Sid === 'string' ? item.Sid : `Statement${idx + 1}`,
        effect: item.Effect === 'Deny' ? 'Deny' : 'Allow',
        actions: Array.isArray(item.Action)
          ? item.Action.map((v: unknown) => String(v)).join(', ')
          : item.Action !== undefined && item.Action !== null
          ? String(item.Action)
          : '',
        resource: Array.isArray(item.Resource)
          ? item.Resource.map((v: unknown) => String(v)).join(', ')
          : item.Resource !== undefined && item.Resource !== null
          ? String(item.Resource)
          : '',
      });
    }
    if (unsupportedFound.size > 0) {
      return { ok: false, reason: 'unsupported', fields: Array.from(unsupportedFound) };
    }
    return { ok: true, statements };
  } catch {
    return { ok: false, reason: 'invalid' };
  }
}

function validateVisualStatements(stmts: VisualStatement[]): string | null {
  if (stmts.length === 0) {
    return 'Add at least one policy statement before continuing.';
  }
  for (let idx = 0; idx < stmts.length; idx += 1) {
    const s = stmts[idx];
    const actions = s.actions
      .split(',')
      .map((a) => a.trim())
      .filter(Boolean);
    const resources = s.resource
      .split(',')
      .map((r) => r.trim())
      .filter(Boolean);
    if (actions.length === 0) {
      return `Statement ${idx + 1} must specify at least one Action before continuing.`;
    }
    if (resources.length === 0) {
      return `Statement ${idx + 1} must specify at least one Resource (or explicitly enter *) before continuing.`;
    }
  }
  return null;
}

export default function IamCreatePolicyWizard() {
  const navigate = useNavigate();
  const { activePrincipal, addFlash, bumpRefresh } = useConsole();

  const [step, setStep] = useState(0);
  const [editorMode, setEditorMode] = useState<'visual' | 'json'>('visual');
  const [statements, setStatements] = useState<VisualStatement[]>([
    {
      id: 'stmt-1',
      sid: 'Statement1',
      effect: 'Allow',
      actions: 's3:GetObject, s3:ListBucket',
      resource: '*',
    },
  ]);
  const [policyJson, setPolicyJson] = useState(() =>
    JSON.stringify(
      statementsToDoc([
        {
          id: 'stmt-1',
          sid: 'Statement1',
          effect: 'Allow',
          actions: 's3:GetObject, s3:ListBucket',
          resource: '*',
        },
      ]),
      null,
      2
    )
  );

  const [policyName, setPolicyName] = useState('');
  const [description, setDescription] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [stepError, setStepError] = useState<string | null>(null);
  const [modeWarning, setModeWarning] = useState<string | null>(null);

  useEffect(() => {
    setDenied(null);
    setStepError(null);
    setModeWarning(null);
  }, [activePrincipal.arn]);

  const syncVisualToJson = (next: VisualStatement[]) => {
    setStatements(next);
    setPolicyJson(JSON.stringify(statementsToDoc(next), null, 2));
    if (stepError) setStepError(null);
  };

  const switchMode = (nextMode: 'visual' | 'json') => {
    if (nextMode === editorMode) return;
    if (nextMode === 'visual') {
      const result = parseStatementsFromJson(policyJson);
      if (!result.ok) {
        if (result.reason === 'unsupported') {
          const found = result.fields?.join(', ') || 'Condition / NotAction / Principal';
          setModeWarning(
            `Stay in JSON editor to preserve Condition / NotAction / Principal fields (detected: ${found}).`
          );
        } else {
          setModeWarning(
            'Cannot switch to Visual mode while JSON is invalid or contains non-object statements. Fix the JSON document first.'
          );
        }
        return;
      }
      setStatements(result.statements);
      setModeWarning(null);
    } else {
      setPolicyJson(JSON.stringify(statementsToDoc(statements), null, 2));
      setModeWarning(null);
    }
    setEditorMode(nextMode);
  };

  const parsedDoc = useMemo(() => {
    try {
      const d = JSON.parse(policyJson);
      if (typeof d === 'object' && d !== null && !Array.isArray(d)) return d;
      return null;
    } catch {
      return null;
    }
  }, [policyJson]);

  const summaryRows = useMemo<{ id: string; sid: string; effect: string; actions: string; resource: string }[]>(() => {
    const rawList: unknown[] = Array.isArray(parsedDoc?.Statement)
      ? parsedDoc.Statement
      : parsedDoc?.Statement !== undefined
      ? [parsedDoc.Statement]
      : [];
    return rawList
      .filter((st): st is Record<string, any> => Boolean(st) && typeof st === 'object' && !Array.isArray(st))
      .map((st, idx) => ({
        id: `${idx}`,
        sid: String(st.Sid || `Statement${idx + 1}`),
        effect: String(st.Effect || 'Allow'),
        actions: Array.isArray(st.Action) ? st.Action.join(', ') : String(st.Action || '-'),
        resource: Array.isArray(st.Resource) ? st.Resource.join(', ') : String(st.Resource || '-'),
      }));
  }, [parsedDoc]);

  const handleNavigate = (requested: number) => {
    setStepError(null);
    if (requested > 0) {
      if (editorMode === 'visual') {
        const visualErr = validateVisualStatements(statements);
        if (visualErr) {
          setStepError(visualErr);
          return;
        }
      }
      if (!parsedDoc) {
        setStepError('Policy document must be valid JSON before proceeding.');
        return;
      }
    }
    setStep(requested);
  };

  const trimmedName = policyName.trim();
  const isNameValid = POLICY_NAME_RE.test(trimmedName);

  const handleSubmit = async () => {
    setStepError(null);
    setDenied(null);
    if (editorMode === 'visual') {
      const visualErr = validateVisualStatements(statements);
      if (visualErr) {
        setStep(0);
        setStepError(visualErr);
        return;
      }
    }
    if (!isNameValid) {
      setStepError('Enter a valid policy name (1–128 characters: letters, digits, or +=,.@-_)');
      return;
    }
    if (!parsedDoc) {
      setStep(0);
      setStepError('Policy document must be valid JSON.');
      return;
    }
    setSubmitting(true);
    try {
      await api.post('/api/services/iam/policies', {
        policyName: trimmedName,
        description: description.trim(),
        document: parsedDoc,
      });
      addFlash({
        type: 'success',
        header: 'Policy created',
        content: `Created customer-managed policy ${trimmedName}.`,
      });
      bumpRefresh();
      navigate('/iam/policies');
    } catch (e: any) {
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else addFlash({ type: 'error', header: 'Failed to create policy', content: e?.message || 'Error' });
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description="Define a customer-managed IAM policy using the visual builder or JSON editor."
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="iam" size={28} />
            <span>Create policy</span>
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
          onCancel={() => navigate('/iam/policies')}
          onSubmit={handleSubmit}
          i18nStrings={{
            stepNumberLabel: (n) => `Step ${n}`,
            collapsedStepsLabel: (n, total) => `Step ${n} of ${total}`,
            cancelButton: 'Cancel',
            previousButton: 'Previous',
            nextButton: 'Next',
            submitButton: 'Create policy',
          }}
          steps={[
            {
              title: 'Specify permissions',
              description: 'Use Visual mode or switch to JSON to author IAM policy statements.',
              content: (
                <Container
                  header={
                    <Header
                      variant="h2"
                      actions={
                        <div className="sim-policy-mode-toggle" role="group" aria-label="Policy editor mode">
                          <button
                            type="button"
                            className={`sim-policy-mode-btn ${editorMode === 'visual' ? 'is-active' : ''}`}
                            onClick={() => switchMode('visual')}
                          >
                            Visual
                          </button>
                          <button
                            type="button"
                            className={`sim-policy-mode-btn ${editorMode === 'json' ? 'is-active' : ''}`}
                            onClick={() => switchMode('json')}
                          >
                            JSON
                          </button>
                        </div>
                      }
                    >
                      Policy editor
                    </Header>
                  }
                >
                  {modeWarning && (
                    <Box margin={{ bottom: 's' }}>
                      <Alert
                        type="warning"
                        dismissible
                        onDismiss={() => setModeWarning(null)}
                      >
                        {modeWarning}
                      </Alert>
                    </Box>
                  )}
                  {editorMode === 'visual' ? (
                    <SpaceBetween size="m">
                      {statements.map((st, idx) => (
                        <div key={st.id} className="sim-visual-stmt-card">
                          <SpaceBetween size="s">
                            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                              <Box fontWeight="bold">Statement {idx + 1}</Box>
                              {statements.length > 1 && (
                                <Button
                                  variant="inline-link"
                                  onClick={() =>
                                    syncVisualToJson(statements.filter((x) => x.id !== st.id))
                                  }
                                >
                                  Remove
                                </Button>
                              )}
                            </div>

                            <div style={{ display: 'grid', gridTemplateColumns: '1fr 180px', gap: 12 }}>
                              <FormField label="Sid (optional)">
                                <Input
                                  value={st.sid}
                                  onChange={({ detail }) =>
                                    syncVisualToJson(
                                      statements.map((x) =>
                                        x.id === st.id ? { ...x, sid: detail.value } : x
                                      )
                                    )
                                  }
                                />
                              </FormField>

                              <FormField label="Effect">
                                <Select
                                  selectedOption={{ label: st.effect, value: st.effect }}
                                  onChange={({ detail }) =>
                                    syncVisualToJson(
                                      statements.map((x) =>
                                        x.id === st.id
                                          ? { ...x, effect: (detail.selectedOption.value as 'Allow' | 'Deny') || 'Allow' }
                                          : x
                                      )
                                    )
                                  }
                                  options={[
                                    { label: 'Allow', value: 'Allow' },
                                    { label: 'Deny', value: 'Deny' },
                                  ]}
                                />
                              </FormField>
                            </div>

                            <FormField
                              label="Actions (comma-separated)"
                              description="e.g., s3:GetObject, s3:ListBucket or ec2:Describe*"
                            >
                              <Input
                                value={st.actions}
                                onChange={({ detail }) =>
                                  syncVisualToJson(
                                    statements.map((x) =>
                                      x.id === st.id ? { ...x, actions: detail.value } : x
                                    )
                                  )
                                }
                                placeholder="s3:GetObject, s3:ListBucket"
                              />
                            </FormField>

                            <FormField label="Quick preset">
                              <Select
                                selectedOption={null}
                                placeholder="Insert common service actions preset..."
                                onChange={({ detail }) => {
                                  if (!detail.selectedOption.value) return;
                                  syncVisualToJson(
                                    statements.map((x) =>
                                      x.id === st.id
                                        ? { ...x, actions: detail.selectedOption.value! }
                                        : x
                                    )
                                  );
                                }}
                                options={SERVICE_PREFIXES}
                              />
                            </FormField>

                            <FormField
                              label="Resources (comma-separated ARNs or *)"
                              description="e.g., arn:aws:s3:::my-bucket/* or *"
                            >
                              <Input
                                value={st.resource}
                                onChange={({ detail }) =>
                                  syncVisualToJson(
                                    statements.map((x) =>
                                      x.id === st.id ? { ...x, resource: detail.value } : x
                                    )
                                  )
                                }
                                placeholder="*"
                              />
                            </FormField>
                          </SpaceBetween>
                        </div>
                      ))}

                      <div>
                        <Button
                          onClick={() =>
                            syncVisualToJson([
                              ...statements,
                              {
                                id: `stmt-${Date.now()}`,
                                sid: `Statement${statements.length + 1}`,
                                effect: 'Allow',
                                actions: 's3:ListAllMyBuckets',
                                resource: '*',
                              },
                            ])
                          }
                        >
                          Add statement
                        </Button>
                      </div>
                    </SpaceBetween>
                  ) : (
                    <JsonPolicyEditor
                      value={policyJson}
                      onChange={(val) => {
                        setPolicyJson(val);
                        if (modeWarning) setModeWarning(null);
                      }}
                      label="Policy JSON document"
                      height="360px"
                    />
                  )}
                </Container>
              ),
            },
            {
              title: 'Review and create',
              description: 'Name the policy, review permissions summary, and create it.',
              content: (
                <SpaceBetween size="m">
                  <Container header={<Header variant="h2">Policy details</Header>}>
                    <SpaceBetween size="m">
                      <FormField
                        label="Policy name"
                        constraintText="1–128 characters. Valid characters: A-Z, a-z, 0-9, and +=,.@-_"
                        errorText={policyName && !isNameValid ? 'Use 1–128 valid IAM characters.' : undefined}
                      >
                        <Input
                          value={policyName}
                          onChange={({ detail }) => setPolicyName(detail.value)}
                          placeholder="e.g., AppS3ReadOnlyPolicy"
                        />
                      </FormField>

                      <FormField label="Description (optional)">
                        <Input
                          value={description}
                          onChange={({ detail }) => setDescription(detail.value)}
                          placeholder="Grants scoped read-only access to application assets"
                        />
                      </FormField>
                    </SpaceBetween>
                  </Container>

                  <Container header={<Header variant="h2">Permissions defined in this policy</Header>}>
                    <SpaceBetween size="s">
                      <KeyValuePairs
                        columns={2}
                        items={[
                          { label: 'Policy name', value: trimmedName || '-' },
                          { label: 'Statements', value: String(summaryRows.length) },
                        ]}
                      />
                      <Table
                        items={summaryRows}
                        columnDefinitions={[
                          { id: 'sid', header: 'Sid', cell: (r) => r.sid },
                          {
                            id: 'effect',
                            header: 'Effect',
                            cell: (r) => (
                              <StatusIndicator type={r.effect === 'Allow' ? 'success' : 'error'}>
                                {r.effect}
                              </StatusIndicator>
                            ),
                          },
                          { id: 'actions', header: 'Actions', cell: (r) => <code>{r.actions}</code> },
                          { id: 'resource', header: 'Resources', cell: (r) => <code>{r.resource}</code> },
                        ]}
                        empty="No statements defined."
                      />
                    </SpaceBetween>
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
