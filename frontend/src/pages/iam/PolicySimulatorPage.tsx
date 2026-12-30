import { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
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
import Select from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table from '@cloudscape-design/components/table';
import { api } from '../../api/client';
import type { EvaluationTrace, MatchedStatement, PrincipalInfo } from '../../api/types';
import JsonPolicyEditor from '../../components/JsonPolicyEditor';
import { useConsole } from '../../state/ConsoleContext';
import ServiceIcon from '../../components/ServiceIcon';

function isStatementMatched(s: MatchedStatement): boolean {
  if (s.matched === false) return false;
  return Boolean(
    s.matchedAction &&
      s.matchedResource &&
      s.matchedConditions &&
      s.matchedPrincipal !== false
  );
}

export default function PolicySimulatorPage() {
  const { region, addFlash, bumpRefresh, refreshNonce } = useConsole();
  const [searchParams] = useSearchParams();
  const [principals, setPrincipals] = useState<PrincipalInfo[]>([]);
  const [principalArn, setPrincipalArn] = useState('arn:aws:iam::123456789012:root');
  const [action, setAction] = useState(() => searchParams.get('action') || 's3:GetObject');
  const [resourceArn, setResourceArn] = useState(
    () => searchParams.get('resource') || 'arn:aws:s3:::sim-welcome-assets-123456789012/README.txt'
  );
  const [anonymous, setAnonymous] = useState(false);
  const [externalId, setExternalId] = useState('');
  const [contextJson, setContextJson] = useState('{\n  "aws:SourceIp": "127.0.0.1",\n  "aws:SecureTransport": "true"\n}');
  const [result, setResult] = useState<EvaluationTrace | null>(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    const qa = searchParams.get('action');
    const qr = searchParams.get('resource');
    if (qa) setAction(qa);
    if (qr) setResourceArn(qr);
  }, [searchParams]);

  useEffect(() => {
    api
      .get<{ principals: PrincipalInfo[] }>('/api/services/iam/principals')
      .then((res) => {
        setPrincipals(res.principals);
        setPrincipalArn((prev) => {
          if (res.principals.some((p) => p.arn === prev)) return prev;
          if (res.principals.length > 1) return res.principals[1].arn;
          return res.principals[0]?.arn || prev;
        });
      })
      .catch((e: any) => {
        addFlash({
          type: 'error',
          header: 'Failed to load principals',
          content: e?.message || 'Could not fetch IAM principals.',
        });
      });
  }, [refreshNonce, addFlash]);

  const runSimulation = async () => {
    setLoading(true);
    try {
      const ctx = JSON.parse(contextJson || '{}');
      const res = await api.post<EvaluationTrace>('/api/services/iam/simulate', {
        principalArn: anonymous ? 'anonymous' : principalArn,
        action: action.trim(),
        resourceArn: resourceArn.trim(),
        region,
        context: ctx,
        anonymous,
        externalId: externalId || undefined,
      });
      setResult(res);
      bumpRefresh();
    } catch (e: any) {
      addFlash({ type: 'error', header: 'Simulation failed', content: e.message });
    } finally {
      setLoading(false);
    }
  };

  const options = principals.map((p) => ({
    label: `${p.name} (${p.type})`,
    value: p.arn,
    description: p.arn,
  }));

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description="Evaluate identity, group, resource, permissions boundary, trust, and S3 Block Public Access rules with step-by-step decision traces."
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="iam-simulator" size={28} />
            <span>IAM Policy Simulator</span>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="l">
        <Container header={<Header variant="h2">Simulation Input</Header>}>
          <SpaceBetween size="m">
            <ColumnLayout columns={2}>
              <FormField label="Principal">
                <Select
                  disabled={anonymous}
                  selectedOption={options.find((o) => o.value === principalArn) || null}
                  onChange={({ detail }) => setPrincipalArn(detail.selectedOption.value || '')}
                  options={options}
                  filteringType="auto"
                />
              </FormField>
              <FormField label="Action">
                <Input value={action} onChange={({ detail }) => setAction(detail.value)} placeholder="e.g., s3:GetObject, sts:AssumeRole, kms:Decrypt" />
              </FormField>
              <FormField label="Resource ARN">
                <Input value={resourceArn} onChange={({ detail }) => setResourceArn(detail.value)} placeholder="arn:aws:s3:::bucket/key" />
              </FormField>
              <FormField label="STS External ID (optional)">
                <Input value={externalId} onChange={({ detail }) => setExternalId(detail.value)} placeholder="Used for sts:AssumeRole" />
              </FormField>
            </ColumnLayout>
            <Checkbox checked={anonymous} onChange={({ detail }) => setAnonymous(detail.checked)}>
              Simulate as anonymous / external public caller (tests S3 Block Public Access)
            </Checkbox>
            <JsonPolicyEditor value={contextJson} onChange={setContextJson} label="Request Condition Context (JSON)" height="120px" />
            <Button variant="primary" loading={loading} onClick={runSimulation}>
              Run Simulation
            </Button>
          </SpaceBetween>
        </Container>

        {result && (
          <Container
            header={
              <Header
                variant="h2"
                actions={
                  <StatusIndicator
                    type={
                      result.decision === 'ALLOWED'
                        ? 'success'
                        : result.decision === 'EXPLICIT_DENY'
                        ? 'error'
                        : 'warning'
                    }
                  >
                    <strong>{result.decision}</strong>
                  </StatusIndicator>
                }
              >
                Evaluation Decision Trace ({result.traceId})
              </Header>
            }
          >
            <SpaceBetween size="m">
              <Alert
                type={
                  result.decision === 'ALLOWED'
                    ? 'success'
                    : result.decision === 'EXPLICIT_DENY'
                    ? 'error'
                    : 'warning'
                }
                header={`Result: ${result.decision}`}
              >
                <code>{result.principalArn}</code> → <code>{result.action}</code> on{' '}
                <code>{result.resourceArn}</code>
              </Alert>

              {result.missingRequirements.length > 0 && (
                <Box color="text-status-error">
                  <strong>Missing requirements:</strong> {result.missingRequirements.join(' | ')}
                </Box>
              )}
              {result.notes.length > 0 && (
                <Box color="text-body-secondary">
                  <strong>Engine notes:</strong> {result.notes.join(' | ')}
                </Box>
              )}

              <Table
                header={<Header variant="h3">Matched & Near-Miss Statements</Header>}
                items={result.matchedStatements}
                columnDefinitions={[
                  { id: 'type', header: 'Policy Type', cell: (s) => s.policyType },
                  { id: 'pol', header: 'Policy Name', cell: (s) => s.policyName },
                  { id: 'sid', header: 'Sid', cell: (s) => s.statementSid },
                  {
                    id: 'effect',
                    header: 'Effect',
                    cell: (s) => {
                      const matched = isStatementMatched(s);
                      return (
                        <StatusIndicator
                          type={matched ? (s.effect === 'Deny' ? 'error' : 'success') : 'info'}
                        >
                          {s.effect}
                          {matched ? '' : ' (did not match)'}
                        </StatusIndicator>
                      );
                    },
                  },
                  { id: 'reason', header: 'Evaluation Reason', cell: (s) => s.reason },
                ]}
                empty="No statements matched this action and principal."
              />
            </SpaceBetween>
          </Container>
        )}
      </SpaceBetween>
    </ContentLayout>
  );
}
