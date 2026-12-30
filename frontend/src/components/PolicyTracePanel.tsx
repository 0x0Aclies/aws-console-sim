import { useEffect, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import ExpandableSection from '@cloudscape-design/components/expandable-section';
import SpaceBetween from '@cloudscape-design/components/space-between';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import { api } from '../api/client';
import type { EvaluationTrace, MatchedStatement } from '../api/types';
import { useConsole } from '../state/ConsoleContext';

function isStatementMatched(s: MatchedStatement): boolean {
  if (s.matched === false) return false;
  return Boolean(
    s.matchedAction &&
      s.matchedResource &&
      s.matchedConditions &&
      s.matchedPrincipal !== false
  );
}

export default function PolicyTracePanel() {
  const [traces, setTraces] = useState<EvaluationTrace[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const { refreshNonce } = useConsole();

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.get<{ traces: EvaluationTrace[] }>('/api/services/cloudtrail/traces?limit=20');
      setTraces(res.traces);
    } catch (e: any) {
      setError(e.message || 'Failed to load policy evaluation traces.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, [refreshNonce]);

  return (
    <SpaceBetween size="s">
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <Box variant="small" color="text-body-secondary">
          Recent live IAM policy evaluations across Console UI, CLI proxy, and Policy Simulator.
        </Box>
        <Button iconName="refresh" loading={loading} onClick={load}>
          Refresh
        </Button>
      </div>
      {error && (
        <Alert type="error" header="Failed to load traces">
          {error}
        </Alert>
      )}
      {traces.length === 0 && !error ? (
        <Box padding="m" color="text-body-secondary">
          No policy evaluation traces recorded yet. Run an action or use IAM Policy Simulator.
        </Box>
      ) : (
        <SpaceBetween size="xs">
          {traces.map((t) => (
            <ExpandableSection
              key={t.traceId}
              variant="container"
              headerText={`${t.action} on ${t.resourceArn}`}
              headerDescription={`${t.principalArn} • ${t.source || 'console'} • ${t.traceId}`}
              headerActions={
                <StatusIndicator
                  type={
                    t.decision === 'ALLOWED'
                      ? 'success'
                      : t.decision === 'EXPLICIT_DENY'
                      ? 'error'
                      : 'warning'
                  }
                >
                  {t.decision}
                </StatusIndicator>
              }
            >
              <SpaceBetween size="xs">
                {t.matchedStatements.length === 0 ? (
                  <Box variant="small">No statements matched this action and principal.</Box>
                ) : (
                  t.matchedStatements.map((s, idx) => {
                    const matched = isStatementMatched(s);
                    return (
                      <Box key={idx} padding="xs">
                        <StatusIndicator
                          type={matched ? (s.effect === 'Deny' ? 'error' : 'success') : 'info'}
                        >
                          <strong>
                            [{s.policyType}] {s.policyName} :: {s.statementSid} ({s.effect}
                            {matched ? '' : ' — did not match'})
                          </strong>
                        </StatusIndicator>
                        <Box variant="small" color="text-body-secondary">
                          {s.reason}
                        </Box>
                      </Box>
                    );
                  })
                )}
                {t.missingRequirements.length > 0 && (
                  <Box variant="small" color="text-status-error">
                    Missing: {t.missingRequirements.join(' | ')}
                  </Box>
                )}
                {t.notes.length > 0 && (
                  <Box variant="small" color="text-body-secondary">
                    Note: {t.notes.join(' | ')}
                  </Box>
                )}
              </SpaceBetween>
            </ExpandableSection>
          ))}
        </SpaceBetween>
      )}
    </SpaceBetween>
  );
}
