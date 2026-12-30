import { useEffect, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import ExpandableSection from '@cloudscape-design/components/expandable-section';
import SpaceBetween from '@cloudscape-design/components/space-between';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import { useNavigate } from 'react-router-dom';
import { api } from '../api/client';
import type { ScenarioCheckResult, ScenarioKind } from '../api/types';
import { useConsole } from '../state/ConsoleContext';

interface HintResponse {
  objectiveId?: string;
  index?: number;
  hint: string;
  total?: number;
}

function getScenarioKind(kind?: ScenarioKind): ScenarioKind {
  return kind === 'challenge' ? 'challenge' : 'lab';
}

function getErrorMessage(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message) return err.message;
  return fallback;
}

export default function LabChecklistPanel() {
  const { activeScenario, refreshActiveScenario, setSplitPanelOpen, bumpRefresh, addFlash } =
    useConsole();
  const [checking, setChecking] = useState(false);
  const [closing, setClosing] = useState(false);
  const [loadingHintId, setLoadingHintId] = useState<string | null>(null);
  const [hints, setHints] = useState<Record<string, string[]>>({});
  const hintsRef = useRef<Record<string, string[]>>({});
  const lastScenarioKeyRef = useRef<string>('');
  const navigate = useNavigate();

  const sc = activeScenario.scenario;
  const scenarioKey = `${activeScenario.activeScenarioId ?? ''}:${activeScenario.loadedAt ?? ''}`;
  const revealedSignature = JSON.stringify(activeScenario.revealedHints ?? {});

  useEffect(() => {
    hintsRef.current = hints;
  }, [hints]);

  useEffect(() => {
    let cancelled = false;
    const scenarioChanged = lastScenarioKeyRef.current !== scenarioKey;
    if (scenarioChanged) {
      lastScenarioKeyRef.current = scenarioKey;
      hintsRef.current = {};
      setHints({});
    }

    if (!sc) return () => {
      cancelled = true;
    };

    const revealed = activeScenario.revealedHints ?? {};
    const entries = sc.objectives
      .map((obj) => {
        const rawIdx = revealed[obj.id];
        if (typeof rawIdx !== 'number' || rawIdx < 0 || obj.hintCount <= 0) {
          return null;
        }
        const maxIdx = Math.min(rawIdx, obj.hintCount - 1);
        return { objId: obj.id, maxIdx };
      })
      .filter((entry): entry is { objId: string; maxIdx: number } => entry !== null);

    if (entries.length === 0) return () => {
      cancelled = true;
    };

    const restoreHints = async () => {
      const additions: Record<string, string[]> = {};
      for (const { objId, maxIdx } of entries) {
        const existing = scenarioChanged ? [] : hintsRef.current[objId] || [];
        if (existing.length > maxIdx) continue;
        const collected: string[] = [...existing];
        for (let idx = existing.length; idx <= maxIdx; idx += 1) {
          if (cancelled) return;
          try {
            const res = await api.get<HintResponse>(
              `/api/scenarios/${sc.id}/hints/${objId}?index=${idx}`
            );
            if (cancelled) return;
            collected.push(res.hint);
          } catch {
            // Gracefully ignore missing/unavailable hint during restore
            break;
          }
        }
        if (collected.length > existing.length) {
          additions[objId] = collected;
        }
      }
      if (!cancelled && Object.keys(additions).length > 0) {
        setHints((prev) => ({ ...prev, ...additions }));
      }
    };

    void restoreHints();

    return () => {
      cancelled = true;
    };
  }, [sc, scenarioKey, revealedSignature, activeScenario.revealedHints]);

  if (!sc) {
    return (
      <SpaceBetween size="s">
        <Box color="text-body-secondary">No practice lab or challenge is currently active.</Box>
        <Button variant="primary" onClick={() => navigate('/scenarios')}>
          Browse Practice Labs
        </Button>
      </SpaceBetween>
    );
  }

  const kind = getScenarioKind(sc.kind);
  const inlineSteps = sc.solutionSteps ?? [];
  const showInlineSolution = kind === 'lab' && inlineSteps.length > 0;

  const runCheck = async () => {
    setChecking(true);
    try {
      const res = await api.post<ScenarioCheckResult>(`/api/scenarios/${sc.id}/check`);
      await refreshActiveScenario();
      addFlash({
        type: res.allPassed ? 'success' : 'info',
        header: res.allPassed
          ? kind === 'challenge'
            ? 'Challenge Completed!'
            : 'Lab Completed!'
          : 'Progress Checked',
        content: res.allPassed
          ? `All objectives passed for "${sc.title}".`
          : 'Some objectives still need attention. Review the checklist below.',
      });
    } catch (e: unknown) {
      addFlash({
        type: 'error',
        header: 'Check failed',
        content: getErrorMessage(e, 'Failed to check scenario progress.'),
      });
    } finally {
      setChecking(false);
    }
  };

  const closeLab = async () => {
    setClosing(true);
    try {
      await api.post('/api/scenarios/close', { resetEnv: false });
      await refreshActiveScenario();
      setSplitPanelOpen(false);
      bumpRefresh();
      addFlash({
        type: 'success',
        header: kind === 'challenge' ? 'Challenge Closed' : 'Lab Closed',
        content: `Closed "${sc.title}". Load a new scenario anytime from Practice Labs.`,
      });
    } catch (e: unknown) {
      addFlash({
        type: 'error',
        header: 'Could not close scenario',
        content: getErrorMessage(e, 'Failed to close active scenario.'),
      });
    } finally {
      setClosing(false);
    }
  };

  const revealNextHint = async (objId: string, hintCount: number) => {
    const cur = hints[objId]?.length || 0;
    if (cur >= hintCount) return;
    setLoadingHintId(objId);
    try {
      const r = await api.get<HintResponse>(`/api/scenarios/${sc.id}/hints/${objId}?index=${cur}`);
      setHints((prev) => ({ ...prev, [objId]: [...(prev[objId] || []), r.hint] }));
    } catch (e: unknown) {
      addFlash({
        type: 'error',
        header: 'Could not load hint',
        content: getErrorMessage(e, 'Failed to load hint.'),
      });
    } finally {
      setLoadingHintId(null);
    }
  };

  const checkMap = Object.fromEntries(
    (activeScenario.lastCheck?.objectives || []).map((o) => [o.id, o])
  );

  return (
    <SpaceBetween size="s">
      <div
        style={{
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          flexWrap: 'wrap',
          gap: 8,
        }}
      >
        <span
          style={{
            display: 'inline-flex',
            alignItems: 'center',
            gap: 8,
            flexWrap: 'wrap',
            minWidth: 0,
          }}
        >
          <Box fontWeight="bold">{sc.title}</Box>
          {kind === 'challenge' ? (
            <Badge color="severity-medium">Challenge</Badge>
          ) : (
            <Badge color="blue">Guided Lab</Badge>
          )}
          {activeScenario.lastCheck?.allPassed && (
            <StatusIndicator type="success">PASSED</StatusIndicator>
          )}
        </span>
        <SpaceBetween direction="horizontal" size="xs">
          <Button wrapText={false} onClick={() => navigate('/scenarios')}>
            Open Lab Hub
          </Button>
          <Button wrapText={false} loading={closing} onClick={closeLab}>
            Close {kind === 'challenge' ? 'challenge' : 'lab'}
          </Button>
          <Button variant="primary" wrapText={false} loading={checking} onClick={runCheck}>
            Check Progress
          </Button>
        </SpaceBetween>
      </div>
      {activeScenario.lastCheck?.allPassed && (
        <Alert type="success" header="Congratulations!">
          All live-state assertions passed for this {kind === 'challenge' ? 'challenge' : 'lab'}.
        </Alert>
      )}
      <Box variant="small" color="text-body-secondary">
        <span style={{ overflowWrap: 'anywhere' }}>{sc.briefing}</span>
      </Box>
      <SpaceBetween size="xs">
        {sc.objectives.map((obj) => {
          const st = checkMap[obj.id];
          const objHints = hints[obj.id] || [];
          return (
            <Box key={obj.id} padding="xs">
              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  gap: 12,
                  alignItems: 'flex-start',
                  flexWrap: 'wrap',
                }}
              >
                <div style={{ flex: '1 1 260px', minWidth: 0 }}>
                  <SpaceBetween size="xxs">
                    <StatusIndicator type={!st ? 'pending' : st.passed ? 'success' : 'error'}>
                      <strong>{obj.title}</strong>
                    </StatusIndicator>
                    <Box variant="small" color="text-body-secondary">
                      <span style={{ overflowWrap: 'anywhere' }}>{obj.description}</span>
                    </Box>
                    {st && st.details.length > 0 && (
                      <Box
                        variant="small"
                        color={st.passed ? 'text-status-success' : 'text-status-error'}
                      >
                        <span style={{ overflowWrap: 'anywhere' }}>{st.details.join(' | ')}</span>
                      </Box>
                    )}
                    {objHints.map((h, i) => (
                      <Alert key={i} type="info">
                        <strong>
                          Hint {i + 1} of {obj.hintCount}:
                        </strong>{' '}
                        <span style={{ overflowWrap: 'anywhere' }}>{h}</span>
                      </Alert>
                    ))}
                  </SpaceBetween>
                </div>
                {obj.hintCount > objHints.length && (
                  <div style={{ flexShrink: 0 }}>
                    <Button
                      variant={kind === 'challenge' ? 'normal' : 'inline-link'}
                      wrapText={false}
                      loading={loadingHintId === obj.id}
                      onClick={() => revealNextHint(obj.id, obj.hintCount)}
                    >
                      Reveal Hint ({objHints.length}/{obj.hintCount})
                    </Button>
                  </div>
                )}
              </div>
            </Box>
          );
        })}
      </SpaceBetween>
      {showInlineSolution && (
        <ExpandableSection
          key={sc.id}
          variant="footer"
          headerText="Solution steps"
        >
          <SpaceBetween size="xs">
            {sc.solutionNotes && (
              <Box variant="small" color="text-body-secondary">
                <span style={{ overflowWrap: 'anywhere' }}>{sc.solutionNotes}</span>
              </Box>
            )}
            <ol
              style={{
                margin: 0,
                paddingLeft: 20,
                display: 'grid',
                gap: 4,
                overflowWrap: 'anywhere',
              }}
            >
              {inlineSteps.map((step, i) => (
                <li key={i}>
                  <Box variant="span" fontSize="body-s">
                    {step}
                  </Box>
                </li>
              ))}
            </ol>
          </SpaceBetween>
        </ExpandableSection>
      )}
    </SpaceBetween>
  );
}
