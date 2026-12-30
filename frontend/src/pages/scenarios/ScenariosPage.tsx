import { useCallback, useEffect, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Cards from '@cloudscape-design/components/cards';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import ExpandableSection from '@cloudscape-design/components/expandable-section';
import Header from '@cloudscape-design/components/header';
import Modal from '@cloudscape-design/components/modal';
import SegmentedControl from '@cloudscape-design/components/segmented-control';
import SpaceBetween from '@cloudscape-design/components/space-between';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Tabs from '@cloudscape-design/components/tabs';
import TextFilter from '@cloudscape-design/components/text-filter';
import { api } from '../../api/client';
import type {
  PrincipalInfo,
  ScenarioCheckResult,
  ScenarioDetail,
  ScenarioKind,
  ScenarioSummary,
} from '../../api/types';
import { ROOT_PRINCIPAL, useConsole } from '../../state/ConsoleContext';
import ServiceIcon from '../../components/ServiceIcon';

type KindTabId = 'all' | ScenarioKind;
type DifficultyFilter = 'All' | 'Beginner' | 'Intermediate' | 'Advanced';

interface SolutionPayload {
  scenarioId?: string;
  title: string;
  solutionNotes: string;
  solutionSteps: string[];
}

function getScenarioKind(scenario: Pick<ScenarioSummary, 'kind'>): ScenarioKind {
  return scenario.kind === 'challenge' ? 'challenge' : 'lab';
}

function getErrorMessage(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message) return err.message;
  return fallback;
}

function buildPrincipalFallback(arn: string): PrincipalInfo {
  if (!arn || arn === ROOT_PRINCIPAL.arn) return ROOT_PRINCIPAL;
  if (arn.includes(':assumed-role/')) {
    return { arn, type: 'AssumedRole', name: arn.split(':assumed-role/')[1] || arn };
  }
  if (arn.includes(':role/')) {
    return { arn, type: 'IAMRole', name: arn.split(':role/')[1] || arn };
  }
  if (arn.includes(':user/')) {
    return { arn, type: 'IAMUser', name: arn.split(':user/')[1] || arn };
  }
  return { arn, type: 'Principal', name: arn.split('/').pop() || arn };
}

function renderKindBadge(kind: ScenarioKind) {
  return kind === 'challenge' ? (
    <Badge color="severity-medium">Challenge</Badge>
  ) : (
    <Badge color="blue">Guided Lab</Badge>
  );
}

function renderDifficultyBadge(difficulty: ScenarioSummary['difficulty']) {
  const color =
    difficulty === 'Beginner'
      ? 'green'
      : difficulty === 'Intermediate'
      ? 'severity-neutral'
      : 'red';
  return <Badge color={color}>{difficulty}</Badge>;
}

function SolutionWalkthrough({
  notes,
  steps,
}: {
  notes?: string;
  steps: string[];
}) {
  return (
    <SpaceBetween size="xs">
      {notes && (
        <Box variant="small" color="text-body-secondary">
          <span style={{ overflowWrap: 'anywhere' }}>{notes}</span>
        </Box>
      )}
      <ol
        style={{
          margin: 0,
          paddingLeft: 20,
          display: 'grid',
          gap: 6,
          overflowWrap: 'anywhere',
        }}
      >
        {steps.map((step, i) => (
          <li key={i}>
            <Box variant="span" fontSize="body-s">
              {step}
            </Box>
          </li>
        ))}
      </ol>
    </SpaceBetween>
  );
}

export default function ScenariosPage() {
  const {
    activeScenario,
    refreshActiveScenario,
    setActivePrincipal,
    resetPrincipalToRoot,
    addFlash,
    setSplitPanelOpen,
    setSplitPanelTab,
    bumpRefresh,
  } = useConsole();
  const [scenarios, setScenarios] = useState<ScenarioSummary[]>([]);
  const [activeTab, setActiveTab] = useState<KindTabId>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [difficultyFilter, setDifficultyFilter] = useState<DifficultyFilter>('All');
  const [loadingId, setLoadingId] = useState<string | null>(null);
  const [checking, setChecking] = useState(false);
  const [closing, setClosing] = useState(false);
  const [closeModalOpen, setCloseModalOpen] = useState(false);
  const [solutionModalOpen, setSolutionModalOpen] = useState(false);
  const [solutionLoading, setSolutionLoading] = useState(false);
  const [solution, setSolution] = useState<SolutionPayload | null>(null);

  const loadList = useCallback(async () => {
    try {
      const res = await api.get<{ scenarios: ScenarioSummary[] }>('/api/scenarios');
      setScenarios(res.scenarios);
    } catch (e: unknown) {
      addFlash({
        type: 'error',
        header: 'Failed to load scenarios',
        content: getErrorMessage(e, 'Could not load practice labs and challenges.'),
      });
    }
  }, [addFlash]);

  useEffect(() => {
    loadList();
  }, [loadList]);

  useEffect(() => {
    setSolution(null);
    setSolutionModalOpen(false);
  }, [activeScenario.activeScenarioId, activeScenario.loadedAt]);

  const handleLoad = async (id: string, title: string, kind: ScenarioKind) => {
    setLoadingId(id);
    try {
      const loadRes = await api.post<{ loaded: boolean; scenario?: ScenarioDetail }>(
        `/api/scenarios/${id}/load`
      );
      await refreshActiveScenario();
      const targetArn = loadRes.scenario?.activePrincipal || ROOT_PRINCIPAL.arn;
      try {
        const pRes = await api.get<{ principals: PrincipalInfo[] }>('/api/services/iam/principals');
        const matched = pRes.principals.find((p) => p.arn === targetArn);
        setActivePrincipal(matched || buildPrincipalFallback(targetArn));
      } catch {
        setActivePrincipal(buildPrincipalFallback(targetArn));
      }
      bumpRefresh();
      setSplitPanelTab('lab');
      setSplitPanelOpen(true);
      addFlash({
        type: 'success',
        header: kind === 'challenge' ? 'Challenge Loaded' : 'Guided Lab Loaded',
        content: `Environment reset and seeded for "${title}". Review objectives in the Active Lab drawer.`,
      });
    } catch (e: unknown) {
      addFlash({
        type: 'error',
        header: kind === 'challenge' ? 'Failed to load challenge' : 'Failed to load lab',
        content: getErrorMessage(e, 'Could not load the selected scenario.'),
      });
    } finally {
      setLoadingId(null);
    }
  };

  const handleCheck = async () => {
    const id = activeScenario.scenario?.id;
    if (!id) return;
    setChecking(true);
    try {
      const res = await api.post<ScenarioCheckResult>(`/api/scenarios/${id}/check`);
      await refreshActiveScenario();
      addFlash({
        type: res.allPassed ? 'success' : 'info',
        header: res.allPassed ? 'All Objectives Passed!' : 'Not Yet Complete',
        content: res.allPassed
          ? 'Great work! Every live-state assertion passed.'
          : 'Check the failed objective details in the Active Lab drawer.',
      });
    } catch (e: unknown) {
      addFlash({
        type: 'error',
        header: 'Progress check failed',
        content: getErrorMessage(e, 'Could not check scenario progress.'),
      });
    } finally {
      setChecking(false);
    }
  };

  const handleCloseLab = async (resetEnv: boolean) => {
    setClosing(true);
    try {
      const prevTitle = activeScenario.scenario?.title || 'current scenario';
      await api.post('/api/scenarios/close', { resetEnv });
      await refreshActiveScenario();
      if (resetEnv) {
        resetPrincipalToRoot();
      }
      setCloseModalOpen(false);
      setSplitPanelOpen(false);
      bumpRefresh();
      addFlash({
        type: 'success',
        header: 'Scenario Closed',
        content: resetEnv
          ? `Closed "${prevTitle}" and reset the environment to the clean baseline.`
          : `Closed "${prevTitle}". You can keep exploring or load a new scenario anytime.`,
      });
    } catch (e: unknown) {
      addFlash({
        type: 'error',
        header: 'Failed to close scenario',
        content: getErrorMessage(e, 'Could not close the active scenario.'),
      });
    } finally {
      setClosing(false);
    }
  };

  const fetchSolution = async (scenario: ScenarioDetail) => {
    setSolutionLoading(true);
    try {
      const s = await api.get<{
        scenarioId?: string;
        solutionNotes: string;
        solutionSteps: string[];
      }>(`/api/scenarios/${scenario.id}/solution`);
      setSolution({
        scenarioId: s.scenarioId ?? scenario.id,
        title: scenario.title,
        solutionNotes: s.solutionNotes,
        solutionSteps: s.solutionSteps,
      });
    } catch (e: unknown) {
      addFlash({
        type: 'error',
        header: 'Failed to load solution',
        content: getErrorMessage(e, 'Could not retrieve scenario solution.'),
      });
    } finally {
      setSolutionLoading(false);
    }
  };

  const handleOpenSolutionModal = async (scenario: ScenarioDetail) => {
    const kind = getScenarioKind(scenario);
    setSolutionModalOpen(true);
    if (kind === 'lab') {
      if (scenario.solutionSteps && scenario.solutionSteps.length > 0) {
        setSolution({
          scenarioId: scenario.id,
          title: scenario.title,
          solutionNotes: scenario.solutionNotes || '',
          solutionSteps: scenario.solutionSteps,
        });
      } else {
        await fetchSolution(scenario);
      }
    }
  };

  const labCount = scenarios.filter((s) => getScenarioKind(s) === 'lab').length;
  const challengeCount = scenarios.filter((s) => getScenarioKind(s) === 'challenge').length;

  const normalizedQuery = searchQuery.trim().toLowerCase();
  const tabScenarios = scenarios.filter((s) => {
    if (activeTab === 'all') return true;
    return getScenarioKind(s) === activeTab;
  });
  const filteredScenarios = tabScenarios.filter((s) => {
    if (difficultyFilter !== 'All' && s.difficulty !== difficultyFilter) {
      return false;
    }
    if (!normalizedQuery) return true;
    const matchesTitle = s.title.toLowerCase().includes(normalizedQuery);
    const matchesCategory = (s.category || '').toLowerCase().includes(normalizedQuery);
    const matchesService = s.services.some((svc) => svc.toLowerCase().includes(normalizedQuery));
    return matchesTitle || matchesCategory || matchesService;
  });
  const isFiltered = difficultyFilter !== 'All' || normalizedQuery.length > 0;

  const activeDetail = activeScenario.scenario;
  const activeKind: ScenarioKind = activeDetail ? getScenarioKind(activeDetail) : 'lab';
  const activeInlineSteps = activeDetail?.solutionSteps ?? [];
  const hasInlineWalkthrough =
    Boolean(activeDetail) && activeKind === 'lab' && activeInlineSteps.length > 0;

  const renderScenarioCards = (heading: string, subtitle?: string) => (
    <Cards
      cardsPerRow={[
        { cards: 1 },
        { minWidth: 650, cards: 2 },
      ]}
      header={
        <Header
          variant="h2"
          counter={`(${filteredScenarios.length})`}
          description={subtitle}
        >
          {heading}
        </Header>
      }
      filter={
        <div
          style={{
            display: 'flex',
            gap: 12,
            alignItems: 'center',
            flexWrap: 'wrap',
          }}
        >
          <div style={{ flex: 1, minWidth: 260 }}>
            <TextFilter
              filteringText={searchQuery}
              onChange={({ detail }) => setSearchQuery(detail.filteringText)}
              filteringPlaceholder="Search by title, service, or category"
              filteringAriaLabel="Search practice labs and challenges"
              countText={
                isFiltered
                  ? `${filteredScenarios.length} of ${tabScenarios.length} shown`
                  : undefined
              }
            />
          </div>
          <SegmentedControl
            selectedId={difficultyFilter}
            onChange={({ detail }) =>
              setDifficultyFilter(detail.selectedId as DifficultyFilter)
            }
            label="Filter by difficulty"
            options={[
              { id: 'All', text: 'All difficulties' },
              { id: 'Beginner', text: 'Beginner' },
              { id: 'Intermediate', text: 'Intermediate' },
              { id: 'Advanced', text: 'Advanced' },
            ]}
          />
        </div>
      }
      items={filteredScenarios}
      empty={
        <Box textAlign="center" color="inherit" padding="l">
          <SpaceBetween size="xs">
            <Box variant="strong" color="inherit">
              {activeTab === 'lab'
                ? 'No matching guided labs'
                : activeTab === 'challenge'
                ? 'No matching challenges'
                : 'No matching labs or challenges'}
            </Box>
            <Box variant="p" color="text-body-secondary">
              {isFiltered
                ? 'Try adjusting your difficulty filter or search text.'
                : 'No scenarios are available in this category.'}
            </Box>
            {isFiltered && (
              <Button
                onClick={() => {
                  setDifficultyFilter('All');
                  setSearchQuery('');
                }}
              >
                Clear filters
              </Button>
            )}
          </SpaceBetween>
        </Box>
      }
      cardDefinition={{
        header: (s) => {
          const kind = getScenarioKind(s);
          return (
            <div
              style={{
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'flex-start',
                flexWrap: 'wrap',
                gap: 8,
              }}
            >
              <span style={{ overflowWrap: 'anywhere', flex: '1 1 180px' }}>{s.title}</span>
              <span
                style={{
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: 6,
                  flexShrink: 0,
                }}
              >
                {renderKindBadge(kind)}
                {renderDifficultyBadge(s.difficulty)}
              </span>
            </div>
          );
        },
        sections: [
          {
            id: 'meta',
            content: (s) => (
              <div className="sim-badge-row">
                {s.services.map((svc) => (
                  <Badge key={svc} color="grey">
                    {svc}
                  </Badge>
                ))}
                <Box variant="small" color="text-body-secondary">
                  {s.category ? `${s.category} • ` : ''}~{s.estimatedMinutes} min •{' '}
                  {s.objectiveCount} objectives
                </Box>
              </div>
            ),
          },
          {
            id: 'brief',
            content: (s) => (
              <Box variant="small">
                <span style={{ overflowWrap: 'anywhere' }}>{s.briefing}</span>
              </Box>
            ),
          },
          {
            id: 'actions',
            content: (s) => {
              const kind = getScenarioKind(s);
              const isActive = activeScenario.activeScenarioId === s.id;
              const loadLabel =
                kind === 'challenge'
                  ? isActive
                    ? 'Reload / Reset Challenge'
                    : 'Start Challenge'
                  : isActive
                  ? 'Reload / Reset Lab'
                  : 'Load Guided Lab';
              return (
                <SpaceBetween direction="horizontal" size="xs">
                  <Button
                    variant={isActive ? 'normal' : 'primary'}
                    loading={loadingId === s.id}
                    onClick={() => handleLoad(s.id, s.title, kind)}
                  >
                    {loadLabel}
                  </Button>
                  {isActive && (
                    <StatusIndicator
                      type={activeScenario.lastCheck?.allPassed ? 'success' : 'in-progress'}
                    >
                      {activeScenario.lastCheck?.allPassed ? 'Completed' : 'Active'}
                    </StatusIndicator>
                  )}
                </SpaceBetween>
              );
            },
          },
        ],
      }}
    />
  );

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description="Guided hands-on AWS builds with visible walkthrough steps, plus troubleshooting & security challenges with progressive hints and automated live-state grading."
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="scenarios" size={28} />
            <span>Practice Labs & Challenges</span>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="l">
        {activeDetail && (
          <Container
            header={
              <Header
                variant="h2"
                actions={
                  <SpaceBetween direction="horizontal" size="xs">
                    {activeKind === 'challenge' && (
                      <Button
                        wrapText={false}
                        onClick={() => handleOpenSolutionModal(activeDetail)}
                      >
                        Reveal Solution
                      </Button>
                    )}
                    <Button
                      wrapText={false}
                      onClick={() => {
                        setSplitPanelTab('lab');
                        setSplitPanelOpen(true);
                      }}
                    >
                      Open Checklist Panel
                    </Button>
                    <Button wrapText={false} onClick={() => setCloseModalOpen(true)}>
                      Close {activeKind === 'challenge' ? 'challenge' : 'lab'}
                    </Button>
                    <Button
                      variant="primary"
                      wrapText={false}
                      loading={checking}
                      onClick={handleCheck}
                    >
                      Check Progress
                    </Button>
                  </SpaceBetween>
                }
              >
                <span
                  style={{
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: 8,
                    flexWrap: 'wrap',
                  }}
                >
                  <span>
                    Active {activeKind === 'challenge' ? 'Challenge' : 'Lab'}: {activeDetail.title}
                  </span>
                  {renderKindBadge(activeKind)}
                  {renderDifficultyBadge(activeDetail.difficulty)}
                </span>
              </Header>
            }
          >
            <SpaceBetween size="s">
              {activeScenario.lastCheck?.allPassed && (
                <Alert type="success" header="PASSED">
                  Every objective passed for this {activeKind === 'challenge' ? 'challenge' : 'guided lab'}!
                </Alert>
              )}
              <Box>
                <span style={{ overflowWrap: 'anywhere' }}>{activeDetail.briefing}</span>
              </Box>
              {hasInlineWalkthrough ? (
                <ExpandableSection
                  key={activeDetail.id}
                  defaultExpanded
                  variant="footer"
                  headerText="Solution steps (walkthrough)"
                >
                  <SolutionWalkthrough
                    notes={activeDetail.solutionNotes}
                    steps={activeInlineSteps}
                  />
                </ExpandableSection>
              ) : activeKind === 'challenge' ? (
                <Alert type="info" header="Hints & spoiler protection">
                  Use progressive hints in the Active Lab drawer first; reveal solution only when stuck.
                </Alert>
              ) : null}
            </SpaceBetween>
          </Container>
        )}

        <Tabs
          activeTabId={activeTab}
          onChange={({ detail }) => setActiveTab(detail.activeTabId as KindTabId)}
          tabs={[
            {
              id: 'all',
              label: `All (${scenarios.length})`,
              content: renderScenarioCards(
                'All Scenarios',
                'Browse every guided lab and challenge across IAM, S3, VPC, EC2, RDS, SQS, DynamoDB, Billing, and more.'
              ),
            },
            {
              id: 'lab',
              label: `Guided Labs (${labCount})`,
              content: renderScenarioCards(
                'Guided Labs',
                'Step-by-step hands-on builds with visible solution steps'
              ),
            },
            {
              id: 'challenge',
              label: `Challenges (${challengeCount})`,
              content: renderScenarioCards(
                'Challenges',
                'Troubleshooting & security scenarios with progressive hints (solution hidden until revealed)'
              ),
            },
          ]}
        />
      </SpaceBetween>

      <Modal
        visible={closeModalOpen}
        onDismiss={() => {
          if (!closing) setCloseModalOpen(false);
        }}
        header={`Close active ${activeKind === 'challenge' ? 'challenge' : 'lab'}`}
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button variant="link" disabled={closing} onClick={() => setCloseModalOpen(false)}>
                Cancel
              </Button>
              <Button loading={closing} onClick={() => handleCloseLab(false)}>
                Close {activeKind === 'challenge' ? 'challenge' : 'lab'}
              </Button>
              <Button variant="primary" loading={closing} onClick={() => handleCloseLab(true)}>
                Close &amp; reset environment
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="xs">
          <Box>
            Close <strong>{activeDetail?.title}</strong>?
          </Box>
          <Box variant="small" color="text-body-secondary">
            Choose <strong>Close {activeKind === 'challenge' ? 'challenge' : 'lab'}</strong> to
            dismiss the checklist while keeping current resources, or{' '}
            <strong>Close &amp; reset environment</strong> to restore the clean baseline before
            starting a new scenario.
          </Box>
        </SpaceBetween>
      </Modal>

      <Modal
        visible={solutionModalOpen}
        onDismiss={() => {
          if (!solutionLoading) setSolutionModalOpen(false);
        }}
        header={
          solution
            ? `Solution: ${solution.title}`
            : `Reveal solution for ${activeDetail?.title || ''}?`
        }
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button
                variant="link"
                disabled={solutionLoading}
                onClick={() => setSolutionModalOpen(false)}
              >
                {solution ? 'Close' : 'Keep trying'}
              </Button>
              {!solution && activeDetail && activeKind === 'challenge' && (
                <Button
                  variant="primary"
                  loading={solutionLoading}
                  onClick={() => fetchSolution(activeDetail)}
                >
                  Reveal solution anyway
                </Button>
              )}
            </SpaceBetween>
          </Box>
        }
      >
        {solution ? (
          <SolutionWalkthrough notes={solution.solutionNotes} steps={solution.solutionSteps} />
        ) : (
          <SpaceBetween size="s">
            <Alert type="warning" header="Spoiler warning">
              This is a challenge scenario. Revealing the solution will display the full
              explanation and remediation steps.
            </Alert>
            <Box variant="small" color="text-body-secondary">
              Try unlocking the progressive hints inside the Active Lab drawer first if you only
              need a nudge toward the root cause.
            </Box>
          </SpaceBetween>
        )}
      </Modal>
    </ContentLayout>
  );
}
