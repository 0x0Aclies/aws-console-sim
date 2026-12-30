import { useEffect, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import ButtonDropdown from '@cloudscape-design/components/button-dropdown';
import ColumnLayout from '@cloudscape-design/components/column-layout';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import Modal from '@cloudscape-design/components/modal';
import Select from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table from '@cloudscape-design/components/table';
import Tabs from '@cloudscape-design/components/tabs';
import { useLocation, useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type {
  AccessDeniedDetail,
  EventBusItem,
  EventDeliveryItem,
  EventRuleItem,
  LambdaFunctionSummary,
  SnsTopicSummary,
  SqsQueueItem,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import JsonPolicyEditor from '../../components/JsonPolicyEditor';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';

function getErrorMessage(e: unknown, fallback = 'Operation failed.'): string {
  if (e instanceof Error && e.message) return e.message;
  if (typeof e === 'string' && e) return e;
  return fallback;
}

function isAccessDeniedError(e: unknown): e is ApiError {
  return e instanceof ApiError && (e.status === 403 || Boolean(e.denied));
}

export default function EventBridgePage() {
  const location = useLocation();
  const navigate = useNavigate();
  const { region, activePrincipal, addFlash, refreshNonce } = useConsole();

  const [activeTab, setActiveTab] = useState(
    location.pathname.includes('/rules') ? 'rules' : 'buses'
  );
  const [buses, setBuses] = useState<EventBusItem[]>([]);
  const [rules, setRules] = useState<EventRuleItem[]>([]);
  const [selectedRules, setSelectedRules] = useState<EventRuleItem[]>([]);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  // Targets catalog for dropdown
  const [queues, setQueues] = useState<SqsQueueItem[]>([]);
  const [topics, setTopics] = useState<SnsTopicSummary[]>([]);
  const [lambdas, setLambdas] = useState<LambdaFunctionSummary[]>([]);

  // Add target modal
  const [targetModalOpen, setTargetModalOpen] = useState(false);
  const [targetType, setTargetType] = useState('sqs');
  const [targetId, setTargetId] = useState('target-1');
  const [targetArn, setTargetArn] = useState('');
  const [addingTarget, setAddingTarget] = useState(false);
  const [deletingRules, setDeletingRules] = useState(false);

  // Test PutEvents
  const [evSource, setEvSource] = useState('app.orders');
  const [evDetailType, setEvDetailType] = useState('OrderCreated');
  const [evDetailJson, setEvDetailJson] = useState('{\n  "orderId": "ord-1001",\n  "amount": 42.5\n}');
  const [sendingEvent, setSendingEvent] = useState(false);
  const [deliveries, setDeliveries] = useState<EventDeliveryItem[] | null>(null);

  const reqRef = useRef(0);
  const catalogReqRef = useRef(0);

  useEffect(() => {
    setActiveTab(location.pathname.includes('/rules') ? 'rules' : 'buses');
  }, [location.pathname]);

  useEffect(() => {
    reqRef.current += 1;
    catalogReqRef.current += 1;
    setBuses([]);
    setRules([]);
    setSelectedRules([]);
    setQueues([]);
    setTopics([]);
    setLambdas([]);
    setDenied(null);
    setLoadError(null);
    setTargetModalOpen(false);
    setDeliveries(null);
  }, [region, activePrincipal.arn]);

  const handleTabChange = (tabId: string) => {
    setActiveTab(tabId);
    if (tabId === 'rules' && location.pathname !== '/eventbridge/rules') {
      navigate('/eventbridge/rules');
    } else if (tabId === 'buses' && location.pathname !== '/eventbridge') {
      navigate('/eventbridge');
    }
  };

  const load = async () => {
    const reqId = ++reqRef.current;
    setLoading(true);
    setDenied(null);
    setLoadError(null);
    try {
      const [busRes, ruleRes] = await Promise.all([
        api.get<{ buses: EventBusItem[] }>('/api/services/events/buses'),
        api.get<{ rules: EventRuleItem[] }>('/api/services/events/rules?eventBusName=default'),
      ]);
      if (reqId !== reqRef.current) return;
      setBuses(busRes.buses);
      setRules(ruleRes.rules);
      setSelectedRules((prev) =>
        prev
          .map((item) => ruleRes.rules.find((r) => r.name === item.name))
          .filter((r): r is EventRuleItem => Boolean(r))
      );
    } catch (e: unknown) {
      if (reqId !== reqRef.current) return;
      if (isAccessDeniedError(e)) {
        if (e.denied) setDenied(e.denied);
        else setLoadError(e.message || 'Access denied loading EventBridge.');
      } else {
        setLoadError(getErrorMessage(e, 'Failed to load EventBridge.'));
      }
    } finally {
      if (reqId === reqRef.current) setLoading(false);
    }
  };

  useEffect(() => {
    const catId = ++catalogReqRef.current;
    load();
    api
      .get<{ queues: SqsQueueItem[] }>('/api/services/sqs/queues')
      .then((r) => {
        if (catId === catalogReqRef.current) setQueues(r.queues);
      })
      .catch(() => {});
    api
      .get<{ topics: SnsTopicSummary[] }>('/api/services/sns/topics')
      .then((r) => {
        if (catId === catalogReqRef.current) setTopics(r.topics);
      })
      .catch(() => {});
    api
      .get<{ functions: LambdaFunctionSummary[] }>('/api/services/lambda/functions')
      .then((r) => {
        if (catId === catalogReqRef.current) setLambdas(r.functions);
      })
      .catch(() => {});
  }, [region, activePrincipal.arn, refreshNonce]);

  const handleToggleRule = async (rule: EventRuleItem, enable: boolean) => {
    const reqId = reqRef.current;
    setDenied(null);
    try {
      await api.post(`/api/services/events/rules/${encodeURIComponent(rule.name)}/${enable ? 'enable' : 'disable'}?eventBusName=default`);
      if (reqId !== reqRef.current) return;
      addFlash({ type: 'success', content: `${enable ? 'Enabled' : 'Disabled'} rule ${rule.name}.` });
      load();
    } catch (e: unknown) {
      if (reqId !== reqRef.current) return;
      if (isAccessDeniedError(e)) {
        if (e.denied) setDenied(e.denied);
        else addFlash({ type: 'error', header: 'Access denied', content: e.message });
      } else {
        addFlash({ type: 'error', header: 'Update rule failed', content: getErrorMessage(e) });
      }
    }
  };

  const handleDeleteRules = async () => {
    if (selectedRules.length === 0) return;
    const reqId = reqRef.current;
    setDeletingRules(true);
    setDenied(null);
    try {
      for (const r of selectedRules) {
        try {
          await api.delete(`/api/services/events/rules/${encodeURIComponent(r.name)}?eventBusName=default`);
          if (reqId !== reqRef.current) return;
          addFlash({ type: 'success', content: `Deleted rule ${r.name}.` });
        } catch (e: unknown) {
          if (reqId !== reqRef.current) return;
          if (isAccessDeniedError(e)) {
            if (e.denied) setDenied(e.denied);
            else addFlash({ type: 'error', header: 'Access denied', content: e.message });
            break;
          }
          addFlash({ type: 'error', header: `Failed to delete ${r.name}`, content: getErrorMessage(e) });
        }
      }
      if (reqId !== reqRef.current) return;
      setSelectedRules([]);
      await load();
    } finally {
      if (reqId === reqRef.current) setDeletingRules(false);
    }
  };

  const handleAddTarget = async () => {
    const activeRule = selectedRules[0];
    if (!activeRule || !targetArn.trim()) return;
    const reqId = reqRef.current;
    setAddingTarget(true);
    setDenied(null);
    try {
      await api.post(`/api/services/events/rules/${encodeURIComponent(activeRule.name)}/targets`, {
        eventBusName: 'default',
        targets: [{ id: targetId.trim() || 'target-1', arn: targetArn.trim() }],
      });
      if (reqId !== reqRef.current) return;
      setTargetModalOpen(false);
      setTargetArn('');
      addFlash({ type: 'success', content: `Added target to ${activeRule.name}.` });
      load();
    } catch (e: unknown) {
      if (reqId !== reqRef.current) return;
      if (isAccessDeniedError(e)) {
        setTargetModalOpen(false);
        if (e.denied) setDenied(e.denied);
        else addFlash({ type: 'error', header: 'Access denied', content: e.message });
      } else {
        addFlash({ type: 'error', header: 'Add target failed', content: getErrorMessage(e) });
      }
    } finally {
      if (reqId === reqRef.current) setAddingTarget(false);
    }
  };

  const handleRemoveTarget = async (ruleNameStr: string, tid: string) => {
    const reqId = reqRef.current;
    setDenied(null);
    try {
      await api.post(`/api/services/events/rules/${encodeURIComponent(ruleNameStr)}/targets/remove`, {
        eventBusName: 'default',
        ids: [tid],
      });
      if (reqId !== reqRef.current) return;
      addFlash({ type: 'success', content: `Removed target ${tid} from ${ruleNameStr}.` });
      load();
    } catch (e: unknown) {
      if (reqId !== reqRef.current) return;
      if (isAccessDeniedError(e)) {
        if (e.denied) setDenied(e.denied);
        else addFlash({ type: 'error', header: 'Access denied', content: e.message });
      } else {
        addFlash({ type: 'error', header: 'Remove target failed', content: getErrorMessage(e) });
      }
    }
  };

  const handlePutEvents = async () => {
    const reqId = reqRef.current;
    setSendingEvent(true);
    setDenied(null);
    try {
      const detail: unknown = JSON.parse(evDetailJson || '{}');
      const res = await api.post<{ entries: { eventId: string }[]; deliveries: EventDeliveryItem[] }>(
        '/api/services/events/events',
        {
          entries: [
            {
              source: evSource.trim(),
              detailType: evDetailType.trim(),
              detail,
              eventBusName: 'default',
            },
          ],
        }
      );
      if (reqId !== reqRef.current) return;
      setDeliveries(res.deliveries || []);
      addFlash({
        type: 'success',
        header: 'Event published',
        content: `Matched and dispatched ${res.deliveries?.length || 0} target delivery(ies).`,
      });
    } catch (e: unknown) {
      if (reqId !== reqRef.current) return;
      if (isAccessDeniedError(e)) {
        if (e.denied) setDenied(e.denied);
        else addFlash({ type: 'error', header: 'Access denied', content: e.message });
      } else {
        addFlash({ type: 'error', header: 'PutEvents failed', content: getErrorMessage(e) });
      }
    } finally {
      if (reqId === reqRef.current) setSendingEvent(false);
    }
  };

  const activeRule = selectedRules.length === 1 ? selectedRules[0] : null;
  const targetOptions =
    targetType === 'sqs'
      ? queues.map((q) => ({ label: q.queueName, value: q.queueArn, description: q.queueArn }))
      : targetType === 'sns'
      ? topics.map((t) => ({ label: t.topicName, value: t.topicArn, description: t.topicArn }))
      : lambdas.map((f) => ({ label: f.functionName, value: f.functionArn, description: f.functionArn }));

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Live Moto-backed event bus, rules, and SQS/SNS/Lambda fan-out routing.`}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="eventbridge" size={28} />
            <span>Amazon EventBridge</span>
            <Badge color="green">Live</Badge>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="m">
        <Alert type="info" header="Event bus scoping">
          Rules belong to an event bus. In this simulator, rules and <code>PutEvents</code> route
          against the <strong>default</strong> event bus and dispatch directly to SQS, SNS, and
          simulated Lambda targets.
        </Alert>

        {denied && <AccessDeniedAlert denied={denied} />}
        {loadError && (
          <Alert
            type="error"
            header="Unable to load EventBridge"
            action={
              <Button wrapText={false} onClick={load}>
                Retry
              </Button>
            }
          >
            {loadError}
          </Alert>
        )}

        <Tabs
          activeTabId={activeTab}
          onChange={({ detail }) => handleTabChange(detail.activeTabId)}
          tabs={[
            {
              id: 'buses',
              label: `Event buses (${buses.length})`,
              content: (
                <Table
                  loading={loading}
                  header={
                    <Header
                      variant="h2"
                      actions={<Button iconName="refresh" onClick={load} />}
                    >
                      Event buses
                    </Header>
                  }
                  items={buses}
                  trackBy="name"
                  columnDefinitions={[
                    { id: 'name', header: 'Name', cell: (b) => b.name },
                    { id: 'arn', header: 'ARN', cell: (b) => <code>{b.arn}</code> },
                  ]}
                  empty="No event buses found."
                />
              ),
            },
            {
              id: 'rules',
              label: `Rules (${rules.length})`,
              content: (
                <SpaceBetween size="m">
                  <Table
                    selectionType="multi"
                    selectedItems={selectedRules}
                    onSelectionChange={({ detail }) => setSelectedRules(detail.selectedItems)}
                    trackBy="name"
                    loading={loading}
                    header={
                      <Header
                        variant="h2"
                        counter={
                          selectedRules.length > 0
                            ? `(${selectedRules.length}/${rules.length})`
                            : `(${rules.length})`
                        }
                        actions={
                          <SpaceBetween direction="horizontal" size="xs">
                            <Button iconName="refresh" ariaLabel="Refresh rules" wrapText={false} onClick={load} />
                            <ButtonDropdown
                              disabled={!activeRule}
                              items={[
                                { id: 'enable', text: 'Enable', disabled: activeRule?.state === 'ENABLED' },
                                { id: 'disable', text: 'Disable', disabled: activeRule?.state === 'DISABLED' },
                                { id: 'add-target', text: 'Add target...' },
                              ]}
                              onItemClick={({ detail }) => {
                                if (!activeRule) return;
                                if (detail.id === 'enable') handleToggleRule(activeRule, true);
                                else if (detail.id === 'disable') handleToggleRule(activeRule, false);
                                else if (detail.id === 'add-target') {
                                  setTargetId(`target-${activeRule.targets.length + 1}`);
                                  setTargetModalOpen(true);
                                }
                              }}
                            >
                              Actions
                            </ButtonDropdown>
                            <Button
                              disabled={selectedRules.length === 0}
                              loading={deletingRules}
                              wrapText={false}
                              onClick={handleDeleteRules}
                            >
                              Delete
                            </Button>
                            <Button
                              variant="primary"
                              wrapText={false}
                              onClick={() => navigate('/eventbridge/rules/create')}
                            >
                              Create rule
                            </Button>
                          </SpaceBetween>
                        }
                      >
                        Rules
                      </Header>
                    }
                    items={rules}
                    columnDefinitions={[
                      {
                        id: 'name',
                        header: 'Name',
                        cell: (r) => (
                          <button
                            type="button"
                            className="sim-underlined-link"
                            onClick={() => setSelectedRules([r])}
                          >
                            {r.name}
                          </button>
                        ),
                      },
                      {
                        id: 'state',
                        header: 'Status',
                        cell: (r) => (
                          <StatusIndicator type={r.state === 'ENABLED' ? 'success' : 'stopped'}>
                            {r.state}
                          </StatusIndicator>
                        ),
                      },
                      { id: 'desc', header: 'Description', cell: (r) => r.description || '-' },
                      {
                        id: 'trigger',
                        header: 'Type',
                        cell: (r) => (r.scheduleExpression ? 'Schedule' : 'Event pattern'),
                      },
                      { id: 'targets', header: 'Targets', cell: (r) => String(r.targetsCount ?? r.targets.length) },
                    ]}
                    empty={
                      <div className="sim-empty-centered">
                        <strong>No rules</strong>
                        <Box color="text-body-secondary">Create a rule on the default event bus to route events.</Box>
                        <Button
                          variant="primary"
                          wrapText={false}
                          onClick={() => navigate('/eventbridge/rules/create')}
                        >
                          Create rule
                        </Button>
                      </div>
                    }
                  />

                  {activeRule && (
                    <Container
                      header={
                        <Header
                          variant="h2"
                          description={activeRule.arn}
                          actions={
                            <SpaceBetween direction="horizontal" size="xs">
                              <Button
                                onClick={() => handleToggleRule(activeRule, activeRule.state !== 'ENABLED')}
                              >
                                {activeRule.state === 'ENABLED' ? 'Disable' : 'Enable'}
                              </Button>
                              <Button
                                variant="primary"
                                onClick={() => {
                                  setTargetId(`target-${activeRule.targets.length + 1}`);
                                  setTargetModalOpen(true);
                                }}
                              >
                                Add target
                              </Button>
                            </SpaceBetween>
                          }
                        >
                          Rule details: {activeRule.name}
                        </Header>
                      }
                    >
                      <SpaceBetween size="m">
                        {activeRule.eventPattern && (
                          <FormField label="Event pattern">
                            <pre className="sim-log-pre">
                              {JSON.stringify(activeRule.eventPattern, null, 2)}
                            </pre>
                          </FormField>
                        )}
                        {activeRule.scheduleExpression && (
                          <FormField label="Schedule expression">
                            <code>{activeRule.scheduleExpression}</code>
                          </FormField>
                        )}
                        <Table
                          header={<Header variant="h3">Targets ({activeRule.targets.length})</Header>}
                          items={activeRule.targets}
                          trackBy="id"
                          columnDefinitions={[
                            { id: 'id', header: 'Target ID', cell: (t) => <code>{t.id}</code> },
                            { id: 'arn', header: 'Target ARN', cell: (t) => <code>{t.arn}</code> },
                            {
                              id: 'remove',
                              header: 'Remove',
                              cell: (t) => (
                                <Button onClick={() => handleRemoveTarget(activeRule.name, t.id)}>
                                  Remove
                                </Button>
                              ),
                            },
                          ]}
                          empty="No targets configured on this rule."
                        />
                      </SpaceBetween>
                    </Container>
                  )}
                </SpaceBetween>
              ),
            },
            {
              id: 'put-events',
              label: 'Test PutEvents',
              content: (
                <SpaceBetween size="m">
                  <Container
                    header={
                      <Header
                        variant="h2"
                        actions={
                          <Button variant="primary" loading={sendingEvent} onClick={handlePutEvents}>
                            Send event
                          </Button>
                        }
                      >
                        Send test event
                      </Header>
                    }
                  >
                    <SpaceBetween size="m">
                      <ColumnLayout columns={2}>
                        <FormField label="Event source">
                          <Input value={evSource} onChange={({ detail }) => setEvSource(detail.value)} />
                        </FormField>
                        <FormField label="Detail type">
                          <Input value={evDetailType} onChange={({ detail }) => setEvDetailType(detail.value)} />
                        </FormField>
                      </ColumnLayout>
                      <JsonPolicyEditor
                        value={evDetailJson}
                        onChange={setEvDetailJson}
                        label="Event detail (JSON)"
                        height="160px"
                      />
                    </SpaceBetween>
                  </Container>

                  {deliveries !== null && (
                    <Table
                      header={<Header variant="h3">Matched deliveries ({deliveries.length})</Header>}
                      items={deliveries}
                      columnDefinitions={[
                        { id: 'rule', header: 'Rule', cell: (d) => d.ruleName },
                        { id: 'type', header: 'Target type', cell: (d) => d.targetType.toUpperCase() },
                        { id: 'arn', header: 'Target ARN', cell: (d) => <code>{d.targetArn}</code> },
                        {
                          id: 'status',
                          header: 'Delivery status',
                          cell: (d) => (
                            <StatusIndicator
                              type={
                                d.status === 'DELIVERED' || d.status === 'SIMULATED_INVOKED'
                                  ? 'success'
                                  : 'error'
                              }
                            >
                              {d.status}
                              {d.error ? `: ${d.error}` : ''}
                            </StatusIndicator>
                          ),
                        },
                      ]}
                      empty="No ENABLED rules matched this event."
                    />
                  )}
                </SpaceBetween>
              ),
            },
          ]}
        />
      </SpaceBetween>

      <Modal
        visible={targetModalOpen}
        onDismiss={() => setTargetModalOpen(false)}
        header={`Add target to ${activeRule?.name || ''}`}
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button wrapText={false} onClick={() => setTargetModalOpen(false)}>
                Cancel
              </Button>
              <Button
                variant="primary"
                wrapText={false}
                loading={addingTarget}
                onClick={handleAddTarget}
              >
                Add target
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="m">
          <FormField label="Target ID">
            <Input value={targetId} onChange={({ detail }) => setTargetId(detail.value)} />
          </FormField>
          <FormField label="Target service">
            <Select
              selectedOption={{
                label: targetType.toUpperCase(),
                value: targetType,
              }}
              onChange={({ detail }) => {
                setTargetType(detail.selectedOption.value || 'sqs');
                setTargetArn('');
              }}
              options={[
                { label: 'SQS Queue', value: 'sqs' },
                { label: 'SNS Topic', value: 'sns' },
                { label: 'Lambda Function', value: 'lambda' },
              ]}
            />
          </FormField>
          <FormField label="Target resource">
            <SpaceBetween size="xs">
              {targetOptions.length > 0 && (
                <Select
                  placeholder={`Select ${targetType.toUpperCase()} target`}
                  selectedOption={targetOptions.find((o) => o.value === targetArn) || null}
                  onChange={({ detail }) => setTargetArn(detail.selectedOption.value || '')}
                  options={targetOptions}
                />
              )}
              <Input
                value={targetArn}
                onChange={({ detail }) => setTargetArn(detail.value)}
                placeholder={`arn:aws:${targetType}:${region}:123456789012:...`}
              />
            </SpaceBetween>
          </FormField>
        </SpaceBetween>
      </Modal>
    </ContentLayout>
  );
}
