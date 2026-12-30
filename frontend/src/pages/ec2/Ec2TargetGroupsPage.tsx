import { useEffect, useRef, useState } from 'react';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import ButtonDropdown from '@cloudscape-design/components/button-dropdown';
import ColumnLayout from '@cloudscape-design/components/column-layout';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Icon from '@cloudscape-design/components/icon';
import Input from '@cloudscape-design/components/input';
import KeyValuePairs from '@cloudscape-design/components/key-value-pairs';
import Modal from '@cloudscape-design/components/modal';
import Multiselect, { MultiselectProps } from '@cloudscape-design/components/multiselect';
import SpaceBetween from '@cloudscape-design/components/space-between';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table from '@cloudscape-design/components/table';
import Tabs from '@cloudscape-design/components/tabs';
import TextFilter from '@cloudscape-design/components/text-filter';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type {
  AccessDeniedDetail,
  Ec2Instance,
  ElbTargetGroupItem,
  ElbTargetHealthItem,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';

function getErrorMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

export default function Ec2TargetGroupsPage() {
  const navigate = useNavigate();
  const { region, activePrincipal, addFlash, refreshNonce } = useConsole();
  const [targetGroups, setTargetGroups] = useState<ElbTargetGroupItem[]>([]);
  const [selected, setSelected] = useState<ElbTargetGroupItem[]>([]);
  const [filter, setFilter] = useState('');
  const [loading, setLoading] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [detailTab, setDetailTab] = useState('targets');

  // Target health
  const [targets, setTargets] = useState<ElbTargetHealthItem[]>([]);
  const [selectedTargets, setSelectedTargets] = useState<ElbTargetHealthItem[]>([]);
  const [healthLoading, setHealthLoading] = useState(false);

  // Register targets modal
  const [auxLoading, setAuxLoading] = useState(false);
  const [regOpen, setRegOpen] = useState(false);
  const [instances, setInstances] = useState<Ec2Instance[]>([]);
  const [selectedInstances, setSelectedInstances] = useState<readonly MultiselectProps.Option[]>([]);
  const [manualTargetId, setManualTargetId] = useState('');
  const [targetPort, setTargetPort] = useState('');
  const [registering, setRegistering] = useState(false);

  // Delete confirm modal
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [deleting, setDeleting] = useState(false);

  const reqRef = useRef(0);
  const healthReqRef = useRef(0);
  const auxReqRef = useRef(0);

  const closeRegModal = () => {
    auxReqRef.current++;
    setRegOpen(false);
    setAuxLoading(false);
    setInstances([]);
    setSelectedInstances([]);
    setManualTargetId('');
    setTargetPort('');
  };

  useEffect(() => {
    auxReqRef.current++;
    setDenied(null);
    setRegOpen(false);
    setDeleteOpen(false);
    setAuxLoading(false);
    setInstances([]);
    setSelected([]);
    setTargets([]);
    setSelectedTargets([]);
  }, [region, activePrincipal.arn]);

  const load = async () => {
    const reqId = ++reqRef.current;
    setLoading(true);
    setDenied(null);
    try {
      const res = await api.get<{ targetGroups: ElbTargetGroupItem[] }>(
        '/api/services/elbv2/target-groups'
      );
      if (reqId !== reqRef.current) return;
      const list = res.targetGroups || [];
      setTargetGroups(list);
      setSelected((prev) =>
        prev
          .map((item) => list.find((t) => t.targetGroupArn === item.targetGroupArn))
          .filter((t): t is ElbTargetGroupItem => Boolean(t))
      );
    } catch (e: unknown) {
      if (reqId !== reqRef.current) return;
      setTargetGroups([]);
      setSelected([]);
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else
        addFlash({
          type: 'error',
          header: 'Failed to load target groups',
          content: getErrorMessage(e),
        });
    } finally {
      if (reqId === reqRef.current) setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, [region, activePrincipal.arn, refreshNonce]);

  const active = selected[0] || null;

  const loadHealth = async (tgArn: string) => {
    const reqId = ++healthReqRef.current;
    setHealthLoading(true);
    try {
      const res = await api.get<{ targets: ElbTargetHealthItem[] }>(
        `/api/services/elbv2/target-groups/health?targetGroupArn=${encodeURIComponent(tgArn)}`
      );
      if (reqId !== healthReqRef.current) return;
      setTargets(res.targets || []);
      setSelectedTargets([]);
    } catch (e: unknown) {
      if (reqId !== healthReqRef.current) return;
      setTargets([]);
      setSelectedTargets([]);
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else
        addFlash({
          type: 'error',
          header: 'Failed to load target health',
          content: getErrorMessage(e),
        });
    } finally {
      if (reqId === healthReqRef.current) setHealthLoading(false);
    }
  };

  useEffect(() => {
    if (active) {
      loadHealth(active.targetGroupArn);
    } else {
      setTargets([]);
      setSelectedTargets([]);
    }
  }, [active?.targetGroupArn, region, activePrincipal.arn]);

  const openRegisterModal = async () => {
    if (!active) return;
    const reqId = ++auxReqRef.current;
    setDenied(null);
    setSelectedInstances([]);
    setManualTargetId('');
    setTargetPort(active.targetType !== 'lambda' && active.port ? String(active.port) : '');
    setInstances([]);
    setRegOpen(true);
    if (active.targetType === 'instance') {
      setAuxLoading(true);
      try {
        const res = await api.get<{ instances: Ec2Instance[] }>('/api/services/ec2/instances');
        if (reqId !== auxReqRef.current) return;
        setInstances((res.instances || []).filter((i) => i.state !== 'terminated'));
      } catch (e: unknown) {
        if (reqId !== auxReqRef.current) return;
        setInstances([]);
        if (e instanceof ApiError && (e.status === 403 || e.denied)) {
          closeRegModal();
          if (e.denied) setDenied(e.denied);
        } else {
          addFlash({
            type: 'error',
            header: 'Failed to load instances',
            content: getErrorMessage(e),
          });
        }
      } finally {
        if (reqId === auxReqRef.current) setAuxLoading(false);
      }
    } else {
      setAuxLoading(false);
    }
  };

  const handleRegister = async () => {
    if (!active) return;
    let pNum: number | undefined;
    if (active.targetType !== 'lambda' && targetPort.trim()) {
      const parsedPort = Number(targetPort.trim());
      if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
        addFlash({
          type: 'error',
          header: 'Validation error',
          content: 'Target port must be an integer between 1 and 65535.',
        });
        return;
      }
      pNum = parsedPort;
    }
    const list: { id: string; port?: number }[] = [];
    if (active.targetType === 'instance') {
      for (const opt of selectedInstances) {
        if (opt.value) list.push(pNum !== undefined ? { id: opt.value, port: pNum } : { id: opt.value });
      }
    }
    if (manualTargetId.trim()) {
      list.push(
        pNum !== undefined
          ? { id: manualTargetId.trim(), port: pNum }
          : { id: manualTargetId.trim() }
      );
    }
    if (list.length === 0) {
      addFlash({
        type: 'error',
        header: 'Validation error',
        content: 'Select or enter at least one target to register.',
      });
      return;
    }
    setRegistering(true);
    setDenied(null);
    try {
      await api.post('/api/services/elbv2/target-groups/targets/register', {
        targetGroupArn: active.targetGroupArn,
        targets: list,
      });
      closeRegModal();
      addFlash({
        type: 'success',
        header: 'Targets registered',
        content: `Registered ${list.length} target(s) in ${active.name}.`,
      });
      await loadHealth(active.targetGroupArn);
    } catch (e: unknown) {
      if (e instanceof ApiError && (e.status === 403 || e.denied)) {
        closeRegModal();
        if (e.denied) setDenied(e.denied);
      } else {
        addFlash({
          type: 'error',
          header: 'Register targets failed',
          content: getErrorMessage(e),
        });
      }
    } finally {
      setRegistering(false);
    }
  };

  const handleDeregister = async () => {
    if (!active || selectedTargets.length === 0) return;
    setDenied(null);
    try {
      await api.post('/api/services/elbv2/target-groups/targets/deregister', {
        targetGroupArn: active.targetGroupArn,
        targets: selectedTargets.map((t) =>
          t.port ? { id: t.id, port: t.port } : { id: t.id }
        ),
      });
      addFlash({
        type: 'success',
        header: 'Targets deregistered',
        content: `Deregistered ${selectedTargets.length} target(s) from ${active.name}.`,
      });
      await loadHealth(active.targetGroupArn);
    } catch (e: unknown) {
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else
        addFlash({
          type: 'error',
          header: 'Deregister targets failed',
          content: getErrorMessage(e),
        });
    }
  };

  const handleDelete = async () => {
    if (!active) return;
    setDeleting(true);
    setDenied(null);
    try {
      await api.delete(
        `/api/services/elbv2/target-groups?targetGroupArn=${encodeURIComponent(active.targetGroupArn)}`
      );
      setDeleteOpen(false);
      addFlash({
        type: 'success',
        header: 'Target group deleted',
        content: (
          <span>
            Deleted <code>{active.name}</code>.
          </span>
        ),
      });
      setSelected([]);
      await load();
    } catch (e: unknown) {
      if (e instanceof ApiError && (e.status === 403 || e.denied)) {
        setDeleteOpen(false);
        if (e.denied) setDenied(e.denied);
      } else {
        addFlash({
          type: 'error',
          header: 'Delete target group failed',
          content: getErrorMessage(e),
        });
      }
    } finally {
      setDeleting(false);
    }
  };

  const copyText = async (label: string, text: string) => {
    try {
      if (!navigator.clipboard?.writeText) throw new Error('Clipboard unavailable');
      await navigator.clipboard.writeText(text);
      addFlash({ type: 'info', content: `Copied ${label}: ${text}` });
    } catch {
      addFlash({ type: 'info', content: `${label}: ${text}` });
    }
  };

  const filtered = targetGroups.filter((tg) => {
    const q = filter.trim().toLowerCase();
    if (!q) return true;
    return (
      tg.name.toLowerCase().includes(q) ||
      tg.targetGroupArn.toLowerCase().includes(q) ||
      tg.protocol.toLowerCase().includes(q) ||
      tg.vpcId.toLowerCase().includes(q) ||
      tg.targetType.toLowerCase().includes(q)
    );
  });

  const instanceOptions: MultiselectProps.Option[] = instances.map((i) => ({
    label: `${i.name || i.instanceId} (${i.instanceId})`,
    value: i.instanceId,
    description: `${i.privateIp || ''} • ${i.state}`,
  }));

  const healthBadgeType = (state: string): 'success' | 'error' | 'in-progress' | 'info' => {
    if (state === 'healthy') return 'success';
    if (state === 'unhealthy') return 'error';
    if (state === 'initial' || state === 'draining') return 'in-progress';
    return 'info';
  };

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Manage load balancer target groups, registered targets, and target health checks.`}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="ec2" size={28} />
            <span>Target groups</span>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="m">
        {denied && <AccessDeniedAlert denied={denied} />}

        <Table
          selectionType="single"
          selectedItems={selected}
          onSelectionChange={({ detail }) => setSelected(detail.selectedItems)}
          trackBy="targetGroupArn"
          loading={loading}
          loadingText="Loading target groups..."
          header={
            <Header
              variant="h2"
              counter={
                selected.length > 0
                  ? `(${selected.length}/${targetGroups.length})`
                  : `(${targetGroups.length})`
              }
              actions={
                <SpaceBetween direction="horizontal" size="xs">
                  <Button iconName="refresh" ariaLabel="Refresh target groups" onClick={load} />
                  <ButtonDropdown
                    disabled={!active}
                    items={[
                      { id: 'register', text: 'Register targets' },
                      { id: 'delete', text: 'Delete' },
                    ]}
                    onItemClick={({ detail }) => {
                      if (!active) return;
                      if (detail.id === 'register') openRegisterModal();
                      else if (detail.id === 'delete') setDeleteOpen(true);
                    }}
                  >
                    Actions
                  </ButtonDropdown>
                  <Button
                    variant="primary"
                    wrapText={false}
                    onClick={() => navigate('/ec2/target-groups/create')}
                  >
                    Create target group
                  </Button>
                </SpaceBetween>
              }
            >
              Target groups
            </Header>
          }
          filter={
            <TextFilter
              filteringText={filter}
              onChange={({ detail }) => setFilter(detail.filteringText)}
              filteringPlaceholder="Filter target groups"
            />
          }
          items={filtered}
          columnDefinitions={[
            { id: 'name', header: 'Name', cell: (tg) => tg.name },
            {
              id: 'arn',
              header: 'ARN',
              cell: (tg) => (
                <span className="sim-arn-copy-cell">
                  <code className="sim-arn-ellipsis" title={tg.targetGroupArn}>
                    {tg.targetGroupArn}
                  </code>
                  <button
                    type="button"
                    className="sim-copy-icon-btn"
                    aria-label={`Copy ARN for ${tg.name}`}
                    onClick={(e) => {
                      e.stopPropagation();
                      copyText('ARN', tg.targetGroupArn);
                    }}
                  >
                    <Icon name="copy" size="small" />
                  </button>
                </span>
              ),
            },
            { id: 'port', header: 'Port', cell: (tg) => (tg.targetType === 'lambda' ? '-' : tg.port) },
            { id: 'protocol', header: 'Protocol', cell: (tg) => tg.protocol || '-' },
            { id: 'targetType', header: 'Target type', cell: (tg) => tg.targetType },
            {
              id: 'lb',
              header: 'Load balancer',
              cell: (tg) =>
                tg.loadBalancerArns?.length > 0
                  ? tg.loadBalancerArns
                      .map((arn) => arn.split('/')[2] || arn)
                      .join(', ')
                  : 'None associated',
            },
            { id: 'vpc', header: 'VPC ID', cell: (tg) => <code>{tg.vpcId || '-'}</code> },
          ]}
          empty={
            <div className="sim-empty-centered">
              <strong>No target groups</strong>
              <Box color="text-body-secondary">
                Create a target group in {region} to register EC2 instances, IPs, or Lambda functions.
              </Box>
              <Button
                variant="primary"
                wrapText={false}
                onClick={() => navigate('/ec2/target-groups/create')}
              >
                Create target group
              </Button>
            </div>
          }
        />

        {active && (
          <Container
            header={
              <Header
                variant="h2"
                description={`${active.targetType} • ${active.protocol}:${active.port}`}
                actions={
                  <Button onClick={() => copyText('ARN', active.targetGroupArn)}>Copy ARN</Button>
                }
              >
                {active.name}
              </Header>
            }
          >
            <Tabs
              activeTabId={detailTab}
              onChange={({ detail }) => setDetailTab(detail.activeTabId)}
              tabs={[
                {
                  id: 'targets',
                  label: `Targets & health (${targets.length})`,
                  content: (
                    <Table
                      selectionType="multi"
                      selectedItems={selectedTargets}
                      onSelectionChange={({ detail }) => setSelectedTargets(detail.selectedItems)}
                      trackBy={(t) => `${t.id}:${t.port ?? ''}`}
                      loading={healthLoading}
                      loadingText="Checking target health..."
                      header={
                        <Header
                          variant="h3"
                          actions={
                            <SpaceBetween direction="horizontal" size="xs">
                              <Button
                                iconName="refresh"
                                ariaLabel="Refresh target health"
                                onClick={() => loadHealth(active.targetGroupArn)}
                              />
                              <Button
                                disabled={selectedTargets.length === 0}
                                onClick={handleDeregister}
                              >
                                Deregister
                              </Button>
                              <Button variant="primary" onClick={openRegisterModal}>
                                Register targets
                              </Button>
                            </SpaceBetween>
                          }
                        >
                          Registered targets
                        </Header>
                      }
                      items={targets}
                      columnDefinitions={[
                        { id: 'id', header: 'Target ID', cell: (t) => <code>{t.id}</code> },
                        { id: 'port', header: 'Port', cell: (t) => t.port ?? '-' },
                        {
                          id: 'hcPort',
                          header: 'Health check port',
                          cell: (t) => t.healthCheckPort || '-',
                        },
                        {
                          id: 'state',
                          header: 'Health status',
                          cell: (t) => (
                            <StatusIndicator type={healthBadgeType(t.state)}>
                              {t.state}
                            </StatusIndicator>
                          ),
                        },
                        {
                          id: 'reason',
                          header: 'Details',
                          cell: (t) => t.description || t.reason || '-',
                        },
                      ]}
                      empty="No targets registered in this target group yet."
                    />
                  ),
                },
                {
                  id: 'details',
                  label: 'Details',
                  content: (
                    <ColumnLayout columns={3} variant="text-grid">
                      <KeyValuePairs
                        items={[
                          { label: 'Name', value: active.name },
                          { label: 'Target type', value: active.targetType },
                          { label: 'Protocol / Port', value: `${active.protocol || '-'}:${active.port || '-'}` },
                        ]}
                      />
                      <KeyValuePairs
                        items={[
                          { label: 'VPC ID', value: <code>{active.vpcId || '-'}</code> },
                          { label: 'Health check protocol', value: active.healthCheckProtocol || '-' },
                          { label: 'Health check path', value: <code>{active.healthCheckPath || '/'}</code> },
                        ]}
                      />
                      <KeyValuePairs
                        items={[
                          {
                            label: 'Health checks enabled',
                            value: active.healthCheckEnabled ? 'Yes' : 'No',
                          },
                          {
                            label: 'Associated load balancers',
                            value:
                              active.loadBalancerArns?.length > 0
                                ? active.loadBalancerArns.join(', ')
                                : 'None',
                          },
                        ]}
                      />
                    </ColumnLayout>
                  ),
                },
              ]}
            />
          </Container>
        )}
      </SpaceBetween>

      <Modal
        visible={regOpen}
        onDismiss={closeRegModal}
        header={`Register targets (${active?.name || ''})`}
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button onClick={closeRegModal}>Cancel</Button>
              <Button
                variant="primary"
                loading={registering}
                disabled={auxLoading}
                onClick={handleRegister}
              >
                Register targets
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="m">
          {active?.targetType === 'instance' && (
            <FormField label="Select EC2 instances">
              <Multiselect
                selectedOptions={selectedInstances}
                onChange={({ detail }) => setSelectedInstances(detail.selectedOptions)}
                options={instanceOptions}
                placeholder="Choose instances to register"
                empty="No live EC2 instances found in this region."
              />
            </FormField>
          )}
          <FormField
            label={
              active?.targetType === 'ip'
                ? 'IP address'
                : active?.targetType === 'lambda'
                ? 'Lambda function ARN'
                : 'Or enter instance ID manually'
            }
          >
            <Input
              value={manualTargetId}
              onChange={({ detail }) => setManualTargetId(detail.value)}
              placeholder={
                active?.targetType === 'ip'
                  ? '10.0.1.25'
                  : active?.targetType === 'lambda'
                  ? 'arn:aws:lambda:us-east-1:123456789012:function:my-fn'
                  : 'i-0123456789abcdef0'
              }
            />
          </FormField>
          {active?.targetType !== 'lambda' && (
            <FormField label="Port override (optional)">
              <Input
                type="number"
                value={targetPort}
                onChange={({ detail }) => setTargetPort(detail.value)}
              />
            </FormField>
          )}
        </SpaceBetween>
      </Modal>

      <Modal
        visible={deleteOpen}
        onDismiss={() => setDeleteOpen(false)}
        header="Delete target group"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button onClick={() => setDeleteOpen(false)}>Cancel</Button>
              <Button variant="primary" loading={deleting} onClick={handleDelete}>
                Delete
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <Box>
          Delete target group <strong>{active?.name}</strong> in <code>{region}</code>?
        </Box>
      </Modal>
    </ContentLayout>
  );
}
