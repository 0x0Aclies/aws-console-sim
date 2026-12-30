import React, { Suspense, useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Checkbox from '@cloudscape-design/components/checkbox';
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
import TextFilter from '@cloudscape-design/components/text-filter';
import { Mode } from '@cloudscape-design/global-styles';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type {
  AccessDeniedDetail,
  EcsCluster,
  EcsContainerDefinition,
  EcsService,
  EcsTask,
  EcsTaskDefinition,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';

const LazyAceEditor = React.lazy(() => import('../../components/AceEditorInner'));

const DEFAULT_CONTAINER_DEFS = JSON.stringify(
  [
    {
      name: 'app',
      image: '123456789012.dkr.ecr.us-east-1.amazonaws.com/demo-app:latest',
      cpu: 256,
      memory: 512,
      essential: true,
      portMappings: [{ containerPort: 8080, protocol: 'tcp' }],
    },
  ],
  null,
  2
);

function shortArn(arn: string | null | undefined): string {
  if (!arn) return '—';
  const idx = arn.lastIndexOf('/');
  if (idx >= 0) return arn.slice(idx + 1);
  return arn;
}

function getErrorMessage(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message) return err.message;
  return fallback;
}

export default function EcsPage({ mode }: { mode: 'clusters' | 'task-definitions' }) {
  const { region, activePrincipal, refreshNonce, bumpRefresh, addFlash, mode: themeMode } =
    useConsole();
  const navigate = useNavigate();

  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [clusters, setClusters] = useState<EcsCluster[]>([]);
  const [selectedClusters, setSelectedClusters] = useState<EcsCluster[]>([]);
  const [selectedClusterCtx, setSelectedClusterCtx] = useState('');
  const [taskDefs, setTaskDefs] = useState<EcsTaskDefinition[]>([]);
  const [selectedTds, setSelectedTds] = useState<EcsTaskDefinition[]>([]);
  const [filter, setFilter] = useState('');
  const [loading, setLoading] = useState(false);

  // Cluster detail state
  const [clusterTab, setClusterTab] = useState('services');
  const [services, setServices] = useState<EcsService[]>([]);
  const [selectedServices, setSelectedServices] = useState<EcsService[]>([]);
  const [tasks, setTasks] = useState<EcsTask[]>([]);
  const [selectedTasks, setSelectedTasks] = useState<EcsTask[]>([]);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const mainReqIdRef = useRef(0);
  const detailReqIdRef = useRef(0);

  // Cluster modals
  const [deleteClusterOpen, setDeleteClusterOpen] = useState(false);

  // Service modals
  const [createSvcOpen, setCreateSvcOpen] = useState(false);
  const [newSvcName, setNewSvcName] = useState('');
  const [newSvcTd, setNewSvcTd] = useState('');
  const [newSvcDesired, setNewSvcDesired] = useState('1');
  const [newSvcLaunchType, setNewSvcLaunchType] = useState('FARGATE');
  const [updateSvcOpen, setUpdateSvcOpen] = useState(false);
  const [updateSvcDesired, setUpdateSvcDesired] = useState('1');
  const [deleteSvcOpen, setDeleteSvcOpen] = useState(false);

  // Task modals
  const [runTaskOpen, setRunTaskOpen] = useState(false);
  const [runTaskTd, setRunTaskTd] = useState('');
  const [runTaskCount, setRunTaskCount] = useState('1');
  const [runTaskLaunchType, setRunTaskLaunchType] = useState('FARGATE');
  const [runTaskSubnets, setRunTaskSubnets] = useState('');
  const [runTaskPublicIp, setRunTaskPublicIp] = useState('DISABLED');

  // Task definition modals
  const [registerTdOpen, setRegisterTdOpen] = useState(false);
  const [tdFamily, setTdFamily] = useState('');
  const [tdCpu, setTdCpu] = useState('256');
  const [tdMemory, setTdMemory] = useState('512');
  const [tdNetworkMode, setTdNetworkMode] = useState('awsvpc');
  const [tdCompatFargate, setTdCompatFargate] = useState(true);
  const [tdCompatEc2, setTdCompatEc2] = useState(false);
  const [tdExecRole, setTdExecRole] = useState('');
  const [tdTaskRole, setTdTaskRole] = useState('');
  const [tdContainersJson, setTdContainersJson] = useState(DEFAULT_CONTAINER_DEFS);
  const [tdJsonError, setTdJsonError] = useState<string | null>(null);
  const [deregisterOpen, setDeregisterOpen] = useState(false);

  const [submitting, setSubmitting] = useState(false);

  const currentCtx = `${mode}|${region}|${activePrincipal.arn}`;
  const activeCluster =
    selectedClusterCtx === currentCtx ? selectedClusters[0] || null : null;
  const activeTd = selectedTds[0] || null;

  const tdByArn = useMemo(() => {
    const map = new Map<string, EcsTaskDefinition>();
    for (const td of taskDefs) {
      map.set(td.taskDefinitionArn, td);
      map.set(`${td.family}:${td.revision}`, td);
    }
    return map;
  }, [taskDefs]);

  const tdOptions = useMemo(
    () =>
      taskDefs.map((td) => ({
        label: `${td.family}:${td.revision}`,
        value: td.taskDefinitionArn,
        description: `CPU ${td.cpu || '-'} / Mem ${td.memory || '-'} • ${td.status}`,
      })),
    [taskDefs]
  );

  const loadMain = async () => {
    const reqId = ++mainReqIdRef.current;
    const ctx = currentCtx;
    setLoading(true);
    setDenied(null);
    try {
      if (mode === 'clusters') {
        const clRes = await api.get<{ clusters: EcsCluster[] }>('/api/services/ecs/clusters');
        if (reqId !== mainReqIdRef.current) return;
        setClusters(clRes.clusters);
        setSelectedClusterCtx(ctx);
        setSelectedClusters((prev) =>
          prev
            .map((p) => clRes.clusters.find((c) => c.clusterName === p.clusterName))
            .filter((c): c is EcsCluster => Boolean(c))
        );
        // Best-effort load TDs for service/task pickers and IAM role columns
        api
          .get<{ taskDefinitions: EcsTaskDefinition[] }>('/api/services/ecs/task-definitions')
          .then((r) => {
            if (reqId === mainReqIdRef.current) setTaskDefs(r.taskDefinitions);
          })
          .catch(() => {});
      } else {
        const tdRes = await api.get<{ taskDefinitions: EcsTaskDefinition[] }>(
          '/api/services/ecs/task-definitions'
        );
        if (reqId !== mainReqIdRef.current) return;
        setTaskDefs(tdRes.taskDefinitions);
        setSelectedTds((prev) =>
          prev
            .map((p) =>
              tdRes.taskDefinitions.find((t) => t.taskDefinitionArn === p.taskDefinitionArn)
            )
            .filter((t): t is EcsTaskDefinition => Boolean(t))
        );
      }
    } catch (e: unknown) {
      if (reqId !== mainReqIdRef.current) return;
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else {
        addFlash({
          type: 'error',
          header: `Failed to load ECS ${mode}`,
          content: getErrorMessage(e, `Failed to load ECS ${mode}.`),
        });
      }
    } finally {
      if (reqId === mainReqIdRef.current) setLoading(false);
    }
  };

  const loadClusterDetail = async (clusterName: string) => {
    const reqId = ++detailReqIdRef.current;
    setLoadingDetail(true);
    try {
      const [svcRes, taskRes] = await Promise.all([
        api.get<{ services: EcsService[] }>(
          `/api/services/ecs/clusters/${encodeURIComponent(clusterName)}/services`
        ),
        api.get<{ tasks: EcsTask[] }>(
          `/api/services/ecs/clusters/${encodeURIComponent(clusterName)}/tasks`
        ),
      ]);
      if (reqId !== detailReqIdRef.current) return;
      setServices(svcRes.services);
      setTasks(taskRes.tasks);
      setSelectedServices([]);
      setSelectedTasks([]);
    } catch (e: unknown) {
      if (reqId !== detailReqIdRef.current) return;
      setServices([]);
      setTasks([]);
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else {
        addFlash({
          type: 'error',
          header: 'Failed to load cluster details',
          content: getErrorMessage(e, 'Failed to load cluster details.'),
        });
      }
    } finally {
      if (reqId === detailReqIdRef.current) setLoadingDetail(false);
    }
  };

  useEffect(() => {
    setDenied(null);
    setFilter('');
    setServices([]);
    setTasks([]);
    setSelectedServices([]);
    setSelectedTasks([]);
    setSelectedClusters([]);
    setSelectedClusterCtx(currentCtx);
    setSelectedTds([]);
    setDeleteClusterOpen(false);
    setCreateSvcOpen(false);
    setUpdateSvcOpen(false);
    setDeleteSvcOpen(false);
    setRunTaskOpen(false);
    setRegisterTdOpen(false);
    setDeregisterOpen(false);
    loadMain();
    return () => {
      mainReqIdRef.current += 1;
      detailReqIdRef.current += 1;
    };
  }, [mode, region, activePrincipal.arn, refreshNonce]);

  useEffect(() => {
    if (
      mode === 'clusters' &&
      activeCluster &&
      selectedClusterCtx === currentCtx
    ) {
      loadClusterDetail(activeCluster.clusterName);
    } else {
      detailReqIdRef.current += 1;
      setServices([]);
      setTasks([]);
      setSelectedServices([]);
      setSelectedTasks([]);
    }
  }, [mode, activeCluster?.clusterName, selectedClusterCtx, currentCtx, region, activePrincipal.arn, refreshNonce]);

  const filteredClusters = useMemo(() => {
    const q = filter.trim().toLowerCase();
    if (!q) return clusters;
    return clusters.filter((c) => c.clusterName.toLowerCase().includes(q));
  }, [clusters, filter]);

  const filteredTds = useMemo(() => {
    const q = filter.trim().toLowerCase();
    if (!q) return taskDefs;
    return taskDefs.filter(
      (t) =>
        t.family.toLowerCase().includes(q) ||
        t.taskDefinitionArn.toLowerCase().includes(q) ||
        (t.executionRoleArn || '').toLowerCase().includes(q) ||
        (t.taskRoleArn || '').toLowerCase().includes(q)
    );
  }, [taskDefs, filter]);

  const handleDeleteCluster = async () => {
    if (!activeCluster) return;
    setSubmitting(true);
    setDenied(null);
    try {
      await api.delete(
        `/api/services/ecs/clusters/${encodeURIComponent(activeCluster.clusterName)}`
      );
      addFlash({ type: 'success', content: `Deleted cluster ${activeCluster.clusterName}.` });
      setDeleteClusterOpen(false);
      setSelectedClusters([]);
      bumpRefresh();
    } catch (e: unknown) {
      if (e instanceof ApiError && e.denied) {
        setDeleteClusterOpen(false);
        setDenied(e.denied);
      } else {
        addFlash({
          type: 'error',
          header: 'Delete cluster failed',
          content: getErrorMessage(e, 'Delete cluster failed.'),
        });
      }
    } finally {
      setSubmitting(false);
    }
  };

  const handleCreateService = async () => {
    if (!activeCluster || !newSvcName.trim() || !newSvcTd.trim()) {
      addFlash({ type: 'error', content: 'Service name and task definition are required.' });
      return;
    }
    setSubmitting(true);
    setDenied(null);
    try {
      await api.post(
        `/api/services/ecs/clusters/${encodeURIComponent(activeCluster.clusterName)}/services`,
        {
          serviceName: newSvcName.trim(),
          taskDefinition: newSvcTd.trim(),
          desiredCount: Number(newSvcDesired) || 0,
          launchType: newSvcLaunchType,
        }
      );
      addFlash({ type: 'success', content: `Created service ${newSvcName.trim()}.` });
      setCreateSvcOpen(false);
      setNewSvcName('');
      await loadClusterDetail(activeCluster.clusterName);
      loadMain();
    } catch (e: unknown) {
      if (e instanceof ApiError && e.denied) {
        setCreateSvcOpen(false);
        setDenied(e.denied);
      } else {
        addFlash({
          type: 'error',
          header: 'Create service failed',
          content: getErrorMessage(e, 'Create service failed.'),
        });
      }
    } finally {
      setSubmitting(false);
    }
  };

  const handleUpdateService = async () => {
    const svc = selectedServices[0];
    if (!activeCluster || !svc) return;
    if (updateSvcDesired.trim() === '') {
      addFlash({ type: 'error', content: 'Desired count is required.' });
      return;
    }
    const desiredCount = Number(updateSvcDesired);
    if (!Number.isFinite(desiredCount) || desiredCount < 0 || !Number.isInteger(desiredCount)) {
      addFlash({ type: 'error', content: 'Desired count must be a non-negative integer.' });
      return;
    }
    setSubmitting(true);
    setDenied(null);
    try {
      await api.put(
        `/api/services/ecs/clusters/${encodeURIComponent(activeCluster.clusterName)}/services/${encodeURIComponent(svc.serviceName)}`,
        { desiredCount }
      );
      addFlash({
        type: 'success',
        content: `Updated ${svc.serviceName} desiredCount to ${desiredCount}.`,
      });
      setUpdateSvcOpen(false);
      await loadClusterDetail(activeCluster.clusterName);
    } catch (e: unknown) {
      if (e instanceof ApiError && e.denied) {
        setUpdateSvcOpen(false);
        setDenied(e.denied);
      } else {
        addFlash({
          type: 'error',
          header: 'Update service failed',
          content: getErrorMessage(e, 'Update service failed.'),
        });
      }
    } finally {
      setSubmitting(false);
    }
  };

  const handleDeleteService = async () => {
    const svc = selectedServices[0];
    if (!activeCluster || !svc) return;
    setSubmitting(true);
    setDenied(null);
    try {
      await api.delete(
        `/api/services/ecs/clusters/${encodeURIComponent(activeCluster.clusterName)}/services/${encodeURIComponent(svc.serviceName)}?force=true`
      );
      addFlash({ type: 'success', content: `Deleted service ${svc.serviceName}.` });
      setDeleteSvcOpen(false);
      await loadClusterDetail(activeCluster.clusterName);
      loadMain();
    } catch (e: unknown) {
      if (e instanceof ApiError && e.denied) {
        setDeleteSvcOpen(false);
        setDenied(e.denied);
      } else {
        addFlash({
          type: 'error',
          header: 'Delete service failed',
          content: getErrorMessage(e, 'Delete service failed.'),
        });
      }
    } finally {
      setSubmitting(false);
    }
  };

  const handleRunTask = async () => {
    if (!activeCluster || !runTaskTd.trim()) {
      addFlash({ type: 'error', content: 'Task definition is required.' });
      return;
    }
    setSubmitting(true);
    setDenied(null);
    try {
      const subnets = runTaskSubnets
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await api.post<{
        tasks: EcsTask[];
        failures: { arn?: string; reason?: string; detail?: string }[];
      }>(
        `/api/services/ecs/clusters/${encodeURIComponent(activeCluster.clusterName)}/tasks/run`,
        {
          taskDefinition: runTaskTd.trim(),
          count: Number(runTaskCount) || 1,
          launchType: runTaskLaunchType,
          subnets: subnets.length > 0 ? subnets : undefined,
          assignPublicIp: runTaskPublicIp,
        }
      );
      const started = res.tasks || [];
      const failures = res.failures || [];
      const failureSummary = failures
        .map(
          (f) =>
            [f.arn ? shortArn(f.arn) : null, f.reason, f.detail].filter(Boolean).join(': ') ||
            'Unknown failure'
        )
        .join('; ');
      if (started.length === 0 && failures.length > 0) {
        addFlash({
          type: 'error',
          header: 'Run task failed',
          content: failureSummary || `${failures.length} task(s) failed to start.`,
        });
      } else if (failures.length > 0) {
        addFlash({
          type: 'warning',
          header: 'Tasks partially started',
          content: `Started ${started.length} task(s) on ${activeCluster.clusterName}; ${failures.length} failed: ${failureSummary}`,
        });
      } else {
        addFlash({
          type: 'success',
          content: `Started ${started.length} modeled task(s) on ${activeCluster.clusterName}.`,
        });
      }
      setRunTaskOpen(false);
      await loadClusterDetail(activeCluster.clusterName);
      loadMain();
    } catch (e: unknown) {
      if (e instanceof ApiError && e.denied) {
        setRunTaskOpen(false);
        setDenied(e.denied);
      } else {
        addFlash({
          type: 'error',
          header: 'Run task failed',
          content: getErrorMessage(e, 'Run task failed.'),
        });
      }
    } finally {
      setSubmitting(false);
    }
  };

  const handleStopTask = async () => {
    const task = selectedTasks[0];
    if (!activeCluster || !task) return;
    setDenied(null);
    try {
      await api.post(
        `/api/services/ecs/clusters/${encodeURIComponent(activeCluster.clusterName)}/tasks/stop`,
        { task: task.taskArn, reason: 'Stopped via simulator console' }
      );
      addFlash({ type: 'success', content: `Stopped task ${shortArn(task.taskArn)}.` });
      await loadClusterDetail(activeCluster.clusterName);
      loadMain();
    } catch (e: unknown) {
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else {
        addFlash({
          type: 'error',
          header: 'Stop task failed',
          content: getErrorMessage(e, 'Stop task failed.'),
        });
      }
    }
  };

  const handleRegisterTd = async () => {
    if (!tdFamily.trim()) {
      addFlash({ type: 'error', content: 'Task definition family is required.' });
      return;
    }
    let parsed: EcsContainerDefinition[];
    try {
      const raw = JSON.parse(tdContainersJson);
      if (!Array.isArray(raw) || raw.length === 0) {
        setTdJsonError('Container definitions must be a non-empty JSON array.');
        return;
      }
      parsed = raw as EcsContainerDefinition[];
      setTdJsonError(null);
    } catch (e: unknown) {
      setTdJsonError(`Invalid JSON: ${getErrorMessage(e, 'Invalid JSON syntax.')}`);
      return;
    }
    const compat: string[] = [];
    if (tdCompatFargate) compat.push('FARGATE');
    if (tdCompatEc2) compat.push('EC2');
    if (compat.length === 0) compat.push('FARGATE');

    setSubmitting(true);
    setDenied(null);
    try {
      const payload: Record<string, unknown> = {
        family: tdFamily.trim(),
        cpu: tdCpu.trim() || '256',
        memory: tdMemory.trim() || '512',
        networkMode: tdNetworkMode,
        requiresCompatibilities: compat,
        containerDefinitions: parsed,
      };
      if (tdExecRole.trim()) payload.executionRoleArn = tdExecRole.trim();
      if (tdTaskRole.trim()) payload.taskRoleArn = tdTaskRole.trim();

      const created = await api.post<EcsTaskDefinition>('/api/services/ecs/task-definitions', payload);
      addFlash({
        type: 'success',
        content: `Registered ${created.family}:${created.revision}.`,
      });
      setRegisterTdOpen(false);
      setTdFamily('');
      setTdExecRole('');
      setTdTaskRole('');
      bumpRefresh();
    } catch (e: unknown) {
      if (e instanceof ApiError && e.denied) {
        setRegisterTdOpen(false);
        setDenied(e.denied);
      } else {
        addFlash({
          type: 'error',
          header: 'Register task definition failed',
          content: getErrorMessage(e, 'Register task definition failed.'),
        });
      }
    } finally {
      setSubmitting(false);
    }
  };

  const handleDeregisterTd = async () => {
    if (!activeTd) return;
    setSubmitting(true);
    setDenied(null);
    try {
      await api.delete(
        `/api/services/ecs/task-definitions/${encodeURIComponent(`${activeTd.family}:${activeTd.revision}`)}`
      );
      addFlash({
        type: 'success',
        content: `Deregistered ${activeTd.family}:${activeTd.revision}.`,
      });
      setDeregisterOpen(false);
      setSelectedTds([]);
      bumpRefresh();
    } catch (e: unknown) {
      if (e instanceof ApiError && e.denied) {
        setDeregisterOpen(false);
        setDenied(e.denied);
      } else {
        addFlash({
          type: 'error',
          header: 'Deregister failed',
          content: getErrorMessage(e, 'Deregister failed.'),
        });
      }
    } finally {
      setSubmitting(false);
    }
  };

  if (mode === 'task-definitions') {
    return (
      <ContentLayout
        header={
          <Header
            variant="h1"
            description={`Region: ${region} • State & IAM role debugging simulation (no container execution)`}
            counter={`(${taskDefs.length})`}
            actions={
              <SpaceBetween direction="horizontal" size="xs">
                <Button onClick={loadMain} loading={loading}>
                  Refresh
                </Button>
                <Button disabled={!activeTd} onClick={() => setDeregisterOpen(true)}>
                  Deregister
                </Button>
                <Button
                  variant="primary"
                  onClick={() => {
                    setTdJsonError(null);
                    setRegisterTdOpen(true);
                  }}
                >
                  Register task definition
                </Button>
              </SpaceBetween>
            }
          >
            <span className="sim-service-heading">
              <ServiceIcon serviceId="ecs" size={26} />
              <span>Task definitions</span>
              <Badge color="blue">Modeled</Badge>
            </span>
          </Header>
        }
      >
        <SpaceBetween size="l">
          <Alert type="info" header="Modeled simulation — no real container execution">
            Register and inspect task definitions, <code>executionRoleArn</code>, and{' '}
            <code>taskRoleArn</code> references locally. Containers are not executed.
          </Alert>

          {denied && <AccessDeniedAlert denied={denied} />}

          <Table
            loading={loading}
            loadingText="Loading task definitions..."
            selectionType="single"
            selectedItems={selectedTds}
            onSelectionChange={({ detail: d }) => setSelectedTds(d.selectedItems)}
            trackBy="taskDefinitionArn"
            items={filteredTds}
            empty={
              <Box textAlign="center" padding="l">
                <SpaceBetween size="s">
                  <b>No task definitions in {region}</b>
                  <Button variant="primary" onClick={() => setRegisterTdOpen(true)}>
                    Register task definition
                  </Button>
                </SpaceBetween>
              </Box>
            }
            filter={
              <TextFilter
                filteringText={filter}
                onChange={({ detail: d }) => setFilter(d.filteringText)}
                filteringPlaceholder="Filter by family or role ARN"
              />
            }
            columnDefinitions={[
              {
                id: 'family',
                header: 'Family:Revision',
                cell: (t) => <code>{`${t.family}:${t.revision}`}</code>,
                sortingField: 'family',
              },
              {
                id: 'status',
                header: 'Status',
                cell: (t) => (
                  <StatusIndicator type={t.status === 'ACTIVE' ? 'success' : 'stopped'}>
                    {t.status}
                  </StatusIndicator>
                ),
              },
              {
                id: 'compat',
                header: 'Compatibilities',
                cell: (t) => t.requiresCompatibilities.join(', ') || '—',
              },
              {
                id: 'resources',
                header: 'CPU / Memory',
                cell: (t) => `${t.cpu || '—'} / ${t.memory || '—'}`,
              },
              {
                id: 'execRole',
                header: 'Execution role ARN',
                cell: (t) => <code>{t.executionRoleArn || '—'}</code>,
              },
              {
                id: 'taskRole',
                header: 'Task role ARN',
                cell: (t) => <code>{t.taskRoleArn || '—'}</code>,
              },
            ]}
          />

          {activeTd && (
            <Container
              header={
                <Header variant="h2" description={activeTd.taskDefinitionArn}>
                  {activeTd.family}:{activeTd.revision}
                </Header>
              }
            >
              <SpaceBetween size="m">
                <KeyValuePairs
                  columns={3}
                  items={[
                    { label: 'Network mode', value: activeTd.networkMode },
                    { label: 'CPU / Memory', value: `${activeTd.cpu || '—'} / ${activeTd.memory || '—'}` },
                    { label: 'Execution role ARN', value: <code>{activeTd.executionRoleArn || '—'}</code> },
                    { label: 'Task role ARN', value: <code>{activeTd.taskRoleArn || '—'}</code> },
                    {
                      label: 'Compatibilities',
                      value: activeTd.requiresCompatibilities.join(', ') || '—',
                    },
                    { label: 'Registered', value: activeTd.registeredAt || '—' },
                  ]}
                />
                <Box>
                  <Box fontWeight="bold" fontSize="body-s" margin={{ bottom: 'xs' }}>
                    Container definitions (JSON)
                  </Box>
                  <pre className="sim-code-block">
                    {JSON.stringify(activeTd.containerDefinitions, null, 2)}
                  </pre>
                </Box>
              </SpaceBetween>
            </Container>
          )}
        </SpaceBetween>

        {/* Register Task Definition Modal */}
        <Modal
          size="large"
          visible={registerTdOpen}
          onDismiss={() => setRegisterTdOpen(false)}
          header="Register task definition"
          footer={
            <Box float="right">
              <SpaceBetween direction="horizontal" size="xs">
                <Button onClick={() => setRegisterTdOpen(false)}>Cancel</Button>
                <Button variant="primary" loading={submitting} onClick={handleRegisterTd}>
                  Register
                </Button>
              </SpaceBetween>
            </Box>
          }
        >
          <SpaceBetween size="m">
            <FormField label="Family">
              <Input
                value={tdFamily}
                onChange={({ detail: d }) => setTdFamily(d.value)}
                placeholder="web-api"
              />
            </FormField>
            <SpaceBetween direction="horizontal" size="m">
              <FormField label="CPU">
                <Input value={tdCpu} onChange={({ detail: d }) => setTdCpu(d.value)} />
              </FormField>
              <FormField label="Memory (MiB)">
                <Input value={tdMemory} onChange={({ detail: d }) => setTdMemory(d.value)} />
              </FormField>
              <FormField label="Network mode">
                <Select
                  selectedOption={{ label: tdNetworkMode, value: tdNetworkMode }}
                  onChange={({ detail: d }) => {
                    if (d.selectedOption.value) setTdNetworkMode(d.selectedOption.value);
                  }}
                  options={[
                    { label: 'awsvpc', value: 'awsvpc' },
                    { label: 'bridge', value: 'bridge' },
                    { label: 'host', value: 'host' },
                  ]}
                />
              </FormField>
            </SpaceBetween>
            <SpaceBetween direction="horizontal" size="m">
              <Checkbox
                checked={tdCompatFargate}
                onChange={({ detail: d }) => setTdCompatFargate(d.checked)}
              >
                FARGATE
              </Checkbox>
              <Checkbox
                checked={tdCompatEc2}
                onChange={({ detail: d }) => setTdCompatEc2(d.checked)}
              >
                EC2
              </Checkbox>
            </SpaceBetween>
            <FormField label="Execution role ARN (optional)">
              <Input
                value={tdExecRole}
                onChange={({ detail: d }) => setTdExecRole(d.value)}
                placeholder="arn:aws:iam::123456789012:role/ecsTaskExecutionRole"
              />
            </FormField>
            <FormField label="Task role ARN (optional)">
              <Input
                value={tdTaskRole}
                onChange={({ detail: d }) => setTdTaskRole(d.value)}
                placeholder="arn:aws:iam::123456789012:role/appTaskRole"
              />
            </FormField>
            <SpaceBetween size="xs">
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <Box fontWeight="bold" fontSize="body-s">
                  Container definitions (JSON array)
                </Box>
                <Button
                  variant="inline-link"
                  onClick={() => {
                    try {
                      setTdContainersJson(JSON.stringify(JSON.parse(tdContainersJson), null, 2));
                      setTdJsonError(null);
                    } catch (e: unknown) {
                      setTdJsonError(`Invalid JSON: ${getErrorMessage(e, 'Invalid JSON syntax.')}`);
                    }
                  }}
                >
                  Format JSON
                </Button>
              </div>
              <Suspense
                fallback={
                  <Box padding="l" textAlign="center">
                    <Spinner /> Loading JSON editor...
                  </Box>
                }
              >
                <LazyAceEditor
                  value={tdContainersJson}
                  onChange={setTdContainersJson}
                  dark={themeMode === Mode.Dark}
                  height="240px"
                />
              </Suspense>
              {tdJsonError && (
                <Alert type="error" header="JSON Validation Error">
                  {tdJsonError}
                </Alert>
              )}
            </SpaceBetween>
          </SpaceBetween>
        </Modal>

        {/* Deregister Modal */}
        <Modal
          visible={deregisterOpen}
          onDismiss={() => setDeregisterOpen(false)}
          header="Deregister task definition"
          footer={
            <Box float="right">
              <SpaceBetween direction="horizontal" size="xs">
                <Button onClick={() => setDeregisterOpen(false)}>Cancel</Button>
                <Button variant="primary" loading={submitting} onClick={handleDeregisterTd}>
                  Deregister
                </Button>
              </SpaceBetween>
            </Box>
          }
        >
          <Box>
            Deregister{' '}
            <strong>
              {activeTd ? `${activeTd.family}:${activeTd.revision}` : ''}
            </strong>
            ?
          </Box>
        </Modal>
      </ContentLayout>
    );
  }

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} • Cluster/service/task state & IAM role debugging (no real container execution)`}
          counter={`(${clusters.length})`}
          actions={
            <SpaceBetween direction="horizontal" size="xs">
              <Button onClick={loadMain} loading={loading}>
                Refresh
              </Button>
              <Button disabled={!activeCluster} onClick={() => setDeleteClusterOpen(true)}>
                Delete cluster
              </Button>
              <Button
                variant="primary"
                wrapText={false}
                onClick={() => navigate('/ecs/clusters/create')}
              >
                Create cluster
              </Button>
            </SpaceBetween>
          }
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="ecs" size={26} />
            <span>Clusters</span>
            <Badge color="blue">Modeled</Badge>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="l">
        <Alert type="info" header="Modeled simulation — no real container execution">
          ECS clusters, services, tasks, and task definitions are simulated locally for IAM policy
          and role debugging (<code>executionRoleArn</code> / <code>taskRoleArn</code>). No Docker
          containers are executed. Moto advances task lifecycle state automatically on reads (e.g.,{' '}
          <code>PENDING</code> → <code>RUNNING</code>).
        </Alert>

        {denied && <AccessDeniedAlert denied={denied} />}

        <Table
          loading={loading}
          loadingText="Loading clusters..."
          selectionType="single"
          selectedItems={selectedClusters}
          onSelectionChange={({ detail: d }) => {
            setSelectedClusterCtx(currentCtx);
            setSelectedClusters(d.selectedItems);
          }}
          trackBy="clusterName"
          items={filteredClusters}
          empty={
            <Box textAlign="center" padding="l">
              <SpaceBetween size="s">
                <b>No ECS clusters in {region}</b>
                <Button
                  variant="primary"
                  wrapText={false}
                  onClick={() => navigate('/ecs/clusters/create')}
                >
                  Create cluster
                </Button>
              </SpaceBetween>
            </Box>
          }
          filter={
            <TextFilter
              filteringText={filter}
              onChange={({ detail: d }) => setFilter(d.filteringText)}
              filteringPlaceholder="Filter clusters"
            />
          }
          columnDefinitions={[
            {
              id: 'name',
              header: 'Cluster name',
              cell: (c) => <code>{c.clusterName}</code>,
              sortingField: 'clusterName',
            },
            {
              id: 'status',
              header: 'Status',
              cell: (c) => (
                <StatusIndicator type={c.status === 'ACTIVE' ? 'success' : 'stopped'}>
                  {c.status}
                </StatusIndicator>
              ),
            },
            {
              id: 'services',
              header: 'Active services',
              cell: (c) => c.activeServicesCount,
            },
            {
              id: 'runningTasks',
              header: 'Running tasks',
              cell: (c) => c.runningTasksCount,
            },
            {
              id: 'pendingTasks',
              header: 'Pending tasks',
              cell: (c) => c.pendingTasksCount,
            },
            {
              id: 'cap',
              header: 'Capacity providers',
              cell: (c) => c.capacityProviders.join(', ') || '—',
            },
          ]}
        />

        {activeCluster && (
          <Container
            header={
              <Header variant="h2" description={activeCluster.clusterArn}>
                Cluster: {activeCluster.clusterName}
              </Header>
            }
          >
            <Tabs
              activeTabId={clusterTab}
              onChange={({ detail: d }) => setClusterTab(d.activeTabId)}
              tabs={[
                {
                  id: 'services',
                  label: `Services (${services.length})`,
                  content: (
                    <Table
                      loading={loadingDetail}
                      selectionType="single"
                      selectedItems={selectedServices}
                      onSelectionChange={({ detail: d }) => setSelectedServices(d.selectedItems)}
                      trackBy="serviceName"
                      items={services}
                      empty={
                        <Box textAlign="center" padding="m">
                          No services in {activeCluster.clusterName}
                        </Box>
                      }
                      header={
                        <Header
                          variant="h3"
                          actions={
                            <SpaceBetween direction="horizontal" size="xs">
                              <Button
                                onClick={() => loadClusterDetail(activeCluster.clusterName)}
                                loading={loadingDetail}
                              >
                                Refresh
                              </Button>
                              <Button
                                disabled={selectedServices.length !== 1}
                                onClick={() => {
                                  setUpdateSvcDesired(String(selectedServices[0].desiredCount));
                                  setUpdateSvcOpen(true);
                                }}
                              >
                                Update desired count
                              </Button>
                              <Button
                                disabled={selectedServices.length !== 1}
                                onClick={() => setDeleteSvcOpen(true)}
                              >
                                Delete
                              </Button>
                              <Button
                                variant="primary"
                                onClick={() => {
                                  setNewSvcTd(taskDefs[0]?.taskDefinitionArn || '');
                                  setCreateSvcOpen(true);
                                }}
                              >
                                Create service
                              </Button>
                            </SpaceBetween>
                          }
                        >
                          Services
                        </Header>
                      }
                      columnDefinitions={[
                        { id: 'name', header: 'Service name', cell: (s) => s.serviceName },
                        {
                          id: 'status',
                          header: 'Status',
                          cell: (s) => (
                            <StatusIndicator type={s.status === 'ACTIVE' ? 'success' : 'stopped'}>
                              {s.status}
                            </StatusIndicator>
                          ),
                        },
                        {
                          id: 'td',
                          header: 'Task definition',
                          cell: (s) => <code>{shortArn(s.taskDefinition)}</code>,
                        },
                        { id: 'launch', header: 'Launch type', cell: (s) => s.launchType },
                        {
                          id: 'counts',
                          header: 'Desired / Running / Pending',
                          cell: (s) => `${s.desiredCount} / ${s.runningCount} / ${s.pendingCount}`,
                        },
                      ]}
                    />
                  ),
                },
                {
                  id: 'tasks',
                  label: `Tasks (${tasks.length})`,
                  content: (
                    <Table
                      wrapLines
                      loading={loadingDetail}
                      selectionType="single"
                      selectedItems={selectedTasks}
                      onSelectionChange={({ detail: d }) => setSelectedTasks(d.selectedItems)}
                      trackBy="taskArn"
                      items={tasks}
                      empty={
                        <Box textAlign="center" padding="m">
                          No tasks in {activeCluster.clusterName}
                        </Box>
                      }
                      header={
                        <Header
                          variant="h3"
                          actions={
                            <SpaceBetween direction="horizontal" size="xs">
                              <Button
                                onClick={() => loadClusterDetail(activeCluster.clusterName)}
                                loading={loadingDetail}
                              >
                                Refresh
                              </Button>
                              <Button
                                disabled={selectedTasks.length !== 1}
                                onClick={handleStopTask}
                              >
                                Stop task
                              </Button>
                              <Button
                                variant="primary"
                                onClick={() => {
                                  setRunTaskTd(taskDefs[0]?.taskDefinitionArn || '');
                                  setRunTaskLaunchType('FARGATE');
                                  setRunTaskOpen(true);
                                }}
                              >
                                Run task
                              </Button>
                            </SpaceBetween>
                          }
                        >
                          Tasks
                        </Header>
                      }
                      columnDefinitions={[
                        {
                          id: 'id',
                          header: 'Task ID',
                          cell: (t) => <code>{shortArn(t.taskArn)}</code>,
                        },
                        {
                          id: 'status',
                          header: 'Last / Desired',
                          cell: (t) => (
                            <StatusIndicator
                              type={
                                t.lastStatus === 'RUNNING'
                                  ? 'success'
                                  : t.lastStatus === 'STOPPED'
                                  ? 'stopped'
                                  : 'in-progress'
                              }
                            >
                              {t.lastStatus} / {t.desiredStatus}
                            </StatusIndicator>
                          ),
                        },
                        { id: 'launch', header: 'Launch type', cell: (t) => t.launchType || '—' },
                        {
                          id: 'td',
                          header: 'Task definition',
                          cell: (t) => <code>{shortArn(t.taskDefinitionArn)}</code>,
                        },
                        {
                          id: 'execRole',
                          header: 'Execution role',
                          cell: (t) => {
                            const td =
                              tdByArn.get(t.taskDefinitionArn) ||
                              tdByArn.get(shortArn(t.taskDefinitionArn));
                            return td?.executionRoleArn ? (
                              <code title={td.executionRoleArn}>
                                {shortArn(td.executionRoleArn)}
                              </code>
                            ) : (
                              '—'
                            );
                          },
                        },
                        {
                          id: 'taskRole',
                          header: 'Task role',
                          cell: (t) => {
                            const td =
                              tdByArn.get(t.taskDefinitionArn) ||
                              tdByArn.get(shortArn(t.taskDefinitionArn));
                            return td?.taskRoleArn ? (
                              <code title={td.taskRoleArn}>{shortArn(td.taskRoleArn)}</code>
                            ) : (
                              '—'
                            );
                          },
                        },
                        {
                          id: 'reason',
                          header: 'Stopped reason',
                          cell: (t) => t.stoppedReason || '—',
                        },
                      ]}
                    />
                  ),
                },
              ]}
            />
          </Container>
        )}
      </SpaceBetween>

      {/* Delete Cluster Modal */}
      <Modal
        visible={deleteClusterOpen}
        onDismiss={() => setDeleteClusterOpen(false)}
        header="Delete cluster"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button onClick={() => setDeleteClusterOpen(false)}>Cancel</Button>
              <Button variant="primary" loading={submitting} onClick={handleDeleteCluster}>
                Delete
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <Box>
          Delete cluster <strong>{activeCluster?.clusterName}</strong>?
        </Box>
      </Modal>

      {/* Create Service Modal */}
      <Modal
        visible={createSvcOpen}
        onDismiss={() => setCreateSvcOpen(false)}
        header="Create service"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button onClick={() => setCreateSvcOpen(false)}>Cancel</Button>
              <Button variant="primary" loading={submitting} onClick={handleCreateService}>
                Create service
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="m">
          <FormField label="Service name">
            <Input
              value={newSvcName}
              onChange={({ detail: d }) => setNewSvcName(d.value)}
              placeholder="web-service"
            />
          </FormField>
          <FormField label="Task definition">
            {tdOptions.length > 0 ? (
              <Select
                selectedOption={tdOptions.find((o) => o.value === newSvcTd) || null}
                onChange={({ detail: d }) => {
                  if (d.selectedOption.value) setNewSvcTd(d.selectedOption.value);
                }}
                options={tdOptions}
                placeholder="Select task definition"
              />
            ) : (
              <Input
                value={newSvcTd}
                onChange={({ detail: d }) => setNewSvcTd(d.value)}
                placeholder="family:1"
              />
            )}
          </FormField>
          <FormField label="Desired count">
            <Input
              type="number"
              value={newSvcDesired}
              onChange={({ detail: d }) => setNewSvcDesired(d.value)}
            />
          </FormField>
          <FormField label="Launch type">
            <Select
              selectedOption={{ label: newSvcLaunchType, value: newSvcLaunchType }}
              onChange={({ detail: d }) => {
                if (d.selectedOption.value) setNewSvcLaunchType(d.selectedOption.value);
              }}
              options={[
                { label: 'FARGATE', value: 'FARGATE' },
                { label: 'EC2', value: 'EC2' },
              ]}
            />
          </FormField>
        </SpaceBetween>
      </Modal>

      {/* Update Service Modal */}
      <Modal
        visible={updateSvcOpen}
        onDismiss={() => setUpdateSvcOpen(false)}
        header="Update desired count"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button onClick={() => setUpdateSvcOpen(false)}>Cancel</Button>
              <Button
                variant="primary"
                disabled={updateSvcDesired.trim() === ''}
                loading={submitting}
                onClick={handleUpdateService}
              >
                Update
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <FormField label={`Desired count for ${selectedServices[0]?.serviceName || ''}`}>
          <Input
            type="number"
            value={updateSvcDesired}
            onChange={({ detail: d }) => setUpdateSvcDesired(d.value)}
          />
        </FormField>
      </Modal>

      {/* Delete Service Modal */}
      <Modal
        visible={deleteSvcOpen}
        onDismiss={() => setDeleteSvcOpen(false)}
        header="Delete service"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button onClick={() => setDeleteSvcOpen(false)}>Cancel</Button>
              <Button variant="primary" loading={submitting} onClick={handleDeleteService}>
                Delete
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <Box>
          Delete service <strong>{selectedServices[0]?.serviceName}</strong> (force)?
        </Box>
      </Modal>

      {/* Run Task Modal */}
      <Modal
        visible={runTaskOpen}
        onDismiss={() => setRunTaskOpen(false)}
        header="Run task"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button onClick={() => setRunTaskOpen(false)}>Cancel</Button>
              <Button variant="primary" loading={submitting} onClick={handleRunTask}>
                Run task
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="m">
          <FormField label="Task definition">
            {tdOptions.length > 0 ? (
              <Select
                selectedOption={tdOptions.find((o) => o.value === runTaskTd) || null}
                onChange={({ detail: d }) => {
                  if (d.selectedOption.value) setRunTaskTd(d.selectedOption.value);
                }}
                options={tdOptions}
                placeholder="Select task definition"
              />
            ) : (
              <Input
                value={runTaskTd}
                onChange={({ detail: d }) => setRunTaskTd(d.value)}
                placeholder="family:1"
              />
            )}
          </FormField>
          <FormField label="Launch type">
            <Select
              selectedOption={{ label: runTaskLaunchType, value: runTaskLaunchType }}
              onChange={({ detail: d }) => {
                if (d.selectedOption.value) setRunTaskLaunchType(d.selectedOption.value);
              }}
              options={[
                { label: 'FARGATE', value: 'FARGATE' },
                { label: 'EC2', value: 'EC2' },
              ]}
            />
          </FormField>
          <FormField label="Count">
            <Input
              type="number"
              value={runTaskCount}
              onChange={({ detail: d }) => setRunTaskCount(d.value)}
            />
          </FormField>
          <FormField label="Subnets (optional, comma-separated)">
            <Input
              value={runTaskSubnets}
              onChange={({ detail: d }) => setRunTaskSubnets(d.value)}
              placeholder="Auto-picks first subnet for Fargate if blank"
            />
          </FormField>
          <FormField label="Assign public IP">
            <Select
              selectedOption={{ label: runTaskPublicIp, value: runTaskPublicIp }}
              onChange={({ detail: d }) => {
                if (d.selectedOption.value) setRunTaskPublicIp(d.selectedOption.value);
              }}
              options={[
                { label: 'DISABLED', value: 'DISABLED' },
                { label: 'ENABLED', value: 'ENABLED' },
              ]}
            />
          </FormField>
        </SpaceBetween>
      </Modal>
    </ContentLayout>
  );
}
