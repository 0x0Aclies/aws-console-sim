import React, { Suspense, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Checkbox from '@cloudscape-design/components/checkbox';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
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
import { useNavigate, useParams, useSearchParams } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type {
  AccessDeniedDetail,
  CfnStackDetail,
  CfnStackSummary,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';
import CfnChangeSetsTab from './CfnChangeSetsTab';

const LazyAceEditor = React.lazy(() => import('../../components/AceEditorInner'));

function getErrorMessage(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message) return err.message;
  return fallback;
}

function formatDate(iso: string | null): string {
  if (!iso) return '—';
  try {
    return new Date(iso).toLocaleString();
  } catch {
    return iso;
  }
}

function stackStatusIndicator(status: string) {
  if (status.endsWith('_COMPLETE') && !status.includes('DELETE') && !status.includes('ROLLBACK')) {
    return <StatusIndicator type="success">{status}</StatusIndicator>;
  }
  if (status.includes('FAILED') || status.includes('ROLLBACK')) {
    return <StatusIndicator type="error">{status}</StatusIndicator>;
  }
  if (status.includes('DELETE_COMPLETE')) {
    return <StatusIndicator type="stopped">{status}</StatusIndicator>;
  }
  return <StatusIndicator type="in-progress">{status}</StatusIndicator>;
}

const DEFAULT_UPDATE_TEMPLATE = `AWSTemplateFormatVersion: '2010-09-09'
Description: Updated synthetic stack template
Resources:
  AppBucket:
    Type: AWS::S3::Bucket
    Properties:
      Tags:
        - Key: UpdatedBy
          Value: CloudFormationSim
Outputs:
  BucketName:
    Value: !Ref AppBucket
`;

export default function CloudFormationPage() {
  const { name } = useParams();
  const [searchParams] = useSearchParams();
  const stackIdParam = searchParams.get('stackId') || '';
  const navigate = useNavigate();
  const { region, mode, activePrincipal, refreshNonce, bumpRefresh, addFlash } = useConsole();

  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  // List state
  const [stacks, setStacks] = useState<CfnStackSummary[]>([]);
  const [statusFilter, setStatusFilter] = useState<'active' | 'all' | 'deleted'>('active');
  const [textFilter, setTextFilter] = useState('');
  const [selected, setSelected] = useState<CfnStackSummary[]>([]);

  // Detail state
  const [detail, setDetail] = useState<CfnStackDetail | null>(null);
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [deleteTargetName, setDeleteTargetName] = useState('');
  const [deleting, setDeleting] = useState(false);

  // Update stack modal
  const [updateOpen, setUpdateOpen] = useState(false);
  const [updateTemplate, setUpdateTemplate] = useState(DEFAULT_UPDATE_TEMPLATE);
  const [capIam, setCapIam] = useState(true);
  const [updateError, setUpdateError] = useState<string | null>(null);
  const [updating, setUpdating] = useState(false);

  const reqRef = useRef(0);
  const contextGenRef = useRef(0);

  // Clear state cleanly on region or principal change
  useEffect(() => {
    contextGenRef.current += 1;
    reqRef.current += 1;
    setStacks([]);
    setSelected([]);
    setDetail(null);
    setDenied(null);
    setLoadError(null);
    setLoading(false);
    setDeleteOpen(false);
    setDeleting(false);
    setUpdateOpen(false);
    setUpdateError(null);
    setUpdating(false);
  }, [region, activePrincipal.arn]);

  const loadList = useCallback(
    async (overrideStatus?: 'active' | 'all' | 'deleted') => {
      const reqId = ++reqRef.current;
      setDenied(null);
      setLoadError(null);
      setLoading(true);
      const st = overrideStatus || statusFilter;
      try {
        const res = await api.get<{ stacks: CfnStackSummary[] }>(
          `/api/services/cloudformation/stacks?status=${st}`
        );
        if (reqId !== reqRef.current) return;
        setStacks(res.stacks || []);
        setSelected((prev) =>
          prev.filter((p) => (res.stacks || []).some((s) => s.stackId === p.stackId))
        );
      } catch (e: unknown) {
        if (reqId !== reqRef.current) return;
        setStacks([]);
        if (e instanceof ApiError && e.denied) setDenied(e.denied);
        else setLoadError(getErrorMessage(e, 'Failed to load CloudFormation stacks.'));
      } finally {
        if (reqId === reqRef.current) setLoading(false);
      }
    },
    [statusFilter]
  );

  const loadDetail = useCallback(async (stackName: string, stackId?: string) => {
    const reqId = ++reqRef.current;
    setDenied(null);
    setLoadError(null);
    setDetail(null);
    setLoading(true);
    const qs = stackId ? `?stackId=${encodeURIComponent(stackId)}` : '';
    try {
      const res = await api.get<CfnStackDetail>(
        `/api/services/cloudformation/stacks/${encodeURIComponent(stackName)}${qs}`
      );
      if (reqId !== reqRef.current) return;
      setDetail(res);
    } catch (e: unknown) {
      if (reqId !== reqRef.current) return;
      setDetail(null);
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else setLoadError(getErrorMessage(e, 'Failed to load stack details.'));
    } finally {
      if (reqId === reqRef.current) setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (name) {
      void loadDetail(decodeURIComponent(name), stackIdParam || undefined);
    } else {
      void loadList();
    }
  }, [name, stackIdParam, region, activePrincipal.arn, statusFilter, refreshNonce, loadDetail, loadList]);

  const filteredStacks = useMemo(() => {
    const q = textFilter.trim().toLowerCase();
    if (!q) return stacks;
    return stacks.filter(
      (s) =>
        s.stackName.toLowerCase().includes(q) ||
        s.description.toLowerCase().includes(q) ||
        s.stackStatus.toLowerCase().includes(q)
    );
  }, [stacks, textFilter]);

  const isJsonTemplate = updateTemplate.trim().startsWith('{');

  const handleDeleteStack = async (stackNameToDelete: string) => {
    const ctxGen = contextGenRef.current;
    setDenied(null);
    setDeleting(true);
    try {
      await api.delete(
        `/api/services/cloudformation/stacks/${encodeURIComponent(stackNameToDelete)}`
      );
      if (ctxGen !== contextGenRef.current) return;
      addFlash({
        type: 'success',
        header: 'Stack deleted',
        content: `Deleted stack ${stackNameToDelete}.`,
      });
      setDeleteOpen(false);
      setSelected([]);
      bumpRefresh();
      if (name) navigate('/cloudformation/stacks');
    } catch (e: unknown) {
      if (ctxGen !== contextGenRef.current) return;
      setDeleteOpen(false);
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else addFlash({ type: 'error', content: getErrorMessage(e, 'Failed to delete stack.') });
    } finally {
      if (ctxGen === contextGenRef.current) setDeleting(false);
    }
  };

  const handleTabDenied = useCallback((d: AccessDeniedDetail) => {
    setDenied(d);
  }, []);

  // DETAIL VIEW
  if (name) {
    const decodedName = decodeURIComponent(name);
    return (
      <ContentLayout
        header={
          <Header
            variant="h1"
            description={detail?.description || `Stack in ${region}`}
            actions={
              <SpaceBetween direction="horizontal" size="xs">
                <Button onClick={() => navigate('/cloudformation/stacks')}>Back to stacks</Button>
                <Button
                  iconName="refresh"
                  ariaLabel="Refresh stack"
                  onClick={() => loadDetail(decodedName, stackIdParam || undefined)}
                />
                <Button
                  onClick={() => {
                    setUpdateError(null);
                    setUpdateOpen(true);
                  }}
                >
                  Update stack
                </Button>
                <Button
                  variant="primary"
                  onClick={() => {
                    setDeleteTargetName(decodedName);
                    setDeleteOpen(true);
                  }}
                >
                  Delete stack
                </Button>
              </SpaceBetween>
            }
          >
            <span className="sim-service-heading">
              <ServiceIcon serviceId="cloudformation" size={28} />
              <span>{decodedName}</span>
              {detail && stackStatusIndicator(detail.stackStatus)}
            </span>
          </Header>
        }
      >
        <SpaceBetween size="m">
          {denied && <AccessDeniedAlert denied={denied} />}
          {loadError && (
            <Alert type="error" header="Failed to load stack">
              {loadError}
            </Alert>
          )}
          {loading && !detail && !denied && !loadError && (
            <Box padding="l" textAlign="center">
              <Spinner /> Loading stack details...
            </Box>
          )}

          {detail && (
            <Tabs
              tabs={[
                {
                  id: 'info',
                  label: 'Stack info',
                  content: (
                    <Container header={<Header variant="h2">Overview</Header>}>
                      <KeyValuePairs
                        columns={2}
                        items={[
                          { label: 'Stack name', value: detail.stackName },
                          { label: 'Stack ID', value: <code>{detail.stackId}</code> },
                          { label: 'Status', value: stackStatusIndicator(detail.stackStatus) },
                          { label: 'Description', value: detail.description || '—' },
                          { label: 'Created time', value: formatDate(detail.creationTime) },
                          { label: 'Last updated', value: formatDate(detail.lastUpdatedTime) },
                          {
                            label: 'Rollback disabled',
                            value: detail.disableRollback ? 'Yes' : 'No',
                          },
                          {
                            label: 'Termination protection',
                            value: detail.enableTerminationProtection ? 'Enabled' : 'Disabled',
                          },
                        ]}
                      />
                    </Container>
                  ),
                },
                {
                  id: 'events',
                  label: `Events (${detail.events.length})`,
                  content: (
                    <Table
                      trackBy="eventId"
                      items={detail.events}
                      columnDefinitions={[
                        { id: 'ts', header: 'Timestamp', cell: (e) => formatDate(e.timestamp) },
                        { id: 'logical', header: 'Logical ID', cell: (e) => <code>{e.logicalResourceId}</code> },
                        { id: 'status', header: 'Status', cell: (e) => stackStatusIndicator(e.resourceStatus) },
                        { id: 'type', header: 'Type', cell: (e) => <code>{e.resourceType}</code> },
                        { id: 'reason', header: 'Status reason', cell: (e) => e.resourceStatusReason || '—' },
                      ]}
                      empty="No stack events recorded."
                    />
                  ),
                },
                {
                  id: 'resources',
                  label: `Resources (${detail.resources.length})`,
                  content: (
                    <Table
                      trackBy="logicalResourceId"
                      items={detail.resources}
                      columnDefinitions={[
                        { id: 'logical', header: 'Logical ID', cell: (r) => <strong>{r.logicalResourceId}</strong> },
                        { id: 'physical', header: 'Physical ID', cell: (r) => <code>{r.physicalResourceId}</code> },
                        { id: 'type', header: 'Type', cell: (r) => <Badge color="grey">{r.resourceType}</Badge> },
                        { id: 'status', header: 'Status', cell: (r) => stackStatusIndicator(r.resourceStatus) },
                        { id: 'ts', header: 'Updated', cell: (r) => formatDate(r.timestamp) },
                      ]}
                      empty="No resources in this stack."
                    />
                  ),
                },
                {
                  id: 'outputs',
                  label: `Outputs (${detail.outputs.length})`,
                  content: (
                    <Table
                      trackBy="outputKey"
                      items={detail.outputs}
                      columnDefinitions={[
                        { id: 'key', header: 'Key', cell: (o) => <code>{o.outputKey}</code> },
                        { id: 'val', header: 'Value', cell: (o) => <code>{o.outputValue}</code> },
                        { id: 'desc', header: 'Description', cell: (o) => o.description || '—' },
                        { id: 'exp', header: 'Export name', cell: (o) => o.exportName || '—' },
                      ]}
                      empty="No outputs declared by this template."
                    />
                  ),
                },
                {
                  id: 'parameters',
                  label: `Parameters (${detail.parameters.length})`,
                  content: (
                    <Table
                      trackBy="parameterKey"
                      items={detail.parameters}
                      columnDefinitions={[
                        { id: 'key', header: 'Key', cell: (p) => <code>{p.parameterKey}</code> },
                        { id: 'val', header: 'Value', cell: (p) => <code>{p.parameterValue}</code> },
                      ]}
                      empty="No parameters specified for this stack."
                    />
                  ),
                },
                {
                  id: 'change-sets',
                  label: 'Change sets',
                  content: (
                    <CfnChangeSetsTab
                      stackName={decodedName}
                      onExecuted={() => {
                        void loadDetail(decodedName, stackIdParam || undefined);
                      }}
                      onDenied={handleTabDenied}
                    />
                  ),
                },
              ]}
            />
          )}
        </SpaceBetween>

        <Modal
          visible={updateOpen}
          onDismiss={() => {
            setUpdateOpen(false);
            setUpdateError(null);
          }}
          size="large"
          header={`Update stack: ${decodedName}`}
          footer={
            <Box float="right">
              <SpaceBetween direction="horizontal" size="xs">
                <Button
                  variant="link"
                  onClick={() => {
                    setUpdateOpen(false);
                    setUpdateError(null);
                  }}
                >
                  Cancel
                </Button>
                <Button
                  variant="primary"
                  loading={updating}
                  onClick={async () => {
                    const ctxGen = contextGenRef.current;
                    setDenied(null);
                    setUpdateError(null);
                    setUpdating(true);
                    try {
                      await api.put(
                        `/api/services/cloudformation/stacks/${encodeURIComponent(decodedName)}`,
                        {
                          templateBody: updateTemplate,
                          capabilities: capIam ? ['CAPABILITY_NAMED_IAM'] : [],
                        }
                      );
                      if (ctxGen !== contextGenRef.current) return;
                      addFlash({
                        type: 'success',
                        header: 'Stack updated',
                        content: `Updated ${decodedName}.`,
                      });
                      setUpdateOpen(false);
                      void loadDetail(decodedName, stackIdParam || undefined);
                    } catch (e: unknown) {
                      if (ctxGen !== contextGenRef.current) return;
                      if (e instanceof ApiError && e.status === 403) {
                        setUpdateOpen(false);
                        if (e.denied) setDenied(e.denied);
                        else addFlash({ type: 'error', content: e.message });
                      } else {
                        setUpdateError(getErrorMessage(e, 'Failed to update stack.'));
                      }
                    } finally {
                      if (ctxGen === contextGenRef.current) setUpdating(false);
                    }
                  }}
                >
                  Submit update
                </Button>
              </SpaceBetween>
            </Box>
          }
        >
          <SpaceBetween size="m">
            {updateError && (
              <Alert type="error" header="Could not update stack">
                {updateError}
              </Alert>
            )}
            <FormField label="Replacement template (YAML or JSON)">
              <Suspense
                fallback={
                  <Box padding="l" textAlign="center">
                    <Spinner /> Loading template editor...
                  </Box>
                }
              >
                <LazyAceEditor
                  value={updateTemplate}
                  onChange={(val) => {
                    setUpdateTemplate(val);
                    if (updateError) setUpdateError(null);
                  }}
                  language={isJsonTemplate ? 'json' : 'yaml'}
                  dark={mode === Mode.Dark}
                  height="320px"
                />
              </Suspense>
            </FormField>
            <Checkbox checked={capIam} onChange={({ detail }) => setCapIam(detail.checked)}>
              Acknowledge CAPABILITY_NAMED_IAM
            </Checkbox>
          </SpaceBetween>
        </Modal>

        <Modal
          visible={deleteOpen}
          onDismiss={() => setDeleteOpen(false)}
          header={`Delete stack ${deleteTargetName}?`}
          footer={
            <Box float="right">
              <SpaceBetween direction="horizontal" size="xs">
                <Button variant="link" onClick={() => setDeleteOpen(false)}>Cancel</Button>
                <Button
                  variant="primary"
                  loading={deleting}
                  onClick={() => void handleDeleteStack(deleteTargetName)}
                >
                  Delete stack
                </Button>
              </SpaceBetween>
            </Box>
          }
        >
          <Box>
            This removes stack <code>{deleteTargetName}</code> and all provisioned Moto resources owned by it.
          </Box>
        </Modal>
      </ContentLayout>
    );
  }

  // LIST VIEW
  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Validate YAML/JSON templates and manage Infrastructure as Code stacks backed by Moto.`}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="cloudformation" size={28} />
            <span>Stacks</span>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="m">
        {denied && <AccessDeniedAlert denied={denied} />}
        {loadError && (
          <Alert type="error" header="Failed to load stacks">
            {loadError}
          </Alert>
        )}

        <Table
          selectionType="multi"
          selectedItems={selected}
          onSelectionChange={({ detail }) => setSelected(detail.selectedItems)}
          trackBy="stackId"
          loading={loading}
          loadingText="Loading stacks..."
          header={
            <Header
              variant="h2"
              counter={
                selected.length
                  ? `(${selected.length}/${stacks.length})`
                  : `(${stacks.length})`
              }
              actions={
                <SpaceBetween direction="horizontal" size="xs">
                  <Button
                    iconName="refresh"
                    ariaLabel="Refresh stacks"
                    loading={loading}
                    onClick={() => void loadList()}
                  />
                  <Button
                    wrapText={false}
                    disabled={selected.length !== 1}
                    onClick={() => {
                      if (selected[0]) {
                        setDeleteTargetName(selected[0].stackName);
                        setDeleteOpen(true);
                      }
                    }}
                  >
                    Delete stack
                  </Button>
                  <Button
                    variant="primary"
                    wrapText={false}
                    onClick={() => navigate('/cloudformation/stacks/create')}
                  >
                    Create stack
                  </Button>
                </SpaceBetween>
              }
            >
              Stacks
            </Header>
          }
          filter={
            <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', alignItems: 'center' }}>
              <div style={{ flex: 1, minWidth: 220 }}>
                <TextFilter
                  filteringText={textFilter}
                  onChange={({ detail }) => setTextFilter(detail.filteringText)}
                  filteringPlaceholder="Filter stacks by name or description"
                />
              </div>
              <div style={{ minWidth: 180 }}>
                <Select
                  selectedOption={{ label: `Status: ${statusFilter}`, value: statusFilter }}
                  onChange={({ detail }) => {
                    const next = (detail.selectedOption.value || 'active') as 'active' | 'all' | 'deleted';
                    setStatusFilter(next);
                  }}
                  options={[
                    { label: 'Status: active', value: 'active' },
                    { label: 'Status: all', value: 'all' },
                    { label: 'Status: deleted', value: 'deleted' },
                  ]}
                />
              </div>
            </div>
          }
          items={filteredStacks}
          columnDefinitions={[
            {
              id: 'name',
              header: 'Stack name',
              cell: (s) => (
                <button
                  type="button"
                  className="sim-underlined-link"
                  onClick={(e) => {
                    e.stopPropagation();
                    navigate(
                      `/cloudformation/stacks/${encodeURIComponent(s.stackName)}?stackId=${encodeURIComponent(s.stackId)}`
                    );
                  }}
                >
                  {s.stackName}
                </button>
              ),
            },
            { id: 'status', header: 'Status', cell: (s) => stackStatusIndicator(s.stackStatus) },
            { id: 'created', header: 'Created time', cell: (s) => formatDate(s.creationTime) },
            { id: 'desc', header: 'Description', cell: (s) => s.description || '—' },
          ]}
          empty={
            <div className="sim-empty-centered">
              <strong>No stacks</strong>
              <Box variant="small" color="text-body-secondary">
                Create a CloudFormation stack from a YAML or JSON template with live validation.
              </Box>
              <Button variant="primary" onClick={() => navigate('/cloudformation/stacks/create')}>
                Create stack
              </Button>
            </div>
          }
        />
      </SpaceBetween>

      <Modal
        visible={deleteOpen}
        onDismiss={() => setDeleteOpen(false)}
        header={`Delete stack ${deleteTargetName}?`}
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button variant="link" onClick={() => setDeleteOpen(false)}>Cancel</Button>
              <Button
                variant="primary"
                loading={deleting}
                onClick={() => void handleDeleteStack(deleteTargetName)}
              >
                Delete stack
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <Box>
          Delete stack <code>{deleteTargetName}</code> and its managed resources?
        </Box>
      </Modal>
    </ContentLayout>
  );
}
