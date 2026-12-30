import React, { Suspense, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Checkbox from '@cloudscape-design/components/checkbox';
import Container from '@cloudscape-design/components/container';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import KeyValuePairs from '@cloudscape-design/components/key-value-pairs';
import Modal from '@cloudscape-design/components/modal';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Spinner from '@cloudscape-design/components/spinner';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table from '@cloudscape-design/components/table';
import { Mode } from '@cloudscape-design/global-styles';
import { ApiError, api } from '../../api/client';
import type {
  AccessDeniedDetail,
  CfnChangeSetDetail,
  CfnChangeSetSummary,
  CfnChangeSetsListResponse,
} from '../../api/types';
import { useConsole } from '../../state/ConsoleContext';

const LazyAceEditor = React.lazy(() => import('../../components/AceEditorInner'));

const DEFAULT_CHANGESET_TEMPLATE = `AWSTemplateFormatVersion: '2010-09-09'
Description: Updated stack template previewed via change set
Resources:
  AppBucket:
    Type: AWS::S3::Bucket
    Properties:
      Tags:
        - Key: UpdatedBy
          Value: ChangeSet
`;

const CFN_NAME_REGEX = /^[a-zA-Z][-a-zA-Z0-9]{0,127}$/;
const MAX_TEMPLATE_BYTES = 256 * 1024;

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

function csStatusIndicator(status: string) {
  const upper = status.toUpperCase();
  if (upper.includes('COMPLETE') && !upper.includes('DELETE')) {
    return <StatusIndicator type="success">{status}</StatusIndicator>;
  }
  if (upper.includes('FAIL')) {
    return <StatusIndicator type="error">{status}</StatusIndicator>;
  }
  if (upper.includes('DELETE')) {
    return <StatusIndicator type="stopped">{status}</StatusIndicator>;
  }
  return <StatusIndicator type="in-progress">{status}</StatusIndicator>;
}

function actionBadge(action: string) {
  const upper = action.toUpperCase();
  if (upper === 'ADD') return <Badge color="green">Add</Badge>;
  if (upper === 'MODIFY') return <Badge color="blue">Modify</Badge>;
  if (upper === 'REMOVE') return <Badge color="red">Remove</Badge>;
  return <Badge color="grey">{action}</Badge>;
}

interface CfnChangeSetsTabProps {
  stackName: string;
  onExecuted: () => void;
  onDenied: (denied: AccessDeniedDetail) => void;
}

export default function CfnChangeSetsTab({
  stackName,
  onExecuted,
  onDenied,
}: CfnChangeSetsTabProps) {
  const { region, mode, activePrincipal, refreshNonce, addFlash } = useConsole();

  const [changeSets, setChangeSets] = useState<CfnChangeSetSummary[]>([]);
  const [selected, setSelected] = useState<CfnChangeSetSummary | null>(null);
  const [detail, setDetail] = useState<CfnChangeSetDetail | null>(null);

  const [loading, setLoading] = useState(false);
  const [auxLoading, setAuxLoading] = useState(false);
  const [listError, setListError] = useState<string | null>(null);
  const [detailError, setDetailError] = useState<string | null>(null);

  // Create change set modal
  const [createOpen, setCreateOpen] = useState(false);
  const [csName, setCsName] = useState('');
  const [csDesc, setCsDesc] = useState('');
  const [csTemplate, setCsTemplate] = useState(DEFAULT_CHANGESET_TEMPLATE);
  const [capIam, setCapIam] = useState(false);
  const [capNamedIam, setCapNamedIam] = useState(true);
  const [createError, setCreateError] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);

  // Execute / Delete modals
  const [executeTarget, setExecuteTarget] = useState<CfnChangeSetSummary | null>(null);
  const [executing, setExecuting] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<CfnChangeSetSummary | null>(null);
  const [deleting, setDeleting] = useState(false);

  const reqRef = useRef(0);
  const auxReqRef = useRef(0);
  const contextGenRef = useRef(0);

  // Clear state cleanly on stack, region, or principal change
  useEffect(() => {
    contextGenRef.current += 1;
    reqRef.current += 1;
    auxReqRef.current += 1;
    setChangeSets([]);
    setSelected(null);
    setDetail(null);
    setLoading(false);
    setAuxLoading(false);
    setListError(null);
    setDetailError(null);
    setCreateOpen(false);
    setCreateError(null);
    setCreating(false);
    setExecuteTarget(null);
    setExecuting(false);
    setDeleteTarget(null);
    setDeleting(false);
  }, [stackName, region, activePrincipal.arn]);

  const loadChangeSets = useCallback(
    async (autoSelectName?: string) => {
      const reqId = ++reqRef.current;
      setLoading(true);
      setListError(null);
      try {
        const res = await api.get<CfnChangeSetsListResponse>(
          `/api/services/cloudformation/stacks/${encodeURIComponent(stackName)}/change-sets`
        );
        if (reqId !== reqRef.current) return;
        const list = res.changeSets || [];
        setChangeSets(list);
        if (autoSelectName) {
          setSelected(list.find((c) => c.changeSetName === autoSelectName) || null);
        } else {
          setSelected((prev) => {
            if (!prev) return null;
            return list.find((c) => c.changeSetName === prev.changeSetName) || null;
          });
        }
      } catch (e: unknown) {
        if (reqId !== reqRef.current) return;
        setChangeSets([]);
        setSelected(null);
        setDetail(null);
        if (e instanceof ApiError && e.denied) {
          onDenied(e.denied);
        } else {
          setListError(getErrorMessage(e, 'Failed to load change sets.'));
        }
      } finally {
        if (reqId === reqRef.current) {
          setLoading(false);
        }
      }
    },
    [stackName, onDenied]
  );

  const loadChangeSetDetail = useCallback(
    async (changeSetName: string) => {
      const reqId = ++auxReqRef.current;
      setAuxLoading(true);
      setDetailError(null);
      try {
        const res = await api.get<CfnChangeSetDetail>(
          `/api/services/cloudformation/stacks/${encodeURIComponent(stackName)}/change-sets/${encodeURIComponent(changeSetName)}`
        );
        if (reqId !== auxReqRef.current) return;
        setDetail(res);
      } catch (e: unknown) {
        if (reqId !== auxReqRef.current) return;
        setDetail(null);
        if (e instanceof ApiError && e.denied) {
          onDenied(e.denied);
          setDetailError(`Access denied inspecting change set (${e.denied.code}).`);
        } else {
          setDetailError(getErrorMessage(e, 'Failed to inspect change set.'));
        }
      } finally {
        if (reqId === auxReqRef.current) {
          setAuxLoading(false);
        }
      }
    },
    [stackName, onDenied]
  );

  useEffect(() => {
    void loadChangeSets();
  }, [loadChangeSets, refreshNonce]);

  useEffect(() => {
    if (selected) {
      setDetail(null);
      setDetailError(null);
      void loadChangeSetDetail(selected.changeSetName);
    } else {
      auxReqRef.current += 1;
      setDetail(null);
      setDetailError(null);
      setAuxLoading(false);
    }
  }, [selected, loadChangeSetDetail]);

  const isJsonTemplate = csTemplate.trim().startsWith('{');
  const csTemplateBytes = useMemo(() => new Blob([csTemplate]).size, [csTemplate]);
  const csNameInlineError =
    csName.length > 0 && !CFN_NAME_REGEX.test(csName.trim())
      ? 'Must start with a letter, contain only letters, numbers, and hyphens, and be 1–128 characters.'
      : undefined;
  const csTemplateSizeError =
    csTemplateBytes > MAX_TEMPLATE_BYTES
      ? `Template body exceeds the 256 KiB limit (${csTemplateBytes.toLocaleString()} bytes).`
      : undefined;

  const handleCreate = async () => {
    const trimmedName = csName.trim();
    if (!trimmedName) {
      setCreateError('Change set name is required.');
      return;
    }
    if (!CFN_NAME_REGEX.test(trimmedName)) {
      setCreateError(
        'Change set name must start with a letter, contain only letters, numbers, and hyphens, and be 1–128 characters.'
      );
      return;
    }
    if (!csTemplate.trim()) {
      setCreateError('Template body is required.');
      return;
    }
    if (new Blob([csTemplate]).size > MAX_TEMPLATE_BYTES) {
      setCreateError('Template body must be 256 KiB (262,144 bytes) or smaller.');
      return;
    }
    const ctxGen = contextGenRef.current;
    setCreating(true);
    setCreateError(null);
    const capabilities = [
      ...(capIam ? ['CAPABILITY_IAM'] : []),
      ...(capNamedIam ? ['CAPABILITY_NAMED_IAM'] : []),
    ];
    try {
      await api.post(
        `/api/services/cloudformation/stacks/${encodeURIComponent(stackName)}/change-sets`,
        {
          changeSetName: trimmedName,
          description: csDesc.trim() || undefined,
          templateBody: csTemplate,
          capabilities,
        }
      );
      if (ctxGen !== contextGenRef.current) return;
      setCreateOpen(false);
      addFlash({
        type: 'success',
        header: 'Change set created',
        content: `Created change set ${trimmedName} for stack ${stackName}.`,
      });
      await loadChangeSets(trimmedName);
    } catch (e: unknown) {
      if (ctxGen !== contextGenRef.current) return;
      if (e instanceof ApiError && e.status === 403) {
        setCreateOpen(false);
        if (e.denied) onDenied(e.denied);
        else addFlash({ type: 'error', content: e.message });
      } else {
        setCreateError(getErrorMessage(e, 'Failed to create change set.'));
      }
    } finally {
      if (ctxGen === contextGenRef.current) {
        setCreating(false);
      }
    }
  };

  const handleExecute = async () => {
    if (!executeTarget) return;
    const ctxGen = contextGenRef.current;
    const targetName = executeTarget.changeSetName;
    setExecuting(true);
    try {
      await api.post(
        `/api/services/cloudformation/stacks/${encodeURIComponent(stackName)}/change-sets/${encodeURIComponent(targetName)}/execute`
      );
      if (ctxGen !== contextGenRef.current) return;
      setExecuteTarget(null);
      setSelected(null);
      setDetail(null);
      addFlash({
        type: 'success',
        header: 'Change set executed',
        content: `Executed change set ${targetName} on stack ${stackName}.`,
      });
      await loadChangeSets();
      onExecuted();
    } catch (e: unknown) {
      if (ctxGen !== contextGenRef.current) return;
      setExecuteTarget(null);
      if (e instanceof ApiError && e.denied) {
        onDenied(e.denied);
      } else {
        addFlash({
          type: 'error',
          header: 'Execute change set failed',
          content: getErrorMessage(e, 'Failed to execute change set.'),
        });
      }
    } finally {
      if (ctxGen === contextGenRef.current) {
        setExecuting(false);
      }
    }
  };

  const handleDelete = async () => {
    if (!deleteTarget) return;
    const ctxGen = contextGenRef.current;
    const targetName = deleteTarget.changeSetName;
    setDeleting(true);
    try {
      await api.delete(
        `/api/services/cloudformation/stacks/${encodeURIComponent(stackName)}/change-sets/${encodeURIComponent(targetName)}`
      );
      if (ctxGen !== contextGenRef.current) return;
      setDeleteTarget(null);
      setSelected(null);
      setDetail(null);
      addFlash({
        type: 'success',
        header: 'Change set deleted',
        content: `Deleted change set ${targetName}.`,
      });
      await loadChangeSets();
    } catch (e: unknown) {
      if (ctxGen !== contextGenRef.current) return;
      setDeleteTarget(null);
      if (e instanceof ApiError && e.denied) {
        onDenied(e.denied);
      } else {
        addFlash({
          type: 'error',
          header: 'Delete change set failed',
          content: getErrorMessage(e, 'Failed to delete change set.'),
        });
      }
    } finally {
      if (ctxGen === contextGenRef.current) {
        setDeleting(false);
      }
    }
  };

  return (
    <SpaceBetween size="m">
      {listError && (
        <Alert type="error" header="Failed to load change sets">
          {listError}
        </Alert>
      )}

      <Table
        selectionType="single"
        selectedItems={selected ? [selected] : []}
        onSelectionChange={({ detail: sel }) => setSelected(sel.selectedItems[0] || null)}
        trackBy="changeSetId"
        loading={loading}
        loadingText="Loading change sets..."
        wrapLines
        header={
          <Header
            variant="h2"
            counter={`(${changeSets.length})`}
            actions={
              <SpaceBetween direction="horizontal" size="xs">
                <Button
                  iconName="refresh"
                  ariaLabel="Refresh change sets"
                  loading={loading}
                  onClick={() => void loadChangeSets()}
                />
                <Button
                  wrapText={false}
                  disabled={!selected || selected.executionStatus.toUpperCase() !== 'AVAILABLE'}
                  onClick={() => {
                    if (selected) setExecuteTarget(selected);
                  }}
                >
                  Execute
                </Button>
                <Button
                  wrapText={false}
                  disabled={!selected}
                  onClick={() => {
                    if (selected) setDeleteTarget(selected);
                  }}
                >
                  Delete
                </Button>
                <Button
                  variant="primary"
                  wrapText={false}
                  onClick={() => {
                    setCsName('');
                    setCsDesc('');
                    setCsTemplate(DEFAULT_CHANGESET_TEMPLATE);
                    setCapIam(false);
                    setCapNamedIam(true);
                    setCreateError(null);
                    setCreateOpen(true);
                  }}
                >
                  Create change set
                </Button>
              </SpaceBetween>
            }
          >
            Change sets
          </Header>
        }
        items={changeSets}
        columnDefinitions={[
          {
            id: 'name',
            header: 'Change set name',
            cell: (cs) => <strong>{cs.changeSetName}</strong>,
          },
          {
            id: 'status',
            header: 'Status',
            width: 195,
            minWidth: 190,
            cell: (cs) => csStatusIndicator(cs.status),
          },
          {
            id: 'execStatus',
            header: 'Execution status',
            width: 145,
            cell: (cs) => (
              <Badge color={cs.executionStatus.toUpperCase() === 'AVAILABLE' ? 'green' : 'grey'}>
                {cs.executionStatus}
              </Badge>
            ),
          },
          {
            id: 'created',
            header: 'Created time',
            width: 175,
            cell: (cs) => formatDate(cs.creationTime),
          },
          {
            id: 'desc',
            header: 'Description',
            cell: (cs) => cs.description || cs.statusReason || '—',
          },
          {
            id: 'actions',
            header: 'Actions',
            width: 255,
            minWidth: 255,
            cell: (cs) => (
              <SpaceBetween direction="horizontal" size="xs">
                <Button
                  wrapText={false}
                  disabled={cs.executionStatus.toUpperCase() !== 'AVAILABLE'}
                  onClick={(e) => {
                    e.stopPropagation();
                    setExecuteTarget(cs);
                  }}
                >
                  Execute
                </Button>
                <Button
                  wrapText={false}
                  onClick={(e) => {
                    e.stopPropagation();
                    setDeleteTarget(cs);
                  }}
                >
                  Delete
                </Button>
              </SpaceBetween>
            ),
          },
        ]}
        empty={
          <div className="sim-empty-centered">
            <strong>No change sets</strong>
            <Box variant="small" color="text-body-secondary">
              Create a change set to preview resource additions, modifications, or removals before
              updating this stack.
            </Box>
          </div>
        }
      />

      <Container
        header={
          <Header
            variant="h2"
            description={
              selected
                ? selected.changeSetId
                : 'Select a change set above to inspect its resource diff.'
            }
            actions={
              selected ? (
                <Button
                  iconName="refresh"
                  ariaLabel="Refresh change set diff"
                  loading={auxLoading}
                  onClick={() => void loadChangeSetDetail(selected.changeSetName)}
                />
              ) : undefined
            }
          >
            {selected ? `${selected.changeSetName} — Changes` : 'Changes'}
          </Header>
        }
      >
        {!selected ? (
          <Box color="text-body-secondary">
            Select a change set from the table to inspect proposed resource changes.
          </Box>
        ) : detailError ? (
          <Alert type="error" header="Failed to load change set diff">
            {detailError}
          </Alert>
        ) : auxLoading && !detail ? (
          <Box padding="m" textAlign="center">
            <Spinner /> Loading change set diff...
          </Box>
        ) : detail ? (
          <SpaceBetween size="m">
            <KeyValuePairs
              columns={3}
              items={[
                { label: 'Status', value: csStatusIndicator(detail.status) },
                { label: 'Execution status', value: detail.executionStatus },
                { label: 'Status reason', value: detail.statusReason || '—' },
              ]}
            />
            <Table
              trackBy="logicalResourceId"
              wrapLines
              loading={auxLoading}
              items={detail.changes || []}
              columnDefinitions={[
                {
                  id: 'action',
                  header: 'Action',
                  width: 110,
                  cell: (c) => actionBadge(c.action),
                },
                {
                  id: 'logicalId',
                  header: 'Logical ID',
                  cell: (c) => <strong>{c.logicalResourceId}</strong>,
                },
                {
                  id: 'resourceType',
                  header: 'Resource type',
                  cell: (c) => <Badge color="grey">{c.resourceType}</Badge>,
                },
                {
                  id: 'physicalId',
                  header: 'Physical ID',
                  cell: (c) => (c.physicalResourceId ? <code>{c.physicalResourceId}</code> : '—'),
                },
                {
                  id: 'replacement',
                  header: 'Replacement',
                  width: 130,
                  cell: (c) =>
                    c.replacement === null || c.replacement === undefined
                      ? '—'
                      : String(c.replacement),
                },
              ]}
              empty="No resource changes detected in this change set."
            />
          </SpaceBetween>
        ) : null}
      </Container>

      {/* Create Change Set Modal */}
      <Modal
        visible={createOpen}
        onDismiss={() => setCreateOpen(false)}
        size="large"
        header={`Create change set for ${stackName}`}
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button variant="link" onClick={() => setCreateOpen(false)}>
                Cancel
              </Button>
              <Button
                variant="primary"
                loading={creating}
                onClick={() => void handleCreate()}
              >
                Create change set
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="m">
          {createError && (
            <Alert type="error" header="Could not create change set">
              {createError}
            </Alert>
          )}
          <FormField
            label="Change set name"
            constraintText="Must start with a letter and contain only letters, numbers, and hyphens (max 128 characters)."
            errorText={csNameInlineError}
          >
            <Input
              value={csName}
              onChange={({ detail: inp }) => {
                setCsName(inp.value);
                if (createError) setCreateError(null);
              }}
              placeholder="preview-bucket-tags"
            />
          </FormField>
          <FormField label="Description (optional)">
            <Input
              value={csDesc}
              onChange={({ detail: inp }) => setCsDesc(inp.value)}
              placeholder="Preview tag update before execution"
            />
          </FormField>
          <FormField
            label="Replacement template (YAML or JSON)"
            constraintText={`Maximum size: 256 KiB (current: ${csTemplateBytes.toLocaleString()} bytes).`}
            errorText={csTemplateSizeError}
            info={<Badge color="blue">{isJsonTemplate ? 'JSON' : 'YAML'}</Badge>}
          >
            <Suspense
              fallback={
                <Box padding="l" textAlign="center">
                  <Spinner /> Loading template editor...
                </Box>
              }
            >
              <LazyAceEditor
                value={csTemplate}
                onChange={(val) => {
                  setCsTemplate(val);
                  if (createError) setCreateError(null);
                }}
                language={isJsonTemplate ? 'json' : 'yaml'}
                dark={mode === Mode.Dark}
                height="280px"
              />
            </Suspense>
          </FormField>
          <SpaceBetween size="xs">
            <Checkbox checked={capIam} onChange={({ detail: cb }) => setCapIam(cb.checked)}>
              Acknowledge CAPABILITY_IAM
            </Checkbox>
            <Checkbox
              checked={capNamedIam}
              onChange={({ detail: cb }) => setCapNamedIam(cb.checked)}
            >
              Acknowledge CAPABILITY_NAMED_IAM
            </Checkbox>
          </SpaceBetween>
        </SpaceBetween>
      </Modal>

      {/* Execute Change Set Modal */}
      <Modal
        visible={Boolean(executeTarget)}
        onDismiss={() => setExecuteTarget(null)}
        header={`Execute change set ${executeTarget?.changeSetName || ''}?`}
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button variant="link" onClick={() => setExecuteTarget(null)}>
                Cancel
              </Button>
              <Button
                variant="primary"
                loading={executing}
                onClick={() => void handleExecute()}
              >
                Execute change set
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <Box>
          Apply the proposed changes in <code>{executeTarget?.changeSetName}</code> to stack{' '}
          <code>{stackName}</code>?
        </Box>
      </Modal>

      {/* Delete Change Set Modal */}
      <Modal
        visible={Boolean(deleteTarget)}
        onDismiss={() => setDeleteTarget(null)}
        header={`Delete change set ${deleteTarget?.changeSetName || ''}?`}
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button variant="link" onClick={() => setDeleteTarget(null)}>
                Cancel
              </Button>
              <Button
                variant="primary"
                loading={deleting}
                onClick={() => void handleDelete()}
              >
                Delete change set
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <Box>
          Delete change set <code>{deleteTarget?.changeSetName}</code> without executing it?
        </Box>
      </Modal>
    </SpaceBetween>
  );
}
