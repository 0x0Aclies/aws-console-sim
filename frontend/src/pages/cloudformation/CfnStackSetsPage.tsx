import React, { Suspense, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import Header from '@cloudscape-design/components/header';
import KeyValuePairs from '@cloudscape-design/components/key-value-pairs';
import Modal from '@cloudscape-design/components/modal';
import Select from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Spinner from '@cloudscape-design/components/spinner';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table from '@cloudscape-design/components/table';
import TextFilter from '@cloudscape-design/components/text-filter';
import { Mode } from '@cloudscape-design/global-styles';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type {
  AccessDeniedDetail,
  CfnStackSetDetail,
  CfnStackSetSummary,
  CfnStackSetsListResponse,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';

const LazyAceEditor = React.lazy(() => import('../../components/AceEditorInner'));

function getErrorMessage(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message) return err.message;
  return fallback;
}

function stackSetStatusIndicator(status: string) {
  const upper = status.toUpperCase();
  if (upper === 'ACTIVE') return <StatusIndicator type="success">ACTIVE</StatusIndicator>;
  if (upper === 'DELETED') return <StatusIndicator type="stopped">DELETED</StatusIndicator>;
  return <StatusIndicator type="info">{status}</StatusIndicator>;
}

export default function CfnStackSetsPage() {
  const navigate = useNavigate();
  const { region, mode, activePrincipal, refreshNonce, bumpRefresh, addFlash } = useConsole();

  const [stackSets, setStackSets] = useState<CfnStackSetSummary[]>([]);
  const [statusFilter, setStatusFilter] = useState<'ACTIVE' | 'DELETED'>('ACTIVE');
  const [textFilter, setTextFilter] = useState('');
  const [selected, setSelected] = useState<CfnStackSetSummary | null>(null);

  const [detail, setDetail] = useState<CfnStackSetDetail | null>(null);
  const [loading, setLoading] = useState(false);
  const [auxLoading, setAuxLoading] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [detailError, setDetailError] = useState<string | null>(null);

  // Delete StackSet modal
  const [deleteTarget, setDeleteTarget] = useState<CfnStackSetSummary | null>(null);
  const [deleting, setDeleting] = useState(false);

  const reqRef = useRef(0);
  const auxReqRef = useRef(0);
  const contextGenRef = useRef(0);

  // Clear state cleanly on region or principal switch
  useEffect(() => {
    contextGenRef.current += 1;
    reqRef.current += 1;
    auxReqRef.current += 1;
    setStackSets([]);
    setSelected(null);
    setDetail(null);
    setLoading(false);
    setAuxLoading(false);
    setDenied(null);
    setLoadError(null);
    setDetailError(null);
    setDeleteTarget(null);
    setDeleting(false);
  }, [region, activePrincipal.arn]);

  const loadList = useCallback(async () => {
    const reqId = ++reqRef.current;
    setLoading(true);
    setDenied(null);
    setLoadError(null);
    try {
      const res = await api.get<CfnStackSetsListResponse>(
        `/api/services/cloudformation/stacksets?status=${encodeURIComponent(statusFilter)}`
      );
      if (reqId !== reqRef.current) return;
      const list = res.stackSets || [];
      setStackSets(list);
      setSelected((prev) => {
        if (!prev) return null;
        return list.find((item) => item.stackSetName === prev.stackSetName) || null;
      });
    } catch (e: unknown) {
      if (reqId !== reqRef.current) return;
      setStackSets([]);
      setSelected(null);
      setDetail(null);
      if (e instanceof ApiError && e.denied) {
        setDenied(e.denied);
      } else {
        setLoadError(getErrorMessage(e, 'Failed to load StackSets.'));
      }
    } finally {
      if (reqId === reqRef.current) {
        setLoading(false);
      }
    }
  }, [statusFilter]);

  const loadDetail = useCallback(async (stackSetName: string) => {
    const reqId = ++auxReqRef.current;
    setAuxLoading(true);
    setDetailError(null);
    try {
      const res = await api.get<CfnStackSetDetail>(
        `/api/services/cloudformation/stacksets/${encodeURIComponent(stackSetName)}`
      );
      if (reqId !== auxReqRef.current) return;
      setDetail(res);
    } catch (e: unknown) {
      if (reqId !== auxReqRef.current) return;
      setDetail(null);
      if (e instanceof ApiError && e.denied) {
        setDenied(e.denied);
        setDetailError(`Access denied reading StackSet details (${e.denied.code}).`);
      } else {
        setDetailError(getErrorMessage(e, 'Failed to load StackSet details.'));
      }
    } finally {
      if (reqId === auxReqRef.current) {
        setAuxLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    void loadList();
  }, [loadList, region, activePrincipal.arn, refreshNonce]);

  useEffect(() => {
    if (selected) {
      setDetail(null);
      setDetailError(null);
      void loadDetail(selected.stackSetName);
    } else {
      auxReqRef.current += 1;
      setDetail(null);
      setDetailError(null);
      setAuxLoading(false);
    }
  }, [selected, loadDetail]);

  const filteredStackSets = useMemo(() => {
    const q = textFilter.trim().toLowerCase();
    if (!q) return stackSets;
    return stackSets.filter(
      (s) =>
        s.stackSetName.toLowerCase().includes(q) ||
        (s.description || '').toLowerCase().includes(q) ||
        (s.permissionModel || '').toLowerCase().includes(q)
    );
  }, [stackSets, textFilter]);

  const detailTemplate = detail?.templateBody || '';
  const isDetailTemplateJson = detailTemplate.trim().startsWith('{');

  const handleOpenCreate = () => {
    navigate('/cloudformation/stacksets/create');
  };

  const handleConfirmDelete = async () => {
    if (!deleteTarget) return;
    const ctxGen = contextGenRef.current;
    const targetName = deleteTarget.stackSetName;
    setDeleting(true);
    setDenied(null);
    try {
      await api.delete(
        `/api/services/cloudformation/stacksets/${encodeURIComponent(targetName)}`
      );
      if (ctxGen !== contextGenRef.current) return;
      setDeleteTarget(null);
      setSelected(null);
      setDetail(null);
      addFlash({
        type: 'success',
        header: 'StackSet deleted',
        content: `Deleted StackSet ${targetName}.`,
      });
      bumpRefresh();
      await loadList();
    } catch (e: unknown) {
      if (ctxGen !== contextGenRef.current) return;
      setDeleteTarget(null);
      if (e instanceof ApiError && e.denied) {
        setDenied(e.denied);
      } else {
        addFlash({
          type: 'error',
          header: 'Delete StackSet failed',
          content: getErrorMessage(e, 'Failed to delete StackSet.'),
        });
      }
    } finally {
      if (ctxGen === contextGenRef.current) {
        setDeleting(false);
      }
    }
  };

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Manage reusable CloudFormation StackSet definitions and templates.`}
          actions={
            <SpaceBetween direction="horizontal" size="xs">
              <Button
                iconName="refresh"
                ariaLabel="Refresh StackSets"
                loading={loading}
                onClick={() => void loadList()}
              />
              <Button variant="primary" wrapText={false} onClick={handleOpenCreate}>
                Create StackSet
              </Button>
            </SpaceBetween>
          }
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="cloudformation" size={28} />
            <span>StackSets</span>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="m">
        {denied && <AccessDeniedAlert denied={denied} />}
        {loadError && (
          <Alert type="error" header="Failed to load StackSets">
            {loadError}
          </Alert>
        )}

        <Table
          selectionType="single"
          selectedItems={selected ? [selected] : []}
          onSelectionChange={({ detail: sel }) => setSelected(sel.selectedItems[0] || null)}
          trackBy="stackSetId"
          loading={loading}
          loadingText="Loading StackSets..."
          wrapLines
          header={
            <Header
              variant="h2"
              counter={selected ? `(1/${stackSets.length})` : `(${stackSets.length})`}
              actions={
                <SpaceBetween direction="horizontal" size="xs">
                  <Button
                    wrapText={false}
                    disabled={!selected || selected.status.toUpperCase() === 'DELETED'}
                    onClick={() => {
                      if (selected) setDeleteTarget(selected);
                    }}
                  >
                    Delete
                  </Button>
                </SpaceBetween>
              }
            >
              StackSets
            </Header>
          }
          filter={
            <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', alignItems: 'center' }}>
              <div style={{ flex: 1, minWidth: 220 }}>
                <TextFilter
                  filteringText={textFilter}
                  onChange={({ detail: f }) => setTextFilter(f.filteringText)}
                  filteringPlaceholder="Filter StackSets by name or description"
                />
              </div>
              <div style={{ minWidth: 180 }}>
                <Select
                  selectedOption={{ label: `Status: ${statusFilter}`, value: statusFilter }}
                  onChange={({ detail: opt }) => {
                    const next = (opt.selectedOption.value || 'ACTIVE') as 'ACTIVE' | 'DELETED';
                    setStatusFilter(next);
                  }}
                  options={[
                    { label: 'Status: ACTIVE', value: 'ACTIVE' },
                    { label: 'Status: DELETED', value: 'DELETED' },
                  ]}
                />
              </div>
            </div>
          }
          items={filteredStackSets}
          columnDefinitions={[
            {
              id: 'name',
              header: 'StackSet name',
              cell: (s) => <strong>{s.stackSetName}</strong>,
            },
            {
              id: 'status',
              header: 'Status',
              width: 120,
              cell: (s) => stackSetStatusIndicator(s.status),
            },
            {
              id: 'permissionModel',
              header: 'Permission model',
              width: 165,
              cell: (s) => s.permissionModel || 'SELF_MANAGED',
            },
            {
              id: 'description',
              header: 'Description',
              cell: (s) => s.description || '—',
            },
            {
              id: 'actions',
              header: 'Actions',
              width: 110,
              cell: (s) => (
                <Button
                  wrapText={false}
                  disabled={s.status.toUpperCase() === 'DELETED'}
                  onClick={(e) => {
                    e.stopPropagation();
                    setDeleteTarget(s);
                  }}
                >
                  Delete
                </Button>
              ),
            },
          ]}
          empty={
            <div className="sim-empty-centered">
              <strong>No {statusFilter.toLowerCase()} StackSets</strong>
              <Box variant="small" color="text-body-secondary">
                Create a StackSet to store a reusable YAML or JSON template definition.
              </Box>
              {statusFilter === 'ACTIVE' && (
                <Button variant="primary" onClick={handleOpenCreate}>
                  Create StackSet
                </Button>
              )}
            </div>
          }
        />

        <Container
          header={
            <Header
              variant="h2"
              description={
                selected
                  ? selected.stackSetId
                  : 'Select a StackSet above to inspect its metadata and template.'
              }
              actions={
                selected ? (
                  <SpaceBetween direction="horizontal" size="xs">
                    <Button
                      iconName="refresh"
                      ariaLabel="Refresh StackSet details"
                      loading={auxLoading}
                      onClick={() => void loadDetail(selected.stackSetName)}
                    />
                    <Button
                      disabled={selected.status.toUpperCase() === 'DELETED'}
                      onClick={() => setDeleteTarget(selected)}
                    >
                      Delete StackSet
                    </Button>
                  </SpaceBetween>
                ) : undefined
              }
            >
              {selected ? `${selected.stackSetName} — Details` : 'StackSet details'}
            </Header>
          }
        >
          {!selected ? (
            <Box color="text-body-secondary">
              Select a StackSet from the table to view its ARN, permission model, capabilities,
              and read-only template body.
            </Box>
          ) : detailError ? (
            <Alert type="error" header="Failed to load StackSet details">
              {detailError}
            </Alert>
          ) : auxLoading && !detail ? (
            <Box padding="m" textAlign="center">
              <Spinner /> Loading StackSet details...
            </Box>
          ) : detail ? (
            <SpaceBetween size="m">
              <KeyValuePairs
                columns={2}
                items={[
                  { label: 'StackSet name', value: detail.stackSetName },
                  { label: 'Status', value: stackSetStatusIndicator(detail.status) },
                  { label: 'StackSet ID', value: <code>{detail.stackSetId}</code> },
                  {
                    label: 'StackSet ARN',
                    value: detail.stackSetArn ? (
                      <code style={{ overflowWrap: 'anywhere' }}>{detail.stackSetArn}</code>
                    ) : (
                      '—'
                    ),
                  },
                  {
                    label: 'Permission model',
                    value: detail.permissionModel || 'SELF_MANAGED',
                  },
                  {
                    label: 'Capabilities',
                    value: detail.capabilities?.length ? (
                      <SpaceBetween direction="horizontal" size="xxs">
                        {detail.capabilities.map((cap) => (
                          <Badge key={cap} color="grey">
                            {cap}
                          </Badge>
                        ))}
                      </SpaceBetween>
                    ) : (
                      'None'
                    ),
                  },
                  { label: 'Description', value: detail.description || '—' },
                ]}
              />

              {detail.parameters && detail.parameters.length > 0 && (
                <Table
                  trackBy="parameterKey"
                  header={<Header variant="h3">Parameters ({detail.parameters.length})</Header>}
                  items={detail.parameters}
                  columnDefinitions={[
                    {
                      id: 'key',
                      header: 'Key',
                      cell: (p) => <code>{p.parameterKey}</code>,
                    },
                    {
                      id: 'val',
                      header: 'Value',
                      cell: (p) => <code>{p.parameterValue}</code>,
                    },
                  ]}
                />
              )}

              <div>
                <Header
                  variant="h3"
                  actions={
                    <Badge color="blue">
                      {isDetailTemplateJson ? 'JSON' : 'YAML'}
                    </Badge>
                  }
                >
                  Template
                </Header>
                {detailTemplate ? (
                  <Suspense
                    fallback={
                      <Box padding="l" textAlign="center">
                        <Spinner /> Loading template viewer...
                      </Box>
                    }
                  >
                    <LazyAceEditor
                      value={detailTemplate}
                      onChange={() => {}}
                      readOnly
                      language={isDetailTemplateJson ? 'json' : 'yaml'}
                      dark={mode === Mode.Dark}
                      height="280px"
                    />
                  </Suspense>
                ) : (
                  <Box color="text-body-secondary">No template body returned for this StackSet.</Box>
                )}
              </div>
            </SpaceBetween>
          ) : null}
        </Container>
      </SpaceBetween>

      {/* Delete StackSet Modal */}
      <Modal
        visible={Boolean(deleteTarget)}
        onDismiss={() => setDeleteTarget(null)}
        header={`Delete StackSet ${deleteTarget?.stackSetName || ''}?`}
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button variant="link" onClick={() => setDeleteTarget(null)}>
                Cancel
              </Button>
              <Button
                variant="primary"
                loading={deleting}
                onClick={() => void handleConfirmDelete()}
              >
                Delete StackSet
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <Box>
          Delete StackSet <code>{deleteTarget?.stackSetName}</code>? This marks the StackSet as
          deleted in {region}.
        </Box>
      </Modal>
    </ContentLayout>
  );
}
