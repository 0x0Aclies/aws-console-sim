import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import Form from '@cloudscape-design/components/form';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import Modal from '@cloudscape-design/components/modal';
import Select from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Table from '@cloudscape-design/components/table';
import TextFilter from '@cloudscape-design/components/text-filter';
import { useNavigate } from 'react-router-dom';
import { api } from '../../api/client';
import type {
  AccessDeniedDetail,
  RdsParameterGroupItem,
  RdsParameterItem,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';
import { PARAMETER_GROUP_FAMILIES, getErrorMessage, isForbidden } from './rdsUtils';

interface RdsParameterGroupsPageProps {
  mode?: 'list' | 'create';
}

export default function RdsParameterGroupsPage({ mode = 'list' }: RdsParameterGroupsPageProps) {
  const navigate = useNavigate();
  const { region, activePrincipal, refreshNonce, bumpRefresh, addFlash } = useConsole();

  const ctxGenRef = useRef(0);
  const paramGenRef = useRef(0);

  // List state
  const [groups, setGroups] = useState<RdsParameterGroupItem[]>([]);
  const [selected, setSelected] = useState<RdsParameterGroupItem[]>([]);
  const [filter, setFilter] = useState('');
  const [loading, setLoading] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [pageError, setPageError] = useState<string | null>(null);
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [deleting, setDeleting] = useState(false);

  // Selected parameter group parameters
  const activeGroup = selected[0] ?? null;
  const [params, setParams] = useState<RdsParameterItem[]>([]);
  const [paramsLoading, setParamsLoading] = useState(false);
  const [paramsError, setParamsError] = useState<string | null>(null);
  const [paramsDenied, setParamsDenied] = useState<AccessDeniedDetail | null>(null);
  const [paramFilter, setParamFilter] = useState('');
  const [editMode, setEditMode] = useState(false);
  const [draftValues, setDraftValues] = useState<Record<string, string>>({});
  const [newParamName, setNewParamName] = useState('');
  const [newParamValue, setNewParamValue] = useState('');
  const [newParamMethod, setNewParamMethod] = useState<'immediate' | 'pending-reboot'>('immediate');
  const [savingParams, setSavingParams] = useState(false);

  // Create form state
  const [name, setName] = useState('');
  const [family, setFamily] = useState('postgres16');
  const [description, setDescription] = useState('');
  const [validationAttempted, setValidationAttempted] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState<string | null>(null);

  const loadList = useCallback(async () => {
    const gen = ++ctxGenRef.current;
    setLoading(true);
    setDenied(null);
    setPageError(null);
    try {
      const res = await api.get<{ parameterGroups: RdsParameterGroupItem[] }>(
        '/api/services/rds/parameter-groups'
      );
      if (gen !== ctxGenRef.current) return;
      const list = res.parameterGroups ?? [];
      setGroups(list);
      setSelected((prev) =>
        prev
          .map((p) => list.find((g) => g.dbParameterGroupName === p.dbParameterGroupName))
          .filter((g): g is RdsParameterGroupItem => Boolean(g))
      );
    } catch (err: unknown) {
      if (gen !== ctxGenRef.current) return;
      setGroups([]);
      setSelected([]);
      setParams([]);
      setEditMode(false);
      setDraftValues({});
      if (isForbidden(err) && err.denied) {
        setDenied(err.denied);
      } else {
        setPageError(getErrorMessage(err, 'Failed to load DB parameter groups.'));
      }
    } finally {
      if (gen === ctxGenRef.current) setLoading(false);
    }
  }, []);

  const loadParameters = useCallback(async (groupName: string) => {
    const gen = ++paramGenRef.current;
    setParamsLoading(true);
    setParamsError(null);
    setParamsDenied(null);
    setEditMode(false);
    setDraftValues({});
    try {
      const res = await api.get<{ parameters: RdsParameterItem[] }>(
        `/api/services/rds/parameter-groups/${encodeURIComponent(groupName)}/parameters`
      );
      if (gen !== paramGenRef.current) return;
      setParams(res.parameters ?? []);
    } catch (err: unknown) {
      if (gen !== paramGenRef.current) return;
      setParams([]);
      if (isForbidden(err) && err.denied) {
        setParamsDenied(err.denied);
      } else {
        setParamsError(getErrorMessage(err, `Failed to load parameters for ${groupName}.`));
      }
    } finally {
      if (gen === paramGenRef.current) setParamsLoading(false);
    }
  }, []);

  useEffect(() => {
    ctxGenRef.current += 1;
    paramGenRef.current += 1;
    setDenied(null);
    setPageError(null);
    setSubmitError(null);
    setParamsError(null);
    setParamsDenied(null);
    setDeleteOpen(false);
    setGroups([]);
    setSelected([]);
    setParams([]);
    setEditMode(false);
    setDraftValues({});
    if (mode === 'list') {
      void loadList();
    }
    return () => {
      ctxGenRef.current += 1;
      paramGenRef.current += 1;
    };
  }, [mode, region, activePrincipal.arn, refreshNonce, loadList]);

  useEffect(() => {
    if (mode !== 'list') return;
    if (!activeGroup) {
      paramGenRef.current += 1;
      setParams([]);
      setParamsError(null);
      setParamsDenied(null);
      setEditMode(false);
      return;
    }
    void loadParameters(activeGroup.dbParameterGroupName);
  }, [mode, activeGroup?.dbParameterGroupName, loadParameters]);

  const filteredGroups = useMemo(() => {
    const q = filter.trim().toLowerCase();
    if (!q) return groups;
    return groups.filter(
      (g) =>
        g.dbParameterGroupName.toLowerCase().includes(q) ||
        g.dbParameterGroupFamily.toLowerCase().includes(q) ||
        g.description.toLowerCase().includes(q)
    );
  }, [groups, filter]);

  const filteredParams = useMemo(() => {
    const q = paramFilter.trim().toLowerCase();
    if (!q) return params;
    return params.filter(
      (p) =>
        p.parameterName.toLowerCase().includes(q) ||
        (p.parameterValue ?? '').toLowerCase().includes(q) ||
        p.description.toLowerCase().includes(q)
    );
  }, [params, paramFilter]);

  const startEdit = () => {
    const next: Record<string, string> = {};
    for (const p of params) {
      if (p.isModifiable) next[p.parameterName] = p.parameterValue ?? '';
    }
    setDraftValues(next);
    setParamsError(null);
    setEditMode(true);
  };

  const handleSaveParameters = async () => {
    if (!activeGroup) return;
    const updates: { parameterName: string; parameterValue: string; applyMethod: string }[] = [];

    for (const p of params) {
      if (!p.isModifiable) continue;
      const draft = draftValues[p.parameterName];
      if (draft !== undefined && draft !== (p.parameterValue ?? '')) {
        updates.push({
          parameterName: p.parameterName,
          parameterValue: draft,
          applyMethod: p.applyType === 'static' ? 'pending-reboot' : 'immediate',
        });
      }
    }

    if (newParamName.trim()) {
      updates.push({
        parameterName: newParamName.trim(),
        parameterValue: newParamValue,
        applyMethod: newParamMethod,
      });
    }

    if (updates.length === 0) {
      setParamsError('Modify at least one parameter value or add a parameter before saving.');
      return;
    }

    const gen = paramGenRef.current;
    setSavingParams(true);
    setParamsError(null);
    setParamsDenied(null);
    try {
      await api.put(
        `/api/services/rds/parameter-groups/${encodeURIComponent(activeGroup.dbParameterGroupName)}/parameters`,
        { parameters: updates }
      );
      if (gen !== paramGenRef.current) return;
      addFlash({
        type: 'success',
        content: `Updated ${updates.length} parameter(s) in ${activeGroup.dbParameterGroupName}.`,
      });
      setNewParamName('');
      setNewParamValue('');
      setEditMode(false);
      await loadParameters(activeGroup.dbParameterGroupName);
    } catch (err: unknown) {
      if (gen !== paramGenRef.current) return;
      if (isForbidden(err) && err.denied) {
        setParamsDenied(err.denied);
      } else {
        setParamsError(getErrorMessage(err, 'Failed to update parameters.'));
      }
    } finally {
      if (gen === paramGenRef.current) setSavingParams(false);
    }
  };

  const nameError = !name.trim() ? 'Parameter group name is required.' : undefined;
  const descError = !description.trim() ? 'Description is required.' : undefined;

  const handleCreate = async () => {
    setValidationAttempted(true);
    setDenied(null);
    setSubmitError(null);
    if (nameError || descError) {
      setSubmitError('Resolve the highlighted validation errors before creating the parameter group.');
      return;
    }
    const gen = ctxGenRef.current;
    setSubmitting(true);
    try {
      const created = await api.post<RdsParameterGroupItem>('/api/services/rds/parameter-groups', {
        dbParameterGroupName: name.trim(),
        dbParameterGroupFamily: family,
        description: description.trim(),
      });
      if (gen !== ctxGenRef.current) return;
      addFlash({
        type: 'success',
        header: 'Parameter group created',
        content: (
          <span>
            Created parameter group <code>{created.dbParameterGroupName}</code> ({created.dbParameterGroupFamily}).
          </span>
        ),
      });
      bumpRefresh();
      navigate('/rds/parameter-groups');
    } catch (err: unknown) {
      if (gen !== ctxGenRef.current) return;
      if (isForbidden(err) && err.denied) {
        setDenied(err.denied);
      } else {
        setSubmitError(getErrorMessage(err, 'Failed to create parameter group.'));
      }
    } finally {
      if (gen === ctxGenRef.current) setSubmitting(false);
    }
  };

  const handleDelete = async () => {
    if (selected.length === 0) return;
    const gen = ctxGenRef.current;
    setDeleting(true);
    setDenied(null);
    setPageError(null);
    let deleted = 0;
    try {
      for (const g of selected) {
        await api.delete(
          `/api/services/rds/parameter-groups/${encodeURIComponent(g.dbParameterGroupName)}`
        );
        deleted += 1;
      }
      if (gen !== ctxGenRef.current) return;
      addFlash({
        type: 'success',
        content: `Deleted ${deleted} parameter group${deleted === 1 ? '' : 's'}.`,
      });
      setDeleteOpen(false);
      setSelected([]);
      bumpRefresh();
    } catch (err: unknown) {
      if (gen !== ctxGenRef.current) return;
      setDeleteOpen(false);
      if (isForbidden(err) && err.denied) {
        setDenied(err.denied);
      } else {
        setPageError(getErrorMessage(err, 'Failed to delete parameter group.'));
      }
      if (deleted > 0) bumpRefresh();
    } finally {
      if (gen === ctxGenRef.current) setDeleting(false);
    }
  };

  if (mode === 'create') {
    return (
      <ContentLayout
        header={
          <Header
            variant="h1"
            description={`Region: ${region} — Create a custom DB parameter group family for modeled database settings.`}
          >
            <span className="sim-service-heading">
              <ServiceIcon serviceId="rds" size={26} />
              <span>Create parameter group</span>
              <Badge color="blue">Modeled</Badge>
            </span>
          </Header>
        }
      >
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void handleCreate();
          }}
        >
          <Form
            actions={
              <SpaceBetween direction="horizontal" size="xs">
                <Button
                  variant="link"
                  wrapText={false}
                  disabled={submitting}
                  onClick={() => navigate('/rds/parameter-groups')}
                >
                  Cancel
                </Button>
                <Button
                  variant="primary"
                  formAction="submit"
                  wrapText={false}
                  loading={submitting}
                >
                  Create
                </Button>
              </SpaceBetween>
            }
          >
            <SpaceBetween size="l">
              {denied && <AccessDeniedAlert denied={denied} />}
              {submitError && (
                <Alert
                  type="error"
                  header="Could not create parameter group"
                  dismissible
                  onDismiss={() => setSubmitError(null)}
                >
                  {submitError}
                </Alert>
              )}

              <Container header={<Header variant="h2">Parameter group details</Header>}>
                <SpaceBetween size="m">
                  <FormField
                    label="Group name"
                    errorText={validationAttempted || name.length > 0 ? nameError : undefined}
                  >
                    <Input
                      value={name}
                      disabled={submitting}
                      placeholder="app-postgres16-params"
                      onChange={({ detail }) => {
                        setName(detail.value);
                        if (submitError) setSubmitError(null);
                      }}
                    />
                  </FormField>

                  <FormField
                    label="Parameter group family"
                    description="Database engine and major version family."
                  >
                    <Select
                      disabled={submitting}
                      filteringType="auto"
                      selectedOption={
                        PARAMETER_GROUP_FAMILIES.find((o) => o.value === family) ||
                        PARAMETER_GROUP_FAMILIES[0]
                      }
                      onChange={({ detail }) => {
                        if (detail.selectedOption.value) setFamily(detail.selectedOption.value);
                      }}
                      options={PARAMETER_GROUP_FAMILIES}
                    />
                  </FormField>

                  <FormField
                    label="Description"
                    errorText={
                      validationAttempted || description.length > 0 ? descError : undefined
                    }
                  >
                    <Input
                      value={description}
                      disabled={submitting}
                      placeholder="Custom PostgreSQL 16 engine parameters"
                      onChange={({ detail }) => {
                        setDescription(detail.value);
                        if (submitError) setSubmitError(null);
                      }}
                    />
                  </FormField>
                </SpaceBetween>
              </Container>
            </SpaceBetween>
          </Form>
        </form>
      </ContentLayout>
    );
  }

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Select a parameter group to inspect or modify its engine parameters.`}
          counter={`(${groups.length})`}
          actions={
            <SpaceBetween direction="horizontal" size="xs">
              <Button wrapText={false} loading={loading} onClick={() => void loadList()}>
                Refresh
              </Button>
              <Button
                wrapText={false}
                disabled={selected.length === 0}
                onClick={() => setDeleteOpen(true)}
              >
                Delete ({selected.length})
              </Button>
              <Button
                variant="primary"
                wrapText={false}
                onClick={() => navigate('/rds/parameter-groups/create')}
              >
                Create parameter group
              </Button>
            </SpaceBetween>
          }
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="rds" size={26} />
            <span>Parameter groups</span>
            <Badge color="blue">Modeled</Badge>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="l">
        {denied && <AccessDeniedAlert denied={denied} />}
        {pageError && (
          <Alert
            type="error"
            header="Parameter groups error"
            dismissible
            onDismiss={() => setPageError(null)}
          >
            {pageError}
          </Alert>
        )}

        <Table
          loading={loading}
          loadingText="Loading parameter groups..."
          selectionType="single"
          selectedItems={selected}
          onSelectionChange={({ detail }) => setSelected(detail.selectedItems)}
          trackBy="dbParameterGroupName"
          items={filteredGroups}
          filter={
            <TextFilter
              filteringText={filter}
              onChange={({ detail }) => setFilter(detail.filteringText)}
              filteringPlaceholder="Filter parameter groups by name, family, or description"
            />
          }
          empty={
            <Box textAlign="center" padding="l">
              <SpaceBetween size="s">
                <b>No DB parameter groups in {region}</b>
                <Button
                  variant="primary"
                  wrapText={false}
                  onClick={() => navigate('/rds/parameter-groups/create')}
                >
                  Create parameter group
                </Button>
              </SpaceBetween>
            </Box>
          }
          columnDefinitions={[
            {
              id: 'name',
              header: 'Name',
              minWidth: 220,
              sortingField: 'dbParameterGroupName',
              cell: (g) => <code>{g.dbParameterGroupName}</code>,
            },
            {
              id: 'family',
              header: 'Family',
              minWidth: 160,
              sortingField: 'dbParameterGroupFamily',
              cell: (g) => <span className="sim-rds-nowrap">{g.dbParameterGroupFamily}</span>,
            },
            {
              id: 'description',
              header: 'Description',
              minWidth: 260,
              cell: (g) => g.description || '—',
            },
            {
              id: 'actions',
              header: 'Actions',
              minWidth: 120,
              cell: (g) => (
                <div className="sim-rds-action-cell">
                  <Button
                    wrapText={false}
                    onClick={() => {
                      setSelected([g]);
                      setDeleteOpen(true);
                    }}
                  >
                    Delete
                  </Button>
                </div>
              ),
            },
          ]}
        />

        {activeGroup && (
          <Container
            header={
              <Header
                variant="h2"
                description={`Family: ${activeGroup.dbParameterGroupFamily} • ${activeGroup.description}`}
                actions={
                  <SpaceBetween direction="horizontal" size="xs">
                    {!editMode ? (
                      <Button
                        wrapText={false}
                        disabled={paramsLoading}
                        onClick={startEdit}
                      >
                        Edit parameters
                      </Button>
                    ) : (
                      <>
                        <Button
                          wrapText={false}
                          disabled={savingParams}
                          onClick={() => {
                            setEditMode(false);
                            setNewParamName('');
                            setNewParamValue('');
                            setParamsError(null);
                          }}
                        >
                          Cancel
                        </Button>
                        <Button
                          variant="primary"
                          wrapText={false}
                          loading={savingParams}
                          onClick={() => void handleSaveParameters()}
                        >
                          Save changes
                        </Button>
                      </>
                    )}
                  </SpaceBetween>
                }
              >
                Parameters — {activeGroup.dbParameterGroupName}
              </Header>
            }
          >
            <SpaceBetween size="m">
              {paramsDenied && <AccessDeniedAlert denied={paramsDenied} />}
              {paramsError && (
                <Alert
                  type="error"
                  header="Parameter update error"
                  dismissible
                  onDismiss={() => setParamsError(null)}
                >
                  {paramsError}
                </Alert>
              )}

              {editMode && (
                <Container header={<Header variant="h3">Add or override parameter</Header>}>
                  <div
                    style={{
                      display: 'grid',
                      gridTemplateColumns: 'minmax(0, 1fr) minmax(0, 1fr) 180px',
                      gap: '12px',
                    }}
                  >
                    <FormField label="Parameter name">
                      <Input
                        value={newParamName}
                        disabled={savingParams}
                        placeholder="e.g. max_connections"
                        onChange={({ detail }) => setNewParamName(detail.value)}
                      />
                    </FormField>
                    <FormField label="Value">
                      <Input
                        value={newParamValue}
                        disabled={savingParams}
                        placeholder="e.g. 200"
                        onChange={({ detail }) => setNewParamValue(detail.value)}
                      />
                    </FormField>
                    <FormField label="Apply method">
                      <Select
                        disabled={savingParams}
                        selectedOption={{ label: newParamMethod, value: newParamMethod }}
                        onChange={({ detail }) =>
                          setNewParamMethod(
                            detail.selectedOption.value === 'pending-reboot'
                              ? 'pending-reboot'
                              : 'immediate'
                          )
                        }
                        options={[
                          { label: 'immediate', value: 'immediate' },
                          { label: 'pending-reboot', value: 'pending-reboot' },
                        ]}
                      />
                    </FormField>
                  </div>
                </Container>
              )}

              <Table
                variant="embedded"
                loading={paramsLoading}
                loadingText="Loading parameters..."
                items={filteredParams}
                trackBy="parameterName"
                filter={
                  <TextFilter
                    filteringText={paramFilter}
                    onChange={({ detail }) => setParamFilter(detail.filteringText)}
                    filteringPlaceholder="Filter parameters"
                  />
                }
                empty={
                  <Box textAlign="center" padding="m" color="text-body-secondary">
                    No parameters returned. Click <strong>Edit parameters</strong> to set a custom
                    parameter value.
                  </Box>
                }
                columnDefinitions={[
                  {
                    id: 'name',
                    header: 'Parameter',
                    minWidth: 200,
                    cell: (p) => <code>{p.parameterName}</code>,
                  },
                  {
                    id: 'value',
                    header: 'Value',
                    minWidth: 220,
                    cell: (p) =>
                      editMode && p.isModifiable ? (
                        <Input
                          value={draftValues[p.parameterName] ?? p.parameterValue ?? ''}
                          disabled={savingParams}
                          onChange={({ detail }) =>
                            setDraftValues((prev) => ({
                              ...prev,
                              [p.parameterName]: detail.value,
                            }))
                          }
                        />
                      ) : (
                        <code>{p.parameterValue || '—'}</code>
                      ),
                  },
                  {
                    id: 'applyType',
                    header: 'Apply type',
                    minWidth: 110,
                    cell: (p) => <span className="sim-rds-nowrap">{p.applyType || '—'}</span>,
                  },
                  {
                    id: 'source',
                    header: 'Source',
                    minWidth: 110,
                    cell: (p) => <span className="sim-rds-nowrap">{p.source || '—'}</span>,
                  },
                  {
                    id: 'description',
                    header: 'Description',
                    minWidth: 240,
                    cell: (p) => p.description || '—',
                  },
                ]}
              />
            </SpaceBetween>
          </Container>
        )}
      </SpaceBetween>

      <Modal
        visible={deleteOpen}
        onDismiss={() => setDeleteOpen(false)}
        header="Delete parameter group"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button wrapText={false} onClick={() => setDeleteOpen(false)}>
                Cancel
              </Button>
              <Button
                variant="primary"
                wrapText={false}
                loading={deleting}
                onClick={() => void handleDelete()}
              >
                Delete
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <Box>
          Delete{' '}
          <strong>{selected.map((g) => g.dbParameterGroupName).join(', ')}</strong>?
        </Box>
      </Modal>
    </ContentLayout>
  );
}
