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
import Multiselect, { type MultiselectProps } from '@cloudscape-design/components/multiselect';
import Select, { type SelectProps } from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table from '@cloudscape-design/components/table';
import TextFilter from '@cloudscape-design/components/text-filter';
import { useNavigate } from 'react-router-dom';
import { api } from '../../api/client';
import type {
  AccessDeniedDetail,
  RdsSubnetGroupItem,
  SubnetItem,
  VpcItem,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';
import { getErrorMessage, isForbidden, rdsStatusType } from './rdsUtils';

interface RdsSubnetGroupsPageProps {
  mode?: 'list' | 'create';
}

export default function RdsSubnetGroupsPage({ mode = 'list' }: RdsSubnetGroupsPageProps) {
  const navigate = useNavigate();
  const { region, activePrincipal, refreshNonce, bumpRefresh, addFlash } = useConsole();

  const ctxGenRef = useRef(0);

  // List state
  const [groups, setGroups] = useState<RdsSubnetGroupItem[]>([]);
  const [selected, setSelected] = useState<RdsSubnetGroupItem[]>([]);
  const [filter, setFilter] = useState('');
  const [loading, setLoading] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [pageError, setPageError] = useState<string | null>(null);
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [deleting, setDeleting] = useState(false);

  // Create state
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [vpcId, setVpcId] = useState('');
  const [vpcs, setVpcs] = useState<VpcItem[]>([]);
  const [subnets, setSubnets] = useState<SubnetItem[]>([]);
  const [selectedSubnets, setSelectedSubnets] = useState<readonly MultiselectProps.Option[]>([]);
  const [manualSubnetMode, setManualSubnetMode] = useState(false);
  const [manualSubnetIds, setManualSubnetIds] = useState('');
  const [netLoading, setNetLoading] = useState(false);
  const [netNote, setNetNote] = useState<string | null>(null);
  const [validationAttempted, setValidationAttempted] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState<string | null>(null);

  const loadList = useCallback(async () => {
    const gen = ++ctxGenRef.current;
    setLoading(true);
    setDenied(null);
    setPageError(null);
    try {
      const res = await api.get<{ subnetGroups: RdsSubnetGroupItem[] }>(
        '/api/services/rds/subnet-groups'
      );
      if (gen !== ctxGenRef.current) return;
      const list = res.subnetGroups ?? [];
      setGroups(list);
      setSelected((prev) =>
        prev
          .map((p) => list.find((g) => g.dbSubnetGroupName === p.dbSubnetGroupName))
          .filter((g): g is RdsSubnetGroupItem => Boolean(g))
      );
    } catch (err: unknown) {
      if (gen !== ctxGenRef.current) return;
      setGroups([]);
      setSelected([]);
      if (isForbidden(err) && err.denied) {
        setDenied(err.denied);
      } else {
        setPageError(getErrorMessage(err, 'Failed to load DB subnet groups.'));
      }
    } finally {
      if (gen === ctxGenRef.current) setLoading(false);
    }
  }, []);

  const loadNetwork = useCallback(async () => {
    const gen = ++ctxGenRef.current;
    setNetLoading(true);
    setNetNote(null);
    try {
      const [vpcRes, subnetRes] = await Promise.all([
        api.get<{ vpcs: VpcItem[] }>('/api/services/vpc/vpcs'),
        api.get<{ subnets: SubnetItem[] }>('/api/services/vpc/subnets'),
      ]);
      if (gen !== ctxGenRef.current) return;
      const vList = vpcRes.vpcs ?? [];
      const sList = subnetRes.subnets ?? [];
      setVpcs(vList);
      setSubnets(sList);
      if (vList.length > 0) {
        setVpcId((prev) => (vList.some((v) => v.vpcId === prev) ? prev : vList[0].vpcId));
      }
      if (sList.length === 0) {
        setManualSubnetMode(true);
      }
    } catch (err: unknown) {
      if (gen !== ctxGenRef.current) return;
      setVpcs([]);
      setSubnets([]);
      setVpcId('');
      setSelectedSubnets([]);
      setManualSubnetMode(true);
      setNetNote(
        isForbidden(err)
          ? 'Could not list VPCs/subnets (access denied). Enter subnet IDs manually.'
          : 'Could not list VPCs/subnets. Enter subnet IDs manually.'
      );
    } finally {
      if (gen === ctxGenRef.current) setNetLoading(false);
    }
  }, []);

  useEffect(() => {
    ctxGenRef.current += 1;
    setDenied(null);
    setPageError(null);
    setSubmitError(null);
    setDeleteOpen(false);
    setGroups([]);
    setSelected([]);
    setVpcs([]);
    setSubnets([]);
    setSelectedSubnets([]);
    setVpcId('');
    setNetNote(null);
    setManualSubnetMode(false);
    if (mode === 'list') {
      void loadList();
    } else {
      void loadNetwork();
    }
    return () => {
      ctxGenRef.current += 1;
    };
  }, [mode, region, activePrincipal.arn, refreshNonce, loadList, loadNetwork]);

  const filteredGroups = useMemo(() => {
    const q = filter.trim().toLowerCase();
    if (!q) return groups;
    return groups.filter(
      (g) =>
        g.dbSubnetGroupName.toLowerCase().includes(q) ||
        g.vpcId.toLowerCase().includes(q) ||
        g.description.toLowerCase().includes(q)
    );
  }, [groups, filter]);

  const vpcOptions: SelectProps.Option[] = useMemo(
    () =>
      vpcs.map((v) => ({
        label: v.name ? `${v.name} (${v.vpcId})` : v.vpcId,
        value: v.vpcId,
        description: `${v.cidrBlock}${v.isDefault ? ' • default' : ''}`,
      })),
    [vpcs]
  );

  const subnetOptions: MultiselectProps.Option[] = useMemo(() => {
    const list = vpcId ? subnets.filter((s) => s.vpcId === vpcId) : subnets;
    return list.map((s) => ({
      label: `${s.subnetId} (${s.availabilityZone})`,
      value: s.subnetId,
      description: `${s.cidrBlock}${s.name ? ` • ${s.name}` : ''}`,
    }));
  }, [subnets, vpcId]);

  const handleVpcChange = (nextVpcId: string) => {
    setVpcId(nextVpcId);
    setSelectedSubnets([]);
  };

  const resolvedSubnetIds = useMemo(() => {
    if (manualSubnetMode) {
      return manualSubnetIds
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
    }
    return selectedSubnets.map((o) => o.value || '').filter(Boolean);
  }, [manualSubnetMode, manualSubnetIds, selectedSubnets]);

  const nameError = !name.trim() ? 'Subnet group name is required.' : undefined;
  const descError = !description.trim() ? 'Description is required.' : undefined;
  const subnetError =
    resolvedSubnetIds.length < 2
      ? 'Select at least 2 subnets (typically across 2 Availability Zones).'
      : undefined;

  const handleCreate = async () => {
    setValidationAttempted(true);
    setDenied(null);
    setSubmitError(null);

    if (nameError || descError || subnetError) {
      setSubmitError('Resolve the highlighted validation errors before creating the subnet group.');
      return;
    }

    const gen = ctxGenRef.current;
    setSubmitting(true);
    try {
      const created = await api.post<RdsSubnetGroupItem>('/api/services/rds/subnet-groups', {
        dbSubnetGroupName: name.trim(),
        description: description.trim(),
        subnetIds: resolvedSubnetIds,
      });
      if (gen !== ctxGenRef.current) return;
      addFlash({
        type: 'success',
        header: 'DB subnet group created',
        content: (
          <span>
            Created subnet group <code>{created.dbSubnetGroupName}</code>.
          </span>
        ),
      });
      bumpRefresh();
      navigate('/rds/subnet-groups');
    } catch (err: unknown) {
      if (gen !== ctxGenRef.current) return;
      if (isForbidden(err) && err.denied) {
        setDenied(err.denied);
      } else {
        setSubmitError(getErrorMessage(err, 'Failed to create DB subnet group.'));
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
      for (const grp of selected) {
        await api.delete(
          `/api/services/rds/subnet-groups/${encodeURIComponent(grp.dbSubnetGroupName)}`
        );
        deleted += 1;
      }
      if (gen !== ctxGenRef.current) return;
      addFlash({
        type: 'success',
        content: `Deleted ${deleted} DB subnet group${deleted === 1 ? '' : 's'}.`,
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
        setPageError(getErrorMessage(err, 'Failed to delete DB subnet group.'));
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
            description={`Region: ${region} — Define a collection of VPC subnets across Availability Zones for DB instances and clusters.`}
          >
            <span className="sim-service-heading">
              <ServiceIcon serviceId="rds" size={26} />
              <span>Create DB subnet group</span>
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
                  onClick={() => navigate('/rds/subnet-groups')}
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
                  header="Could not create DB subnet group"
                  dismissible
                  onDismiss={() => setSubmitError(null)}
                >
                  {submitError}
                </Alert>
              )}
              {netNote && <Alert type="info">{netNote}</Alert>}

              <Container header={<Header variant="h2">Subnet group details</Header>}>
                <SpaceBetween size="m">
                  <FormField
                    label="Name"
                    description="Unique identifier for the DB subnet group in this region."
                    errorText={validationAttempted || name.length > 0 ? nameError : undefined}
                  >
                    <Input
                      value={name}
                      disabled={submitting}
                      placeholder="app-db-subnet-group"
                      onChange={({ detail }) => {
                        setName(detail.value);
                        if (submitError) setSubmitError(null);
                      }}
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
                      placeholder="Private subnets for Aurora and RDS databases"
                      onChange={({ detail }) => {
                        setDescription(detail.value);
                        if (submitError) setSubmitError(null);
                      }}
                    />
                  </FormField>

                  {vpcs.length > 0 && (
                    <FormField
                      label="VPC"
                      description="Filter available subnets by Virtual Private Cloud."
                    >
                      <Select
                        disabled={submitting || netLoading}
                        statusType={netLoading ? 'loading' : 'finished'}
                        loadingText="Loading VPCs..."
                        selectedOption={vpcOptions.find((o) => o.value === vpcId) || null}
                        onChange={({ detail }) => {
                          if (detail.selectedOption.value) {
                            handleVpcChange(detail.selectedOption.value);
                          }
                        }}
                        options={vpcOptions}
                        placeholder="Select a VPC"
                      />
                    </FormField>
                  )}
                </SpaceBetween>
              </Container>

              <Container
                header={
                  <Header
                    variant="h2"
                    description="Choose at least 2 subnets (recommended: different Availability Zones)."
                  >
                    Add subnets
                  </Header>
                }
              >
                {!manualSubnetMode && subnets.length > 0 ? (
                  <FormField
                    label="Availability Zones & Subnets"
                    constraintText={`Selected: ${resolvedSubnetIds.length} (minimum 2 required).`}
                    errorText={validationAttempted ? subnetError : undefined}
                    secondaryControl={
                      <Button
                        wrapText={false}
                        disabled={submitting}
                        onClick={() => setManualSubnetMode(true)}
                      >
                        Enter IDs manually
                      </Button>
                    }
                  >
                    <Multiselect
                      disabled={submitting || netLoading}
                      statusType={netLoading ? 'loading' : 'finished'}
                      loadingText="Loading subnets..."
                      filteringType="auto"
                      selectedOptions={selectedSubnets}
                      onChange={({ detail }) => setSelectedSubnets(detail.selectedOptions)}
                      options={subnetOptions}
                      placeholder="Choose at least 2 subnets"
                      deselectAriaLabel={(option) => `Remove ${option.label || option.value || ''}`}
                    />
                  </FormField>
                ) : (
                  <FormField
                    label="Subnet IDs"
                    description="Comma-separated list of at least 2 subnet IDs."
                    constraintText={`Parsed: ${resolvedSubnetIds.length} subnet ID(s).`}
                    errorText={validationAttempted ? subnetError : undefined}
                    secondaryControl={
                      subnets.length > 0 ? (
                        <Button
                          wrapText={false}
                          disabled={submitting}
                          onClick={() => setManualSubnetMode(false)}
                        >
                          Choose from list
                        </Button>
                      ) : undefined
                    }
                  >
                    <Input
                      value={manualSubnetIds}
                      disabled={submitting}
                      placeholder="subnet-11111111, subnet-22222222"
                      onChange={({ detail }) => setManualSubnetIds(detail.value)}
                    />
                  </FormField>
                )}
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
          description={`Region: ${region} — VPC subnet groups available for Aurora clusters and RDS instances.`}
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
                onClick={() => navigate('/rds/subnet-groups/create')}
              >
                Create DB subnet group
              </Button>
            </SpaceBetween>
          }
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="rds" size={26} />
            <span>Subnet groups</span>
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
            header="DB subnet groups error"
            dismissible
            onDismiss={() => setPageError(null)}
          >
            {pageError}
          </Alert>
        )}

        <Table
          loading={loading}
          loadingText="Loading DB subnet groups..."
          selectionType="multi"
          selectedItems={selected}
          onSelectionChange={({ detail }) => setSelected(detail.selectedItems)}
          trackBy="dbSubnetGroupName"
          items={filteredGroups}
          filter={
            <TextFilter
              filteringText={filter}
              onChange={({ detail }) => setFilter(detail.filteringText)}
              filteringPlaceholder="Filter subnet groups by name, VPC, or description"
            />
          }
          empty={
            <Box textAlign="center" padding="l">
              <SpaceBetween size="s">
                <b>No DB subnet groups in {region}</b>
                <Button
                  variant="primary"
                  wrapText={false}
                  onClick={() => navigate('/rds/subnet-groups/create')}
                >
                  Create DB subnet group
                </Button>
              </SpaceBetween>
            </Box>
          }
          columnDefinitions={[
            {
              id: 'name',
              header: 'Name',
              minWidth: 200,
              sortingField: 'dbSubnetGroupName',
              cell: (g) => <code>{g.dbSubnetGroupName}</code>,
            },
            {
              id: 'description',
              header: 'Description',
              minWidth: 220,
              cell: (g) => g.description || '—',
            },
            {
              id: 'vpc',
              header: 'VPC',
              minWidth: 150,
              cell: (g) => <code className="sim-rds-nowrap">{g.vpcId || '—'}</code>,
            },
            {
              id: 'subnets',
              header: 'Subnets',
              minWidth: 110,
              cell: (g) => (
                <span className="sim-rds-nowrap">
                  {g.subnetIds?.length ?? g.subnets?.length ?? 0} subnet
                  {(g.subnetIds?.length ?? g.subnets?.length ?? 0) === 1 ? '' : 's'}
                </span>
              ),
            },
            {
              id: 'status',
              header: 'Status',
              minWidth: 130,
              cell: (g) => (
                <span className="sim-rds-nowrap">
                  <StatusIndicator type={rdsStatusType(g.status)}>
                    {g.status || 'Complete'}
                  </StatusIndicator>
                </span>
              ),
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
      </SpaceBetween>

      <Modal
        visible={deleteOpen}
        onDismiss={() => setDeleteOpen(false)}
        header="Delete DB subnet group(s)"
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
          <strong>{selected.map((g) => g.dbSubnetGroupName).join(', ')}</strong>?
        </Box>
      </Modal>
    </ContentLayout>
  );
}
