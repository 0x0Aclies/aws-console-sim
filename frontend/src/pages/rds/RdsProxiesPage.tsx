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
import Toggle from '@cloudscape-design/components/toggle';
import { useNavigate } from 'react-router-dom';
import { api } from '../../api/client';
import type {
  AccessDeniedDetail,
  IamRole,
  RdsProxyItem,
  SecurityGroupItem,
  SubnetItem,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import { DbEngineLogo } from '../../components/BrandLogos';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';
import { getErrorMessage, isForbidden, rdsStatusType } from './rdsUtils';

type ProxyEngineFamily = 'MYSQL' | 'POSTGRESQL' | 'SQLSERVER';

const ENGINE_FAMILY_CARDS: {
  value: ProxyEngineFamily;
  title: string;
  description: string;
  engines: string[];
}[] = [
  {
    value: 'MYSQL',
    title: 'MariaDB and MySQL',
    description: 'Compatible with Aurora MySQL, RDS MySQL, and MariaDB DB instances.',
    engines: ['mysql', 'mariadb'],
  },
  {
    value: 'POSTGRESQL',
    title: 'PostgreSQL',
    description: 'Compatible with Aurora PostgreSQL and RDS PostgreSQL DB instances.',
    engines: ['postgres'],
  },
  {
    value: 'SQLSERVER',
    title: 'SQL Server',
    description: 'Compatible with Amazon RDS for Microsoft SQL Server.',
    engines: ['sqlserver'],
  },
];

interface RdsProxiesPageProps {
  mode?: 'list' | 'create';
}

export default function RdsProxiesPage({ mode = 'list' }: RdsProxiesPageProps) {
  const navigate = useNavigate();
  const { region, activePrincipal, refreshNonce, bumpRefresh, addFlash } = useConsole();

  const ctxGenRef = useRef(0);

  // List state
  const [proxies, setProxies] = useState<RdsProxyItem[]>([]);
  const [selected, setSelected] = useState<RdsProxyItem[]>([]);
  const [filter, setFilter] = useState('');
  const [loading, setLoading] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [pageError, setPageError] = useState<string | null>(null);
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [deleting, setDeleting] = useState(false);

  // Create form state
  const [engineFamily, setEngineFamily] = useState<ProxyEngineFamily>('POSTGRESQL');
  const [proxyName, setProxyName] = useState('');
  const [idleTimeout, setIdleTimeout] = useState('1800');
  const [requireTls, setRequireTls] = useState(true);

  const [roles, setRoles] = useState<IamRole[]>([]);
  const [roleArn, setRoleArn] = useState('');
  const [manualRoleMode, setManualRoleMode] = useState(false);
  const [roleNote, setRoleNote] = useState<string | null>(null);

  const [subnets, setSubnets] = useState<SubnetItem[]>([]);
  const [selectedSubnets, setSelectedSubnets] = useState<readonly MultiselectProps.Option[]>([]);
  const [manualSubnetMode, setManualSubnetMode] = useState(false);
  const [manualSubnetIds, setManualSubnetIds] = useState('');

  const [securityGroups, setSecurityGroups] = useState<SecurityGroupItem[]>([]);
  const [selectedSgs, setSelectedSgs] = useState<readonly MultiselectProps.Option[]>([]);
  const [manualSgMode, setManualSgMode] = useState(false);
  const [manualSgIds, setManualSgIds] = useState('');

  const [depsLoading, setDepsLoading] = useState(false);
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
      const res = await api.get<{ proxies: RdsProxyItem[] }>('/api/services/rds/proxies');
      if (gen !== ctxGenRef.current) return;
      const list = res.proxies ?? [];
      setProxies(list);
      setSelected((prev) =>
        prev
          .map((p) => list.find((item) => item.dbProxyName === p.dbProxyName))
          .filter((item): item is RdsProxyItem => Boolean(item))
      );
    } catch (err: unknown) {
      if (gen !== ctxGenRef.current) return;
      setProxies([]);
      setSelected([]);
      if (isForbidden(err) && err.denied) {
        setDenied(err.denied);
      } else {
        setPageError(getErrorMessage(err, 'Failed to load RDS proxies.'));
      }
    } finally {
      if (gen === ctxGenRef.current) setLoading(false);
    }
  }, []);

  const loadCreateDeps = useCallback(async () => {
    const gen = ++ctxGenRef.current;
    setDepsLoading(true);
    setRoleNote(null);
    setNetNote(null);

    const [roleRes, subnetRes, sgRes] = await Promise.allSettled([
      api.get<{ roles: IamRole[] }>('/api/services/iam/roles'),
      api.get<{ subnets: SubnetItem[] }>('/api/services/vpc/subnets'),
      api.get<{ securityGroups: SecurityGroupItem[] }>('/api/services/vpc/security-groups'),
    ]);

    if (gen !== ctxGenRef.current) return;

    if (roleRes.status === 'fulfilled') {
      const rList = roleRes.value.roles ?? [];
      setRoles(rList);
      if (rList.length === 0) setManualRoleMode(true);
    } else {
      setRoles([]);
      setRoleArn('');
      setManualRoleMode(true);
      setRoleNote(
        isForbidden(roleRes.reason)
          ? 'Could not list IAM roles (access denied). Enter a role ARN manually.'
          : 'Could not list IAM roles. Enter a role ARN manually.'
      );
    }

    const subnetDenied = subnetRes.status === 'rejected';
    const sgDenied = sgRes.status === 'rejected';

    if (subnetRes.status === 'fulfilled') {
      const sList = subnetRes.value.subnets ?? [];
      setSubnets(sList);
      if (sList.length === 0) setManualSubnetMode(true);
    } else {
      setSubnets([]);
      setSelectedSubnets([]);
      setManualSubnetMode(true);
    }

    if (sgRes.status === 'fulfilled') {
      const sgList = sgRes.value.securityGroups ?? [];
      setSecurityGroups(sgList);
      if (sgList.length === 0) setManualSgMode(true);
    } else {
      setSecurityGroups([]);
      setSelectedSgs([]);
      setManualSgMode(true);
    }

    if (subnetDenied || sgDenied) {
      setNetNote('Some VPC networking resources could not be listed; manual ID inputs are enabled.');
    }

    setDepsLoading(false);
  }, []);

  useEffect(() => {
    ctxGenRef.current += 1;
    setDenied(null);
    setPageError(null);
    setSubmitError(null);
    setDeleteOpen(false);
    setProxies([]);
    setSelected([]);
    setRoles([]);
    setSubnets([]);
    setSecurityGroups([]);
    setSelectedSubnets([]);
    setSelectedSgs([]);
    setRoleArn('');
    setRoleNote(null);
    setNetNote(null);
    setManualRoleMode(false);
    setManualSubnetMode(false);
    setManualSgMode(false);
    if (mode === 'list') {
      void loadList();
    } else {
      void loadCreateDeps();
    }
    return () => {
      ctxGenRef.current += 1;
    };
  }, [mode, region, activePrincipal.arn, refreshNonce, loadList, loadCreateDeps]);

  const filteredProxies = useMemo(() => {
    const q = filter.trim().toLowerCase();
    if (!q) return proxies;
    return proxies.filter(
      (p) =>
        p.dbProxyName.toLowerCase().includes(q) ||
        p.engineFamily.toLowerCase().includes(q) ||
        p.status.toLowerCase().includes(q)
    );
  }, [proxies, filter]);

  const roleOptions: SelectProps.Option[] = useMemo(
    () =>
      roles.map((r) => ({
        label: r.roleName,
        value: r.arn,
        description: r.arn,
      })),
    [roles]
  );

  const subnetOptions: MultiselectProps.Option[] = useMemo(
    () =>
      subnets.map((s) => ({
        label: `${s.subnetId} (${s.availabilityZone})`,
        value: s.subnetId,
        description: `${s.vpcId} • ${s.cidrBlock}`,
      })),
    [subnets]
  );

  const sgOptions: MultiselectProps.Option[] = useMemo(
    () =>
      securityGroups.map((sg) => ({
        label: sg.name && sg.name !== sg.groupId ? `${sg.name} (${sg.groupId})` : sg.groupId,
        value: sg.groupId,
        description: sg.vpcId ? `VPC: ${sg.vpcId}` : sg.description,
      })),
    [securityGroups]
  );

  const resolvedSubnetIds = useMemo(
    () =>
      manualSubnetMode
        ? manualSubnetIds
            .split(',')
            .map((s) => s.trim())
            .filter(Boolean)
        : selectedSubnets.map((o) => o.value || '').filter(Boolean),
    [manualSubnetMode, manualSubnetIds, selectedSubnets]
  );

  const resolvedSgIds = useMemo(
    () =>
      manualSgMode
        ? manualSgIds
            .split(',')
            .map((s) => s.trim())
            .filter(Boolean)
        : selectedSgs.map((o) => o.value || '').filter(Boolean),
    [manualSgMode, manualSgIds, selectedSgs]
  );

  const nameError = !proxyName.trim() ? 'Proxy identifier is required.' : undefined;
  const roleError = !roleArn.trim() ? 'IAM role ARN is required.' : undefined;
  const timeoutNum = Number(idleTimeout.trim());
  const timeoutError =
    !idleTimeout.trim() || !Number.isInteger(timeoutNum) || timeoutNum < 60 || timeoutNum > 28800
      ? 'Enter an integer between 60 and 28800 seconds.'
      : undefined;
  const subnetError =
    resolvedSubnetIds.length < 2
      ? 'Select at least 2 VPC subnets for the proxy.'
      : undefined;

  const handleCreate = async () => {
    setValidationAttempted(true);
    setDenied(null);
    setSubmitError(null);
    if (nameError || roleError || timeoutError || subnetError) {
      setSubmitError('Resolve the highlighted validation errors before creating the proxy.');
      return;
    }

    const gen = ctxGenRef.current;
    setSubmitting(true);
    try {
      const created = await api.post<RdsProxyItem>('/api/services/rds/proxies', {
        dbProxyName: proxyName.trim(),
        engineFamily,
        roleArn: roleArn.trim(),
        vpcSubnetIds: resolvedSubnetIds,
        vpcSecurityGroupIds: resolvedSgIds,
        requireTLS: requireTls,
        idleClientTimeout: timeoutNum,
      });
      if (gen !== ctxGenRef.current) return;
      addFlash({
        type: 'success',
        header: 'RDS proxy created',
        content: (
          <span>
            Created modeled proxy <code>{created.dbProxyName}</code> ({created.engineFamily}).
          </span>
        ),
      });
      bumpRefresh();
      navigate('/rds/proxies');
    } catch (err: unknown) {
      if (gen !== ctxGenRef.current) return;
      if (isForbidden(err) && err.denied) {
        setDenied(err.denied);
      } else {
        setSubmitError(getErrorMessage(err, 'Failed to create RDS proxy.'));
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
      for (const p of selected) {
        await api.delete(`/api/services/rds/proxies/${encodeURIComponent(p.dbProxyName)}`);
        deleted += 1;
      }
      if (gen !== ctxGenRef.current) return;
      addFlash({
        type: 'success',
        content: `Deleted ${deleted} RDS prox${deleted === 1 ? 'y' : 'ies'}.`,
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
        setPageError(getErrorMessage(err, 'Failed to delete RDS proxy.'));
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
            description={`Region: ${region} — Configure a modeled Amazon RDS Proxy to manage database connection metadata.`}
          >
            <span className="sim-service-heading">
              <ServiceIcon serviceId="rds" size={26} />
              <span>Create proxy</span>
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
                  onClick={() => navigate('/rds/proxies')}
                >
                  Cancel
                </Button>
                <Button
                  variant="primary"
                  formAction="submit"
                  wrapText={false}
                  loading={submitting}
                >
                  Create proxy
                </Button>
              </SpaceBetween>
            }
          >
            <SpaceBetween size="l">
              {denied && <AccessDeniedAlert denied={denied} />}
              {submitError && (
                <Alert
                  type="error"
                  header="Could not create proxy"
                  dismissible
                  onDismiss={() => setSubmitError(null)}
                >
                  {submitError}
                </Alert>
              )}
              {netNote && <Alert type="info">{netNote}</Alert>}

              <Container
                header={
                  <Header
                    variant="h2"
                    description="Choose the database engine family that this proxy connects to."
                  >
                    Proxy configuration
                  </Header>
                }
              >
                <SpaceBetween size="m">
                  <FormField label="Engine family">
                    <div className="sim-rds-engine-cards" role="radiogroup" aria-label="Engine family">
                      {ENGINE_FAMILY_CARDS.map((card) => {
                        const isSelected = engineFamily === card.value;
                        return (
                          <button
                            key={card.value}
                            type="button"
                            role="radio"
                            aria-checked={isSelected}
                            className={`sim-rds-engine-card${isSelected ? ' is-selected' : ''}`}
                            disabled={submitting}
                            onClick={() => setEngineFamily(card.value)}
                          >
                            <span className="sim-rds-engine-card-head">
                              <span className="sim-rds-engine-radio" aria-hidden="true" />
                              <span className="sim-logo-inline">
                                {card.engines.map((eng) => (
                                  <DbEngineLogo key={eng} engineId={eng} size={22} />
                                ))}
                              </span>
                              <span>{card.title}</span>
                            </span>
                            <span className="sim-rds-engine-card-desc">{card.description}</span>
                          </button>
                        );
                      })}
                    </div>
                  </FormField>

                  <FormField
                    label="Proxy identifier"
                    description="Unique name for this proxy in the current region."
                    errorText={
                      validationAttempted || proxyName.length > 0 ? nameError : undefined
                    }
                  >
                    <Input
                      value={proxyName}
                      disabled={submitting}
                      placeholder="app-db-proxy"
                      onChange={({ detail }) => {
                        setProxyName(detail.value);
                        if (submitError) setSubmitError(null);
                      }}
                    />
                  </FormField>

                  <FormField
                    label="Idle client connection timeout (seconds)"
                    description="How long a client connection can remain idle before the proxy closes it (default 1800 seconds / 30 min)."
                    constraintText="Integer between 60 and 28800."
                    errorText={
                      validationAttempted || idleTimeout.length > 0 ? timeoutError : undefined
                    }
                  >
                    <Input
                      type="number"
                      inputMode="numeric"
                      value={idleTimeout}
                      disabled={submitting}
                      onChange={({ detail }) => setIdleTimeout(detail.value)}
                    />
                  </FormField>

                  <Toggle
                    checked={requireTls}
                    disabled={submitting}
                    onChange={({ detail }) => setRequireTls(detail.checked)}
                  >
                    Require Transport Layer Security (TLS)
                  </Toggle>
                </SpaceBetween>
              </Container>

              <Container
                header={
                  <Header
                    variant="h2"
                    description="Creating an RDS Proxy requires an IAM role ARN and iam:PassRole permission for the active principal."
                  >
                    Authentication &amp; IAM role
                  </Header>
                }
              >
                <SpaceBetween size="s">
                  {roleNote && <Alert type="info">{roleNote}</Alert>}
                  {!manualRoleMode && roles.length > 0 ? (
                    <FormField
                      label="IAM role"
                      description="Role assumed by RDS Proxy. Backend enforces iam:PassRole on this ARN."
                      errorText={validationAttempted ? roleError : undefined}
                      secondaryControl={
                        <Button
                          wrapText={false}
                          disabled={submitting}
                          onClick={() => setManualRoleMode(true)}
                        >
                          Enter ARN manually
                        </Button>
                      }
                    >
                      <Select
                        disabled={submitting || depsLoading}
                        statusType={depsLoading ? 'loading' : 'finished'}
                        loadingText="Loading IAM roles..."
                        filteringType="auto"
                        selectedOption={roleOptions.find((o) => o.value === roleArn) || null}
                        onChange={({ detail }) => {
                          if (detail.selectedOption.value) setRoleArn(detail.selectedOption.value);
                        }}
                        options={roleOptions}
                        placeholder="Select an IAM role"
                      />
                    </FormField>
                  ) : (
                    <FormField
                      label="IAM role ARN"
                      description="Example: arn:aws:iam::123456789012:role/rds-proxy-role (requires iam:PassRole)."
                      errorText={validationAttempted ? roleError : undefined}
                      secondaryControl={
                        roles.length > 0 ? (
                          <Button
                            wrapText={false}
                            disabled={submitting}
                            onClick={() => setManualRoleMode(false)}
                          >
                            Choose from list
                          </Button>
                        ) : undefined
                      }
                    >
                      <Input
                        value={roleArn}
                        disabled={submitting}
                        placeholder="arn:aws:iam::123456789012:role/rds-proxy-role"
                        onChange={({ detail }) => setRoleArn(detail.value)}
                      />
                    </FormField>
                  )}
                </SpaceBetween>
              </Container>

              <Container
                header={
                  <Header
                    variant="h2"
                    description="Choose the VPC subnets and security groups associated with the proxy."
                  >
                    Connectivity
                  </Header>
                }
              >
                <SpaceBetween size="m">
                  {!manualSubnetMode && subnets.length > 0 ? (
                    <FormField
                      label="Subnets"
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
                        disabled={submitting || depsLoading}
                        statusType={depsLoading ? 'loading' : 'finished'}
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

                  {!manualSgMode && securityGroups.length > 0 ? (
                    <FormField
                      label="Existing VPC security groups - optional"
                      secondaryControl={
                        <Button
                          wrapText={false}
                          disabled={submitting}
                          onClick={() => setManualSgMode(true)}
                        >
                          Enter IDs manually
                        </Button>
                      }
                    >
                      <Multiselect
                        disabled={submitting || depsLoading}
                        statusType={depsLoading ? 'loading' : 'finished'}
                        loadingText="Loading security groups..."
                        filteringType="auto"
                        selectedOptions={selectedSgs}
                        onChange={({ detail }) => setSelectedSgs(detail.selectedOptions)}
                        options={sgOptions}
                        placeholder="Choose security groups"
                        deselectAriaLabel={(option) => `Remove ${option.label || option.value || ''}`}
                      />
                    </FormField>
                  ) : (
                    <FormField
                      label="VPC security group IDs - optional"
                      description="Comma-separated security group IDs."
                      secondaryControl={
                        securityGroups.length > 0 ? (
                          <Button
                            wrapText={false}
                            disabled={submitting}
                            onClick={() => setManualSgMode(false)}
                          >
                            Choose from list
                          </Button>
                        ) : undefined
                      }
                    >
                      <Input
                        value={manualSgIds}
                        disabled={submitting}
                        placeholder="sg-xxxxxxxx"
                        onChange={({ detail }) => setManualSgIds(detail.value)}
                      />
                    </FormField>
                  )}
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
          description={`Region: ${region} — Modeled Amazon RDS Proxy instances.`}
          counter={`(${proxies.length})`}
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
                onClick={() => navigate('/rds/proxies/create')}
              >
                Create proxy
              </Button>
            </SpaceBetween>
          }
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="rds" size={26} />
            <span>Proxies</span>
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
            header="RDS proxies error"
            dismissible
            onDismiss={() => setPageError(null)}
          >
            {pageError}
          </Alert>
        )}

        <Table
          loading={loading}
          loadingText="Loading RDS proxies..."
          selectionType="multi"
          selectedItems={selected}
          onSelectionChange={({ detail }) => setSelected(detail.selectedItems)}
          trackBy="dbProxyName"
          items={filteredProxies}
          filter={
            <TextFilter
              filteringText={filter}
              onChange={({ detail }) => setFilter(detail.filteringText)}
              filteringPlaceholder="Filter proxies by name, engine family, or status"
            />
          }
          empty={
            <Box textAlign="center" padding="l">
              <SpaceBetween size="s">
                <b>No RDS proxies in {region}</b>
                <Button
                  variant="primary"
                  wrapText={false}
                  onClick={() => navigate('/rds/proxies/create')}
                >
                  Create proxy
                </Button>
              </SpaceBetween>
            </Box>
          }
          columnDefinitions={[
            {
              id: 'name',
              header: 'Proxy identifier',
              minWidth: 190,
              sortingField: 'dbProxyName',
              cell: (p) => <code>{p.dbProxyName}</code>,
            },
            {
              id: 'engineFamily',
              header: 'Engine family',
              minWidth: 130,
              cell: (p) => <span className="sim-rds-nowrap">{p.engineFamily}</span>,
            },
            {
              id: 'status',
              header: 'Status',
              minWidth: 130,
              cell: (p) => (
                <span className="sim-rds-nowrap">
                  <StatusIndicator type={rdsStatusType(p.status)}>
                    {p.status || 'available'}
                  </StatusIndicator>
                </span>
              ),
            },
            {
              id: 'roleArn',
              header: 'IAM role ARN',
              minWidth: 260,
              cell: (p) => <code>{p.roleArn || '—'}</code>,
            },
            {
              id: 'tls',
              header: 'Require TLS',
              minWidth: 110,
              cell: (p) => (
                <span className="sim-rds-nowrap">
                  {p.requireTLS ? (
                    <StatusIndicator type="success">Yes</StatusIndicator>
                  ) : (
                    <StatusIndicator type="warning">No</StatusIndicator>
                  )}
                </span>
              ),
            },
            {
              id: 'timeout',
              header: 'Idle timeout',
              minWidth: 120,
              cell: (p) => <span className="sim-rds-nowrap">{p.idleClientTimeout} s</span>,
            },
            {
              id: 'actions',
              header: 'Actions',
              minWidth: 120,
              cell: (p) => (
                <div className="sim-rds-action-cell">
                  <Button
                    wrapText={false}
                    onClick={() => {
                      setSelected([p]);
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
        header="Delete RDS proxy(ies)"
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
          Delete <strong>{selected.map((p) => p.dbProxyName).join(', ')}</strong>?
        </Box>
      </Modal>
    </ContentLayout>
  );
}
