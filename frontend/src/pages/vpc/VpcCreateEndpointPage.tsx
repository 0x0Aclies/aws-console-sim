import { useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import KeyValuePairs from '@cloudscape-design/components/key-value-pairs';
import Multiselect, { type MultiselectProps } from '@cloudscape-design/components/multiselect';
import RadioGroup from '@cloudscape-design/components/radio-group';
import Select from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Table from '@cloudscape-design/components/table';
import TextFilter from '@cloudscape-design/components/text-filter';
import Tiles from '@cloudscape-design/components/tiles';
import Toggle from '@cloudscape-design/components/toggle';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type {
  AccessDeniedDetail,
  RouteTableItem,
  SecurityGroupItem,
  SubnetItem,
  VpcEndpointItem,
  VpcEndpointServiceItem,
  VpcItem,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import JsonPolicyEditor from '../../components/JsonPolicyEditor';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';
import { getErrorMessage } from './vpcCreateHelpers';

type EndpointType = 'Gateway' | 'Interface';
type PolicyMode = 'full-access' | 'custom';

const ENDPOINT_SERVICE_RE = /^[a-zA-Z0-9._-]{3,128}$/;

const DEFAULT_ENDPOINT_POLICY = JSON.stringify(
  {
    Version: '2012-10-17',
    Statement: [
      {
        Sid: 'AllowFullAccess',
        Effect: 'Allow',
        Principal: '*',
        Action: '*',
        Resource: '*',
      },
    ],
  },
  null,
  2
);

export default function VpcCreateEndpointPage() {
  const navigate = useNavigate();
  const { region, activePrincipal, addFlash, bumpRefresh } = useConsole();

  const [vpcs, setVpcs] = useState<VpcItem[]>([]);
  const [rtbs, setRtbs] = useState<RouteTableItem[]>([]);
  const [subnets, setSubnets] = useState<SubnetItem[]>([]);
  const [sgs, setSgs] = useState<SecurityGroupItem[]>([]);
  const [catalogServices, setCatalogServices] = useState<VpcEndpointServiceItem[]>([]);
  const [loadingInit, setLoadingInit] = useState(false);

  const [name, setName] = useState('');
  const [endpointType, setEndpointType] = useState<EndpointType>('Gateway');
  const [serviceFilter, setServiceFilter] = useState('');
  const [serviceName, setServiceName] = useState(`com.amazonaws.${region}.s3`);
  const [selectedServiceRows, setSelectedServiceRows] = useState<VpcEndpointServiceItem[]>([]);
  const [vpcId, setVpcId] = useState('');
  const [selectedRtbs, setSelectedRtbs] = useState<readonly MultiselectProps.Option[]>([]);
  const [selectedSubnets, setSelectedSubnets] = useState<readonly MultiselectProps.Option[]>([]);
  const [selectedSgs, setSelectedSgs] = useState<readonly MultiselectProps.Option[]>([]);
  const [privateDnsEnabled, setPrivateDnsEnabled] = useState(true);
  const [policyMode, setPolicyMode] = useState<PolicyMode>('full-access');
  const [policyDocument, setPolicyDocument] = useState(DEFAULT_ENDPOINT_POLICY);

  const [saving, setSaving] = useState(false);
  const [attemptedSubmit, setAttemptedSubmit] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [loadWarning, setLoadWarning] = useState<string | null>(null);

  const genRef = useRef(0);

  useEffect(() => {
    const gen = ++genRef.current;
    setLoadingInit(true);
    setDenied(null);
    setSubmitError(null);
    setLoadWarning(null);
    setAttemptedSubmit(false);
    setVpcs([]);
    setRtbs([]);
    setSubnets([]);
    setSgs([]);
    setCatalogServices([]);
    setSelectedServiceRows([]);
    setVpcId('');
    setSelectedRtbs([]);
    setSelectedSubnets([]);
    setSelectedSgs([]);
    setServiceName(`com.amazonaws.${region}.s3`);

    Promise.allSettled([
      api.get<{ vpcs: VpcItem[] }>('/api/services/vpc/vpcs'),
      api.get<{ routeTables: RouteTableItem[] }>('/api/services/vpc/route-tables'),
      api.get<{ subnets: SubnetItem[] }>('/api/services/vpc/subnets'),
      api.get<{ securityGroups: SecurityGroupItem[] }>('/api/services/vpc/security-groups'),
      api.get<{ services: VpcEndpointServiceItem[]; totalCount: number }>(
        '/api/services/vpc/endpoint-services?maxResults=200'
      ),
    ])
      .then(([vRes, rRes, sRes, gRes, svcRes]) => {
        if (gen !== genRef.current) return;

        let firstDenied: AccessDeniedDetail | null = null;
        const warnings: string[] = [];
        const recordFailure = (reason: unknown, label: string) => {
          if (reason instanceof ApiError && (reason.status === 403 || reason.denied)) {
            if (reason.denied) firstDenied = firstDenied || reason.denied;
            else warnings.push(`${label}: ${reason.message || 'Access denied.'}`);
          } else {
            warnings.push(`${label}: ${getErrorMessage(reason)}`);
          }
        };

        if (vRes.status === 'fulfilled') {
          const list = vRes.value.vpcs || [];
          setVpcs(list);
          if (list.length > 0) setVpcId(list[0].vpcId);
        } else {
          recordFailure(vRes.reason, 'VPCs');
        }

        if (rRes.status === 'fulfilled') setRtbs(rRes.value.routeTables || []);
        else recordFailure(rRes.reason, 'Route tables');

        if (sRes.status === 'fulfilled') setSubnets(sRes.value.subnets || []);
        else recordFailure(sRes.reason, 'Subnets');

        if (gRes.status === 'fulfilled') setSgs(gRes.value.securityGroups || []);
        else recordFailure(gRes.reason, 'Security groups');

        if (svcRes.status === 'fulfilled') {
          const list = svcRes.value.services || [];
          setCatalogServices(list);
          const defaultSvc = list.find((s) => s.serviceName === `com.amazonaws.${region}.s3`);
          if (defaultSvc) {
            setSelectedServiceRows([defaultSvc]);
          }
        } else {
          recordFailure(svcRes.reason, 'Endpoint services');
        }

        if (firstDenied) setDenied(firstDenied);
        if (warnings.length > 0) setLoadWarning(warnings.join(' | '));
      })
      .finally(() => {
        if (gen === genRef.current) setLoadingInit(false);
      });
  }, [region, activePrincipal.arn]);

  const selectedVpc = useMemo(
    () => vpcs.find((v) => v.vpcId === vpcId) || null,
    [vpcs, vpcId]
  );

  const filteredServices = useMemo(() => {
    const q = serviceFilter.trim().toLowerCase();
    return catalogServices.filter((svc) => {
      if (!q) return true;
      return (
        svc.serviceName.toLowerCase().includes(q) ||
        (svc.serviceType || []).join(' ').toLowerCase().includes(q) ||
        (svc.owner || '').toLowerCase().includes(q)
      );
    });
  }, [catalogServices, serviceFilter]);

  const matchedService = useMemo(
    () => catalogServices.find((s) => s.serviceName === serviceName.trim()) || null,
    [catalogServices, serviceName]
  );

  const vpcRtbs = useMemo(
    () => rtbs.filter((r) => !vpcId || r.vpcId === vpcId),
    [rtbs, vpcId]
  );

  const vpcSubnets = useMemo(
    () => subnets.filter((s) => !vpcId || s.vpcId === vpcId),
    [subnets, vpcId]
  );

  const vpcSgs = useMemo(
    () => sgs.filter((g) => !vpcId || g.vpcId === vpcId),
    [sgs, vpcId]
  );

  const serviceNameError = useMemo(() => {
    const trimmed = serviceName.trim();
    if (!trimmed) return 'Service name is required.';
    if (!ENDPOINT_SERVICE_RE.test(trimmed)) {
      return 'Service name must be 3-128 characters using letters, numbers, dots, underscores, or hyphens.';
    }
    return undefined;
  }, [serviceName]);

  const handleSelectServiceRow = (items: VpcEndpointServiceItem[]) => {
    setSelectedServiceRows(items);
    const chosen = items[0];
    if (!chosen) return;
    setServiceName(chosen.serviceName);
    const types = chosen.serviceType || [];
    if (types.length === 1 && (types[0] === 'Gateway' || types[0] === 'Interface')) {
      setEndpointType(types[0]);
    }
  };

  const handleTypeChange = (nextType: EndpointType) => {
    setEndpointType(nextType);
    if (
      matchedService &&
      matchedService.serviceType?.length === 1 &&
      matchedService.serviceType[0] !== nextType
    ) {
      const firstMatch = catalogServices.find((s) =>
        (s.serviceType || []).includes(nextType)
      );
      if (firstMatch) {
        setServiceName(firstMatch.serviceName);
        setSelectedServiceRows([firstMatch]);
      } else if (nextType === 'Gateway') {
        setServiceName(`com.amazonaws.${region}.s3`);
        setSelectedServiceRows([]);
      }
    }
  };

  const handleSubmit = async () => {
    setAttemptedSubmit(true);
    setDenied(null);
    setSubmitError(null);

    if (serviceNameError) {
      setSubmitError(serviceNameError);
      return;
    }
    if (!vpcId) {
      setSubmitError('Select a VPC for the endpoint.');
      return;
    }
    if (endpointType === 'Gateway' && selectedRtbs.length > 32) {
      setSubmitError('Select at most 32 route tables.');
      return;
    }
    if (endpointType === 'Interface' && selectedSubnets.length > 32) {
      setSubmitError('Select at most 32 subnets.');
      return;
    }
    if (endpointType === 'Interface' && selectedSgs.length > 32) {
      setSubmitError('Select at most 32 security groups.');
      return;
    }

    let validatedPolicyDocument: string | undefined;
    if (policyMode === 'custom') {
      const trimmedPolicy = policyDocument.trim();
      if (!trimmedPolicy) {
        setSubmitError('Custom endpoint policy JSON must not be empty.');
        return;
      }
      try {
        const parsed: unknown = JSON.parse(trimmedPolicy);
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          setSubmitError('Custom endpoint policy must be a JSON object.');
          return;
        }
      } catch (err: unknown) {
        setSubmitError(`Custom endpoint policy must be valid JSON: ${getErrorMessage(err)}`);
        return;
      }
      validatedPolicyDocument = trimmedPolicy;
    }

    const reqGen = genRef.current;
    setSaving(true);
    try {
      const payload: {
        vpcId: string;
        serviceName: string;
        vpcEndpointType: EndpointType;
        routeTableIds?: string[];
        subnetIds?: string[];
        securityGroupIds?: string[];
        privateDnsEnabled?: boolean;
        policyDocument?: string;
        name?: string;
      } = {
        vpcId,
        serviceName: serviceName.trim(),
        vpcEndpointType: endpointType,
      };
      if (name.trim()) payload.name = name.trim();
      if (validatedPolicyDocument !== undefined) {
        payload.policyDocument = validatedPolicyDocument;
      }
      if (endpointType === 'Gateway') {
        const ids = selectedRtbs.map((o) => o.value).filter((v): v is string => Boolean(v));
        if (ids.length > 0) payload.routeTableIds = ids;
      } else {
        const subnetIds = selectedSubnets
          .map((o) => o.value)
          .filter((v): v is string => Boolean(v));
        const securityGroupIds = selectedSgs
          .map((o) => o.value)
          .filter((v): v is string => Boolean(v));
        if (subnetIds.length > 0) payload.subnetIds = subnetIds;
        if (securityGroupIds.length > 0) payload.securityGroupIds = securityGroupIds;
        payload.privateDnsEnabled = privateDnsEnabled;
      }

      const created = await api.post<VpcEndpointItem>('/api/services/vpc/endpoints', payload);
      if (reqGen !== genRef.current) return;
      bumpRefresh();
      addFlash({
        type: 'success',
        header: 'VPC endpoint created',
        content: `Created ${created.vpcEndpointType} endpoint ${created.vpcEndpointId} for ${created.serviceName} in ${created.vpcId}${
          policyMode === 'custom' ? ' with a custom policy document.' : '.'
        }`,
      });
      navigate('/vpc/endpoints');
    } catch (e: unknown) {
      if (reqGen !== genRef.current) return;
      if (e instanceof ApiError && (e.status === 403 || e.denied)) {
        if (e.denied) setDenied(e.denied);
        else setSubmitError(e.message || 'Access denied.');
      } else {
        setSubmitError(getErrorMessage(e) || 'Failed to create VPC endpoint.');
      }
    } finally {
      if (reqGen === genRef.current) setSaving(false);
    }
  };

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Privately connect your VPC to supported AWS services via Gateway and Interface endpoints.`}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="vpc" size={28} />
            <span>Create endpoint</span>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="l">
        {denied && <AccessDeniedAlert denied={denied} />}
        {loadWarning && (
          <Alert
            type="warning"
            header="Some endpoint options could not be loaded"
            dismissible
            onDismiss={() => setLoadWarning(null)}
          >
            {loadWarning}
          </Alert>
        )}
        {submitError && (
          <Alert
            type="error"
            header="Unable to create VPC endpoint"
            dismissible
            onDismiss={() => setSubmitError(null)}
          >
            {submitError}
          </Alert>
        )}

        <Container header={<Header variant="h2">Endpoint settings</Header>}>
          <SpaceBetween size="m">
            <FormField
              label={
                <span>
                  Name tag - <em>optional</em>
                </span>
              }
              description="Creates a tag with a key of 'Name' and a value that you specify."
            >
              <Input
                value={name}
                disabled={saving}
                onChange={({ detail }) => setName(detail.value)}
                placeholder="e.g. s3-gateway-endpoint"
              />
            </FormField>

            <FormField
              label="Type"
              description="AWS services — choose whether traffic routes via route tables (Gateway) or PrivateLink ENIs (Interface)."
            >
              <Tiles
                value={endpointType}
                onChange={({ detail }) =>
                  handleTypeChange(detail.value === 'Interface' ? 'Interface' : 'Gateway')
                }
                columns={2}
                items={[
                  {
                    value: 'Gateway',
                    label: 'Gateway (AWS services)',
                    description:
                      'Route table target for Amazon S3 and DynamoDB with no ENIs required.',
                    disabled: saving,
                  },
                  {
                    value: 'Interface',
                    label: 'Interface (PrivateLink)',
                    description:
                      'Elastic network interfaces inside your VPC subnets with security groups and optional private DNS.',
                    disabled: saving,
                  },
                ]}
              />
            </FormField>
          </SpaceBetween>
        </Container>

        <Container
          header={
            <Header
              variant="h2"
              description="Search and select an AWS endpoint service, or enter a valid service name directly."
            >
              Services
            </Header>
          }
        >
          <SpaceBetween size="m">
            <Table
              selectionType="single"
              selectedItems={selectedServiceRows}
              onSelectionChange={({ detail }) => handleSelectServiceRow(detail.selectedItems)}
              trackBy="serviceName"
              loading={loadingInit}
              loadingText="Loading endpoint services..."
              items={filteredServices}
              variant="embedded"
              filter={
                <TextFilter
                  filteringText={serviceFilter}
                  onChange={({ detail }) => setServiceFilter(detail.filteringText)}
                  filteringPlaceholder="Search services (e.g. s3, dynamodb, ec2, ssm)"
                  countText={`${filteredServices.length} matches`}
                />
              }
              columnDefinitions={[
                {
                  id: 'serviceName',
                  header: 'Service name',
                  cell: (s) => <code>{s.serviceName}</code>,
                },
                {
                  id: 'serviceType',
                  header: 'Type',
                  width: 140,
                  cell: (s) => (s.serviceType || []).join(', ') || '-',
                },
                {
                  id: 'owner',
                  header: 'Owner',
                  width: 110,
                  cell: (s) => s.owner || 'amazon',
                },
                {
                  id: 'azs',
                  header: 'Availability Zones',
                  cell: (s) => (s.availabilityZones || []).join(', ') || '-',
                },
              ]}
              empty={
                <Box textAlign="center" color="text-body-secondary" padding="m">
                  No matching endpoint services found. You can enter a service name manually below.
                </Box>
              }
            />

            <FormField
              label="Service name"
              description={`Example: com.amazonaws.${region}.s3`}
              errorText={attemptedSubmit ? serviceNameError : undefined}
            >
              <Input
                value={serviceName}
                disabled={saving}
                onChange={({ detail }) => {
                  setServiceName(detail.value);
                  const found = catalogServices.find(
                    (s) => s.serviceName === detail.value.trim()
                  );
                  setSelectedServiceRows(found ? [found] : []);
                }}
                placeholder={`com.amazonaws.${region}.s3`}
              />
            </FormField>

            {matchedService && (
              <KeyValuePairs
                columns={3}
                items={[
                  { label: 'Service type', value: (matchedService.serviceType || []).join(', ') || '-' },
                  {
                    label: 'Policy supported',
                    value: matchedService.vpcEndpointPolicySupported ? 'Yes' : 'No',
                  },
                  {
                    label: 'Private DNS name',
                    value: matchedService.privateDnsName || '-',
                  },
                ]}
              />
            )}
          </SpaceBetween>
        </Container>

        <Container header={<Header variant="h2">Network settings</Header>}>
          <SpaceBetween size="m">
            <FormField
              label="VPC"
              description="The VPC in which to create the endpoint."
              errorText={attemptedSubmit && !vpcId ? 'Select a VPC.' : undefined}
            >
              <Select
                statusType={loadingInit ? 'loading' : 'finished'}
                loadingText="Loading VPCs..."
                disabled={saving}
                selectedOption={
                  selectedVpc
                    ? {
                        label: `${selectedVpc.name || selectedVpc.vpcId} (${selectedVpc.vpcId})`,
                        value: selectedVpc.vpcId,
                        description: selectedVpc.cidrBlock,
                      }
                    : null
                }
                onChange={({ detail }) => {
                  setVpcId(detail.selectedOption.value || '');
                  setSelectedRtbs([]);
                  setSelectedSubnets([]);
                  setSelectedSgs([]);
                }}
                options={vpcs.map((v) => ({
                  label: `${v.name || v.vpcId} (${v.vpcId})`,
                  value: v.vpcId,
                  description: `${v.cidrBlock}${v.isDefault ? ' • Default VPC' : ''}`,
                }))}
                placeholder="Select a VPC"
                empty="No VPCs available in this region."
              />
            </FormField>

            {endpointType === 'Gateway' ? (
              <FormField
                label={
                  <span>
                    Route tables - <em>optional</em>
                  </span>
                }
                description="Select the route tables in the chosen VPC that should route traffic to this gateway endpoint."
              >
                <Multiselect
                  disabled={saving || !vpcId}
                  selectedOptions={selectedRtbs}
                  onChange={({ detail }) => setSelectedRtbs(detail.selectedOptions)}
                  options={vpcRtbs.map((r) => ({
                    label: `${r.name || r.routeTableId} (${r.routeTableId})`,
                    value: r.routeTableId,
                    description: r.associations?.some((a) => a.main) ? 'Main route table' : undefined,
                  }))}
                  placeholder="Select route tables"
                  empty="No route tables found in the selected VPC."
                />
              </FormField>
            ) : (
              <SpaceBetween size="m">
                <FormField
                  label={
                    <span>
                      Subnets - <em>optional</em>
                    </span>
                  }
                  description="Select one or more subnets in the chosen VPC to host the endpoint network interfaces."
                >
                  <Multiselect
                    disabled={saving || !vpcId}
                    selectedOptions={selectedSubnets}
                    onChange={({ detail }) => setSelectedSubnets(detail.selectedOptions)}
                    options={vpcSubnets.map((s) => ({
                      label: `${s.name || s.subnetId} (${s.subnetId})`,
                      value: s.subnetId,
                      description: `${s.availabilityZone} • ${s.cidrBlock}`,
                    }))}
                    placeholder="Select subnets"
                    empty="No subnets found in the selected VPC."
                  />
                </FormField>

                <FormField
                  label={
                    <span>
                      Security groups - <em>optional</em>
                    </span>
                  }
                  description="Security groups associated with the endpoint network interfaces."
                >
                  <Multiselect
                    disabled={saving || !vpcId}
                    selectedOptions={selectedSgs}
                    onChange={({ detail }) => setSelectedSgs(detail.selectedOptions)}
                    options={vpcSgs.map((g) => ({
                      label: `${g.groupName} (${g.groupId})`,
                      value: g.groupId,
                      description: g.description || undefined,
                    }))}
                    placeholder="Select security groups"
                    empty="No security groups found in the selected VPC."
                  />
                </FormField>

                <FormField
                  label="Additional settings"
                  description="Enable private DNS hostnames for supported Interface endpoints."
                >
                  <Toggle
                    checked={privateDnsEnabled}
                    disabled={saving}
                    onChange={({ detail }) => setPrivateDnsEnabled(detail.checked)}
                  >
                    Enable DNS name (private DNS)
                  </Toggle>
                </FormField>
              </SpaceBetween>
            )}
          </SpaceBetween>
        </Container>

        <Container
          header={
            <Header
              variant="h2"
              description="Use the default full-access endpoint policy or specify a custom JSON policy document."
            >
              Policy - optional
            </Header>
          }
        >
          <SpaceBetween size="m">
            <RadioGroup
              value={policyMode}
              onChange={({ detail }) =>
                setPolicyMode(detail.value === 'custom' ? 'custom' : 'full-access')
              }
              items={[
                {
                  value: 'full-access',
                  label: 'Full access',
                  description: 'Allows full access to the AWS service through this endpoint.',
                  disabled: saving,
                },
                {
                  value: 'custom',
                  label: 'Custom',
                  description:
                    'Provide a custom endpoint policy JSON document to control access through this endpoint.',
                  disabled: saving,
                },
              ]}
            />

            {policyMode === 'custom' && (
              <JsonPolicyEditor
                value={policyDocument}
                onChange={setPolicyDocument}
                readOnly={saving}
                height="220px"
                label="Endpoint policy JSON"
              />
            )}
          </SpaceBetween>
        </Container>

        <div className="sim-vpc-action-bar">
          <Button
            variant="link"
            wrapText={false}
            disabled={saving}
            onClick={() => navigate('/vpc/endpoints')}
          >
            Cancel
          </Button>
          <Button
            variant="primary"
            wrapText={false}
            loading={saving}
            disabled={loadingInit}
            onClick={handleSubmit}
          >
            Create endpoint
          </Button>
        </div>
      </SpaceBetween>
    </ContentLayout>
  );
}
