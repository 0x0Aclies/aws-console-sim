import { useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Button from '@cloudscape-design/components/button';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import KeyValuePairs from '@cloudscape-design/components/key-value-pairs';
import RadioGroup from '@cloudscape-design/components/radio-group';
import Select from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type {
  AccessDeniedDetail,
  Ec2ElasticIpItem,
  SubnetItem,
  VpcItem,
  VpcNatGatewayItem,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';
import { getErrorMessage } from './vpcCreateHelpers';

type ConnectivityType = 'public' | 'private';

interface AllocateEipResponse {
  allocationId: string;
  publicIp: string;
  domain: string;
  arn: string;
}

export default function VpcCreateNatGatewayPage() {
  const navigate = useNavigate();
  const { region, activePrincipal, addFlash, bumpRefresh } = useConsole();

  const [vpcs, setVpcs] = useState<VpcItem[]>([]);
  const [subnets, setSubnets] = useState<SubnetItem[]>([]);
  const [eips, setEips] = useState<Ec2ElasticIpItem[]>([]);
  const [loadingInit, setLoadingInit] = useState(false);

  const [name, setName] = useState('');
  const [subnetId, setSubnetId] = useState('');
  const [connectivityType, setConnectivityType] = useState<ConnectivityType>('public');
  const [allocationId, setAllocationId] = useState('');

  const [allocatingEip, setAllocatingEip] = useState(false);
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
    setVpcs([]);
    setSubnets([]);
    setEips([]);
    setSubnetId('');
    setAllocationId('');
    setAttemptedSubmit(false);

    Promise.allSettled([
      api.get<{ vpcs: VpcItem[] }>('/api/services/vpc/vpcs'),
      api.get<{ subnets: SubnetItem[] }>('/api/services/vpc/subnets'),
      api.get<{ elasticIps: Ec2ElasticIpItem[] }>('/api/services/ec2/elastic-ips'),
    ])
      .then(([vpcRes, subRes, eipRes]) => {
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

        if (vpcRes.status === 'fulfilled') {
          setVpcs(vpcRes.value.vpcs || []);
        } else {
          recordFailure(vpcRes.reason, 'VPCs');
        }

        if (subRes.status === 'fulfilled') {
          const list = subRes.value.subnets || [];
          setSubnets(list);
          if (list.length > 0) setSubnetId(list[0].subnetId);
        } else {
          recordFailure(subRes.reason, 'Subnets');
        }

        if (eipRes.status === 'fulfilled') {
          setEips(eipRes.value.elasticIps || []);
        } else {
          recordFailure(eipRes.reason, 'Elastic IPs');
        }

        if (firstDenied) setDenied(firstDenied);
        if (warnings.length > 0) setLoadWarning(warnings.join(' | '));
      })
      .finally(() => {
        if (gen === genRef.current) setLoadingInit(false);
      });
  }, [region, activePrincipal.arn]);

  const vpcById = useMemo(() => {
    const map = new Map<string, VpcItem>();
    for (const v of vpcs) map.set(v.vpcId, v);
    return map;
  }, [vpcs]);

  const selectedSubnet = useMemo(
    () => subnets.find((s) => s.subnetId === subnetId) || null,
    [subnets, subnetId]
  );

  const availableEips = useMemo(
    () => eips.filter((e) => !e.associationId),
    [eips]
  );

  const handleAllocateEip = async () => {
    const reqGen = genRef.current;
    setAllocatingEip(true);
    setDenied(null);
    setSubmitError(null);
    try {
      const created = await api.post<AllocateEipResponse>('/api/services/ec2/elastic-ips', {
        domain: 'vpc',
      });
      if (reqGen !== genRef.current) return;
      const newItem: Ec2ElasticIpItem = {
        allocationId: created.allocationId,
        associationId: null,
        publicIp: created.publicIp,
        privateIpAddress: null,
        instanceId: null,
        networkInterfaceId: null,
        domain: created.domain || 'vpc',
        tags: [],
        arn: created.arn,
      };
      setEips((prev) => [newItem, ...prev]);
      setAllocationId(created.allocationId);
      addFlash({
        type: 'success',
        content: `Allocated Elastic IP ${created.publicIp} (${created.allocationId}).`,
      });
    } catch (e: unknown) {
      if (reqGen !== genRef.current) return;
      if (e instanceof ApiError && (e.status === 403 || e.denied)) {
        if (e.denied) setDenied(e.denied);
        else setSubmitError(e.message || 'Access denied while allocating Elastic IP.');
      } else {
        setSubmitError(getErrorMessage(e) || 'Failed to allocate Elastic IP.');
      }
    } finally {
      if (reqGen === genRef.current) setAllocatingEip(false);
    }
  };

  const handleSubmit = async () => {
    setAttemptedSubmit(true);
    setDenied(null);
    setSubmitError(null);

    if (!subnetId.trim()) {
      setSubmitError('Select a subnet for the NAT gateway.');
      return;
    }
    if (connectivityType === 'public' && !allocationId.trim()) {
      setSubmitError(
        'Public NAT gateways require an Elastic IP allocation ID. Select one or click Allocate Elastic IP.'
      );
      return;
    }

    const reqGen = genRef.current;
    setSaving(true);
    try {
      const payload: {
        subnetId: string;
        connectivityType: ConnectivityType;
        allocationId?: string;
        name?: string;
      } = {
        subnetId: subnetId.trim(),
        connectivityType,
      };
      if (name.trim()) {
        payload.name = name.trim();
      }
      if (connectivityType === 'public') {
        payload.allocationId = allocationId.trim();
      }
      const created = await api.post<VpcNatGatewayItem & { name?: string }>(
        '/api/services/vpc/nat-gateways',
        payload
      );
      if (reqGen !== genRef.current) return;
      bumpRefresh();
      addFlash({
        type: 'success',
        header: 'NAT gateway created',
        content: `Created ${created.connectivityType} NAT gateway ${created.natGatewayId}${
          created.name || name.trim() ? ` (${created.name || name.trim()})` : ''
        } in subnet ${created.subnetId}.`,
      });
      navigate('/vpc/nat-gateways');
    } catch (e: unknown) {
      if (reqGen !== genRef.current) return;
      if (e instanceof ApiError && (e.status === 403 || e.denied)) {
        if (e.denied) setDenied(e.denied);
        else setSubmitError(e.message || 'Access denied.');
      } else {
        setSubmitError(getErrorMessage(e) || 'Failed to create NAT gateway.');
      }
    } finally {
      if (reqGen === genRef.current) setSaving(false);
    }
  };

  const subnetOptions = subnets.map((s) => {
    const vpc = vpcById.get(s.vpcId);
    const vpcLabel = vpc?.name ? `${vpc.name} (${s.vpcId})` : s.vpcId;
    return {
      label: `${s.name || s.subnetId} (${s.subnetId})`,
      value: s.subnetId,
      description: `${vpcLabel} • ${s.availabilityZone} • ${s.cidrBlock}`,
    };
  });

  const selectedEip = availableEips.find((e) => e.allocationId === allocationId) || null;

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Enable instances in a private subnet to connect to services outside your VPC.`}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="vpc" size={28} />
            <span>Create NAT gateway</span>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="l">
        {denied && <AccessDeniedAlert denied={denied} />}
        {loadWarning && (
          <Alert type="warning" header="Partial data loaded">
            {loadWarning}
          </Alert>
        )}
        {submitError && (
          <Alert
            type="error"
            header="Unable to create NAT gateway"
            dismissible
            onDismiss={() => setSubmitError(null)}
          >
            {submitError}
          </Alert>
        )}

        <Container header={<Header variant="h2">NAT gateway settings</Header>}>
          <SpaceBetween size="m">
            <FormField
              label={
                <span>
                  Name - <em>optional</em>
                </span>
              }
              description="Creates a tag with a key of 'Name' and a value that you specify."
            >
              <Input
                value={name}
                disabled={saving}
                onChange={({ detail }) => setName(detail.value)}
                placeholder="my-nat-gateway"
              />
            </FormField>

            <FormField
              label="Subnet"
              description="Select the subnet in which to create the NAT gateway (public subnet for public connectivity)."
              errorText={attemptedSubmit && !subnetId ? 'Select a subnet.' : undefined}
            >
              <Select
                statusType={loadingInit ? 'loading' : 'finished'}
                loadingText="Loading subnets..."
                disabled={saving}
                selectedOption={
                  selectedSubnet
                    ? {
                        label: `${selectedSubnet.name || selectedSubnet.subnetId} (${selectedSubnet.subnetId})`,
                        value: selectedSubnet.subnetId,
                      }
                    : null
                }
                onChange={({ detail }) => setSubnetId(detail.selectedOption.value || '')}
                options={subnetOptions}
                placeholder="Select a subnet"
                empty="No subnets available in this region."
              />
            </FormField>

            {selectedSubnet && (
              <div
                style={{
                  border: '1px solid var(--sim-border-color)',
                  background: 'var(--sim-surface-subtle)',
                  borderRadius: 8,
                  padding: '12px 16px',
                }}
              >
                <KeyValuePairs
                  columns={4}
                  items={[
                    { label: 'VPC ID', value: <code>{selectedSubnet.vpcId}</code> },
                    { label: 'Availability Zone', value: selectedSubnet.availabilityZone || '-' },
                    { label: 'IPv4 CIDR', value: <code>{selectedSubnet.cidrBlock}</code> },
                    {
                      label: 'Available IPs',
                      value: String(selectedSubnet.availableIpAddressCount),
                    },
                  ]}
                />
              </div>
            )}

            <FormField
              label="Connectivity type"
              description="Choose whether the NAT gateway connects to the internet (public) or only to other VPCs and on-premises networks (private)."
            >
              <RadioGroup
                value={connectivityType}
                onChange={({ detail }) => {
                  const next = detail.value as ConnectivityType;
                  setConnectivityType(next);
                  setSubmitError(null);
                  if (next === 'private') setAllocationId('');
                }}
                items={[
                  {
                    value: 'public',
                    label: 'Public',
                    description:
                      'Connects to the internet via an Elastic IP allocation ID.',
                  },
                  {
                    value: 'private',
                    label: 'Private',
                    description:
                      'Connects to other VPCs or on-premises networks without an Elastic IP.',
                  },
                ]}
              />
            </FormField>

            {connectivityType === 'public' && (
              <FormField
                label="Elastic IP allocation ID"
                description="Select an unassociated Elastic IP or allocate a new one inline."
                errorText={
                  attemptedSubmit && connectivityType === 'public' && !allocationId
                    ? 'An Elastic IP allocation ID is required for a public NAT gateway.'
                    : undefined
                }
              >
                <div
                  style={{
                    display: 'flex',
                    gap: 12,
                    alignItems: 'center',
                    flexWrap: 'wrap',
                  }}
                >
                  <div style={{ flex: 1, minWidth: 260 }}>
                    <Select
                      statusType={loadingInit ? 'loading' : 'finished'}
                      loadingText="Loading Elastic IPs..."
                      disabled={saving || allocatingEip}
                      selectedOption={
                        selectedEip
                          ? {
                              label: `${selectedEip.publicIp} (${selectedEip.allocationId})`,
                              value: selectedEip.allocationId,
                            }
                          : allocationId
                          ? { label: allocationId, value: allocationId }
                          : null
                      }
                      onChange={({ detail }) =>
                        setAllocationId(detail.selectedOption.value || '')
                      }
                      options={availableEips.map((e) => ({
                        label: `${e.publicIp} (${e.allocationId})`,
                        value: e.allocationId,
                        description: e.domain || 'vpc',
                      }))}
                      placeholder="Select an Elastic IP"
                      empty="No unassociated Elastic IPs found. Click Allocate Elastic IP."
                    />
                  </div>
                  <Button
                    loading={allocatingEip}
                    disabled={saving}
                    wrapText={false}
                    onClick={handleAllocateEip}
                  >
                    Allocate Elastic IP
                  </Button>
                </div>
              </FormField>
            )}
          </SpaceBetween>
        </Container>

        <div className="sim-vpc-action-bar">
          <Button
            variant="link"
            disabled={saving || allocatingEip}
            onClick={() => navigate('/vpc/nat-gateways')}
          >
            Cancel
          </Button>
          <Button
            variant="primary"
            wrapText={false}
            loading={saving}
            disabled={loadingInit || allocatingEip}
            onClick={handleSubmit}
          >
            Create NAT gateway
          </Button>
        </div>
      </SpaceBetween>
    </ContentLayout>
  );
}
