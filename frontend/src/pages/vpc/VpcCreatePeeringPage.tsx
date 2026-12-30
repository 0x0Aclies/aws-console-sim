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
  VpcItem,
  VpcPeeringConnectionItem,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';
import { doCidrsOverlap, getErrorMessage, parseIpv4Cidr } from './vpcCreateHelpers';

export default function VpcCreatePeeringPage() {
  const navigate = useNavigate();
  const { region, accountId, activePrincipal, addFlash, bumpRefresh } = useConsole();

  const [vpcs, setVpcs] = useState<VpcItem[]>([]);
  const [loadingInit, setLoadingInit] = useState(false);

  const [name, setName] = useState('');
  const [requesterVpcId, setRequesterVpcId] = useState('');
  const [accepterVpcId, setAccepterVpcId] = useState('');
  const [accountScope, setAccountScope] = useState<'my-account' | 'another-account'>('my-account');
  const [regionScope, setRegionScope] = useState<'this-region' | 'another-region'>('this-region');

  const [saving, setSaving] = useState(false);
  const [attemptedSubmit, setAttemptedSubmit] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [submitError, setSubmitError] = useState<string | null>(null);

  const genRef = useRef(0);

  useEffect(() => {
    const gen = ++genRef.current;
    setLoadingInit(true);
    setDenied(null);
    setSubmitError(null);
    setAttemptedSubmit(false);
    setVpcs([]);
    setRequesterVpcId('');
    setAccepterVpcId('');

    api
      .get<{ vpcs: VpcItem[] }>('/api/services/vpc/vpcs')
      .then((res) => {
        if (gen !== genRef.current) return;
        const list = res.vpcs || [];
        setVpcs(list);
        if (list.length > 0) setRequesterVpcId(list[0].vpcId);
        if (list.length > 1) setAccepterVpcId(list[1].vpcId);
        else if (list.length === 1) setAccepterVpcId(list[0].vpcId);
      })
      .catch((e: unknown) => {
        if (gen !== genRef.current) return;
        if (e instanceof ApiError && (e.status === 403 || e.denied)) {
          if (e.denied) setDenied(e.denied);
          else setSubmitError(e.message || 'Access denied while loading VPCs.');
        } else {
          setSubmitError(getErrorMessage(e) || 'Failed to load VPCs.');
        }
      })
      .finally(() => {
        if (gen === genRef.current) setLoadingInit(false);
      });
  }, [region, activePrincipal.arn]);

  const requesterVpc = useMemo(
    () => vpcs.find((v) => v.vpcId === requesterVpcId) || null,
    [vpcs, requesterVpcId]
  );

  const accepterVpc = useMemo(
    () => vpcs.find((v) => v.vpcId === accepterVpcId) || null,
    [vpcs, accepterVpcId]
  );

  const cidrOverlapWarning = useMemo(() => {
    if (!requesterVpc || !accepterVpc || requesterVpc.vpcId === accepterVpc.vpcId) return null;
    const reqCidr = parseIpv4Cidr(requesterVpc.cidrBlock, 0, 32);
    const accCidr = parseIpv4Cidr(accepterVpc.cidrBlock, 0, 32);
    if (!reqCidr.ok || !accCidr.ok) return null;
    if (doCidrsOverlap(reqCidr, accCidr)) {
      return `The selected VPC CIDR blocks overlap (${requesterVpc.cidrBlock} and ${accepterVpc.cidrBlock}). AWS rejects routing between overlapping peering CIDR blocks.`;
    }
    return null;
  }, [requesterVpc, accepterVpc]);

  const handleSubmit = async () => {
    setAttemptedSubmit(true);
    setDenied(null);
    setSubmitError(null);

    if (!requesterVpcId) {
      setSubmitError('Select a requester VPC.');
      return;
    }
    if (!accepterVpcId) {
      setSubmitError('Select an accepter VPC.');
      return;
    }

    const reqGen = genRef.current;
    setSaving(true);
    try {
      const payload: { vpcId: string; peerVpcId: string; name?: string } = {
        vpcId: requesterVpcId,
        peerVpcId: accepterVpcId,
      };
      if (name.trim()) payload.name = name.trim();
      const created = await api.post<VpcPeeringConnectionItem & { name?: string }>(
        '/api/services/vpc/peering',
        payload
      );
      if (reqGen !== genRef.current) return;
      bumpRefresh();
      addFlash({
        type: 'success',
        header: 'Peering connection requested',
        content: `Created VPC peering connection ${created.vpcPeeringConnectionId}${
          created.name || name.trim() ? ` (${created.name || name.trim()})` : ''
        } (${created.requesterVpcId} → ${created.accepterVpcId}).`,
      });
      navigate('/vpc/peering');
    } catch (e: unknown) {
      if (reqGen !== genRef.current) return;
      if (e instanceof ApiError && (e.status === 403 || e.denied)) {
        if (e.denied) setDenied(e.denied);
        else setSubmitError(e.message || 'Access denied.');
      } else {
        setSubmitError(getErrorMessage(e) || 'Failed to create peering connection.');
      }
    } finally {
      if (reqGen === genRef.current) setSaving(false);
    }
  };

  const vpcOptions = vpcs.map((v) => ({
    label: `${v.name || v.vpcId} (${v.vpcId})`,
    value: v.vpcId,
    description: `${v.cidrBlock}${v.isDefault ? ' • Default VPC' : ''}`,
  }));

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Create a private networking connection between two VPCs.`}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="vpc" size={28} />
            <span>Create peering connection</span>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="l">
        {denied && <AccessDeniedAlert denied={denied} />}
        {submitError && (
          <Alert
            type="error"
            header="Unable to create peering connection"
            dismissible
            onDismiss={() => setSubmitError(null)}
          >
            {submitError}
          </Alert>
        )}

        <Container header={<Header variant="h2">Peering connection settings</Header>}>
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
                placeholder="e.g. app-to-shared-services"
              />
            </FormField>

            <FormField
              label="VPC ID (Requester)"
              description="Select the local VPC requesting the peering connection."
              errorText={
                attemptedSubmit && !requesterVpcId ? 'Select a requester VPC.' : undefined
              }
            >
              <Select
                statusType={loadingInit ? 'loading' : 'finished'}
                loadingText="Loading VPCs..."
                disabled={saving}
                selectedOption={
                  requesterVpc
                    ? {
                        label: `${requesterVpc.name || requesterVpc.vpcId} (${requesterVpc.vpcId})`,
                        value: requesterVpc.vpcId,
                        description: requesterVpc.cidrBlock,
                      }
                    : null
                }
                onChange={({ detail }) =>
                  setRequesterVpcId(detail.selectedOption.value || '')
                }
                options={vpcOptions}
                placeholder="Select requester VPC"
                empty="No VPCs available in this region."
              />
            </FormField>

            {requesterVpc && (
              <KeyValuePairs
                columns={3}
                items={[
                  { label: 'Requester VPC ID', value: <code>{requesterVpc.vpcId}</code> },
                  { label: 'IPv4 CIDR', value: <code>{requesterVpc.cidrBlock}</code> },
                  { label: 'State', value: requesterVpc.state },
                ]}
              />
            )}
          </SpaceBetween>
        </Container>

        <Container header={<Header variant="h2">Select another VPC to peer with</Header>}>
          <SpaceBetween size="m">
            <FormField label="Account">
              <RadioGroup
                value={accountScope}
                onChange={({ detail }) =>
                  setAccountScope(
                    detail.value === 'another-account' ? 'another-account' : 'my-account'
                  )
                }
                items={[
                  {
                    value: 'my-account',
                    label: `My account (${accountId})`,
                    disabled: saving,
                  },
                  {
                    value: 'another-account',
                    label: 'Another account',
                    description: 'Cross-account peering is not supported by the local simulator API.',
                    disabled: true,
                  },
                ]}
              />
            </FormField>

            <FormField label="Region">
              <RadioGroup
                value={regionScope}
                onChange={({ detail }) =>
                  setRegionScope(
                    detail.value === 'another-region' ? 'another-region' : 'this-region'
                  )
                }
                items={[
                  {
                    value: 'this-region',
                    label: `This region (${region})`,
                    disabled: saving,
                  },
                  {
                    value: 'another-region',
                    label: 'Another region',
                    description: 'Inter-region peering is not supported by the local simulator API.',
                    disabled: true,
                  },
                ]}
              />
            </FormField>

            <FormField
              label="VPC ID (Accepter)"
              description="Select the VPC to accept the peering connection."
              errorText={
                attemptedSubmit && !accepterVpcId ? 'Select an accepter VPC.' : undefined
              }
            >
              <Select
                statusType={loadingInit ? 'loading' : 'finished'}
                loadingText="Loading VPCs..."
                disabled={saving}
                selectedOption={
                  accepterVpc
                    ? {
                        label: `${accepterVpc.name || accepterVpc.vpcId} (${accepterVpc.vpcId})`,
                        value: accepterVpc.vpcId,
                        description: accepterVpc.cidrBlock,
                      }
                    : null
                }
                onChange={({ detail }) => setAccepterVpcId(detail.selectedOption.value || '')}
                options={vpcOptions}
                placeholder="Select accepter VPC"
                empty="No VPCs available in this region."
              />
            </FormField>

            {accepterVpc && (
              <KeyValuePairs
                columns={3}
                items={[
                  { label: 'Accepter VPC ID', value: <code>{accepterVpc.vpcId}</code> },
                  { label: 'IPv4 CIDR', value: <code>{accepterVpc.cidrBlock}</code> },
                  { label: 'State', value: accepterVpc.state },
                ]}
              />
            )}

            {requesterVpcId && accepterVpcId && requesterVpcId === accepterVpcId && (
              <Alert type="warning" header="Same VPC selected">
                The requester and accepter VPC IDs are identical. Select two distinct VPCs to
                establish a meaningful peering connection.
              </Alert>
            )}

            {cidrOverlapWarning && (
              <Alert type="warning" header="Overlapping CIDR blocks detected">
                {cidrOverlapWarning}
              </Alert>
            )}
          </SpaceBetween>
        </Container>

        <div className="sim-vpc-action-bar">
          <Button
            variant="link"
            wrapText={false}
            disabled={saving}
            onClick={() => navigate('/vpc/peering')}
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
            Create peering connection
          </Button>
        </div>
      </SpaceBetween>
    </ContentLayout>
  );
}
