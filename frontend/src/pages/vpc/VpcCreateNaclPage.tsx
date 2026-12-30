import { useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Button from '@cloudscape-design/components/button';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import Select from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type { AccessDeniedDetail, VpcItem } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';
import { getErrorMessage } from './vpcCreateHelpers';

interface CreateNaclResponse {
  networkAclId: string;
  vpcId: string;
  name?: string;
}

export default function VpcCreateNaclPage() {
  const navigate = useNavigate();
  const { region, activePrincipal, addFlash, bumpRefresh } = useConsole();

  const [vpcs, setVpcs] = useState<VpcItem[]>([]);
  const [loadingInit, setLoadingInit] = useState(false);

  const [name, setName] = useState('');
  const [vpcId, setVpcId] = useState('');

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
    setVpcs([]);
    setVpcId('');
    setAttemptedSubmit(false);

    api
      .get<{ vpcs: VpcItem[] }>('/api/services/vpc/vpcs')
      .then((res) => {
        if (gen !== genRef.current) return;
        const list = res.vpcs || [];
        setVpcs(list);
        if (list.length > 0) setVpcId(list[0].vpcId);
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

  const selectedVpc = useMemo(
    () => vpcs.find((v) => v.vpcId === vpcId) || null,
    [vpcs, vpcId]
  );

  const handleSubmit = async () => {
    setAttemptedSubmit(true);
    setDenied(null);
    setSubmitError(null);

    if (!vpcId) {
      setSubmitError('Select a VPC for the network ACL.');
      return;
    }

    const reqGen = genRef.current;
    setSaving(true);
    try {
      const payload: { vpcId: string; name?: string } = { vpcId };
      if (name.trim()) payload.name = name.trim();
      const created = await api.post<CreateNaclResponse>(
        '/api/services/vpc/network-acls',
        payload
      );
      if (reqGen !== genRef.current) return;
      bumpRefresh();
      addFlash({
        type: 'success',
        header: 'Network ACL created',
        content: `Created network ACL ${created.networkAclId}${
          created.name ? ` (${created.name})` : ''
        } in ${created.vpcId}.`,
      });
      navigate('/vpc/network-acls');
    } catch (e: unknown) {
      if (reqGen !== genRef.current) return;
      if (e instanceof ApiError && (e.status === 403 || e.denied)) {
        if (e.denied) setDenied(e.denied);
        else setSubmitError(e.message || 'Access denied.');
      } else {
        setSubmitError(getErrorMessage(e) || 'Failed to create network ACL.');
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
          description={`Region: ${region} — A network ACL is a stateless firewall for controlling traffic in and out of one or more subnets.`}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="vpc" size={28} />
            <span>Create network ACL</span>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="l">
        {denied && <AccessDeniedAlert denied={denied} />}
        {submitError && (
          <Alert
            type="error"
            header="Unable to create network ACL"
            dismissible
            onDismiss={() => setSubmitError(null)}
          >
            {submitError}
          </Alert>
        )}

        <Container header={<Header variant="h2">Network ACL settings</Header>}>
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
                placeholder="my-network-acl"
              />
            </FormField>

            <FormField
              label="VPC"
              description="The VPC in which to create this network ACL."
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
                onChange={({ detail }) => setVpcId(detail.selectedOption.value || '')}
                options={vpcs.map((v) => ({
                  label: `${v.name || v.vpcId} (${v.vpcId})`,
                  value: v.vpcId,
                  description: `${v.cidrBlock}${v.isDefault ? ' • Default VPC' : ''}`,
                }))}
                placeholder="Select a VPC"
                empty="No VPCs available in this region."
              />
            </FormField>

            <Alert type="info" header="Default deny-all rules">
              Custom network ACLs are created with default deny-all rules (rule{' '}
              <code>*</code> / <code>32767</code>, <code>0.0.0.0/0</code>, <code>DENY</code>) for
              both inbound and outbound traffic. Remember to add explicit allow rules (for example,
              rule <code>100</code>) after creation.
            </Alert>
          </SpaceBetween>
        </Container>

        <div className="sim-vpc-action-bar">
          <Button
            variant="link"
            disabled={saving}
            onClick={() => navigate('/vpc/network-acls')}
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
            Create network ACL
          </Button>
        </div>
      </SpaceBetween>
    </ContentLayout>
  );
}
