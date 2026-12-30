import { useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Button from '@cloudscape-design/components/button';
import Checkbox from '@cloudscape-design/components/checkbox';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import SpaceBetween from '@cloudscape-design/components/space-between';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type { AccessDeniedDetail, VpcTransitGatewayItem } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';
import { getErrorMessage } from './vpcCreateHelpers';

function isValidPrivateAsn(value: number): boolean {
  return (
    Number.isInteger(value) &&
    ((value >= 64512 && value <= 65534) || (value >= 4200000000 && value <= 4294967294))
  );
}

type TgwOptionValue = 'enable' | 'disable';

interface TgwOptionsPayload {
  DnsSupport: TgwOptionValue;
  VpnEcmpSupport: TgwOptionValue;
  DefaultRouteTableAssociation: TgwOptionValue;
  DefaultRouteTablePropagation: TgwOptionValue;
  AutoAcceptSharedAttachments: TgwOptionValue;
  MulticastSupport: TgwOptionValue;
}

export default function VpcCreateTransitGatewayPage() {
  const navigate = useNavigate();
  const { region, activePrincipal, addFlash, bumpRefresh } = useConsole();

  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [amazonSideAsn, setAmazonSideAsn] = useState('64512');
  const [dnsSupport, setDnsSupport] = useState(true);
  const [vpnEcmpSupport, setVpnEcmpSupport] = useState(true);
  const [defaultRtAssociation, setDefaultRtAssociation] = useState(true);
  const [defaultRtPropagation, setDefaultRtPropagation] = useState(true);
  const [autoAcceptShared, setAutoAcceptShared] = useState(false);
  const [multicastSupport, setMulticastSupport] = useState(false);

  const [saving, setSaving] = useState(false);
  const [attemptedSubmit, setAttemptedSubmit] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [submitError, setSubmitError] = useState<string | null>(null);

  const genRef = useRef(0);

  useEffect(() => {
    genRef.current += 1;
    setDenied(null);
    setSubmitError(null);
    setAttemptedSubmit(false);
  }, [region, activePrincipal.arn]);

  const asnError = useMemo(() => {
    const trimmed = amazonSideAsn.trim();
    if (!trimmed) return undefined;
    if (!/^\d+$/.test(trimmed)) {
      return 'Amazon side ASN must be a valid integer.';
    }
    const parsed = Number(trimmed);
    if (!isValidPrivateAsn(parsed)) {
      return 'ASN must be in the private range 64512–65534 (16-bit) or 4200000000–4294967294 (32-bit).';
    }
    return undefined;
  }, [amazonSideAsn]);

  const handleSubmit = async () => {
    setAttemptedSubmit(true);
    setDenied(null);
    setSubmitError(null);

    if (asnError) {
      setSubmitError(asnError);
      return;
    }

    const reqGen = genRef.current;
    setSaving(true);
    try {
      const options: TgwOptionsPayload = {
        DnsSupport: dnsSupport ? 'enable' : 'disable',
        VpnEcmpSupport: vpnEcmpSupport ? 'enable' : 'disable',
        DefaultRouteTableAssociation: defaultRtAssociation ? 'enable' : 'disable',
        DefaultRouteTablePropagation: defaultRtPropagation ? 'enable' : 'disable',
        AutoAcceptSharedAttachments: autoAcceptShared ? 'enable' : 'disable',
        MulticastSupport: multicastSupport ? 'enable' : 'disable',
      };
      const payload: {
        name?: string;
        description?: string;
        amazonSideAsn?: number;
        options: TgwOptionsPayload;
      } = { options };
      if (name.trim()) payload.name = name.trim();
      if (description.trim()) payload.description = description.trim();
      if (amazonSideAsn.trim()) payload.amazonSideAsn = Number(amazonSideAsn.trim());

      const created = await api.post<VpcTransitGatewayItem>(
        '/api/services/vpc/transit-gateways',
        payload
      );
      if (reqGen !== genRef.current) return;
      bumpRefresh();
      addFlash({
        type: 'success',
        header: 'Transit gateway created',
        content: `Created transit gateway ${created.transitGatewayId}${
          created.name ? ` (${created.name})` : ''
        } in ${region}.`,
      });
      navigate('/vpc/transit-gateways');
    } catch (e: unknown) {
      if (reqGen !== genRef.current) return;
      if (e instanceof ApiError && (e.status === 403 || e.denied)) {
        if (e.denied) setDenied(e.denied);
        else setSubmitError(e.message || 'Access denied.');
      } else {
        setSubmitError(getErrorMessage(e) || 'Failed to create transit gateway.');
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
          description={`Region: ${region} — Connect Amazon VPCs and on-premises networks through a central Regional hub.`}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="vpc" size={28} />
            <span>Create transit gateway</span>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="l">
        {denied && <AccessDeniedAlert denied={denied} />}
        {submitError && (
          <Alert
            type="error"
            header="Unable to create transit gateway"
            dismissible
            onDismiss={() => setSubmitError(null)}
          >
            {submitError}
          </Alert>
        )}

        <Container header={<Header variant="h2">Transit gateway details</Header>}>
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
                placeholder="e.g. core-hub-tgw"
              />
            </FormField>

            <FormField
              label={
                <span>
                  Description - <em>optional</em>
                </span>
              }
              description="A description for the transit gateway (up to 255 characters)."
            >
              <Input
                value={description}
                disabled={saving}
                onChange={({ detail }) => setDescription(detail.value)}
                placeholder="Core regional transit hub"
              />
            </FormField>
          </SpaceBetween>
        </Container>

        <Container header={<Header variant="h2">Configure transit gateway</Header>}>
          <SpaceBetween size="m">
            <FormField
              label="Amazon side Autonomous System Number (ASN)"
              description="A private ASN for the Amazon side of a BGP session: 64512–65534 or 4200000000–4294967294. Defaults to 64512."
              errorText={attemptedSubmit ? asnError : undefined}
            >
              <Input
                type="number"
                value={amazonSideAsn}
                disabled={saving}
                onChange={({ detail }) => setAmazonSideAsn(detail.value)}
                placeholder="64512"
              />
            </FormField>

            <SpaceBetween size="s">
              <Checkbox
                checked={dnsSupport}
                disabled={saving}
                onChange={({ detail }) => setDnsSupport(detail.checked)}
                description="Allows VPCs attached to the transit gateway to resolve public IPv4 DNS hostnames to private IPv4 addresses."
              >
                DNS support
              </Checkbox>
              <Checkbox
                checked={vpnEcmpSupport}
                disabled={saving}
                onChange={({ detail }) => setVpnEcmpSupport(detail.checked)}
                description="Equal Cost Multipath routing support between VPN tunnels."
              >
                VPN ECMP support
              </Checkbox>
              <Checkbox
                checked={defaultRtAssociation}
                disabled={saving}
                onChange={({ detail }) => setDefaultRtAssociation(detail.checked)}
                description="Automatically associate new attachments with the default route table."
              >
                Default route table association
              </Checkbox>
              <Checkbox
                checked={defaultRtPropagation}
                disabled={saving}
                onChange={({ detail }) => setDefaultRtPropagation(detail.checked)}
                description="Automatically propagate routes from new attachments to the default route table."
              >
                Default route table propagation
              </Checkbox>
              <Checkbox
                checked={autoAcceptShared}
                disabled={saving}
                onChange={({ detail }) => setAutoAcceptShared(detail.checked)}
                description="Automatically accept cross-account attachment requests."
              >
                Auto accept shared attachments
              </Checkbox>
              <Checkbox
                checked={multicastSupport}
                disabled={saving}
                onChange={({ detail }) => setMulticastSupport(detail.checked)}
                description="Allows creation of multicast domains on this transit gateway."
              >
                Multicast support
              </Checkbox>
            </SpaceBetween>
          </SpaceBetween>
        </Container>

        <div className="sim-vpc-action-bar">
          <Button
            variant="link"
            wrapText={false}
            disabled={saving}
            onClick={() => navigate('/vpc/transit-gateways')}
          >
            Cancel
          </Button>
          <Button
            variant="primary"
            wrapText={false}
            loading={saving}
            onClick={handleSubmit}
          >
            Create transit gateway
          </Button>
        </div>
      </SpaceBetween>
    </ContentLayout>
  );
}
