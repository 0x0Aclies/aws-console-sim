import { useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Button from '@cloudscape-design/components/button';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import KeyValuePairs from '@cloudscape-design/components/key-value-pairs';
import Link from '@cloudscape-design/components/link';
import RadioGroup from '@cloudscape-design/components/radio-group';
import Select from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Textarea from '@cloudscape-design/components/textarea';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type {
  AccessDeniedDetail,
  VpcCustomerGatewayItem,
  VpcTransitGatewayItem,
  VpcVpnConnectionItem,
  VpcVpnGatewayItem,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';
import { getErrorMessage, parseIpv4Cidr } from './vpcCreateHelpers';

type TargetGatewayType = 'vgw' | 'tgw';
type RoutingOption = 'dynamic' | 'static';

interface CreateVpnConnectionResponse extends VpcVpnConnectionItem {
  staticRoutes?: string[];
  unsupportedStaticRoutes?: string[];
  staticRoutesNote?: string;
}

export default function VpcCreateVpnConnectionPage() {
  const navigate = useNavigate();
  const { region, activePrincipal, addFlash, bumpRefresh } = useConsole();

  const [cgws, setCgws] = useState<VpcCustomerGatewayItem[]>([]);
  const [vgws, setVgws] = useState<VpcVpnGatewayItem[]>([]);
  const [tgws, setTgws] = useState<VpcTransitGatewayItem[]>([]);
  const [loadingInit, setLoadingInit] = useState(false);

  const [name, setName] = useState('');
  const [targetType, setTargetType] = useState<TargetGatewayType>('vgw');
  const [vpnGatewayId, setVpnGatewayId] = useState('');
  const [transitGatewayId, setTransitGatewayId] = useState('');
  const [customerGatewayId, setCustomerGatewayId] = useState('');
  const [routingOption, setRoutingOption] = useState<RoutingOption>('dynamic');
  const [staticPrefixesText, setStaticPrefixesText] = useState('');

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
    setCgws([]);
    setVgws([]);
    setTgws([]);
    setVpnGatewayId('');
    setTransitGatewayId('');
    setCustomerGatewayId('');

    Promise.allSettled([
      api.get<{ customerGateways: VpcCustomerGatewayItem[] }>(
        '/api/services/vpc/customer-gateways'
      ),
      api.get<{ vpnGateways: VpcVpnGatewayItem[] }>('/api/services/vpc/vpn-gateways'),
      api.get<{ transitGateways: VpcTransitGatewayItem[] }>(
        '/api/services/vpc/transit-gateways'
      ),
    ])
      .then(([cRes, vRes, tRes]) => {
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

        if (cRes.status === 'fulfilled') {
          const list = cRes.value.customerGateways || [];
          setCgws(list);
          if (list.length > 0) setCustomerGatewayId(list[0].customerGatewayId);
        } else {
          recordFailure(cRes.reason, 'Customer gateways');
        }

        if (vRes.status === 'fulfilled') {
          const list = vRes.value.vpnGateways || [];
          setVgws(list);
          if (list.length > 0) setVpnGatewayId(list[0].vpnGatewayId);
        } else {
          recordFailure(vRes.reason, 'Virtual private gateways');
        }

        if (tRes.status === 'fulfilled') {
          const list = tRes.value.transitGateways || [];
          setTgws(list);
          if (list.length > 0) setTransitGatewayId(list[0].transitGatewayId);
        } else {
          recordFailure(tRes.reason, 'Transit gateways');
        }

        if (firstDenied) setDenied(firstDenied);
        if (warnings.length > 0) setLoadWarning(warnings.join(' | '));
      })
      .finally(() => {
        if (gen === genRef.current) setLoadingInit(false);
      });
  }, [region, activePrincipal.arn]);

  const selectedCgw = useMemo(
    () => cgws.find((c) => c.customerGatewayId === customerGatewayId) || null,
    [cgws, customerGatewayId]
  );

  const selectedVgw = useMemo(
    () => vgws.find((g) => g.vpnGatewayId === vpnGatewayId) || null,
    [vgws, vpnGatewayId]
  );

  const selectedTgw = useMemo(
    () => tgws.find((t) => t.transitGatewayId === transitGatewayId) || null,
    [tgws, transitGatewayId]
  );

  const staticPrefixParse = useMemo(() => {
    if (routingOption !== 'static' || !staticPrefixesText.trim()) {
      return { routes: [] as string[], error: undefined as string | undefined };
    }
    const entries = staticPrefixesText
      .split(/[\n,]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    const seen = new Set<string>();
    const routes: string[] = [];
    for (const entry of entries) {
      const parsed = parseIpv4Cidr(entry, 0, 32);
      if (!parsed.ok) {
        return { routes: [], error: `Invalid CIDR prefix "${entry}": ${parsed.error}` };
      }
      if (parsed.hasHostBits) {
        return {
          routes: [],
          error: `CIDR prefix "${entry}" has host bits set. Use strict network CIDR "${parsed.networkStr}".`,
        };
      }
      if (!seen.has(parsed.networkStr)) {
        seen.add(parsed.networkStr);
        routes.push(parsed.networkStr);
      }
    }
    if (routes.length > 100) {
      return { routes: [], error: 'You can specify at most 100 static IP prefixes.' };
    }
    return { routes, error: undefined };
  }, [routingOption, staticPrefixesText]);

  const staticPrefixError = staticPrefixParse.error;

  const handleSubmit = async () => {
    setAttemptedSubmit(true);
    setDenied(null);
    setSubmitError(null);

    if (targetType === 'vgw' && !vpnGatewayId) {
      setSubmitError('Select a virtual private gateway.');
      return;
    }
    if (targetType === 'tgw' && !transitGatewayId) {
      setSubmitError('Select a transit gateway.');
      return;
    }
    if (!customerGatewayId) {
      setSubmitError('Select a customer gateway.');
      return;
    }
    if (staticPrefixError) {
      setSubmitError(staticPrefixError);
      return;
    }

    const reqGen = genRef.current;
    setSaving(true);
    try {
      const payload: {
        customerGatewayId: string;
        vpnGatewayId?: string;
        transitGatewayId?: string;
        staticRoutesOnly: boolean;
        staticRoutes?: string[];
        name?: string;
      } = {
        customerGatewayId,
        staticRoutesOnly: routingOption === 'static',
      };
      if (targetType === 'vgw') payload.vpnGatewayId = vpnGatewayId;
      else payload.transitGatewayId = transitGatewayId;
      if (name.trim()) payload.name = name.trim();
      if (routingOption === 'static' && staticPrefixParse.routes.length > 0) {
        payload.staticRoutes = staticPrefixParse.routes;
      }

      const created = await api.post<CreateVpnConnectionResponse>(
        '/api/services/vpc/vpn-connections',
        payload
      );
      if (reqGen !== genRef.current) return;
      bumpRefresh();

      const unsupported = created.unsupportedStaticRoutes ?? [];
      const hasStaticNote = unsupported.length > 0 || Boolean(created.staticRoutesNote);
      const baseMsg = `Created VPN connection ${created.vpnConnectionId}${
        created.name ? ` (${created.name})` : ''
      } with ${routingOption === 'static' ? 'static' : 'dynamic (BGP)'} routing.`;

      if (hasStaticNote) {
        const noteParts: string[] = [];
        if (created.staticRoutesNote) noteParts.push(created.staticRoutesNote);
        if (unsupported.length > 0) {
          noteParts.push(`Unpersisted routes: ${unsupported.join(', ')}.`);
        }
        addFlash({
          type: 'warning',
          header: 'Site-to-Site VPN connection created (static routes not persisted)',
          content: `${baseMsg} ${noteParts.join(' ')}`,
        });
      } else {
        addFlash({
          type: 'success',
          header: 'Site-to-Site VPN connection created',
          content: baseMsg,
        });
      }
      navigate('/vpc/vpn-connections');
    } catch (e: unknown) {
      if (reqGen !== genRef.current) return;
      if (e instanceof ApiError && (e.status === 403 || e.denied)) {
        if (e.denied) setDenied(e.denied);
        else setSubmitError(e.message || 'Access denied.');
      } else {
        setSubmitError(getErrorMessage(e) || 'Failed to create VPN connection.');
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
          description={`Region: ${region} — Connect your VPC or transit gateway to a remote network over IPsec Site-to-Site VPN.`}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="vpc" size={28} />
            <span>Create VPN connection</span>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="l">
        {denied && <AccessDeniedAlert denied={denied} />}
        {loadWarning && (
          <Alert
            type="warning"
            header="Some gateway options could not be loaded"
            dismissible
            onDismiss={() => setLoadWarning(null)}
          >
            {loadWarning}
          </Alert>
        )}
        {submitError && (
          <Alert
            type="error"
            header="Unable to create VPN connection"
            dismissible
            onDismiss={() => setSubmitError(null)}
          >
            {submitError}
          </Alert>
        )}

        <Container header={<Header variant="h2">Details</Header>}>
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
              placeholder="e.g. hq-to-aws-vpn"
            />
          </FormField>
        </Container>

        <Container header={<Header variant="h2">Target gateway</Header>}>
          <SpaceBetween size="m">
            <FormField label="Target gateway type">
              <RadioGroup
                value={targetType}
                onChange={({ detail }) =>
                  setTargetType(detail.value === 'tgw' ? 'tgw' : 'vgw')
                }
                items={[
                  {
                    value: 'vgw',
                    label: 'Virtual private gateway',
                    description: 'Attach the VPN connection to a single VPC via a VGW.',
                    disabled: saving,
                  },
                  {
                    value: 'tgw',
                    label: 'Transit gateway',
                    description: 'Connect to multiple VPCs and networks through a transit gateway.',
                    disabled: saving,
                  },
                ]}
              />
            </FormField>

            {targetType === 'vgw' ? (
              <SpaceBetween size="s">
                <FormField
                  label="Virtual private gateway"
                  description={
                    <span>
                      Need one?{' '}
                      <Link
                        onFollow={(e) => {
                          e.preventDefault();
                          navigate('/vpc/vpn-gateways');
                        }}
                      >
                        Manage virtual private gateways
                      </Link>
                    </span>
                  }
                  errorText={
                    attemptedSubmit && !vpnGatewayId
                      ? 'Select a virtual private gateway.'
                      : undefined
                  }
                >
                  <Select
                    statusType={loadingInit ? 'loading' : 'finished'}
                    loadingText="Loading virtual private gateways..."
                    filteringType="auto"
                    disabled={saving}
                    selectedOption={
                      selectedVgw
                        ? {
                            label: `${selectedVgw.name || selectedVgw.vpnGatewayId} (${selectedVgw.vpnGatewayId})`,
                            value: selectedVgw.vpnGatewayId,
                          }
                        : null
                    }
                    onChange={({ detail }) =>
                      setVpnGatewayId(detail.selectedOption.value || '')
                    }
                    options={vgws.map((g) => {
                      const attached = (g.vpcAttachments ?? []).map((a) => a.vpcId).join(', ');
                      return {
                        label: `${g.name || g.vpnGatewayId} (${g.vpnGatewayId})`,
                        value: g.vpnGatewayId,
                        description: attached ? `Attached to ${attached}` : 'Detached',
                      };
                    })}
                    placeholder="Select a virtual private gateway"
                    empty="No virtual private gateways available in this region."
                  />
                </FormField>
              </SpaceBetween>
            ) : (
              <FormField
                label="Transit gateway"
                description={
                  <span>
                    Need one?{' '}
                    <Link
                      onFollow={(e) => {
                        e.preventDefault();
                        navigate('/vpc/transit-gateways/create');
                      }}
                    >
                      Create a transit gateway
                    </Link>
                  </span>
                }
                errorText={
                  attemptedSubmit && !transitGatewayId
                    ? 'Select a transit gateway.'
                    : undefined
                }
              >
                <Select
                  statusType={loadingInit ? 'loading' : 'finished'}
                  loadingText="Loading transit gateways..."
                  filteringType="auto"
                  disabled={saving}
                  selectedOption={
                    selectedTgw
                      ? {
                          label: `${selectedTgw.name || selectedTgw.transitGatewayId} (${selectedTgw.transitGatewayId})`,
                          value: selectedTgw.transitGatewayId,
                        }
                      : null
                  }
                  onChange={({ detail }) =>
                    setTransitGatewayId(detail.selectedOption.value || '')
                  }
                  options={tgws.map((t) => ({
                    label: `${t.name || t.transitGatewayId} (${t.transitGatewayId})`,
                    value: t.transitGatewayId,
                    description: `ASN ${t.amazonSideAsn ?? '-'} • ${t.state}`,
                  }))}
                  placeholder="Select a transit gateway"
                  empty="No transit gateways available in this region."
                />
              </FormField>
            )}
          </SpaceBetween>
        </Container>

        <Container header={<Header variant="h2">Customer gateway</Header>}>
          <SpaceBetween size="m">
            <FormField
              label="Customer gateway ID"
              description={
                <span>
                  Choose an existing customer gateway representing your remote endpoint device.{' '}
                  <Link
                    onFollow={(e) => {
                      e.preventDefault();
                      navigate('/vpc/customer-gateways');
                    }}
                  >
                    Manage customer gateways
                  </Link>
                </span>
              }
              errorText={
                attemptedSubmit && !customerGatewayId
                  ? 'Select a customer gateway.'
                  : undefined
              }
            >
              <Select
                statusType={loadingInit ? 'loading' : 'finished'}
                loadingText="Loading customer gateways..."
                filteringType="auto"
                disabled={saving}
                selectedOption={
                  selectedCgw
                    ? {
                        label: `${selectedCgw.name || selectedCgw.customerGatewayId} (${selectedCgw.ipAddress})`,
                        value: selectedCgw.customerGatewayId,
                        description: `ASN ${selectedCgw.bgpAsn}`,
                      }
                    : null
                }
                onChange={({ detail }) =>
                  setCustomerGatewayId(detail.selectedOption.value || '')
                }
                options={cgws.map((c) => ({
                  label: `${c.name || c.customerGatewayId} (${c.ipAddress})`,
                  value: c.customerGatewayId,
                  description: `ID ${c.customerGatewayId} • BGP ASN ${c.bgpAsn}`,
                }))}
                placeholder="Select a customer gateway"
                empty="No customer gateways available in this region."
              />
            </FormField>

            {selectedCgw && (
              <KeyValuePairs
                columns={4}
                items={[
                  { label: 'Customer gateway ID', value: <code>{selectedCgw.customerGatewayId}</code> },
                  { label: 'IP address', value: <code>{selectedCgw.ipAddress}</code> },
                  { label: 'BGP ASN', value: String(selectedCgw.bgpAsn) },
                  { label: 'State', value: selectedCgw.state },
                ]}
              />
            )}
          </SpaceBetween>
        </Container>

        <Container header={<Header variant="h2">Routing options</Header>}>
          <SpaceBetween size="m">
            <FormField label="Routing options">
              <RadioGroup
                value={routingOption}
                onChange={({ detail }) =>
                  setRoutingOption(detail.value === 'static' ? 'static' : 'dynamic')
                }
                items={[
                  {
                    value: 'dynamic',
                    label: 'Dynamic (requires BGP)',
                    description: 'Automatically exchanges routes between AWS and your customer gateway.',
                    disabled: saving,
                  },
                  {
                    value: 'static',
                    label: 'Static',
                    description: 'Sets staticRoutesOnly = true on the VPN connection.',
                    disabled: saving,
                  },
                ]}
              />
            </FormField>

            {routingOption === 'static' && (
              <FormField
                label={
                  <span>
                    Static IP prefixes - <em>optional</em>
                  </span>
                }
                description="Enter comma- or newline-separated IPv4 CIDR blocks (e.g. 192.168.0.0/16). Submitted as staticRoutes on creation."
                errorText={attemptedSubmit ? staticPrefixError : undefined}
              >
                <Textarea
                  value={staticPrefixesText}
                  disabled={saving}
                  rows={3}
                  onChange={({ detail }) => setStaticPrefixesText(detail.value)}
                  placeholder="192.168.0.0/16&#10;172.16.0.0/12"
                />
              </FormField>
            )}
          </SpaceBetween>
        </Container>

        <div className="sim-vpc-action-bar">
          <Button
            variant="link"
            wrapText={false}
            disabled={saving}
            onClick={() => navigate('/vpc/vpn-connections')}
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
            Create VPN connection
          </Button>
        </div>
      </SpaceBetween>
    </ContentLayout>
  );
}
