import { useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
import Button from '@cloudscape-design/components/button';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import Form from '@cloudscape-design/components/form';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import Select, { type SelectProps } from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Textarea from '@cloudscape-design/components/textarea';
import Tiles from '@cloudscape-design/components/tiles';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type { AccessDeniedDetail, Route53HostedZone, VpcItem } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';

type ZoneTypeValue = 'public' | 'private';

const ZONE_TYPE_TILES = [
  {
    value: 'public',
    label: 'Public hosted zone',
    description:
      'Determines how traffic is routed on the internet (stored as local metadata only).',
  },
  {
    value: 'private',
    label: 'Private hosted zone',
    description:
      'Determines how traffic is routed within an Amazon VPC (associated VPC metadata stored in Moto).',
  },
];

const DOMAIN_NAME_RE =
  /^(?=.{1,253}\.?$)(?:[a-zA-Z0-9_](?:[a-zA-Z0-9_-]{0,61}[a-zA-Z0-9_])?\.)*[a-zA-Z0-9_](?:[a-zA-Z0-9_-]{0,61}[a-zA-Z0-9_])?\.?$/;

function getErrorMessage(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message) return err.message;
  return fallback;
}

function isForbidden(err: unknown): err is ApiError {
  return err instanceof ApiError && (err.status === 403 || Boolean(err.denied));
}

export default function Route53CreateHostedZonePage() {
  const navigate = useNavigate();
  const { region, activePrincipal, addFlash, bumpRefresh } = useConsole();

  const ctxGenRef = useRef(0);

  const [domainName, setDomainName] = useState('');
  const [description, setDescription] = useState('');
  const [zoneType, setZoneType] = useState<ZoneTypeValue>('public');
  const [vpcRegion, setVpcRegion] = useState(region);
  const [vpcId, setVpcId] = useState('');
  const [manualVpcEntry, setManualVpcEntry] = useState(false);

  const [availableVpcs, setAvailableVpcs] = useState<VpcItem[]>([]);
  const [loadingVpcs, setLoadingVpcs] = useState(false);
  const [vpcLoadNote, setVpcLoadNote] = useState<string | null>(null);

  const [validationAttempted, setValidationAttempted] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [submitError, setSubmitError] = useState<string | null>(null);

  useEffect(() => {
    ctxGenRef.current += 1;
    setDenied(null);
    setSubmitError(null);
    setSubmitting(false);
    setVpcRegion(region);
  }, [region, activePrincipal.arn]);

  useEffect(() => {
    if (zoneType !== 'private') return;
    const gen = ctxGenRef.current;
    setLoadingVpcs(true);
    setVpcLoadNote(null);

    api
      .get<{ vpcs: VpcItem[] }>('/api/services/vpc/vpcs')
      .then((res) => {
        if (gen !== ctxGenRef.current) return;
        const list = res.vpcs || [];
        setAvailableVpcs(list);
        if (list.length === 0) {
          setManualVpcEntry(true);
          setVpcLoadNote(`No VPCs found in ${region}. You can enter a VPC ID manually or leave it blank.`);
        }
      })
      .catch((err: unknown) => {
        if (gen !== ctxGenRef.current) return;
        setAvailableVpcs([]);
        setManualVpcEntry(true);
        setVpcLoadNote(
          isForbidden(err)
            ? `Could not list VPCs in ${region} (access denied). Enter a VPC ID manually if needed.`
            : `Could not list VPCs in ${region}. Enter a VPC ID manually if needed.`
        );
      })
      .finally(() => {
        if (gen === ctxGenRef.current) setLoadingVpcs(false);
      });
  }, [zoneType, region, activePrincipal.arn]);

  const vpcOptions: SelectProps.Option[] = useMemo(
    () =>
      availableVpcs.map((v) => ({
        label: v.name && v.name !== v.vpcId ? `${v.name} (${v.vpcId})` : v.vpcId,
        value: v.vpcId,
        description: `${v.cidrBlock}${v.isDefault ? ' • Default VPC' : ''}`,
      })),
    [availableVpcs]
  );

  const domainError = useMemo(() => {
    const clean = domainName.trim();
    if (!clean) return 'Domain name is required.';
    if (clean.length > 255) return 'Domain name must be 255 characters or fewer.';
    if (/\s/.test(clean)) return 'Domain name cannot contain spaces.';
    if (!DOMAIN_NAME_RE.test(clean)) {
      return 'Enter a valid DNS domain name (for example: example.local or internal.example.com).';
    }
    return undefined;
  }, [domainName]);

  const descriptionError = useMemo(() => {
    if (description.length > 256) {
      return 'Description must be 256 characters or fewer.';
    }
    return undefined;
  }, [description]);

  const handleSubmit = async () => {
    setValidationAttempted(true);
    setDenied(null);
    setSubmitError(null);

    if (domainError || descriptionError) {
      setSubmitError('Resolve the highlighted validation errors before creating the hosted zone.');
      return;
    }

    const gen = ctxGenRef.current;
    const isPrivate = zoneType === 'private';
    const payload: Record<string, unknown> = {
      name: domainName.trim(),
      comment: description.trim(),
      privateZone: isPrivate,
    };
    if (isPrivate && vpcId.trim()) {
      payload.vpcId = vpcId.trim();
      payload.vpcRegion = vpcRegion.trim() || region;
    }

    setSubmitting(true);
    try {
      const res = await api.post<{ hostedZone: Route53HostedZone }>(
        '/api/services/route53/hosted-zones',
        payload
      );
      if (gen !== ctxGenRef.current) return;
      addFlash({
        type: 'success',
        header: 'Hosted zone created',
        content: (
          <span>
            Created {isPrivate ? 'private' : 'public'} hosted zone{' '}
            <code>{res.hostedZone.name}</code> (<code>{res.hostedZone.id}</code>).
          </span>
        ),
      });
      bumpRefresh();
      navigate(`/route53/hosted-zones/${encodeURIComponent(res.hostedZone.id)}`);
    } catch (err: unknown) {
      if (gen !== ctxGenRef.current) return;
      if (isForbidden(err)) {
        if (err.denied) {
          setDenied(err.denied);
        } else {
          setSubmitError(getErrorMessage(err, 'Access denied while creating hosted zone.'));
        }
      } else {
        setSubmitError(getErrorMessage(err, 'Failed to create hosted zone.'));
      }
    } finally {
      if (gen === ctxGenRef.current) {
        setSubmitting(false);
      }
    }
  };

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Global service (backed by us-east-1 in Moto) • Active console region: ${region}`}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="route53" size={28} />
            <span>Create hosted zone</span>
            <Badge color="grey">Global</Badge>
          </span>
        </Header>
      }
    >
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void handleSubmit();
        }}
      >
        <Form
          actions={
            <SpaceBetween direction="horizontal" size="xs">
              <Button
                variant="link"
                wrapText={false}
                disabled={submitting}
                onClick={() => navigate('/route53/hosted-zones')}
              >
                Cancel
              </Button>
              <Button
                variant="primary"
                formAction="submit"
                wrapText={false}
                loading={submitting}
              >
                Create hosted zone
              </Button>
            </SpaceBetween>
          }
        >
          <SpaceBetween size="l">
            <Alert type="info" header="Local DNS metadata only">
              Route 53 hosted zones are stored locally via Moto with live IAM evaluation and
              CloudTrail auditing. No live DNS server listens on port <code>:53</code>. Tags,
              multi-VPC association on create, and DNSSEC settings are not accepted by{' '}
              <code>POST /api/services/route53/hosted-zones</code> and are omitted here.
            </Alert>

            {denied && <AccessDeniedAlert denied={denied} />}

            {submitError && (
              <Alert
                type="error"
                header="Could not create hosted zone"
                dismissible
                onDismiss={() => setSubmitError(null)}
              >
                {submitError}
              </Alert>
            )}

            <Container
              header={
                <Header
                  variant="h2"
                  description="Specify the domain name, optional description, and whether the zone is public or private."
                >
                  Hosted zone configuration
                </Header>
              }
            >
              <SpaceBetween size="m">
                <FormField
                  label="Domain name"
                  description="Specify the name of the domain you want to route traffic for (trailing dot is normalized automatically)."
                  constraintText="Maximum 255 characters. Example: example.local or internal.example.com"
                  errorText={
                    validationAttempted || domainName.length > 0 ? domainError : undefined
                  }
                >
                  <Input
                    value={domainName}
                    disabled={submitting}
                    placeholder="example.local"
                    onChange={({ detail }) => {
                      setDomainName(detail.value);
                      if (submitError) setSubmitError(null);
                    }}
                  />
                </FormField>

                <FormField
                  label="Description - optional"
                  description="Notes about this hosted zone (stored as the hosted zone comment)."
                  constraintText={`${description.length}/256 characters.`}
                  errorText={descriptionError}
                >
                  <Textarea
                    value={description}
                    disabled={submitting}
                    rows={3}
                    placeholder="Local sandbox DNS zone"
                    onChange={({ detail }) => {
                      setDescription(detail.value);
                      if (submitError) setSubmitError(null);
                    }}
                  />
                </FormField>

                <FormField label="Type">
                  <Tiles
                    columns={2}
                    value={zoneType}
                    onChange={({ detail }) => setZoneType(detail.value as ZoneTypeValue)}
                    items={ZONE_TYPE_TILES}
                  />
                </FormField>
              </SpaceBetween>
            </Container>

            {zoneType === 'private' && (
              <Container
                header={
                  <Header
                    variant="h2"
                    description="Optionally associate one VPC with this private hosted zone during creation."
                  >
                    VPCs to associate with the hosted zone
                  </Header>
                }
              >
                <SpaceBetween size="m">
                  {vpcLoadNote && <Alert type="info">{vpcLoadNote}</Alert>}

                  <FormField
                    label="Region"
                    description="Region of the associated VPC (defaults to the active console region)."
                    constraintText="Maximum 32 characters."
                  >
                    <Input
                      value={vpcRegion}
                      disabled={submitting}
                      placeholder={region}
                      onChange={({ detail }) => setVpcRegion(detail.value)}
                    />
                  </FormField>

                  {!manualVpcEntry && availableVpcs.length > 0 ? (
                    <FormField
                      label="VPC ID - optional"
                      description={`VPCs listed from ${region}.`}
                      secondaryControl={
                        <Button
                          wrapText={false}
                          disabled={submitting}
                          onClick={() => setManualVpcEntry(true)}
                        >
                          Enter VPC ID manually
                        </Button>
                      }
                    >
                      <Select
                        disabled={submitting}
                        statusType={loadingVpcs ? 'loading' : 'finished'}
                        loadingText="Loading VPCs..."
                        filteringType="auto"
                        placeholder="Select a VPC"
                        selectedOption={
                          vpcOptions.find((o) => o.value === vpcId) ||
                          (vpcId ? { label: vpcId, value: vpcId } : null)
                        }
                        onChange={({ detail }) => setVpcId(detail.selectedOption.value || '')}
                        options={[
                          { label: 'None (do not associate yet)', value: '' },
                          ...vpcOptions,
                        ]}
                      />
                    </FormField>
                  ) : (
                    <FormField
                      label="VPC ID - optional"
                      description="Enter a VPC ID (for example: vpc-0123456789abcdef0) to associate with this private hosted zone."
                      secondaryControl={
                        availableVpcs.length > 0 ? (
                          <Button
                            wrapText={false}
                            disabled={submitting}
                            onClick={() => setManualVpcEntry(false)}
                          >
                            Choose from list
                          </Button>
                        ) : undefined
                      }
                    >
                      <Input
                        value={vpcId}
                        disabled={submitting}
                        placeholder={availableVpcs[0]?.vpcId || 'vpc-xxxxxxxx'}
                        onChange={({ detail }) => setVpcId(detail.value)}
                      />
                    </FormField>
                  )}
                </SpaceBetween>
              </Container>
            )}
          </SpaceBetween>
        </Form>
      </form>
    </ContentLayout>
  );
}
