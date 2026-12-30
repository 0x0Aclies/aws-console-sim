import { useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import ColumnLayout from '@cloudscape-design/components/column-layout';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import Form from '@cloudscape-design/components/form';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import Select, { SelectProps } from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Spinner from '@cloudscape-design/components/spinner';
import Tiles from '@cloudscape-design/components/tiles';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type { AccessDeniedDetail, ElbTargetGroupItem, VpcItem } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';

type TargetTypeValue = 'instance' | 'ip' | 'lambda';

const TARGET_TYPE_ITEMS = [
  {
    value: 'instance',
    label: 'Instances',
    description: 'Supports load balancing to EC2 instances within a specific VPC by instance ID.',
  },
  {
    value: 'ip',
    label: 'IP addresses',
    description: 'Supports load balancing to targets by IP address, including peered VPCs or on-premises.',
  },
  {
    value: 'lambda',
    label: 'Lambda function',
    description: 'Supports load balancing to a single Lambda function ARN without protocol or VPC settings.',
  },
];

const PROTOCOL_OPTIONS: SelectProps.Option[] = [
  { label: 'HTTP', value: 'HTTP' },
  { label: 'HTTPS', value: 'HTTPS' },
  { label: 'TCP', value: 'TCP' },
  { label: 'TLS', value: 'TLS' },
  { label: 'UDP', value: 'UDP' },
  { label: 'GENEVE', value: 'GENEVE' },
];

const TARGET_GROUP_NAME_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,30}[A-Za-z0-9])?$/;

function getErrorMessage(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message) return err.message;
  return fallback;
}

export default function Ec2CreateTargetGroupPage() {
  const navigate = useNavigate();
  const { region, activePrincipal, addFlash, bumpRefresh } = useConsole();

  const [targetType, setTargetType] = useState<TargetTypeValue>('instance');
  const [name, setName] = useState('');
  const [protocol, setProtocol] = useState('HTTP');
  const [port, setPort] = useState('80');
  const [vpcId, setVpcId] = useState('');

  const [healthCheckProtocol, setHealthCheckProtocol] = useState('HTTP');
  const [healthCheckProtocolDirty, setHealthCheckProtocolDirty] = useState(false);
  const [healthCheckPath, setHealthCheckPath] = useState('/');
  const [healthCheckIntervalSeconds, setHealthCheckIntervalSeconds] = useState('30');
  const [healthCheckTimeoutSeconds, setHealthCheckTimeoutSeconds] = useState('5');
  const [healthyThresholdCount, setHealthyThresholdCount] = useState('5');
  const [unhealthyThresholdCount, setUnhealthyThresholdCount] = useState('2');

  const [vpcs, setVpcs] = useState<VpcItem[]>([]);
  const [vpcsLoading, setVpcsLoading] = useState(true);
  const [vpcError, setVpcError] = useState<string | null>(null);

  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [validationAttempted, setValidationAttempted] = useState(false);

  const genRef = useRef(0);

  useEffect(() => {
    const gen = ++genRef.current;
    setDenied(null);
    setSubmitError(null);
    setVpcError(null);
    setVpcsLoading(true);
    setVpcs([]);
    setVpcId('');

    api
      .get<{ vpcs: VpcItem[] }>('/api/services/vpc/vpcs')
      .then((res) => {
        if (gen !== genRef.current) return;
        const list = Array.isArray(res.vpcs) ? res.vpcs : [];
        setVpcs(list);
        setVpcId(list[0]?.vpcId || '');
      })
      .catch((e: unknown) => {
        if (gen !== genRef.current) return;
        if (e instanceof ApiError && e.status === 403 && e.denied) {
          setDenied(e.denied);
          setVpcError(`Access denied (${e.denied.code}) loading VPCs.`);
        } else {
          setVpcError(getErrorMessage(e, 'Failed to load VPCs.'));
        }
      })
      .finally(() => {
        if (gen === genRef.current) setVpcsLoading(false);
      });
  }, [region, activePrincipal.arn]);

  const vpcOptions: SelectProps.Option[] = useMemo(
    () =>
      vpcs.map((v) => ({
        label: v.name ? `${v.name} (${v.vpcId})` : v.vpcId,
        value: v.vpcId,
        description: [v.cidrBlock, v.isDefault ? 'Default VPC' : null].filter(Boolean).join(' • '),
      })),
    [vpcs]
  );

  const nameError = useMemo(() => {
    const clean = name.trim();
    if (!clean) return 'Target group name is required.';
    if (clean.length > 32) return 'Target group name must be 32 characters or fewer.';
    if (!TARGET_GROUP_NAME_RE.test(clean)) {
      return 'Name must be 1–32 alphanumeric characters or hyphens, and cannot start or end with a hyphen.';
    }
    return null;
  }, [name]);

  const portError = useMemo(() => {
    if (targetType === 'lambda') return null;
    const trimmed = port.trim();
    if (!trimmed || !/^\d+$/.test(trimmed)) {
      return 'Port must be an integer between 1 and 65535.';
    }
    const parsed = Number.parseInt(trimmed, 10);
    if (!Number.isSafeInteger(parsed) || parsed < 1 || parsed > 65535) {
      return 'Port must be an integer between 1 and 65535.';
    }
    return null;
  }, [port, targetType]);

  const vpcValidationError = useMemo(() => {
    if (targetType === 'lambda') return null;
    if (!vpcId.trim()) return 'Select a VPC.';
    return null;
  }, [vpcId, targetType]);

  const isHttpHealthCheck =
    targetType !== 'lambda' &&
    (healthCheckProtocol === 'HTTP' || healthCheckProtocol === 'HTTPS');

  const healthCheckErrors = useMemo(() => {
    const parseIntInRange = (
      raw: string,
      min: number,
      max: number,
      label: string
    ): { value: number | null; error: string | null } => {
      const trimmed = raw.trim();
      if (!trimmed || !/^\d+$/.test(trimmed)) {
        return { value: null, error: `${label} must be an integer between ${min} and ${max}.` };
      }
      const n = Number.parseInt(trimmed, 10);
      if (!Number.isSafeInteger(n) || n < min || n > max) {
        return { value: null, error: `${label} must be an integer between ${min} and ${max}.` };
      }
      return { value: n, error: null };
    };

    let pathError: string | null = null;
    if (isHttpHealthCheck) {
      const cleanPath = healthCheckPath.trim();
      if (!cleanPath || !cleanPath.startsWith('/')) {
        pathError = "Health check path must be non-empty and start with '/'.";
      } else if (cleanPath.length > 1024) {
        pathError = 'Health check path must be 1024 characters or fewer.';
      }
    }

    const intervalRes = parseIntInRange(healthCheckIntervalSeconds, 5, 300, 'Interval');
    const timeoutRes = parseIntInRange(healthCheckTimeoutSeconds, 2, 120, 'Timeout');
    let timeoutError = timeoutRes.error;
    if (
      !timeoutError &&
      intervalRes.value !== null &&
      timeoutRes.value !== null &&
      timeoutRes.value >= intervalRes.value
    ) {
      timeoutError = `Timeout (${timeoutRes.value}s) must be less than interval (${intervalRes.value}s).`;
    }

    const healthyRes = parseIntInRange(healthyThresholdCount, 2, 10, 'Healthy threshold');
    const unhealthyRes = parseIntInRange(unhealthyThresholdCount, 2, 10, 'Unhealthy threshold');

    return {
      pathError,
      intervalError: intervalRes.error,
      timeoutError,
      healthyError: healthyRes.error,
      unhealthyError: unhealthyRes.error,
      intervalValue: intervalRes.value,
      timeoutValue: timeoutRes.value,
      healthyValue: healthyRes.value,
      unhealthyValue: unhealthyRes.value,
      hasError: Boolean(
        pathError || intervalRes.error || timeoutError || healthyRes.error || unhealthyRes.error
      ),
    };
  }, [
    isHttpHealthCheck,
    healthCheckPath,
    healthCheckIntervalSeconds,
    healthCheckTimeoutSeconds,
    healthyThresholdCount,
    unhealthyThresholdCount,
  ]);

  const handleSubmit = async () => {
    setValidationAttempted(true);
    setSubmitError(null);
    setDenied(null);

    if (nameError || portError || vpcValidationError || healthCheckErrors.hasError) {
      setSubmitError('Resolve the highlighted validation errors before creating the target group.');
      return;
    }

    const payload: {
      name: string;
      targetType: TargetTypeValue;
      protocol?: string;
      port?: number;
      vpcId?: string;
      healthCheckProtocol?: string;
      healthCheckPath?: string;
      healthCheckIntervalSeconds?: number;
      healthCheckTimeoutSeconds?: number;
      healthyThresholdCount?: number;
      unhealthyThresholdCount?: number;
    } = {
      name: name.trim(),
      targetType,
    };

    if (targetType !== 'lambda') {
      payload.protocol = protocol;
      payload.port = Number.parseInt(port.trim(), 10);
      payload.vpcId = vpcId.trim();
      payload.healthCheckProtocol = healthCheckProtocol;
      if (isHttpHealthCheck) {
        payload.healthCheckPath = healthCheckPath.trim();
      }
    }
    if (healthCheckErrors.intervalValue !== null) {
      payload.healthCheckIntervalSeconds = healthCheckErrors.intervalValue;
    }
    if (healthCheckErrors.timeoutValue !== null) {
      payload.healthCheckTimeoutSeconds = healthCheckErrors.timeoutValue;
    }
    if (healthCheckErrors.healthyValue !== null) {
      payload.healthyThresholdCount = healthCheckErrors.healthyValue;
    }
    if (healthCheckErrors.unhealthyValue !== null) {
      payload.unhealthyThresholdCount = healthCheckErrors.unhealthyValue;
    }

    const gen = genRef.current;
    setSubmitting(true);
    try {
      const created = await api.post<ElbTargetGroupItem>(
        '/api/services/elbv2/target-groups',
        payload
      );
      if (gen !== genRef.current) return;
      addFlash({
        type: 'success',
        header: 'Target group created',
        content: (
          <span>
            Created target group <code>{created.name}</code> (
            {created.targetType === 'lambda' ? 'lambda' : `${created.protocol}:${created.port}`}) in{' '}
            <code>{region}</code>.
          </span>
        ),
      });
      bumpRefresh();
      navigate('/ec2/target-groups');
    } catch (e: unknown) {
      if (gen !== genRef.current) return;
      if (e instanceof ApiError && e.status === 403) {
        if (e.denied) setDenied(e.denied);
        else setSubmitError(e.message || 'Access denied creating target group.');
      } else {
        setSubmitError(getErrorMessage(e, 'Failed to create target group.'));
      }
    } finally {
      if (gen === genRef.current) setSubmitting(false);
    }
  };

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Define a target group to route load balancer traffic to instances, IP addresses, or a Lambda function.`}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="ec2" size={28} />
            <span>Create target group</span>
          </span>
        </Header>
      }
    >
      <Form
        actions={
          <SpaceBetween direction="horizontal" size="xs">
            <Button
              wrapText={false}
              onClick={() => navigate('/ec2/target-groups')}
              disabled={submitting}
            >
              Cancel
            </Button>
            <Button
              variant="primary"
              wrapText={false}
              loading={submitting}
              onClick={() => void handleSubmit()}
            >
              Create target group
            </Button>
          </SpaceBetween>
        }
        errorText={submitError}
      >
        <SpaceBetween size="l">
          {denied && <AccessDeniedAlert denied={denied} />}

          <Container header={<Header variant="h2">Basic configuration</Header>}>
            <SpaceBetween size="m">
              <FormField label="Choose a target type">
                <Tiles
                  columns={3}
                  value={targetType}
                  onChange={({ detail }) => {
                    setTargetType(detail.value as TargetTypeValue);
                    if (submitError) setSubmitError(null);
                  }}
                  items={TARGET_TYPE_ITEMS}
                />
              </FormField>

              <FormField
                label="Target group name"
                constraintText="1–32 alphanumeric characters or hyphens. Cannot begin or end with a hyphen."
                errorText={validationAttempted ? nameError : null}
              >
                <Input
                  value={name}
                  onChange={({ detail }) => {
                    setName(detail.value);
                    if (submitError) setSubmitError(null);
                  }}
                  placeholder="e.g. web-tg-01"
                />
              </FormField>

              {targetType === 'lambda' ? (
                <Alert type="info" header="Lambda target group">
                  Protocol, port, and VPC settings are not used when routing to a Lambda function
                  target. Register your Lambda function ARN after creating the target group.
                </Alert>
              ) : (
                <>
                  <ColumnLayout columns={2}>
                    <FormField label="Protocol">
                      <Select
                        selectedOption={
                          PROTOCOL_OPTIONS.find((opt) => opt.value === protocol) ??
                          PROTOCOL_OPTIONS[0]
                        }
                        onChange={({ detail }) => {
                          const nextProto = detail.selectedOption.value || 'HTTP';
                          setProtocol(nextProto);
                          if (!healthCheckProtocolDirty) {
                            setHealthCheckProtocol(nextProto);
                          }
                        }}
                        options={PROTOCOL_OPTIONS}
                      />
                    </FormField>
                    <FormField
                      label="Port"
                      constraintText="1–65535"
                      errorText={validationAttempted ? portError : null}
                    >
                      <Input
                        type="number"
                        value={port}
                        onChange={({ detail }) => {
                          setPort(detail.value);
                          if (submitError) setSubmitError(null);
                        }}
                        placeholder="80"
                      />
                    </FormField>
                  </ColumnLayout>

                  <FormField
                    label="VPC"
                    description="Choose the VPC containing the targets you intend to register."
                    errorText={validationAttempted ? vpcValidationError : null}
                  >
                    <SpaceBetween size="xs">
                      {vpcError && (
                        <Alert type="warning" header="Could not load VPCs">
                          {vpcError}
                        </Alert>
                      )}
                      {vpcsLoading ? (
                        <Box padding={{ vertical: 'xxs' }}>
                          <Spinner /> Loading VPCs in {region}...
                        </Box>
                      ) : (
                        <Select
                          selectedOption={vpcOptions.find((opt) => opt.value === vpcId) ?? null}
                          onChange={({ detail }) => {
                            setVpcId(detail.selectedOption.value || '');
                            if (submitError) setSubmitError(null);
                          }}
                          options={vpcOptions}
                          placeholder="Select a VPC"
                          empty={`No VPCs found in ${region}.`}
                          filteringType="auto"
                        />
                      )}
                    </SpaceBetween>
                  </FormField>
                </>
              )}
            </SpaceBetween>
          </Container>

          <Container
            header={
              <Header
                variant="h2"
                description="Configure how the load balancer monitors the health of registered targets."
              >
                Health checks
              </Header>
            }
          >
            <SpaceBetween size="m">
              {targetType !== 'lambda' && (
                <ColumnLayout columns={2}>
                  <FormField
                    label="Health check protocol"
                    description="Protocol used by the load balancer when performing health checks."
                  >
                    <Select
                      selectedOption={
                        PROTOCOL_OPTIONS.find((opt) => opt.value === healthCheckProtocol) ??
                        PROTOCOL_OPTIONS[0]
                      }
                      onChange={({ detail }) => {
                        setHealthCheckProtocol(detail.selectedOption.value || 'HTTP');
                        setHealthCheckProtocolDirty(true);
                        if (submitError) setSubmitError(null);
                      }}
                      options={PROTOCOL_OPTIONS}
                    />
                  </FormField>

                  {isHttpHealthCheck && (
                    <FormField
                      label="Health check path"
                      description="Destination path for HTTP/HTTPS health check requests."
                      errorText={validationAttempted ? healthCheckErrors.pathError : null}
                    >
                      <Input
                        value={healthCheckPath}
                        onChange={({ detail }) => {
                          setHealthCheckPath(detail.value);
                          if (submitError) setSubmitError(null);
                        }}
                        placeholder="/"
                      />
                    </FormField>
                  )}
                </ColumnLayout>
              )}

              <ColumnLayout columns={2}>
                <FormField
                  label="Healthy threshold"
                  description="Consecutive health check successes required (2–10)."
                  errorText={validationAttempted ? healthCheckErrors.healthyError : null}
                >
                  <Input
                    type="number"
                    value={healthyThresholdCount}
                    onChange={({ detail }) => {
                      setHealthyThresholdCount(detail.value);
                      if (submitError) setSubmitError(null);
                    }}
                    placeholder="5"
                  />
                </FormField>

                <FormField
                  label="Unhealthy threshold"
                  description="Consecutive health check failures required (2–10)."
                  errorText={validationAttempted ? healthCheckErrors.unhealthyError : null}
                >
                  <Input
                    type="number"
                    value={unhealthyThresholdCount}
                    onChange={({ detail }) => {
                      setUnhealthyThresholdCount(detail.value);
                      if (submitError) setSubmitError(null);
                    }}
                    placeholder="2"
                  />
                </FormField>

                <FormField
                  label="Timeout (seconds)"
                  description="Amount of time during which no response means a failed health check (2–120, must be less than interval)."
                  errorText={validationAttempted ? healthCheckErrors.timeoutError : null}
                >
                  <Input
                    type="number"
                    value={healthCheckTimeoutSeconds}
                    onChange={({ detail }) => {
                      setHealthCheckTimeoutSeconds(detail.value);
                      if (submitError) setSubmitError(null);
                    }}
                    placeholder="5"
                  />
                </FormField>

                <FormField
                  label="Interval (seconds)"
                  description="Approximate amount of time between health checks of an individual target (5–300)."
                  errorText={validationAttempted ? healthCheckErrors.intervalError : null}
                >
                  <Input
                    type="number"
                    value={healthCheckIntervalSeconds}
                    onChange={({ detail }) => {
                      setHealthCheckIntervalSeconds(detail.value);
                      if (submitError) setSubmitError(null);
                    }}
                    placeholder="30"
                  />
                </FormField>
              </ColumnLayout>
            </SpaceBetween>
          </Container>
        </SpaceBetween>
      </Form>
    </ContentLayout>
  );
}
