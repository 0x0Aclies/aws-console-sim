import { useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Checkbox from '@cloudscape-design/components/checkbox';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import Form from '@cloudscape-design/components/form';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Tiles from '@cloudscape-design/components/tiles';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type { AccessDeniedDetail, EcsCluster } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';

type InfrastructureChoice = 'fargate' | 'ec2' | 'external';

const ECS_CLUSTER_NAME_RE = /^[a-zA-Z0-9_-]+$/;

interface CreateClusterPayload {
  clusterName: string;
  capacityProviders?: string[];
}

function getErrorMessage(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message) return err.message;
  return fallback;
}

function validateClusterName(raw: string): string | undefined {
  const value = raw.trim();
  if (!value) {
    return 'Cluster name is required.';
  }
  if (value.length > 255) {
    return 'Cluster name must be 255 characters or fewer.';
  }
  if (!ECS_CLUSTER_NAME_RE.test(value)) {
    return 'Cluster name can contain only letters (A–Z, a–z), numbers (0–9), underscores (_), and hyphens (-).';
  }
  return undefined;
}

export default function EcsCreateClusterPage() {
  const { region, activePrincipal, addFlash, bumpRefresh } = useConsole();
  const navigate = useNavigate();

  const ctxGenRef = useRef(0);

  const [clusterName, setClusterName] = useState('');
  const [infrastructure, setInfrastructure] = useState<InfrastructureChoice>('fargate');
  const [enableFargate, setEnableFargate] = useState(true);
  const [enableFargateSpot, setEnableFargateSpot] = useState(false);

  const [showValidation, setShowValidation] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [submitError, setSubmitError] = useState<string | null>(null);

  useEffect(() => {
    ctxGenRef.current += 1;
    setDenied(null);
    setSubmitError(null);
    setSubmitting(false);
  }, [region, activePrincipal.arn]);

  const trimmedName = clusterName.trim();
  const nameError = useMemo(() => validateClusterName(clusterName), [clusterName]);

  const selectedCapacityProviders = useMemo(() => {
    const list: string[] = [];
    if (enableFargate) list.push('FARGATE');
    if (enableFargateSpot) list.push('FARGATE_SPOT');
    return list;
  }, [enableFargate, enableFargateSpot]);

  const handleSubmit = async () => {
    setShowValidation(true);
    if (nameError) {
      return;
    }

    const gen = ctxGenRef.current;
    const payload: CreateClusterPayload = {
      clusterName: trimmedName,
    };
    if (selectedCapacityProviders.length > 0) {
      payload.capacityProviders = selectedCapacityProviders;
    }

    setSubmitting(true);
    setDenied(null);
    setSubmitError(null);

    try {
      const created = await api.post<EcsCluster>('/api/services/ecs/clusters', payload);
      if (gen !== ctxGenRef.current) return;

      addFlash({
        type: 'success',
        header: 'Cluster created',
        content: created.clusterArn
          ? `Created cluster ${created.clusterName} (${created.clusterArn}).`
          : `Created cluster ${created.clusterName} in ${region}.`,
      });
      bumpRefresh();
      navigate('/ecs/clusters');
    } catch (err: unknown) {
      if (gen !== ctxGenRef.current) return;
      if (err instanceof ApiError && err.status === 403) {
        if (err.denied) {
          setDenied(err.denied);
        } else {
          setSubmitError(getErrorMessage(err, 'Access denied while creating cluster.'));
        }
      } else {
        setSubmitError(getErrorMessage(err, 'Failed to create cluster.'));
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
          description={`Region: ${region} — Create a modeled Amazon ECS cluster for service, task, and IAM role simulation.`}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="ecs" size={28} />
            <span>Create cluster</span>
            <Badge color="blue">Modeled</Badge>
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
                onClick={() => navigate('/ecs/clusters')}
              >
                Cancel
              </Button>
              <Button
                variant="primary"
                formAction="submit"
                wrapText={false}
                loading={submitting}
              >
                Create cluster
              </Button>
            </SpaceBetween>
          }
        >
          <SpaceBetween size="l">
            <Alert type="info" header="Modeled simulation — no real container execution">
              ECS clusters are simulated locally via Moto for IAM policy evaluation and task role
              debugging (<code>executionRoleArn</code> / <code>taskRoleArn</code>). No Docker
              containers or EC2 compute instances are provisioned.
            </Alert>

            {denied && <AccessDeniedAlert denied={denied} />}
            {submitError && (
              <Alert
                type="error"
                header="Could not create cluster"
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
                  description="Choose a unique name for your cluster in this region."
                >
                  Cluster configuration
                </Header>
              }
            >
              <SpaceBetween size="m">
                <FormField
                  label="Cluster name"
                  constraintText="Up to 255 letters (uppercase and lowercase), numbers, underscores (_), and hyphens (-)."
                  errorText={
                    showValidation || clusterName.length > 0 ? nameError : undefined
                  }
                >
                  <Input
                    value={clusterName}
                    disabled={submitting}
                    placeholder="app-cluster"
                    onChange={({ detail }) => setClusterName(detail.value)}
                  />
                </FormField>
                <Box fontSize="body-s" color="text-body-secondary">
                  Cluster ARN preview:{' '}
                  <code>
                    arn:aws:ecs:{region}:123456789012:cluster/
                    {trimmedName || '<cluster-name>'}
                  </code>
                </Box>
              </SpaceBetween>
            </Container>

            <Container
              header={
                <Header
                  variant="h2"
                  description="Select the infrastructure backing this cluster. Only state-modeled serverless capacity providers are persisted locally."
                >
                  Infrastructure
                </Header>
              }
            >
              <SpaceBetween size="m">
                <Tiles
                  name="ecs-infrastructure"
                  value={infrastructure}
                  onChange={({ detail }) => {
                    if (detail.value === 'fargate') {
                      setInfrastructure('fargate');
                    }
                  }}
                  items={[
                    {
                      value: 'fargate',
                      label: 'AWS Fargate (serverless)',
                      description:
                        'Run modeled tasks without provisioning EC2 hosts. Default for local state simulation.',
                    },
                    {
                      value: 'ec2',
                      label: 'Amazon EC2 instances (not modeled)',
                      description:
                        'Auto Scaling group and container instance provisioning are not emulated by this backend.',
                      disabled: true,
                    },
                    {
                      value: 'external',
                      label: 'External instances using ECS Anywhere (not modeled)',
                      description:
                        'External compute registration is not emulated by this backend.',
                      disabled: true,
                    },
                  ]}
                />

                <FormField
                  label="Capacity providers"
                  description="Select which Fargate capacity providers to attach on cluster creation."
                >
                  <SpaceBetween direction="horizontal" size="l">
                    <Checkbox
                      checked={enableFargate}
                      disabled={submitting}
                      onChange={({ detail }) => setEnableFargate(detail.checked)}
                    >
                      FARGATE
                    </Checkbox>
                    <Checkbox
                      checked={enableFargateSpot}
                      disabled={submitting}
                      onChange={({ detail }) => setEnableFargateSpot(detail.checked)}
                    >
                      FARGATE_SPOT
                    </Checkbox>
                  </SpaceBetween>
                </FormField>

                <Box fontSize="body-s" color="text-body-secondary">
                  Payload <code>capacityProviders</code>:{' '}
                  <code>
                    {selectedCapacityProviders.length > 0
                      ? JSON.stringify(selectedCapacityProviders)
                      : '(omitted — backend default)'}
                  </code>
                </Box>
              </SpaceBetween>
            </Container>

            <Container header={<Header variant="h2">Monitoring, encryption, and tags</Header>}>
              <Alert type="info" header="Sandbox endpoint scope">
                <code>POST /api/services/ecs/clusters</code> accepts only{' '}
                <code>clusterName</code> and optional <code>capacityProviders</code>.{' '}
                <strong>Container Insights / CloudWatch monitoring</strong>,{' '}
                <strong>Service Connect defaults</strong>,{' '}
                <strong>KMS encryption configuration</strong>, and <strong>cluster tags</strong> are
                not persisted by this local endpoint and are omitted rather than simulated as
                no-ops.
              </Alert>
            </Container>
          </SpaceBetween>
        </Form>
      </form>
    </ContentLayout>
  );
}
