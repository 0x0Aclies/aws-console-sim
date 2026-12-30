import { useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import ColumnLayout from '@cloudscape-design/components/column-layout';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import Form from '@cloudscape-design/components/form';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import RadioGroup from '@cloudscape-design/components/radio-group';
import SpaceBetween from '@cloudscape-design/components/space-between';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Textarea from '@cloudscape-design/components/textarea';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type { AccessDeniedDetail } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';

type EndpointType = 'REGIONAL' | 'EDGE' | 'PRIVATE';

interface CreateRestApiResponse {
  id: string;
  name: string;
  description: string;
  endpointConfiguration: { types?: string[] };
  createdDate: string | null;
}

function getErrorMessage(e: unknown, fallback: string): string {
  if (e instanceof Error && e.message) return e.message;
  if (typeof e === 'string' && e) return e;
  return fallback;
}

function isAccessDeniedError(e: unknown): e is ApiError {
  return e instanceof ApiError && (e.status === 403 || Boolean(e.denied));
}

function validateApiName(raw: string): string | undefined {
  const name = raw.trim();
  if (!name) return 'API name is required.';
  if (name.length > 128) return 'API name must be 128 characters or fewer.';
  return undefined;
}

export default function ApiGatewayCreateApiPage() {
  const navigate = useNavigate();
  const { region, activePrincipal, addFlash, bumpRefresh } = useConsole();

  const [apiName, setApiName] = useState('');
  const [nameTouched, setNameTouched] = useState(false);
  const [attemptedSubmit, setAttemptedSubmit] = useState(false);
  const [description, setDescription] = useState('');
  const [endpointType, setEndpointType] = useState<EndpointType>('REGIONAL');

  const [submitting, setSubmitting] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [submitError, setSubmitError] = useState<string | null>(null);

  const genRef = useRef(0);

  useEffect(() => {
    genRef.current += 1;
    setSubmitting(false);
    setDenied(null);
    setSubmitError(null);
  }, [region, activePrincipal.arn]);

  const trimmedName = apiName.trim();
  const nameError = useMemo(() => validateApiName(apiName), [apiName]);
  const showNameError = nameTouched || attemptedSubmit || apiName.length > 0;
  const descriptionError =
    description.length > 1024 ? 'Description must be 1,024 characters or fewer.' : undefined;

  const isValid = !nameError && !descriptionError;

  const handleSubmit = async () => {
    setAttemptedSubmit(true);
    setDenied(null);
    setSubmitError(null);

    if (!isValid) return;

    const gen = genRef.current;
    setSubmitting(true);
    try {
      const created = await api.post<CreateRestApiResponse>(
        '/api/services/apigateway/apis',
        {
          name: trimmedName,
          description: description.trim(),
          endpointType,
        }
      );
      if (gen !== genRef.current) return;
      bumpRefresh();
      addFlash({
        type: 'success',
        header: 'API created',
        content: `Created REST API "${created.name}" (${created.id}).`,
      });
      navigate(`/apigateway/apis/${encodeURIComponent(created.id)}`);
    } catch (e: unknown) {
      if (gen !== genRef.current) return;
      if (isAccessDeniedError(e)) {
        if (e.denied) setDenied(e.denied);
        else setSubmitError(e.message || 'Access denied creating REST API.');
      } else {
        setSubmitError(getErrorMessage(e, 'Failed to create REST API.'));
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
          description="Choose an API type and configure your Amazon API Gateway endpoint."
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="api-gateway" size={28} />
            <span>Create API</span>
            <Badge color="blue">Modeled</Badge>
            <span className="sim-region-pill">{region}</span>
          </span>
        </Header>
      }
    >
      <Form
        actions={
          <SpaceBetween direction="horizontal" size="xs">
            <Button
              variant="link"
              wrapText={false}
              disabled={submitting}
              onClick={() => navigate('/apigateway')}
            >
              Cancel
            </Button>
            <Button
              variant="primary"
              wrapText={false}
              loading={submitting}
              onClick={handleSubmit}
            >
              Create API
            </Button>
          </SpaceBetween>
        }
        errorText={
          attemptedSubmit && !isValid
            ? 'Fix the highlighted validation errors before creating the API.'
            : undefined
        }
      >
        <SpaceBetween size="l">
          {denied && <AccessDeniedAlert denied={denied} />}

          {submitError && (
            <Alert
              type="error"
              header="Failed to create REST API"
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
                description="Select the protocol and integration model for your API."
              >
                Choose an API type
              </Header>
            }
          >
            <ColumnLayout columns={3}>
              <div
                style={{
                  border: '2px solid var(--sim-text-link)',
                  borderRadius: '8px',
                  padding: '16px',
                  backgroundColor: 'var(--sim-surface-bg)',
                  height: '100%',
                  display: 'flex',
                  flexDirection: 'column',
                  justifyContent: 'space-between',
                }}
              >
                <SpaceBetween size="xs">
                  <SpaceBetween direction="horizontal" size="xs" alignItems="center">
                    <Box fontWeight="bold" fontSize="heading-s">
                      REST API
                    </Box>
                    <Badge color="blue">Modeled</Badge>
                  </SpaceBetween>
                  <Box fontSize="body-s" color="text-body-secondary">
                    Develop a REST API where you gain complete control over the request and
                    response along with resources, methods, MOCK/Lambda integrations, stages,
                    and deployments backed by Moto.
                  </Box>
                </SpaceBetween>
                <Box margin={{ top: 'm' }}>
                  <StatusIndicator type="success">Selected</StatusIndicator>
                </Box>
              </div>

              <div
                aria-disabled="true"
                style={{
                  border: '1px solid var(--sim-border-color)',
                  borderRadius: '8px',
                  padding: '16px',
                  backgroundColor: 'var(--sim-surface-subtle)',
                  opacity: 0.72,
                  height: '100%',
                  display: 'flex',
                  flexDirection: 'column',
                  justifyContent: 'space-between',
                }}
              >
                <SpaceBetween size="xs">
                  <SpaceBetween direction="horizontal" size="xs" alignItems="center">
                    <Box fontWeight="bold" fontSize="heading-s">
                      HTTP API
                    </Box>
                    <Badge color="grey">Not modeled</Badge>
                  </SpaceBetween>
                  <Box fontSize="body-s" color="text-body-secondary">
                    Build low-latency and cost-effective REST APIs with built-in features such
                    as OIDC and OAuth 2.0. API Gateway v2 HTTP APIs are not modeled in this
                    simulator backend.
                  </Box>
                </SpaceBetween>
                <Box margin={{ top: 'm' }}>
                  <StatusIndicator type="stopped">Unavailable</StatusIndicator>
                </Box>
              </div>

              <div
                aria-disabled="true"
                style={{
                  border: '1px solid var(--sim-border-color)',
                  borderRadius: '8px',
                  padding: '16px',
                  backgroundColor: 'var(--sim-surface-subtle)',
                  opacity: 0.72,
                  height: '100%',
                  display: 'flex',
                  flexDirection: 'column',
                  justifyContent: 'space-between',
                }}
              >
                <SpaceBetween size="xs">
                  <SpaceBetween direction="horizontal" size="xs" alignItems="center">
                    <Box fontWeight="bold" fontSize="heading-s">
                      WebSocket API
                    </Box>
                    <Badge color="grey">Not modeled</Badge>
                  </SpaceBetween>
                  <Box fontSize="body-s" color="text-body-secondary">
                    Build a stateful bidirectional WebSocket API using persistent
                    connections. WebSocket APIs are not modeled in this simulator backend.
                  </Box>
                </SpaceBetween>
                <Box margin={{ top: 'm' }}>
                  <StatusIndicator type="stopped">Unavailable</StatusIndicator>
                </Box>
              </div>
            </ColumnLayout>
          </Container>

          <Container
            header={
              <Header
                variant="h2"
                description="Configure metadata and endpoint routing for your new REST API."
              >
                API details
              </Header>
            }
          >
            <SpaceBetween size="m">
              <FormField
                label="API name"
                description="Friendly name for your REST API."
                constraintText="Maximum 128 characters."
                errorText={showNameError ? nameError : undefined}
              >
                <Input
                  value={apiName}
                  onChange={({ detail }) => setApiName(detail.value)}
                  onBlur={() => setNameTouched(true)}
                  placeholder="orders-api"
                  spellcheck={false}
                />
              </FormField>

              <FormField
                label="Description - optional"
                description="Short description of what this REST API provides."
                errorText={descriptionError}
              >
                <Textarea
                  value={description}
                  onChange={({ detail }) => setDescription(detail.value)}
                  placeholder="REST API for managing customer orders"
                  rows={3}
                />
              </FormField>

              <FormField
                label="API endpoint type"
                description="Choose how clients connect to this API endpoint."
              >
                <RadioGroup
                  value={endpointType}
                  onChange={({ detail }) =>
                    setEndpointType(detail.value as EndpointType)
                  }
                  items={[
                    {
                      value: 'REGIONAL',
                      label: 'Regional',
                      description: `Deployed in the current AWS Region (${region}). Best when clients are in the same Region or behind your own CDN.`,
                    },
                    {
                      value: 'EDGE',
                      label: 'Edge-optimized',
                      description:
                        'Best for geographically distributed clients. Requests are routed through the nearest CloudFront edge location (modeled metadata).',
                    },
                    {
                      value: 'PRIVATE',
                      label: 'Private',
                      description:
                        'Accessible only from within your Amazon VPC using interface VPC endpoints (modeled metadata).',
                    },
                  ]}
                />
              </FormField>

              <Alert type="info" header="Modeled invocation behavior">
                Resources, methods, integrations, stages, and deployments persist in Moto.
                Test Invoke runs locally for <code>MOCK</code> and simulated Lambda
                integrations; HTTP proxy calls are modeled to prevent SSRF.
              </Alert>
            </SpaceBetween>
          </Container>
        </SpaceBetween>
      </Form>
    </ContentLayout>
  );
}
