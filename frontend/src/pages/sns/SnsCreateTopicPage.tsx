import { useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import ExpandableSection from '@cloudscape-design/components/expandable-section';
import Form from '@cloudscape-design/components/form';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Tiles from '@cloudscape-design/components/tiles';
import Toggle from '@cloudscape-design/components/toggle';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type { AccessDeniedDetail, SnsTagItem } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import JsonPolicyEditor from '../../components/JsonPolicyEditor';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';
import {
  MAX_SNS_TAGS,
  buildDefaultTopicPolicy,
  getErrorMessage,
  parseJsonObjectString,
  validateSnsTags,
} from './snsUtils';

type TopicType = 'standard' | 'fifo';

const TOPIC_BASE_NAME_RE = /^[A-Za-z0-9_-]+$/;
const MAX_TOPIC_NAME_LEN = 256;
const MAX_DISPLAY_NAME_LEN = 100;

interface CreateTopicPayload {
  name: string;
  displayName: string;
  fifo: boolean;
  kmsMasterKeyId?: string | null;
  policy?: string | null;
  tags?: SnsTagItem[];
}

interface CreateTopicResponse {
  topicName: string;
  topicArn: string;
  displayName: string;
}

function validateTopicName(raw: string, topicType: TopicType): string | undefined {
  const trimmed = raw.trim();
  if (!trimmed) {
    return 'Topic name is required.';
  }
  if (trimmed.length > MAX_TOPIC_NAME_LEN) {
    return `Topic name must be ${MAX_TOPIC_NAME_LEN} characters or fewer.`;
  }
  if (topicType === 'fifo') {
    if (!trimmed.endsWith('.fifo')) {
      return 'FIFO topic names must end with ".fifo" (for example, order-events.fifo).';
    }
    const base = trimmed.slice(0, -5);
    if (!base) {
      return 'Enter a topic name before the ".fifo" suffix.';
    }
    if (!TOPIC_BASE_NAME_RE.test(base)) {
      return 'Topic name can contain only alphanumeric characters, hyphens (-), and underscores (_) before ".fifo".';
    }
    return undefined;
  }
  if (trimmed.endsWith('.fifo')) {
    return 'Standard topic names cannot end with ".fifo". Switch topic type to FIFO or remove the suffix.';
  }
  if (!TOPIC_BASE_NAME_RE.test(trimmed)) {
    return 'Topic name can contain only alphanumeric characters, hyphens (-), and underscores (_).';
  }
  return undefined;
}

export default function SnsCreateTopicPage() {
  const { region, accountId, activePrincipal, addFlash, bumpRefresh } = useConsole();
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();

  const ctxGenRef = useRef(0);

  const initialName = searchParams.get('name') || '';
  const [topicType, setTopicType] = useState<TopicType>(
    initialName.endsWith('.fifo') ? 'fifo' : 'standard'
  );
  const [name, setName] = useState(initialName);
  const [displayName, setDisplayName] = useState('');
  const [kmsKeyId, setKmsKeyId] = useState('');

  const [attachPolicy, setAttachPolicy] = useState(false);
  const [policyDirty, setPolicyDirty] = useState(false);
  const [policyJson, setPolicyJson] = useState(() =>
    buildDefaultTopicPolicy(region, accountId, initialName || 'my-topic')
  );

  const [tags, setTags] = useState<SnsTagItem[]>([]);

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

  useEffect(() => {
    const paramName = searchParams.get('name');
    if (paramName && !name) {
      setName(paramName);
      if (paramName.endsWith('.fifo')) {
        setTopicType('fifo');
      }
    }
  }, [searchParams, name]);

  useEffect(() => {
    if (!policyDirty) {
      setPolicyJson(buildDefaultTopicPolicy(region, accountId, name || 'my-topic'));
    }
  }, [region, accountId, name, policyDirty]);

  const isFifo = topicType === 'fifo';
  const nameError = useMemo(() => validateTopicName(name, topicType), [name, topicType]);
  const displayNameError = useMemo(() => {
    if (displayName.trim().length > MAX_DISPLAY_NAME_LEN) {
      return `Display name must be ${MAX_DISPLAY_NAME_LEN} characters or fewer.`;
    }
    return undefined;
  }, [displayName]);

  const policyCheck = useMemo(
    () => (attachPolicy ? parseJsonObjectString(policyJson) : { formatted: undefined, error: undefined }),
    [attachPolicy, policyJson]
  );

  const tagCheck = useMemo(() => validateSnsTags(tags), [tags]);

  const handleSubmit = async () => {
    setShowValidation(true);
    if (nameError || displayNameError || policyCheck.error || !tagCheck.valid) {
      return;
    }

    const gen = ctxGenRef.current;
    const payload: CreateTopicPayload = {
      name: name.trim(),
      displayName: displayName.trim(),
      fifo: isFifo,
    };

    const trimmedKms = kmsKeyId.trim();
    if (trimmedKms) {
      payload.kmsMasterKeyId = trimmedKms;
    }
    if (attachPolicy && policyCheck.formatted) {
      payload.policy = policyCheck.formatted;
    }
    if (tagCheck.normalized.length > 0) {
      payload.tags = tagCheck.normalized;
    }

    setSubmitting(true);
    setDenied(null);
    setSubmitError(null);

    try {
      const created = await api.post<CreateTopicResponse>('/api/services/sns/topics', payload);
      if (gen !== ctxGenRef.current) return;

      addFlash({
        type: 'success',
        header: 'Topic created',
        content: created.topicArn
          ? `Created topic ${created.topicName} (${created.topicArn}).`
          : `Created topic ${created.topicName} in ${region}.`,
      });
      bumpRefresh();
      navigate(`/sns/topics/${encodeURIComponent(created.topicName)}`);
    } catch (err: unknown) {
      if (gen !== ctxGenRef.current) return;
      if (err instanceof ApiError && err.status === 403) {
        if (err.denied) {
          setDenied(err.denied);
        } else {
          setSubmitError(getErrorMessage(err, 'Access denied while creating topic.'));
        }
      } else {
        setSubmitError(getErrorMessage(err, 'Failed to create topic.'));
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
          description={`Region: ${region} — Live Moto-backed pub/sub topics with SQS fan-out.`}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="sns" size={28} />
            <span>Create topic</span>
            <Badge color="green">Live</Badge>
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
                onClick={() => navigate('/sns/topics')}
              >
                Cancel
              </Button>
              <Button
                variant="primary"
                formAction="submit"
                wrapText={false}
                loading={submitting}
              >
                Create topic
              </Button>
            </SpaceBetween>
          }
        >
          <SpaceBetween size="l">
            {denied && <AccessDeniedAlert denied={denied} />}
            {submitError && (
              <Alert
                type="error"
                header="Could not create topic"
                dismissible
                onDismiss={() => setSubmitError(null)}
              >
                {submitError}
              </Alert>
            )}

            <Container header={<Header variant="h2">Details</Header>}>
              <SpaceBetween size="m">
                <FormField
                  label="Type"
                  description="You can't change the topic type after you create a topic."
                >
                  <Tiles
                    columns={2}
                    value={topicType}
                    onChange={({ detail }) => {
                      if (submitting) return;
                      setTopicType(detail.value === 'fifo' ? 'fifo' : 'standard');
                    }}
                    items={[
                      {
                        value: 'standard',
                        label: 'Standard',
                        description:
                          'Best-effort message ordering, at-least-once delivery, highest throughput.',
                      },
                      {
                        value: 'fifo',
                        label: 'FIFO',
                        description:
                          'Strictly preserved message ordering and exactly-once delivery. Topic name must end with .fifo.',
                      },
                    ]}
                  />
                </FormField>

                <FormField
                  label="Name"
                  description={
                    isFifo
                      ? 'A FIFO topic name must end with the ".fifo" suffix.'
                      : 'Enter a unique topic name for this region.'
                  }
                  constraintText="Maximum 256 characters; alphanumeric characters, hyphens (-), and underscores (_) are allowed."
                  errorText={showValidation || name.length > 0 ? nameError : undefined}
                >
                  <Input
                    value={name}
                    disabled={submitting}
                    placeholder={isFifo ? 'alerts-topic.fifo' : 'alerts-topic'}
                    onChange={({ detail }) => setName(detail.value)}
                  />
                </FormField>

                <FormField
                  label="Display name - optional"
                  description="Used as the sender label when sending messages to SMS subscriptions."
                  constraintText="Up to 100 characters (SMS subscriptions use the first 10 characters in AWS)."
                  errorText={
                    showValidation || displayName.length > 0 ? displayNameError : undefined
                  }
                >
                  <Input
                    value={displayName}
                    disabled={submitting}
                    placeholder="My Topic"
                    onChange={({ detail }) => setDisplayName(detail.value)}
                  />
                </FormField>
              </SpaceBetween>
            </Container>

            <ExpandableSection
              variant="container"
              headerText="Encryption - optional"
              headerDescription="Specify a KMS key ID, alias, or ARN for server-side encryption (SSE)."
            >
              <FormField
                label="KMS key ID"
                description="Leave blank for default unencrypted topic or enter a key alias such as alias/aws/sns."
              >
                <Input
                  value={kmsKeyId}
                  disabled={submitting}
                  placeholder="alias/aws/sns"
                  onChange={({ detail }) => setKmsKeyId(detail.value)}
                />
              </FormField>
            </ExpandableSection>

            <Container
              header={
                <Header
                  variant="h2"
                  description="Optionally attach a resource-based access policy JSON document defining who can publish and subscribe."
                >
                  Access policy - optional
                </Header>
              }
            >
              <SpaceBetween size="m">
                <Toggle
                  checked={attachPolicy}
                  disabled={submitting}
                  onChange={({ detail }) => setAttachPolicy(detail.checked)}
                >
                  Attach custom access policy
                </Toggle>

                {attachPolicy && (
                  <SpaceBetween size="xs">
                    <Box>
                      <Button
                        wrapText={false}
                        disabled={submitting}
                        onClick={() => {
                          setPolicyDirty(false);
                          setPolicyJson(
                            buildDefaultTopicPolicy(region, accountId, name || 'my-topic')
                          );
                        }}
                      >
                        Load default policy
                      </Button>
                    </Box>
                    <JsonPolicyEditor
                      label="Topic access policy (JSON)"
                      value={policyJson}
                      onChange={(val) => {
                        setPolicyDirty(true);
                        setPolicyJson(val);
                      }}
                      readOnly={submitting}
                      height="260px"
                    />
                    {showValidation && policyCheck.error && (
                      <Alert type="error" header="Invalid access policy">
                        {policyCheck.error}
                      </Alert>
                    )}
                  </SpaceBetween>
                )}
              </SpaceBetween>
            </Container>

            <ExpandableSection
              variant="container"
              headerText={`Tags - optional (${tags.length})`}
              headerDescription="Organize and identify your topic with key-value tags."
            >
              <SpaceBetween size="s">
                {tags.length === 0 ? (
                  <Box color="text-body-secondary">No tags added yet.</Box>
                ) : (
                  tags.map((tag, idx) => (
                    <div key={`sns-create-tag-${idx}`} className="sim-sns-tag-row">
                      <Input
                        value={tag.Key}
                        disabled={submitting}
                        placeholder="Key (e.g. env)"
                        ariaLabel={`Tag key ${idx + 1}`}
                        onChange={({ detail }) =>
                          setTags((prev) =>
                            prev.map((item, i) =>
                              i === idx ? { ...item, Key: detail.value } : item
                            )
                          )
                        }
                      />
                      <Input
                        value={tag.Value}
                        disabled={submitting}
                        placeholder="Value (e.g. test)"
                        ariaLabel={`Tag value ${idx + 1}`}
                        onChange={({ detail }) =>
                          setTags((prev) =>
                            prev.map((item, i) =>
                              i === idx ? { ...item, Value: detail.value } : item
                            )
                          )
                        }
                      />
                      <Button
                        wrapText={false}
                        disabled={submitting}
                        onClick={() => setTags((prev) => prev.filter((_, i) => i !== idx))}
                      >
                        Remove
                      </Button>
                    </div>
                  ))
                )}

                {showValidation && !tagCheck.valid && tagCheck.error && (
                  <Alert type="error" header="Tag validation error">
                    {tagCheck.error}
                  </Alert>
                )}

                <Box>
                  <Button
                    wrapText={false}
                    disabled={submitting || tags.length >= MAX_SNS_TAGS}
                    onClick={() => setTags((prev) => [...prev, { Key: '', Value: '' }])}
                  >
                    Add tag
                  </Button>
                </Box>
              </SpaceBetween>
            </ExpandableSection>
          </SpaceBetween>
        </Form>
      </form>
    </ContentLayout>
  );
}
