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
import KeyValuePairs from '@cloudscape-design/components/key-value-pairs';
import Select, { type SelectProps } from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Toggle from '@cloudscape-design/components/toggle';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type { AccessDeniedDetail, S3BucketSummary } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';

const TRAIL_NAME_RE = /^[A-Za-z0-9._-]{3,128}$/;
const S3_BUCKET_RE = /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/;

function getErrorMessage(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message) return err.message;
  return fallback;
}

function isForbidden(err: unknown): err is ApiError {
  return err instanceof ApiError && (err.status === 403 || Boolean(err.denied));
}

export default function CloudTrailCreateTrailPage() {
  const navigate = useNavigate();
  const { region, activePrincipal, addFlash, bumpRefresh } = useConsole();

  const ctxGenRef = useRef(0);

  const [trailName, setTrailName] = useState('');
  const [s3BucketName, setS3BucketName] = useState('');
  const [isMultiRegion, setIsMultiRegion] = useState(true);
  const [includeGlobal, setIncludeGlobal] = useState(true);

  const [buckets, setBuckets] = useState<S3BucketSummary[]>([]);
  const [loadingBuckets, setLoadingBuckets] = useState(false);
  const [bucketsLoadNote, setBucketsLoadNote] = useState<string | null>(null);
  const [manualBucketEntry, setManualBucketEntry] = useState(false);

  const [validationAttempted, setValidationAttempted] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [submitError, setSubmitError] = useState<string | null>(null);

  useEffect(() => {
    const gen = ++ctxGenRef.current;
    setDenied(null);
    setSubmitError(null);
    setSubmitting(false);
    setBucketsLoadNote(null);
    setLoadingBuckets(true);

    api
      .get<{ buckets: S3BucketSummary[] }>('/api/services/s3/buckets')
      .then((res) => {
        if (gen !== ctxGenRef.current) return;
        const list = res.buckets || [];
        setBuckets(list);
        if (list.length === 0) {
          setManualBucketEntry(true);
          setBucketsLoadNote(
            'No S3 buckets were found in this sandbox. Enter an existing bucket name manually or create a bucket first.'
          );
        } else {
          setS3BucketName((prev) => prev || list[0].name);
        }
      })
      .catch((err: unknown) => {
        if (gen !== ctxGenRef.current) return;
        setBuckets([]);
        setManualBucketEntry(true);
        setBucketsLoadNote(
          isForbidden(err)
            ? `Could not list S3 buckets (${err.denied?.code || 'AccessDenied'}). Enter the bucket name manually.`
            : 'Could not list S3 buckets; enter the bucket name manually.'
        );
      })
      .finally(() => {
        if (gen === ctxGenRef.current) setLoadingBuckets(false);
      });

    return () => {
      ctxGenRef.current += 1;
    };
  }, [region, activePrincipal.arn]);

  const bucketOptions: SelectProps.Option[] = useMemo(
    () =>
      buckets.map((b) => ({
        label: b.name,
        value: b.name,
        description: `Region: ${b.region}`,
      })),
    [buckets]
  );

  const trailNameError = useMemo(() => {
    const clean = trailName.trim();
    if (!clean) return 'Trail name is required.';
    if (!TRAIL_NAME_RE.test(clean)) {
      return 'Trail name must be 3–128 characters using letters, digits, dots, underscores, or hyphens.';
    }
    return undefined;
  }, [trailName]);

  const bucketError = useMemo(() => {
    const clean = s3BucketName.trim();
    if (!clean) return 'S3 bucket name is required.';
    if (!S3_BUCKET_RE.test(clean)) {
      return 'Enter a valid S3 bucket name (3–63 chars, lowercase letters, digits, dots, or hyphens; must start and end with a letter or digit).';
    }
    return undefined;
  }, [s3BucketName]);

  const handleSubmit = async () => {
    setValidationAttempted(true);
    setDenied(null);
    setSubmitError(null);

    if (trailNameError || bucketError) {
      setSubmitError('Resolve the highlighted validation errors before creating the trail.');
      return;
    }

    const gen = ctxGenRef.current;
    const cleanName = trailName.trim();
    const cleanBucket = s3BucketName.trim();

    setSubmitting(true);
    try {
      await api.post('/api/services/cloudtrail/trails', {
        name: cleanName,
        s3BucketName: cleanBucket,
        isMultiRegionTrail: isMultiRegion,
        includeGlobalServiceEvents: includeGlobal,
      });
      if (gen !== ctxGenRef.current) return;
      addFlash({
        type: 'success',
        header: 'Trail created',
        content: (
          <span>
            Created trail <code>{cleanName}</code> targeting bucket <code>{cleanBucket}</code>.
          </span>
        ),
      });
      bumpRefresh();
      navigate('/cloudtrail/trails');
    } catch (err: unknown) {
      if (gen !== ctxGenRef.current) return;
      if (isForbidden(err)) {
        if (err.denied) {
          setDenied(err.denied);
        } else {
          setSubmitError(getErrorMessage(err, 'Access denied while creating trail.'));
        }
      } else {
        setSubmitError(getErrorMessage(err, 'Failed to create trail.'));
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
          description={`Region: ${region} — Configure a CloudTrail trail to deliver modeled audit event metadata to an S3 bucket.`}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="cloudtrail" size={28} />
            <span>Create trail</span>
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
                onClick={() => navigate('/cloudtrail/trails')}
              >
                Cancel
              </Button>
              <Button
                variant="primary"
                formAction="submit"
                wrapText={false}
                loading={submitting}
              >
                Create trail
              </Button>
            </SpaceBetween>
          }
        >
          <SpaceBetween size="l">
            <Alert type="info" header="Modeled trail metadata">
              Trail configuration is stored in Moto while live CloudTrail event history is persisted
              in SQLite. New trails start in the <strong>Not logging</strong> state — use{' '}
              <strong>Start logging</strong> on the Trails page after creation. Fields not accepted
              by <code>POST /api/services/cloudtrail/trails</code> (log file validation, log file
              prefix, SSE-KMS encryption, SNS notification, CloudWatch Logs delivery, data/Insights
              event selectors, organization trails, and tags) are not configured on this form.
            </Alert>

            {denied && <AccessDeniedAlert denied={denied} />}

            {submitError && (
              <Alert
                type="error"
                header="Could not create trail"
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
                  description="Choose a name and regional scope for your trail."
                >
                  Trail attributes
                </Header>
              }
            >
              <SpaceBetween size="m">
                <FormField
                  label="Trail name"
                  constraintText="3–128 characters. Letters, digits, dots (.), underscores (_), or hyphens (-)."
                  errorText={
                    validationAttempted || trailName.length > 0 ? trailNameError : undefined
                  }
                >
                  <Input
                    value={trailName}
                    disabled={submitting}
                    placeholder="org-management-trail"
                    onChange={({ detail }) => {
                      setTrailName(detail.value);
                      if (submitError) setSubmitError(null);
                    }}
                  />
                </FormField>

                <FormField
                  label="Multi-region trail"
                  description="When enabled, records modeled management events across all regions."
                >
                  <Toggle
                    checked={isMultiRegion}
                    disabled={submitting}
                    onChange={({ detail }) => setIsMultiRegion(detail.checked)}
                  >
                    Apply trail to all regions
                  </Toggle>
                </FormField>

                <FormField label="Global service events">
                  <Checkbox
                    checked={includeGlobal}
                    disabled={submitting}
                    onChange={({ detail }) => setIncludeGlobal(detail.checked)}
                  >
                    Include global service events (IAM, STS, CloudFront)
                  </Checkbox>
                </FormField>
              </SpaceBetween>
            </Container>

            <Container
              header={
                <Header
                  variant="h2"
                  description="Select an existing S3 bucket in this sandbox or enter a bucket name manually."
                >
                  Storage location
                </Header>
              }
            >
              <SpaceBetween size="m">
                {bucketsLoadNote && <Alert type="info">{bucketsLoadNote}</Alert>}

                {!manualBucketEntry && buckets.length > 0 ? (
                  <FormField
                    label="Trail log bucket"
                    description="Loaded from GET /api/services/s3/buckets."
                    errorText={
                      validationAttempted || s3BucketName.length > 0 ? bucketError : undefined
                    }
                    secondaryControl={
                      <Button
                        wrapText={false}
                        disabled={submitting}
                        onClick={() => setManualBucketEntry(true)}
                      >
                        Enter bucket name manually
                      </Button>
                    }
                  >
                    <Select
                      disabled={submitting}
                      statusType={loadingBuckets ? 'loading' : 'finished'}
                      loadingText="Loading S3 buckets..."
                      filteringType="auto"
                      placeholder="Select an S3 bucket"
                      selectedOption={
                        bucketOptions.find((o) => o.value === s3BucketName) ||
                        (s3BucketName ? { label: s3BucketName, value: s3BucketName } : null)
                      }
                      onChange={({ detail }) => {
                        setS3BucketName(detail.selectedOption.value || '');
                        if (submitError) setSubmitError(null);
                      }}
                      options={bucketOptions}
                    />
                  </FormField>
                ) : (
                  <FormField
                    label="S3 bucket name"
                    description="Enter the name of an existing S3 bucket in this sandbox."
                    constraintText="3–63 characters. Lowercase letters, digits, dots, or hyphens; must start and end with a letter or digit."
                    errorText={
                      validationAttempted || s3BucketName.length > 0 ? bucketError : undefined
                    }
                    secondaryControl={
                      buckets.length > 0 ? (
                        <Button
                          wrapText={false}
                          disabled={submitting}
                          onClick={() => setManualBucketEntry(false)}
                        >
                          Choose from list
                        </Button>
                      ) : undefined
                    }
                  >
                    <Input
                      value={s3BucketName}
                      disabled={submitting}
                      placeholder="cloudtrail-logs-bucket"
                      onChange={({ detail }) => {
                        setS3BucketName(detail.value);
                        if (submitError) setSubmitError(null);
                      }}
                    />
                  </FormField>
                )}
              </SpaceBetween>
            </Container>

            <Container
              header={
                <Header
                  variant="h2"
                  description="Additional AWS CloudTrail settings that are not modeled by the local create API."
                >
                  Log file validation & additional settings
                </Header>
              }
            >
              <SpaceBetween size="s">
                <KeyValuePairs
                  columns={2}
                  items={[
                    {
                      label: 'Log file validation',
                      value: (
                        <Box color="text-body-secondary">
                          Not supported by <code>POST /api/services/cloudtrail/trails</code>
                        </Box>
                      ),
                    },
                    {
                      label: 'Log file SSE-KMS encryption',
                      value: (
                        <Box color="text-body-secondary">
                          Not configured in local sandbox mode
                        </Box>
                      ),
                    },
                    {
                      label: 'SNS notification delivery',
                      value: (
                        <Box color="text-body-secondary">
                          Not configured in local sandbox mode
                        </Box>
                      ),
                    },
                    {
                      label: 'CloudWatch Logs delivery',
                      value: (
                        <Box color="text-body-secondary">
                          Not configured in local sandbox mode
                        </Box>
                      ),
                    },
                  ]}
                />
                <Box variant="small" color="text-body-secondary">
                  Event history for all simulated console and API actions is always recorded in the
                  local SQLite CloudTrail Event history view regardless of trail delivery settings.
                </Box>
              </SpaceBetween>
            </Container>
          </SpaceBetween>
        </Form>
      </form>
    </ContentLayout>
  );
}
