import { useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Checkbox from '@cloudscape-design/components/checkbox';
import ColumnLayout from '@cloudscape-design/components/column-layout';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import Form from '@cloudscape-design/components/form';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import Link from '@cloudscape-design/components/link';
import SpaceBetween from '@cloudscape-design/components/space-between';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table from '@cloudscape-design/components/table';
import TextFilter from '@cloudscape-design/components/text-filter';
import { useNavigate } from 'react-router-dom';
import { api } from '../../api/client';
import type { AccessDeniedDetail, S3BucketSummary } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';
import { AP_NAME_REGEX, getErrorMessage, isAccessDeniedError } from './s3Utils';

const MAX_MRAP_BUCKETS = 20;

interface CreateMrapResponse {
  created: boolean;
  name: string;
  buckets: string[];
  requestTokenArn: string;
}

function validateMrapName(raw: string): string | undefined {
  const name = raw.trim();
  if (!name) return 'Multi-Region Access Point name is required.';
  if (name.length < 3 || name.length > 50) {
    return 'Name must be between 3 and 50 characters long.';
  }
  if (!AP_NAME_REGEX.test(name)) {
    return 'Use only lowercase letters, numbers, or hyphens. Must begin and end with a letter or number.';
  }
  return undefined;
}

export default function S3CreateMrapPage() {
  const navigate = useNavigate();
  const { region, accountId, activePrincipal, addFlash, bumpRefresh } = useConsole();

  const [name, setName] = useState('');
  const [nameTouched, setNameTouched] = useState(false);
  const [attemptedSubmit, setAttemptedSubmit] = useState(false);

  const [buckets, setBuckets] = useState<S3BucketSummary[]>([]);
  const [selectedBuckets, setSelectedBuckets] = useState<S3BucketSummary[]>([]);
  const [bucketFilter, setBucketFilter] = useState('');
  const [bucketsLoading, setBucketsLoading] = useState(false);
  const [bucketLoadError, setBucketLoadError] = useState<string | null>(null);

  const [submitting, setSubmitting] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [submitError, setSubmitError] = useState<string | null>(null);

  const genRef = useRef(0);
  const reqRef = useRef(0);

  const loadBuckets = async (expectedGen: number) => {
    const reqId = ++reqRef.current;
    setBucketsLoading(true);
    setBucketLoadError(null);
    setDenied(null);
    try {
      const res = await api.get<{ buckets: S3BucketSummary[] }>('/api/services/s3/buckets');
      if (expectedGen !== genRef.current || reqId !== reqRef.current) return;
      const list = res.buckets || [];
      setBuckets(list);
      setSelectedBuckets((prev) =>
        prev
          .map((item) => list.find((b) => b.name === item.name))
          .filter((item): item is S3BucketSummary => Boolean(item))
      );
    } catch (e: unknown) {
      if (expectedGen !== genRef.current || reqId !== reqRef.current) return;
      if (isAccessDeniedError(e)) {
        if (e.denied) setDenied(e.denied);
        else setBucketLoadError(e.message || 'Access denied listing S3 buckets.');
      } else {
        setBucketLoadError(getErrorMessage(e, 'Failed to load S3 buckets.'));
      }
    } finally {
      if (expectedGen === genRef.current && reqId === reqRef.current) {
        setBucketsLoading(false);
      }
    }
  };

  useEffect(() => {
    const gen = ++genRef.current;
    reqRef.current += 1;
    setSubmitting(false);
    setDenied(null);
    setSubmitError(null);
    loadBuckets(gen);
  }, [region, activePrincipal.arn]);

  const trimmedName = name.trim();
  const nameError = useMemo(() => validateMrapName(name), [name]);
  const showNameError = nameTouched || attemptedSubmit || name.length > 0;

  const bucketSelectionError = useMemo(() => {
    if (selectedBuckets.length === 0) {
      return 'Select at least 1 bucket to associate with this Multi-Region Access Point.';
    }
    if (selectedBuckets.length > MAX_MRAP_BUCKETS) {
      return `You can associate at most ${MAX_MRAP_BUCKETS} buckets.`;
    }
    return undefined;
  }, [selectedBuckets.length]);

  const isValid = !nameError && !bucketSelectionError;

  const filteredBuckets = useMemo(() => {
    const q = bucketFilter.trim().toLowerCase();
    if (!q) return buckets;
    return buckets.filter(
      (b) =>
        b.name.toLowerCase().includes(q) ||
        b.region.toLowerCase().includes(q) ||
        b.accessSummary.toLowerCase().includes(q)
    );
  }, [buckets, bucketFilter]);

  const uniqueRegionsCount = useMemo(
    () => new Set(selectedBuckets.map((b) => b.region)).size,
    [selectedBuckets]
  );

  const handleSubmit = async () => {
    setAttemptedSubmit(true);
    setDenied(null);
    setSubmitError(null);

    if (!isValid) return;

    const gen = genRef.current;
    setSubmitting(true);
    try {
      const bucketNames = selectedBuckets.map((b) => b.name);
      const res = await api.post<CreateMrapResponse>(
        '/api/services/s3/multi-region-access-points',
        {
          name: trimmedName,
          buckets: bucketNames,
        }
      );
      if (gen !== genRef.current) return;
      bumpRefresh();
      addFlash({
        type: 'success',
        header: 'Multi-Region Access Point created',
        content: `Created "${res.name || trimmedName}" spanning ${bucketNames.length} bucket${
          bucketNames.length === 1 ? '' : 's'
        }.`,
      });
      navigate('/s3/multi-region-access-points');
    } catch (e: unknown) {
      if (gen !== genRef.current) return;
      if (isAccessDeniedError(e)) {
        if (e.denied) setDenied(e.denied);
        else setSubmitError(e.message || 'Access denied creating Multi-Region Access Point.');
      } else {
        setSubmitError(
          getErrorMessage(e, 'Failed to create Multi-Region Access Point.')
        );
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
          description="Create a global endpoint that accelerates and routes S3 requests across multiple AWS Regions and associated general purpose buckets."
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="s3" size={28} />
            <span>Create Multi-Region Access Point</span>
            <span className="sim-region-pill">All AWS Regions</span>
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
              onClick={() => navigate('/s3/multi-region-access-points')}
            >
              Cancel
            </Button>
            <Button
              variant="primary"
              wrapText={false}
              loading={submitting}
              disabled={bucketsLoading}
              onClick={handleSubmit}
            >
              Create Multi-Region Access Point
            </Button>
          </SpaceBetween>
        }
        errorText={
          attemptedSubmit && !isValid
            ? 'Fix the highlighted validation errors before creating the Multi-Region Access Point.'
            : undefined
        }
      >
        <SpaceBetween size="l">
          {denied && <AccessDeniedAlert denied={denied} />}

          {submitError && (
            <Alert
              type="error"
              header="Failed to create Multi-Region Access Point"
              dismissible
              onDismiss={() => setSubmitError(null)}
            >
              {submitError}
            </Alert>
          )}

          {bucketLoadError && (
            <Alert
              type="error"
              header="Unable to load S3 buckets"
              action={
                <Button wrapText={false} onClick={() => loadBuckets(genRef.current)}>
                  Retry
                </Button>
              }
            >
              {bucketLoadError}
            </Alert>
          )}

          <Container
            header={
              <Header
                variant="h2"
                description="Choose a name that identifies this global endpoint within your account."
              >
                Multi-Region Access Point properties
              </Header>
            }
          >
            <SpaceBetween size="m">
              <FormField
                label="Multi-Region Access Point name"
                description="3–50 lowercase letters, numbers, or hyphens. Cannot start or end with a hyphen."
                constraintText="Example: global-assets-mrap"
                errorText={showNameError ? nameError : undefined}
              >
                <Input
                  value={name}
                  onChange={({ detail }) => setName(detail.value)}
                  onBlur={() => setNameTouched(true)}
                  placeholder="global-assets-mrap"
                  spellcheck={false}
                />
              </FormField>

              <ColumnLayout columns={3} variant="text-grid">
                <div>
                  <Box variant="awsui-key-label">Control plane Region</Box>
                  <div>us-east-1 (Global)</div>
                </div>
                <div>
                  <Box variant="awsui-key-label">Selected buckets</Box>
                  <div>
                    {selectedBuckets.length} / {MAX_MRAP_BUCKETS} max ({uniqueRegionsCount}{' '}
                    Region{uniqueRegionsCount === 1 ? '' : 's'})
                  </div>
                </div>
                <div>
                  <Box variant="awsui-key-label">Account ID</Box>
                  <div>
                    <code>{accountId}</code>
                  </div>
                </div>
              </ColumnLayout>
            </SpaceBetween>
          </Container>

          <FormField
            errorText={
              attemptedSubmit || selectedBuckets.length > MAX_MRAP_BUCKETS
                ? bucketSelectionError
                : undefined
            }
          >
            <Table
              loading={bucketsLoading}
              loadingText="Loading general purpose buckets..."
              selectionType="multi"
              selectedItems={selectedBuckets}
              onSelectionChange={({ detail }) => setSelectedBuckets(detail.selectedItems)}
              trackBy="name"
              items={filteredBuckets}
              header={
                <Header
                  variant="h2"
                  counter={
                    selectedBuckets.length > 0
                      ? `(${selectedBuckets.length}/${buckets.length})`
                      : `(${buckets.length})`
                  }
                  description={`Select 1 to ${MAX_MRAP_BUCKETS} general purpose S3 buckets to associate with this Multi-Region Access Point.`}
                  actions={
                    <Button
                      iconName="refresh"
                      ariaLabel="Refresh buckets"
                      wrapText={false}
                      onClick={() => loadBuckets(genRef.current)}
                    />
                  }
                >
                  Associated buckets
                </Header>
              }
              filter={
                <TextFilter
                  filteringText={bucketFilter}
                  onChange={({ detail }) => setBucketFilter(detail.filteringText)}
                  filteringPlaceholder="Find buckets by name, Region, or access status"
                />
              }
              columnDefinitions={[
                {
                  id: 'name',
                  header: 'Bucket name',
                  cell: (b) => <strong>{b.name}</strong>,
                },
                {
                  id: 'region',
                  header: 'AWS Region',
                  cell: (b) => b.region,
                },
                {
                  id: 'access',
                  header: 'Access',
                  cell: (b) => (
                    <StatusIndicator type={b.bpaAllEnabled ? 'success' : 'warning'}>
                      {b.accessSummary}
                    </StatusIndicator>
                  ),
                },
                {
                  id: 'creationDate',
                  header: 'Creation date',
                  cell: (b) => b.creationDate || '-',
                },
              ]}
              empty={
                <Box textAlign="center" color="inherit">
                  <b>No buckets available</b>
                  <Box variant="p" color="inherit">
                    Create at least one general purpose S3 bucket before creating a
                    Multi-Region Access Point.
                  </Box>
                  <Button
                    wrapText={false}
                    onClick={() => navigate('/s3/buckets/create')}
                  >
                    Create bucket
                  </Button>
                </Box>
              }
            />
          </FormField>

          <Container
            header={
              <Header
                variant="h2"
                description="Block Public Access settings provide controls to ensure that objects routed through this Multi-Region Access Point never have public access."
              >
                Block Public Access settings for this Multi-Region Access Point
              </Header>
            }
          >
            <SpaceBetween size="m">
              <Alert type="info" header="Enforced at bucket and account level in this simulator">
                <code>POST /api/services/s3/multi-region-access-points</code> does not accept
                a per-MRAP <code>PublicAccessBlockConfiguration</code> payload. Public access
                blocking is enforced by your{' '}
                <Link
                  href="/s3/account-bpa"
                  onFollow={(ev) => {
                    ev.preventDefault();
                    navigate('/s3/account-bpa');
                  }}
                >
                  Account Block Public Access settings
                </Link>{' '}
                and each associated bucket&apos;s permissions.
              </Alert>

              <Checkbox checked disabled onChange={() => {}}>
                <Box fontWeight="bold">Block all public access</Box>
                <Box fontSize="body-s" color="text-body-secondary">
                  All four settings below are displayed for AWS Console parity and cannot be
                  overridden during Multi-Region Access Point creation in this simulator.
                </Box>
              </Checkbox>

              <Box margin={{ left: 'l' }}>
                <SpaceBetween size="s">
                  <Checkbox checked disabled onChange={() => {}}>
                    <Box fontWeight="bold">
                      Block public access to buckets and objects granted through{' '}
                      <em>new</em> access control lists (ACLs)
                    </Box>
                    <Box fontSize="body-s" color="text-body-secondary">
                      <code>BlockPublicAcls</code> — Blocks public access permissions applied
                      to newly added buckets or objects.
                    </Box>
                  </Checkbox>
                  <Checkbox checked disabled onChange={() => {}}>
                    <Box fontWeight="bold">
                      Block public access to buckets and objects granted through{' '}
                      <em>any</em> access control lists (ACLs)
                    </Box>
                    <Box fontSize="body-s" color="text-body-secondary">
                      <code>IgnorePublicAcls</code> — Ignores all ACLs that grant public
                      access to buckets and objects.
                    </Box>
                  </Checkbox>
                  <Checkbox checked disabled onChange={() => {}}>
                    <Box fontWeight="bold">
                      Block public access to buckets and objects granted through{' '}
                      <em>new</em> public bucket or access point policies
                    </Box>
                    <Box fontSize="body-s" color="text-body-secondary">
                      <code>BlockPublicPolicy</code> — Rejects policies that allow public
                      access.
                    </Box>
                  </Checkbox>
                  <Checkbox checked disabled onChange={() => {}}>
                    <Box fontWeight="bold">
                      Block public and cross-account access to buckets and objects through{' '}
                      <em>any</em> public bucket or access point policies
                    </Box>
                    <Box fontSize="body-s" color="text-body-secondary">
                      <code>RestrictPublicBuckets</code> — Restricts access to buckets or
                      access points with public policies to authorized account principals.
                    </Box>
                  </Checkbox>
                </SpaceBetween>
              </Box>
            </SpaceBetween>
          </Container>
        </SpaceBetween>
      </Form>
    </ContentLayout>
  );
}
