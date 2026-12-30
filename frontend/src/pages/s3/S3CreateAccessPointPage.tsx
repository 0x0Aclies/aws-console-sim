import { useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Checkbox from '@cloudscape-design/components/checkbox';
import ColumnLayout from '@cloudscape-design/components/column-layout';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import ExpandableSection from '@cloudscape-design/components/expandable-section';
import Form from '@cloudscape-design/components/form';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import Link from '@cloudscape-design/components/link';
import RadioGroup from '@cloudscape-design/components/radio-group';
import Select from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Spinner from '@cloudscape-design/components/spinner';
import Toggle from '@cloudscape-design/components/toggle';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type {
  AccessDeniedDetail,
  S3BucketSummary,
  VpcItem,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import JsonPolicyEditor from '../../components/JsonPolicyEditor';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';
import {
  AP_NAME_REGEX,
  buildDefaultAccessPointPolicy,
  getErrorMessage,
  isAccessDeniedError,
} from './s3Utils';

interface AccessPointPublicAccessBlock {
  BlockPublicAcls: boolean;
  IgnorePublicAcls: boolean;
  BlockPublicPolicy: boolean;
  RestrictPublicBuckets: boolean;
}

interface CreateAccessPointResponse {
  created: boolean;
  region: string;
  name: string;
  bucket: string;
  networkOrigin: 'Internet' | 'VPC';
  vpcId: string;
  accessPointArn: string;
  alias: string;
  publicAccessBlock?: AccessPointPublicAccessBlock;
}

const VPC_ID_REGEX = /^vpc-[a-zA-Z0-9-]+$/;

function validateAccessPointName(raw: string): string | undefined {
  const name = raw.trim();
  if (!name) return 'Access point name is required.';
  if (name.length < 3 || name.length > 50) {
    return 'Access point name must be between 3 and 50 characters long.';
  }
  if (!AP_NAME_REGEX.test(name)) {
    return 'Use only lowercase letters, numbers, or hyphens. Must begin and end with a letter or number.';
  }
  return undefined;
}

function parsePolicyObject(raw: string): {
  parsed?: Record<string, unknown>;
  error?: string;
} {
  if (!raw.trim()) {
    return { error: 'Policy document cannot be empty when enabled.' };
  }
  try {
    const value: unknown = JSON.parse(raw);
    if (typeof value !== 'object' || value === null || Array.isArray(value)) {
      return { error: 'Access point policy must be a valid JSON object.' };
    }
    return { parsed: value as Record<string, unknown> };
  } catch (e: unknown) {
    return { error: getErrorMessage(e, 'Invalid JSON syntax.') };
  }
}

export default function S3CreateAccessPointPage() {
  const navigate = useNavigate();
  const { region, accountId, activePrincipal, addFlash, bumpRefresh } = useConsole();

  const [name, setName] = useState('');
  const [nameTouched, setNameTouched] = useState(false);
  const [attemptedSubmit, setAttemptedSubmit] = useState(false);

  const [buckets, setBuckets] = useState<S3BucketSummary[]>([]);
  const [vpcs, setVpcs] = useState<VpcItem[]>([]);
  const [auxLoading, setAuxLoading] = useState(false);
  const [bucketLoadError, setBucketLoadError] = useState<string | null>(null);
  const [vpcLoadError, setVpcLoadError] = useState<string | null>(null);

  const [bucket, setBucket] = useState('');
  const [networkOrigin, setNetworkOrigin] = useState<'Internet' | 'VPC'>('Internet');
  const [vpcId, setVpcId] = useState('');
  const [bpa, setBpa] = useState<AccessPointPublicAccessBlock>({
    BlockPublicAcls: true,
    IgnorePublicAcls: true,
    BlockPublicPolicy: true,
    RestrictPublicBuckets: true,
  });

  const [attachPolicy, setAttachPolicy] = useState(false);
  const [policyEdited, setPolicyEdited] = useState(false);
  const [policyJson, setPolicyJson] = useState(() =>
    JSON.stringify(
      buildDefaultAccessPointPolicy(accountId, region, 'my-access-point'),
      null,
      2
    )
  );

  const [submitting, setSubmitting] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [partialFailure, setPartialFailure] = useState<{
    accessPointName: string;
    accessPointArn: string;
    message: string;
    isAccessDenied: boolean;
  } | null>(null);

  const genRef = useRef(0);
  const auxReqRef = useRef(0);

  const loadAuxResources = async (expectedGen: number) => {
    const reqId = ++auxReqRef.current;
    setAuxLoading(true);
    setBucketLoadError(null);
    setVpcLoadError(null);
    setDenied(null);

    const [bRes, vRes] = await Promise.allSettled([
      api.get<{ buckets: S3BucketSummary[] }>('/api/services/s3/buckets'),
      api.get<{ vpcs: VpcItem[] }>('/api/services/vpc/vpcs'),
    ]);

    if (expectedGen !== genRef.current || reqId !== auxReqRef.current) return;

    const deniedRes = [bRes, vRes].find(
      (r): r is PromiseRejectedResult =>
        r.status === 'rejected' && isAccessDeniedError(r.reason)
    );
    if (deniedRes) {
      const apiErr = deniedRes.reason as ApiError;
      if (apiErr.denied) {
        setDenied(apiErr.denied);
      } else {
        setBucketLoadError(apiErr.message || 'Access denied loading resources.');
      }
    }

    if (bRes.status === 'fulfilled') {
      const list = bRes.value.buckets || [];
      setBuckets(list);
      setBucket((prev) =>
        prev && list.some((b) => b.name === prev) ? prev : list[0]?.name || ''
      );
    } else if (!isAccessDeniedError(bRes.reason)) {
      setBucketLoadError(getErrorMessage(bRes.reason, 'Failed to load S3 buckets.'));
    }

    if (vRes.status === 'fulfilled') {
      const list = vRes.value.vpcs || [];
      setVpcs(list);
      setVpcId((prev) =>
        prev && list.some((v) => v.vpcId === prev) ? prev : list[0]?.vpcId || ''
      );
    } else if (!isAccessDeniedError(vRes.reason)) {
      setVpcLoadError(
        getErrorMessage(vRes.reason, 'Could not load VPCs for VPC-origin access points.')
      );
    }

    setAuxLoading(false);
  };

  useEffect(() => {
    const gen = ++genRef.current;
    auxReqRef.current += 1;
    setSubmitting(false);
    setDenied(null);
    setSubmitError(null);
    setPartialFailure(null);
    loadAuxResources(gen);
  }, [region, activePrincipal.arn]);

  useEffect(() => {
    if (!policyEdited) {
      setPolicyJson(
        JSON.stringify(
          buildDefaultAccessPointPolicy(
            accountId,
            region,
            name.trim() || 'my-access-point'
          ),
          null,
          2
        )
      );
    }
  }, [accountId, region, name, policyEdited]);

  const trimmedName = name.trim();
  const nameError = useMemo(() => validateAccessPointName(name), [name]);
  const showNameError = nameTouched || attemptedSubmit || name.length > 0;

  const trimmedVpcId = vpcId.trim();
  const vpcError = useMemo(() => {
    if (networkOrigin !== 'VPC') return undefined;
    if (!trimmedVpcId) return 'Select or enter a VPC ID for a VPC-origin access point.';
    if (!VPC_ID_REGEX.test(trimmedVpcId)) {
      return 'Enter a valid VPC ID (for example, vpc-12345678).';
    }
    return undefined;
  }, [networkOrigin, trimmedVpcId]);

  const bucketError = !bucket ? 'Select a general purpose bucket.' : undefined;

  const policyCheck = useMemo(
    () => (attachPolicy ? parsePolicyObject(policyJson) : {}),
    [attachPolicy, policyJson]
  );

  const isValid = !nameError && !bucketError && !vpcError && !policyCheck.error;

  const bucketOptions = useMemo(
    () =>
      buckets.map((b) => ({
        label: b.name,
        value: b.name,
        description: `${b.region} • ${b.accessSummary}`,
      })),
    [buckets]
  );

  const vpcOptions = useMemo(
    () =>
      vpcs.map((v) => ({
        label: v.name ? `${v.vpcId} (${v.name})` : v.vpcId,
        value: v.vpcId,
        description: v.cidrBlock,
      })),
    [vpcs]
  );

  const handleResetPolicy = () => {
    setPolicyEdited(false);
    setPolicyJson(
      JSON.stringify(
        buildDefaultAccessPointPolicy(
          accountId,
          region,
          trimmedName || 'my-access-point'
        ),
        null,
        2
      )
    );
  };

  const allBpaEnabled =
    bpa.BlockPublicAcls &&
    bpa.IgnorePublicAcls &&
    bpa.BlockPublicPolicy &&
    bpa.RestrictPublicBuckets;
  const someBpaEnabled =
    !allBpaEnabled &&
    (bpa.BlockPublicAcls ||
      bpa.IgnorePublicAcls ||
      bpa.BlockPublicPolicy ||
      bpa.RestrictPublicBuckets);

  const handleSubmit = async () => {
    setAttemptedSubmit(true);
    setDenied(null);
    setSubmitError(null);
    setPartialFailure(null);

    if (!isValid) return;

    const gen = genRef.current;
    setSubmitting(true);

    try {
      const created = await api.post<CreateAccessPointResponse>(
        '/api/services/s3/access-points',
        {
          name: trimmedName,
          bucket,
          networkOrigin,
          ...(networkOrigin === 'VPC' ? { vpcId: trimmedVpcId } : {}),
          publicAccessBlock: {
            BlockPublicAcls: bpa.BlockPublicAcls,
            IgnorePublicAcls: bpa.IgnorePublicAcls,
            BlockPublicPolicy: bpa.BlockPublicPolicy,
            RestrictPublicBuckets: bpa.RestrictPublicBuckets,
          },
        }
      );

      if (gen !== genRef.current) return;

      if (attachPolicy && policyCheck.parsed) {
        try {
          await api.put(
            `/api/services/s3/access-points/${encodeURIComponent(trimmedName)}/policy`,
            { policy: policyCheck.parsed }
          );
        } catch (polErr: unknown) {
          if (gen !== genRef.current) return;
          if (isAccessDeniedError(polErr)) {
            if (polErr.denied) setDenied(polErr.denied);
            setPartialFailure({
              accessPointName: created.name || trimmedName,
              accessPointArn: created.accessPointArn || '',
              message:
                polErr.message ||
                'Access denied attaching access point policy (s3:PutAccessPointPolicy).',
              isAccessDenied: true,
            });
          } else {
            setPartialFailure({
              accessPointName: created.name || trimmedName,
              accessPointArn: created.accessPointArn || '',
              message: getErrorMessage(polErr, 'Failed to attach access point policy.'),
              isAccessDenied: false,
            });
          }
          bumpRefresh();
          return;
        }
      }

      if (gen !== genRef.current) return;

      bumpRefresh();
      addFlash({
        type: 'success',
        header: 'Access point created',
        content: `Created access point "${created.name || trimmedName}" for bucket "${bucket}"${
          attachPolicy ? ' with attached policy' : ''
        }.`,
      });
      navigate('/s3/access-points');
    } catch (e: unknown) {
      if (gen !== genRef.current) return;
      if (isAccessDeniedError(e)) {
        if (e.denied) setDenied(e.denied);
        else setSubmitError(e.message || 'Access denied creating access point.');
      } else {
        setSubmitError(getErrorMessage(e, 'Failed to create access point.'));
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
          description="Create a named network endpoint with a dedicated access policy to manage access to shared datasets in an S3 bucket."
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="s3" size={28} />
            <span>Create access point</span>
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
              onClick={() => navigate('/s3/access-points')}
            >
              Cancel
            </Button>
            <Button
              variant="primary"
              wrapText={false}
              loading={submitting}
              disabled={auxLoading}
              onClick={handleSubmit}
            >
              Create access point
            </Button>
          </SpaceBetween>
        }
        errorText={
          attemptedSubmit && !isValid
            ? 'Fix the highlighted validation errors before creating the access point.'
            : undefined
        }
      >
        <SpaceBetween size="l">
          {denied && <AccessDeniedAlert denied={denied} />}

          {submitError && (
            <Alert
              type="error"
              header="Failed to create access point"
              dismissible
              onDismiss={() => setSubmitError(null)}
            >
              {submitError}
            </Alert>
          )}

          {partialFailure && (
            <Alert
              type="warning"
              header={`Access point "${partialFailure.accessPointName}" created, but policy attachment failed`}
              action={
                <Button
                  wrapText={false}
                  onClick={() => navigate('/s3/access-points')}
                >
                  View access points
                </Button>
              }
            >
              <SpaceBetween size="xs">
                <Box>
                  {partialFailure.isAccessDenied ? 'Authorization error: ' : ''}
                  {partialFailure.message}
                </Box>
                {partialFailure.accessPointArn && (
                  <Box fontSize="body-s">
                    ARN: <code>{partialFailure.accessPointArn}</code>
                  </Box>
                )}
              </SpaceBetween>
            </Alert>
          )}

          {bucketLoadError && (
            <Alert
              type="error"
              header="Unable to load buckets"
              action={
                <Button
                  wrapText={false}
                  onClick={() => loadAuxResources(genRef.current)}
                >
                  Retry
                </Button>
              }
            >
              {bucketLoadError}
            </Alert>
          )}

          {vpcLoadError && (
            <Alert
              type="warning"
              header="VPC list unavailable"
              action={
                <Button
                  wrapText={false}
                  onClick={() => loadAuxResources(genRef.current)}
                >
                  Retry
                </Button>
              }
            >
              {vpcLoadError}
            </Alert>
          )}

          <Container
            header={
              <Header
                variant="h2"
                description="Choose a name, target bucket, and network origin for this access point."
              >
                Access point properties
              </Header>
            }
          >
            {auxLoading ? (
              <Box padding="l" textAlign="center">
                <Spinner /> Loading buckets and VPCs in {region}...
              </Box>
            ) : (
              <SpaceBetween size="m">
                <FormField
                  label="Access point name"
                  description="Must be unique in this AWS Region and account. 3–50 lowercase letters, numbers, or hyphens; cannot start or end with a hyphen."
                  constraintText="Example: analytics-ap"
                  errorText={showNameError ? nameError : undefined}
                >
                  <Input
                    value={name}
                    onChange={({ detail }) => setName(detail.value)}
                    onBlur={() => setNameTouched(true)}
                    placeholder="analytics-ap"
                    spellcheck={false}
                  />
                </FormField>

                <FormField
                  label="Bucket name"
                  description="The general purpose S3 bucket that this access point routes requests to."
                  errorText={attemptedSubmit ? bucketError : undefined}
                >
                  <SpaceBetween size="xs">
                    <Select
                      selectedOption={
                        bucketOptions.find((o) => o.value === bucket) || null
                      }
                      onChange={({ detail }) =>
                        setBucket(detail.selectedOption.value || '')
                      }
                      options={bucketOptions}
                      placeholder={
                        buckets.length === 0
                          ? 'No buckets available'
                          : 'Choose a bucket'
                      }
                      disabled={buckets.length === 0}
                      filteringType="auto"
                    />
                    {buckets.length === 0 ? (
                      <Box fontSize="body-s" color="text-body-secondary">
                        No S3 buckets found.{' '}
                        <Link
                          href="/s3/buckets/create"
                          onFollow={(ev) => {
                            ev.preventDefault();
                            navigate('/s3/buckets/create');
                          }}
                        >
                          Create a bucket
                        </Link>{' '}
                        first.
                      </Box>
                    ) : (
                      bucket && (
                        <Box fontSize="body-s" color="text-body-secondary">
                          Selected bucket:{' '}
                          <Link
                            href={`/s3/buckets/${encodeURIComponent(bucket)}`}
                            onFollow={(ev) => {
                              ev.preventDefault();
                              navigate(`/s3/buckets/${encodeURIComponent(bucket)}`);
                            }}
                          >
                            {bucket}
                          </Link>
                        </Box>
                      )
                    )}
                  </SpaceBetween>
                </FormField>

                <FormField
                  label="Network origin"
                  description="Specify whether this access point can be reached from the public internet or only from a specific VPC."
                >
                  <RadioGroup
                    value={networkOrigin}
                    onChange={({ detail }) =>
                      setNetworkOrigin(detail.value as 'Internet' | 'VPC')
                    }
                    items={[
                      {
                        value: 'Internet',
                        label: 'Internet',
                        description:
                          'Allow requests originating from the public internet (still subject to IAM, access point, and bucket policies).',
                      },
                      {
                        value: 'VPC',
                        label: 'Virtual Private Cloud (VPC)',
                        description:
                          'Restrict access exclusively to traffic originating from the specified VPC.',
                      },
                    ]}
                  />
                </FormField>

                {networkOrigin === 'VPC' && (
                  <FormField
                    label="VPC ID"
                    description={`Select a VPC in ${region}${
                      vpcs.length === 0 ? ' or enter a VPC ID manually' : ''
                    }.`}
                    errorText={attemptedSubmit || vpcId ? vpcError : undefined}
                  >
                    {vpcs.length > 0 ? (
                      <Select
                        selectedOption={
                          vpcOptions.find((o) => o.value === vpcId) || null
                        }
                        onChange={({ detail }) =>
                          setVpcId(detail.selectedOption.value || '')
                        }
                        options={vpcOptions}
                        placeholder="Choose a VPC"
                        filteringType="auto"
                      />
                    ) : (
                      <Input
                        value={vpcId}
                        onChange={({ detail }) => setVpcId(detail.value)}
                        placeholder="vpc-12345678"
                        spellcheck={false}
                      />
                    )}
                  </FormField>
                )}

                <ColumnLayout columns={2} variant="text-grid">
                  <div>
                    <Box variant="awsui-key-label">AWS Region</Box>
                    <div>{region}</div>
                  </div>
                  <div>
                    <Box variant="awsui-key-label">Resulting ARN pattern</Box>
                    <div>
                      <code>
                        arn:aws:s3:{region}:{accountId}:accesspoint/
                        {trimmedName || '<name>'}
                      </code>
                    </div>
                  </div>
                </ColumnLayout>
              </SpaceBetween>
            )}
          </Container>

          <Container
            header={
              <Header
                variant="h2"
                description="Block Public Access settings provide controls to ensure that objects never have public access."
              >
                Block Public Access settings for this access point
              </Header>
            }
          >
            <SpaceBetween size="m">
              {!allBpaEnabled && (
                <Alert
                  type="warning"
                  header="Turning off block all public access might result in this access point and the objects within the associated bucket becoming public"
                >
                  AWS recommends that you turn on all four Block Public Access settings unless
                  you have a specific use case that requires public access. Account-level{' '}
                  <Link
                    href="/s3/account-bpa"
                    onFollow={(ev) => {
                      ev.preventDefault();
                      navigate('/s3/account-bpa');
                    }}
                  >
                    Block Public Access settings
                  </Link>
                  {bucket ? (
                    <>
                      {' '}
                      and target bucket{' '}
                      <Link
                        href={`/s3/buckets/${encodeURIComponent(bucket)}`}
                        onFollow={(ev) => {
                          ev.preventDefault();
                          navigate(`/s3/buckets/${encodeURIComponent(bucket)}`);
                        }}
                      >
                        {bucket}
                      </Link>{' '}
                      policies
                    </>
                  ) : null}{' '}
                  still apply in addition to these access point settings.
                </Alert>
              )}

              <Checkbox
                checked={allBpaEnabled}
                indeterminate={someBpaEnabled}
                disabled={submitting}
                onChange={({ detail }) =>
                  setBpa({
                    BlockPublicAcls: detail.checked,
                    IgnorePublicAcls: detail.checked,
                    BlockPublicPolicy: detail.checked,
                    RestrictPublicBuckets: detail.checked,
                  })
                }
              >
                <Box fontWeight="bold">Block all public access</Box>
                <Box fontSize="body-s" color="text-body-secondary">
                  Turning this setting on is the same as turning on all four settings below.
                  Each of the following settings are independent of one another.
                </Box>
              </Checkbox>

              <Box margin={{ left: 'l' }}>
                <SpaceBetween size="s">
                  <Checkbox
                    checked={bpa.BlockPublicAcls}
                    disabled={submitting}
                    onChange={({ detail }) =>
                      setBpa((prev) => ({ ...prev, BlockPublicAcls: detail.checked }))
                    }
                  >
                    <Box fontWeight="bold">
                      Block public access to buckets and objects granted through{' '}
                      <em>new</em> access control lists (ACLs)
                    </Box>
                    <Box fontSize="body-s" color="text-body-secondary">
                      <code>BlockPublicAcls</code> — S3 blocks public access permissions
                      applied to newly added buckets or objects.
                    </Box>
                  </Checkbox>
                  <Checkbox
                    checked={bpa.IgnorePublicAcls}
                    disabled={submitting}
                    onChange={({ detail }) =>
                      setBpa((prev) => ({ ...prev, IgnorePublicAcls: detail.checked }))
                    }
                  >
                    <Box fontWeight="bold">
                      Block public access to buckets and objects granted through{' '}
                      <em>any</em> access control lists (ACLs)
                    </Box>
                    <Box fontSize="body-s" color="text-body-secondary">
                      <code>IgnorePublicAcls</code> — S3 ignores all ACLs that grant public
                      access to buckets and objects.
                    </Box>
                  </Checkbox>
                  <Checkbox
                    checked={bpa.BlockPublicPolicy}
                    disabled={submitting}
                    onChange={({ detail }) =>
                      setBpa((prev) => ({ ...prev, BlockPublicPolicy: detail.checked }))
                    }
                  >
                    <Box fontWeight="bold">
                      Block public access to buckets and objects granted through{' '}
                      <em>new</em> public bucket or access point policies
                    </Box>
                    <Box fontSize="body-s" color="text-body-secondary">
                      <code>BlockPublicPolicy</code> — S3 rejects calls to PUT bucket or
                      access point policies if the specified policy allows public access.
                    </Box>
                  </Checkbox>
                  <Checkbox
                    checked={bpa.RestrictPublicBuckets}
                    disabled={submitting}
                    onChange={({ detail }) =>
                      setBpa((prev) => ({ ...prev, RestrictPublicBuckets: detail.checked }))
                    }
                  >
                    <Box fontWeight="bold">
                      Block public and cross-account access to buckets and objects through{' '}
                      <em>any</em> public bucket or access point policies
                    </Box>
                    <Box fontSize="body-s" color="text-body-secondary">
                      <code>RestrictPublicBuckets</code> — S3 restricts access to buckets or
                      access points with public policies to only AWS services and authorized
                      users within the bucket owner&apos;s account.
                    </Box>
                  </Checkbox>
                </SpaceBetween>
              </Box>
            </SpaceBetween>
          </Container>

          <Container
            header={
              <Header
                variant="h2"
                description="Optionally attach a resource-based IAM policy to this access point immediately after creation."
              >
                Access point policy - optional
              </Header>
            }
          >
            <SpaceBetween size="m">
              <Toggle
                checked={attachPolicy}
                onChange={({ detail }) => setAttachPolicy(detail.checked)}
              >
                Attach an access point policy on creation
              </Toggle>

              {attachPolicy && (
                <SpaceBetween size="s">
                  <Box fontSize="body-s" color="text-body-secondary">
                    Applied via{' '}
                    <code>
                      PUT /api/services/s3/access-points/{trimmedName || '<name>'}/policy
                    </code>{' '}
                    immediately after the access point is created.
                  </Box>
                  <JsonPolicyEditor
                    value={policyJson}
                    onChange={(val) => {
                      setPolicyEdited(true);
                      setPolicyJson(val);
                    }}
                    height="300px"
                    label="Access point policy (JSON)"
                  />
                  <ExpandableSection headerText="Policy editor helpers">
                    <Button wrapText={false} onClick={handleResetPolicy}>
                      Reset to starter template
                    </Button>
                  </ExpandableSection>
                </SpaceBetween>
              )}
            </SpaceBetween>
          </Container>
        </SpaceBetween>
      </Form>
    </ContentLayout>
  );
}
