import { useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Button from '@cloudscape-design/components/button';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import RadioGroup from '@cloudscape-design/components/radio-group';
import Select from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Tiles from '@cloudscape-design/components/tiles';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type {
  AccessDeniedDetail,
  CwLogGroup,
  Ec2NetworkInterfaceItem,
  IamRole,
  S3BucketSummary,
  SubnetItem,
  VpcFlowLogItem,
  VpcItem,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';
import { getErrorMessage } from './vpcCreateHelpers';

type ResourceType = 'VPC' | 'Subnet' | 'NetworkInterface';
type TrafficType = 'ALL' | 'ACCEPT' | 'REJECT';
type DestinationType = 'cloud-watch-logs' | 's3';

interface CreateFlowLogResponse {
  flowLogId?: string;
  flowLogIds?: string[];
  flowLogs?: VpcFlowLogItem[];
  resourceId?: string;
}

export default function VpcCreateFlowLogPage() {
  const navigate = useNavigate();
  const { region, accountId, activePrincipal, addFlash, bumpRefresh } = useConsole();

  const [vpcs, setVpcs] = useState<VpcItem[]>([]);
  const [subnets, setSubnets] = useState<SubnetItem[]>([]);
  const [enis, setEnis] = useState<Ec2NetworkInterfaceItem[]>([]);
  const [logGroups, setLogGroups] = useState<CwLogGroup[]>([]);
  const [buckets, setBuckets] = useState<S3BucketSummary[]>([]);
  const [roles, setRoles] = useState<IamRole[]>([]);
  const [loadingInit, setLoadingInit] = useState(false);

  const [name, setName] = useState('');
  const [resourceType, setResourceType] = useState<ResourceType>('VPC');
  const [resourceId, setResourceId] = useState('');
  const [trafficType, setTrafficType] = useState<TrafficType>('ALL');
  const [destType, setDestType] = useState<DestinationType>('cloud-watch-logs');
  const [logGroupName, setLogGroupName] = useState('/aws/vpc/flow-logs');
  const [s3DestinationArn, setS3DestinationArn] = useState('');
  const [iamRoleArn, setIamRoleArn] = useState('');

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
    setVpcs([]);
    setSubnets([]);
    setEnis([]);
    setLogGroups([]);
    setBuckets([]);
    setRoles([]);
    setResourceId('');
    setIamRoleArn(`arn:aws:iam::${accountId}:role/vpc-flow-logs-role`);

    Promise.allSettled([
      api.get<{ vpcs: VpcItem[] }>('/api/services/vpc/vpcs'),
      api.get<{ subnets: SubnetItem[] }>('/api/services/vpc/subnets'),
      api.get<{ networkInterfaces: Ec2NetworkInterfaceItem[] }>(
        '/api/services/ec2/network-interfaces'
      ),
      api.get<{ logGroups: CwLogGroup[] }>('/api/services/cloudwatch/log-groups'),
      api.get<{ buckets: S3BucketSummary[] }>('/api/services/s3/buckets'),
      api.get<{ roles: IamRole[] }>('/api/services/iam/roles'),
    ])
      .then(([vRes, sRes, eRes, cwRes, s3Res, iamRes]) => {
        if (gen !== genRef.current) return;

        let firstDenied: AccessDeniedDetail | null = null;
        const warnings: string[] = [];
        const recordCoreFailure = (reason: unknown, label: string) => {
          if (reason instanceof ApiError && (reason.status === 403 || reason.denied)) {
            if (reason.denied) firstDenied = firstDenied || reason.denied;
            else warnings.push(`${label}: ${reason.message || 'Access denied.'}`);
          } else {
            warnings.push(`${label}: ${getErrorMessage(reason)}`);
          }
        };
        const recordAuxFailure = (reason: unknown, label: string) => {
          if (reason instanceof ApiError && (reason.status === 403 || reason.denied)) {
            warnings.push(`${label} (list access denied — you can enter the value manually)`);
          } else {
            warnings.push(`${label}: ${getErrorMessage(reason)}`);
          }
        };

        if (vRes.status === 'fulfilled') {
          const list = vRes.value.vpcs || [];
          setVpcs(list);
          if (list.length > 0) setResourceId(list[0].vpcId);
        } else {
          recordCoreFailure(vRes.reason, 'VPCs');
        }

        if (sRes.status === 'fulfilled') setSubnets(sRes.value.subnets || []);
        else recordCoreFailure(sRes.reason, 'Subnets');

        if (eRes.status === 'fulfilled') setEnis(eRes.value.networkInterfaces || []);
        else recordCoreFailure(eRes.reason, 'Network interfaces');

        if (cwRes.status === 'fulfilled') {
          const groups = cwRes.value.logGroups || [];
          setLogGroups(groups);
        } else {
          recordAuxFailure(cwRes.reason, 'CloudWatch log groups');
        }

        if (s3Res.status === 'fulfilled') {
          setBuckets(s3Res.value.buckets || []);
        } else {
          recordAuxFailure(s3Res.reason, 'S3 buckets');
        }

        if (iamRes.status === 'fulfilled') {
          const roleList = iamRes.value.roles || [];
          setRoles(roleList);
          const flowLogRole = roleList.find((r) =>
            r.roleName.toLowerCase().includes('flow')
          );
          if (flowLogRole) setIamRoleArn(flowLogRole.arn);
        } else {
          recordAuxFailure(iamRes.reason, 'IAM roles');
        }

        if (firstDenied) setDenied(firstDenied);
        if (warnings.length > 0) setLoadWarning(warnings.join(' | '));
      })
      .finally(() => {
        if (gen === genRef.current) setLoadingInit(false);
      });
  }, [region, accountId, activePrincipal.arn]);

  const resourceOptions = useMemo(() => {
    if (resourceType === 'VPC') {
      return vpcs.map((v) => ({
        label: `${v.name || v.vpcId} (${v.vpcId})`,
        value: v.vpcId,
        description: `${v.cidrBlock}${v.isDefault ? ' • Default VPC' : ''}`,
      }));
    }
    if (resourceType === 'Subnet') {
      return subnets.map((s) => ({
        label: `${s.name || s.subnetId} (${s.subnetId})`,
        value: s.subnetId,
        description: `${s.vpcId} • ${s.cidrBlock}`,
      }));
    }
    return enis.map((e) => ({
      label: `${e.networkInterfaceId} (${e.privateIpAddress})`,
      value: e.networkInterfaceId,
      description: `${e.subnetId} • ${e.status}`,
    }));
  }, [resourceType, vpcs, subnets, enis]);

  const roleArnPattern = useMemo(
    () => new RegExp(`^arn:aws:iam::${accountId.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}:role/.+$`),
    [accountId]
  );

  const iamRoleError = useMemo(() => {
    if (destType !== 'cloud-watch-logs') return undefined;
    const trimmed = iamRoleArn.trim();
    if (!trimmed) return undefined;
    if (!roleArnPattern.test(trimmed)) {
      return `Role ARN must match arn:aws:iam::${accountId}:role/<role-name>.`;
    }
    return undefined;
  }, [destType, iamRoleArn, roleArnPattern, accountId]);

  const s3ArnError = useMemo(() => {
    if (destType !== 's3') return undefined;
    const trimmed = s3DestinationArn.trim();
    if (!trimmed) return 'Destination S3 bucket ARN is required.';
    if (!trimmed.startsWith('arn:aws:s3:::')) {
      return 'S3 bucket ARN must start with arn:aws:s3:::.';
    }
    return undefined;
  }, [destType, s3DestinationArn]);

  const logGroupError = useMemo(() => {
    if (destType !== 'cloud-watch-logs') return undefined;
    if (!logGroupName.trim()) return 'CloudWatch log group name is required.';
    return undefined;
  }, [destType, logGroupName]);

  const handleResourceTypeChange = (nextType: ResourceType) => {
    setResourceType(nextType);
    if (nextType === 'VPC') setResourceId(vpcs[0]?.vpcId || '');
    else if (nextType === 'Subnet') setResourceId(subnets[0]?.subnetId || '');
    else setResourceId(enis[0]?.networkInterfaceId || '');
  };

  const handleSubmit = async () => {
    setAttemptedSubmit(true);
    setDenied(null);
    setSubmitError(null);

    if (!resourceId) {
      setSubmitError(`Select a ${resourceType} resource for the flow log.`);
      return;
    }
    if (logGroupError) {
      setSubmitError(logGroupError);
      return;
    }
    if (iamRoleError) {
      setSubmitError(iamRoleError);
      return;
    }
    if (s3ArnError) {
      setSubmitError(s3ArnError);
      return;
    }

    const reqGen = genRef.current;
    setSaving(true);
    try {
      const payload: {
        resourceType: ResourceType;
        resourceId: string;
        trafficType: TrafficType;
        logDestinationType: DestinationType;
        logGroupName?: string;
        logDestination?: string;
        deliverLogsPermissionArn?: string;
        name?: string;
      } = {
        resourceType,
        resourceId,
        trafficType,
        logDestinationType: destType,
      };
      if (name.trim()) payload.name = name.trim();
      if (destType === 'cloud-watch-logs') {
        payload.logGroupName = logGroupName.trim();
        if (iamRoleArn.trim()) {
          payload.deliverLogsPermissionArn = iamRoleArn.trim();
        }
      } else {
        payload.logDestination = s3DestinationArn.trim();
      }

      const created = await api.post<CreateFlowLogResponse>(
        '/api/services/vpc/flow-logs',
        payload
      );
      if (reqGen !== genRef.current) return;
      bumpRefresh();
      const createdId =
        created.flowLogId ||
        created.flowLogs?.[0]?.flowLogId ||
        created.flowLogIds?.[0] ||
        '';
      addFlash({
        type: 'success',
        header: 'Flow log created',
        content: `Created flow log${createdId ? ` ${createdId}` : ''} for ${resourceId} (${trafficType}) targeting ${
          destType === 'cloud-watch-logs' ? logGroupName.trim() : s3DestinationArn.trim()
        }.`,
      });
      navigate('/vpc/flow-logs');
    } catch (e: unknown) {
      if (reqGen !== genRef.current) return;
      if (e instanceof ApiError && (e.status === 403 || e.denied)) {
        if (e.denied) setDenied(e.denied);
        else setSubmitError(e.message || 'Access denied.');
      } else {
        setSubmitError(getErrorMessage(e) || 'Failed to create flow log.');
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
          description={`Region: ${region} — Capture information about IP traffic going to and from network interfaces in your VPC.`}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="vpc" size={28} />
            <span>Create flow log</span>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="l">
        {denied && <AccessDeniedAlert denied={denied} />}
        {loadWarning && (
          <Alert
            type="warning"
            header="Some selector options could not be loaded"
            dismissible
            onDismiss={() => setLoadWarning(null)}
          >
            {loadWarning}
          </Alert>
        )}
        {submitError && (
          <Alert
            type="error"
            header="Unable to create flow log"
            dismissible
            onDismiss={() => setSubmitError(null)}
          >
            {submitError}
          </Alert>
        )}

        <Container header={<Header variant="h2">Flow log settings</Header>}>
          <SpaceBetween size="m">
            <FormField
              label={
                <span>
                  Name - <em>optional</em>
                </span>
              }
              description="Creates a tag with a key of 'Name' and a value that you specify."
            >
              <Input
                value={name}
                disabled={saving}
                onChange={({ detail }) => setName(detail.value)}
                placeholder="e.g. prod-vpc-flowlog"
              />
            </FormField>

            <FormField
              label="Resource type"
              description="Choose whether to capture traffic for a VPC, subnet, or network interface."
            >
              <Tiles
                value={resourceType}
                columns={3}
                onChange={({ detail }) => {
                  const next =
                    detail.value === 'Subnet' || detail.value === 'NetworkInterface'
                      ? detail.value
                      : 'VPC';
                  handleResourceTypeChange(next);
                }}
                items={[
                  { value: 'VPC', label: 'VPC', disabled: saving },
                  { value: 'Subnet', label: 'Subnet', disabled: saving },
                  { value: 'NetworkInterface', label: 'Network interface (ENI)', disabled: saving },
                ]}
              />
            </FormField>

            <FormField
              label="Resource ID"
              description={`Select the ${resourceType} whose network traffic will be captured.`}
              errorText={
                attemptedSubmit && !resourceId ? `Select a ${resourceType}.` : undefined
              }
            >
              <Select
                statusType={loadingInit ? 'loading' : 'finished'}
                loadingText="Loading resources..."
                filteringType="auto"
                disabled={saving}
                selectedOption={resourceOptions.find((o) => o.value === resourceId) || null}
                onChange={({ detail }) => setResourceId(detail.selectedOption.value || '')}
                options={resourceOptions}
                placeholder={`Select a ${resourceType}`}
                empty={`No ${resourceType} resources found in ${region}.`}
              />
            </FormField>

            <FormField
              label="Filter"
              description="The type of traffic to capture in the flow log."
            >
              <RadioGroup
                value={trafficType}
                onChange={({ detail }) => {
                  const next =
                    detail.value === 'ACCEPT' || detail.value === 'REJECT'
                      ? detail.value
                      : 'ALL';
                  setTrafficType(next);
                }}
                items={[
                  {
                    value: 'ALL',
                    label: 'All',
                    description: 'Capture both accepted and rejected traffic.',
                    disabled: saving,
                  },
                  {
                    value: 'ACCEPT',
                    label: 'Accept',
                    description: 'Capture only traffic permitted by security groups and network ACLs.',
                    disabled: saving,
                  },
                  {
                    value: 'REJECT',
                    label: 'Reject',
                    description: 'Capture only traffic denied by security groups or network ACLs.',
                    disabled: saving,
                  },
                ]}
              />
            </FormField>
          </SpaceBetween>
        </Container>

        <Container header={<Header variant="h2">Destination</Header>}>
          <SpaceBetween size="m">
            <FormField label="Destination type">
              <RadioGroup
                value={destType}
                onChange={({ detail }) =>
                  setDestType(detail.value === 's3' ? 's3' : 'cloud-watch-logs')
                }
                items={[
                  {
                    value: 'cloud-watch-logs',
                    label: 'Send to CloudWatch Logs',
                    description: 'Requires an IAM role ARN checked with iam:PassRole.',
                    disabled: saving,
                  },
                  {
                    value: 's3',
                    label: 'Send to an Amazon S3 bucket',
                    description: 'Delivers flow log records directly to an S3 bucket ARN.',
                    disabled: saving,
                  },
                ]}
              />
            </FormField>

            {destType === 'cloud-watch-logs' ? (
              <SpaceBetween size="m">
                <FormField
                  label="Destination log group"
                  description="Select an existing CloudWatch log group or enter a log group name."
                  errorText={attemptedSubmit ? logGroupError : undefined}
                >
                  <SpaceBetween size="xs">
                    {logGroups.length > 0 && (
                      <Select
                        filteringType="auto"
                        disabled={saving}
                        placeholder="Pick from existing CloudWatch log groups..."
                        selectedOption={
                          logGroups.some((lg) => lg.logGroupName === logGroupName)
                            ? { label: logGroupName, value: logGroupName }
                            : null
                        }
                        onChange={({ detail }) =>
                          setLogGroupName(detail.selectedOption.value || '')
                        }
                        options={logGroups.map((lg) => ({
                          label: lg.logGroupName,
                          value: lg.logGroupName,
                        }))}
                      />
                    )}
                    <Input
                      value={logGroupName}
                      disabled={saving}
                      onChange={({ detail }) => setLogGroupName(detail.value)}
                      placeholder="/aws/vpc/flow-logs"
                    />
                  </SpaceBetween>
                </FormField>

                <FormField
                  label="IAM role (iam:PassRole)"
                  description={`Permissions role ARN used to publish flow logs to CloudWatch Logs. Defaults to arn:aws:iam::${accountId}:role/vpc-flow-logs-role if left empty.`}
                  errorText={attemptedSubmit ? iamRoleError : undefined}
                >
                  <SpaceBetween size="xs">
                    {roles.length > 0 && (
                      <Select
                        filteringType="auto"
                        disabled={saving}
                        placeholder="Pick an IAM role..."
                        selectedOption={
                          roles.some((r) => r.arn === iamRoleArn)
                            ? (() => {
                                const r = roles.find((item) => item.arn === iamRoleArn);
                                return {
                                  label: r ? `${r.roleName} (${r.arn})` : iamRoleArn,
                                  value: iamRoleArn,
                                };
                              })()
                            : null
                        }
                        onChange={({ detail }) =>
                          setIamRoleArn(detail.selectedOption.value || '')
                        }
                        options={roles.map((r) => ({
                          label: r.roleName,
                          value: r.arn,
                          description: r.arn,
                        }))}
                      />
                    )}
                    <Input
                      value={iamRoleArn}
                      disabled={saving}
                      onChange={({ detail }) => setIamRoleArn(detail.value)}
                      placeholder={`arn:aws:iam::${accountId}:role/vpc-flow-logs-role`}
                    />
                  </SpaceBetween>
                </FormField>
              </SpaceBetween>
            ) : (
              <FormField
                label="S3 bucket ARN"
                description="Specify the destination S3 bucket ARN (must start with arn:aws:s3:::)."
                errorText={attemptedSubmit ? s3ArnError : undefined}
              >
                <SpaceBetween size="xs">
                  {buckets.length > 0 && (
                    <Select
                      filteringType="auto"
                      disabled={saving}
                      placeholder="Pick an existing S3 bucket..."
                      selectedOption={
                        buckets.some((b) => `arn:aws:s3:::${b.name}` === s3DestinationArn)
                          ? { label: s3DestinationArn, value: s3DestinationArn }
                          : null
                      }
                      onChange={({ detail }) =>
                        setS3DestinationArn(detail.selectedOption.value || '')
                      }
                      options={buckets.map((b) => ({
                        label: b.name,
                        value: `arn:aws:s3:::${b.name}`,
                        description: `arn:aws:s3:::${b.name}`,
                      }))}
                    />
                  )}
                  <Input
                    value={s3DestinationArn}
                    disabled={saving}
                    onChange={({ detail }) => setS3DestinationArn(detail.value)}
                    placeholder="arn:aws:s3:::my-vpc-flow-logs-bucket"
                  />
                </SpaceBetween>
              </FormField>
            )}
          </SpaceBetween>
        </Container>

        <div className="sim-vpc-action-bar">
          <Button
            variant="link"
            wrapText={false}
            disabled={saving}
            onClick={() => navigate('/vpc/flow-logs')}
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
            Create flow log
          </Button>
        </div>
      </SpaceBetween>
    </ContentLayout>
  );
}
