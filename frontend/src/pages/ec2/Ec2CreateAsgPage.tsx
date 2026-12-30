import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import ColumnLayout from '@cloudscape-design/components/column-layout';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import KeyValuePairs from '@cloudscape-design/components/key-value-pairs';
import Multiselect, { MultiselectProps } from '@cloudscape-design/components/multiselect';
import Select, { SelectProps } from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Spinner from '@cloudscape-design/components/spinner';
import Wizard from '@cloudscape-design/components/wizard';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type {
  AccessDeniedDetail,
  AutoScalingGroupItem,
  Ec2LaunchTemplateItem,
  SubnetItem,
  VpcItem,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';

const ALL_VPCS_VALUE = '__all_vpcs__';
const MAX_ASG_NAME_LENGTH = 255;

function getErrorMessage(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message) return err.message;
  return fallback;
}

function parseCapacity(
  minRaw: string,
  desiredRaw: string,
  maxRaw: string
):
  | {
      ok: true;
      min: number;
      desired: number;
      max: number;
    }
  | {
      ok: false;
      minError: string | null;
      desiredError: string | null;
      maxError: string | null;
      summaryError: string;
    } {
  let minError: string | null = null;
  let desiredError: string | null = null;
  let maxError: string | null = null;

  const parseIntStrict = (raw: string): number | null => {
    const trimmed = raw.trim();
    if (!trimmed || !/^\d+$/.test(trimmed)) return null;
    const n = Number.parseInt(trimmed, 10);
    if (!Number.isSafeInteger(n) || n < 0 || n > 100) return null;
    return n;
  };

  const min = parseIntStrict(minRaw);
  const desired = parseIntStrict(desiredRaw);
  const max = parseIntStrict(maxRaw);

  if (min === null) minError = 'Enter an integer between 0 and 100.';
  if (desired === null) desiredError = 'Enter an integer between 0 and 100.';
  if (max === null) maxError = 'Enter an integer between 0 and 100.';

  if (min !== null && max !== null && min > max) {
    minError = 'Min capacity cannot exceed max capacity.';
    maxError = 'Max capacity must be greater than or equal to min capacity.';
  }
  if (min !== null && desired !== null && max !== null && (desired < min || desired > max)) {
    desiredError = 'Desired capacity must be between min and max capacity.';
  }

  if (minError || desiredError || maxError || min === null || desired === null || max === null) {
    return {
      ok: false,
      minError,
      desiredError,
      maxError,
      summaryError:
        desiredError || minError || maxError || 'Enter valid min, desired, and max capacities.',
    };
  }

  return { ok: true, min, desired, max };
}

export default function Ec2CreateAsgPage() {
  const navigate = useNavigate();
  const { region, activePrincipal, addFlash, bumpRefresh } = useConsole();

  const [activeStepIndex, setActiveStepIndex] = useState(0);

  // Step 1 state
  const [asgName, setAsgName] = useState('');
  const [launchTemplateId, setLaunchTemplateId] = useState('');

  // Step 2 state
  const [vpcId, setVpcId] = useState(ALL_VPCS_VALUE);
  const [selectedSubnets, setSelectedSubnets] = useState<readonly MultiselectProps.Option[]>([]);

  // Step 3 state
  const [desiredCap, setDesiredCap] = useState('1');
  const [minSize, setMinSize] = useState('1');
  const [maxSize, setMaxSize] = useState('3');

  // Remote options
  const [templates, setTemplates] = useState<Ec2LaunchTemplateItem[]>([]);
  const [vpcs, setVpcs] = useState<VpcItem[]>([]);
  const [subnets, setSubnets] = useState<SubnetItem[]>([]);
  const [loadingOptions, setLoadingOptions] = useState(true);
  const [ltError, setLtError] = useState<string | null>(null);
  const [vpcError, setVpcError] = useState<string | null>(null);
  const [subnetError, setSubnetError] = useState<string | null>(null);

  // Error / submit state
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [stepError, setStepError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [stepAttempted, setStepAttempted] = useState<Record<number, boolean>>({});

  const genRef = useRef(0);

  const loadOptions = useCallback(async () => {
    const gen = ++genRef.current;
    setLoadingOptions(true);
    setLtError(null);
    setVpcError(null);
    setSubnetError(null);

    const [ltRes, vpcRes, subRes] = await Promise.allSettled([
      api.get<{ launchTemplates: Ec2LaunchTemplateItem[] }>('/api/services/ec2/launch-templates'),
      api.get<{ vpcs: VpcItem[] }>('/api/services/vpc/vpcs'),
      api.get<{ subnets: SubnetItem[] }>('/api/services/vpc/subnets'),
    ]);
    if (gen !== genRef.current) return;

    const firstDenied = [ltRes, vpcRes, subRes].find(
      (r): r is PromiseRejectedResult =>
        r.status === 'rejected' &&
        r.reason instanceof ApiError &&
        (r.reason.status === 403 || Boolean(r.reason.denied))
    );
    if (firstDenied && firstDenied.reason instanceof ApiError && firstDenied.reason.denied) {
      setDenied(firstDenied.reason.denied);
    }

    if (ltRes.status === 'fulfilled') {
      const list = Array.isArray(ltRes.value.launchTemplates) ? ltRes.value.launchTemplates : [];
      setTemplates(list);
      setLaunchTemplateId((prev) =>
        list.some((t) => t.launchTemplateId === prev) ? prev : list[0]?.launchTemplateId || ''
      );
    } else {
      setTemplates([]);
      setLtError(getErrorMessage(ltRes.reason, 'Failed to load launch templates.'));
    }

    if (vpcRes.status === 'fulfilled') {
      const list = Array.isArray(vpcRes.value.vpcs) ? vpcRes.value.vpcs : [];
      setVpcs(list);
      setVpcId((prev) => {
        if (prev === ALL_VPCS_VALUE) {
          return list[0]?.vpcId || ALL_VPCS_VALUE;
        }
        return list.some((v) => v.vpcId === prev) ? prev : list[0]?.vpcId || ALL_VPCS_VALUE;
      });
    } else {
      setVpcs([]);
      setVpcError(getErrorMessage(vpcRes.reason, 'Failed to load VPCs.'));
    }

    if (subRes.status === 'fulfilled') {
      const list = Array.isArray(subRes.value.subnets) ? subRes.value.subnets : [];
      setSubnets(list);
      setSelectedSubnets((prev) => prev.filter((o) => list.some((s) => s.subnetId === o.value)));
    } else {
      setSubnets([]);
      setSubnetError(getErrorMessage(subRes.reason, 'Failed to load subnets.'));
    }

    setLoadingOptions(false);
  }, []);

  useEffect(() => {
    setDenied(null);
    setStepError(null);
    setTemplates([]);
    setVpcs([]);
    setSubnets([]);
    setLaunchTemplateId('');
    setVpcId(ALL_VPCS_VALUE);
    setSelectedSubnets([]);
    void loadOptions();
    return () => {
      genRef.current += 1;
    };
  }, [region, activePrincipal.arn, loadOptions]);

  const ltOptions: SelectProps.Option[] = useMemo(
    () =>
      templates.map((t) => ({
        label: `${t.launchTemplateName} (${t.launchTemplateId})`,
        value: t.launchTemplateId,
        description: `Latest v${t.latestVersionNumber} • Default v${t.defaultVersionNumber}`,
      })),
    [templates]
  );

  const selectedTemplate = useMemo(
    () => templates.find((t) => t.launchTemplateId === launchTemplateId) ?? null,
    [templates, launchTemplateId]
  );

  const vpcOptions: SelectProps.Option[] = useMemo(
    () => [
      {
        label: 'All VPCs',
        value: ALL_VPCS_VALUE,
        description: `Show subnets from every VPC in ${region}`,
      },
      ...vpcs.map((v) => ({
        label: v.name ? `${v.name} (${v.vpcId})` : v.vpcId,
        value: v.vpcId,
        description: [v.cidrBlock, v.isDefault ? 'Default VPC' : null].filter(Boolean).join(' • '),
      })),
    ],
    [vpcs, region]
  );

  const visibleSubnets = useMemo(() => {
    if (vpcId === ALL_VPCS_VALUE) return subnets;
    return subnets.filter((s) => s.vpcId === vpcId);
  }, [subnets, vpcId]);

  const subnetOptions: MultiselectProps.Option[] = useMemo(
    () =>
      visibleSubnets.map((s) => ({
        label: s.name ? `${s.name} (${s.subnetId})` : s.subnetId,
        value: s.subnetId,
        description: `${s.availabilityZone} • ${s.cidrBlock} • ${s.vpcId}`,
      })),
    [visibleSubnets]
  );

  const selectedSubnetItems = useMemo(
    () =>
      selectedSubnets
        .map((opt) => subnets.find((s) => s.subnetId === opt.value))
        .filter((s): s is SubnetItem => Boolean(s)),
    [selectedSubnets, subnets]
  );

  const selectedAzs = useMemo(
    () => Array.from(new Set(selectedSubnetItems.map((s) => s.availabilityZone).filter(Boolean))),
    [selectedSubnetItems]
  );

  const nameError = useMemo(() => {
    const clean = asgName.trim();
    if (!clean) return 'Auto Scaling group name is required.';
    if (clean.length > MAX_ASG_NAME_LENGTH) {
      return `Name must be ${MAX_ASG_NAME_LENGTH} characters or fewer.`;
    }
    if (clean.includes('/') || clean.includes('..') || clean.includes('*')) {
      return "Name must not contain '/', '..', or '*'.";
    }
    return null;
  }, [asgName]);

  const ltSelectionError = useMemo(() => {
    if (!launchTemplateId) return 'Select a launch template.';
    return null;
  }, [launchTemplateId]);

  const subnetSelectionError = useMemo(() => {
    const ids = selectedSubnets.map((o) => o.value).filter((v): v is string => Boolean(v));
    if (ids.length === 0) return 'Select at least one subnet for the Auto Scaling group.';
    const vpcSet = new Set(selectedSubnetItems.map((s) => s.vpcId).filter(Boolean));
    if (vpcSet.size > 1) return 'All selected subnets must belong to the same VPC.';
    return null;
  }, [selectedSubnets, selectedSubnetItems]);

  const capacityCheck = useMemo(
    () => parseCapacity(minSize, desiredCap, maxSize),
    [minSize, desiredCap, maxSize]
  );

  const validateStep = (index: number): string | null => {
    if (index === 0) {
      if (nameError) return nameError;
      if (ltSelectionError) return ltSelectionError;
      return null;
    }
    if (index === 1) {
      if (subnetSelectionError) return subnetSelectionError;
      return null;
    }
    if (index === 2) {
      if (!capacityCheck.ok) return capacityCheck.summaryError;
      return null;
    }
    return null;
  };

  const handleNavigate = (requestedStepIndex: number) => {
    setStepError(null);
    if (requestedStepIndex > activeStepIndex) {
      for (let i = activeStepIndex; i < requestedStepIndex; i += 1) {
        const err = validateStep(i);
        if (err) {
          setStepAttempted((prev) => ({ ...prev, [i]: true }));
          setActiveStepIndex(i);
          setStepError(err);
          return;
        }
      }
    }
    setActiveStepIndex(requestedStepIndex);
  };

  const handleSubmit = async () => {
    setStepError(null);
    setDenied(null);

    for (let i = 0; i <= 2; i += 1) {
      const err = validateStep(i);
      if (err) {
        setStepAttempted((prev) => ({ ...prev, [i]: true }));
        setActiveStepIndex(i);
        setStepError(err);
        return;
      }
    }

    if (!capacityCheck.ok) return;

    const subnetIds = selectedSubnets.map((o) => o.value).filter((v): v is string => Boolean(v));
    const gen = genRef.current;
    setSubmitting(true);
    try {
      const created = await api.post<AutoScalingGroupItem>('/api/services/autoscaling/groups', {
        autoScalingGroupName: asgName.trim(),
        launchTemplateId,
        minSize: capacityCheck.min,
        maxSize: capacityCheck.max,
        desiredCapacity: capacityCheck.desired,
        vpcZoneIdentifier: subnetIds.join(','),
      });
      if (gen !== genRef.current) return;
      addFlash({
        type: 'success',
        header: 'Auto Scaling group created',
        content: (
          <span>
            Created <code>{created.autoScalingGroupName}</code> (min {capacityCheck.min} / desired{' '}
            {capacityCheck.desired} / max {capacityCheck.max}).
          </span>
        ),
      });
      bumpRefresh();
      navigate('/ec2/auto-scaling-groups');
    } catch (e: unknown) {
      if (gen !== genRef.current) return;
      if (e instanceof ApiError && (e.status === 403 || Boolean(e.denied))) {
        if (e.denied) setDenied(e.denied);
        else setStepError(e.message);
      } else {
        setStepError(getErrorMessage(e, 'Failed to create Auto Scaling group.'));
      }
    } finally {
      if (gen === genRef.current) setSubmitting(false);
    }
  };

  const selectedVpcObj = vpcs.find((v) => v.vpcId === vpcId) ?? null;

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Launch a fleet of EC2 instances that scales automatically based on capacity settings.`}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="ec2" size={28} />
            <span>Create Auto Scaling group</span>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="m">
        {denied && <AccessDeniedAlert denied={denied} />}

        <Wizard
          i18nStrings={{
            stepNumberLabel: (stepNumber) => `Step ${stepNumber}`,
            collapsedStepsLabel: (stepNumber, stepsCount) => `Step ${stepNumber} of ${stepsCount}`,
            skipToButtonLabel: (step) => `Skip to ${step.title}`,
            navigationAriaLabel: 'Steps',
            cancelButton: 'Cancel',
            previousButton: 'Previous',
            nextButton: 'Next',
            submitButton: 'Create Auto Scaling group',
            optional: 'optional',
          }}
          activeStepIndex={activeStepIndex}
          onNavigate={({ detail }) => handleNavigate(detail.requestedStepIndex)}
          onCancel={() => navigate('/ec2/auto-scaling-groups')}
          onSubmit={() => void handleSubmit()}
          isLoadingNextStep={submitting}
          allowSkipTo
          steps={[
            {
              title: 'Choose launch template or configuration',
              info: (
                <Button
                  iconName="refresh"
                  wrapText={false}
                  loading={loadingOptions}
                  onClick={() => void loadOptions()}
                >
                  Refresh options
                </Button>
              ),
              errorText: stepError ?? undefined,
              content: (
                <Container
                  header={
                    <Header
                      variant="h2"
                      description="Name your Auto Scaling group and choose the launch template that defines EC2 instance configuration."
                    >
                      Name and launch template
                    </Header>
                  }
                >
                  <SpaceBetween size="l">
                    <FormField
                      label="Auto Scaling group name"
                      description="Must be unique within your account and Region (1 to 255 characters)."
                      errorText={stepAttempted[0] ? nameError : null}
                    >
                      <Input
                        value={asgName}
                        onChange={({ detail }) => {
                          setAsgName(detail.value);
                          if (stepError) setStepError(null);
                        }}
                        placeholder="e.g. web-tier-asg"
                      />
                    </FormField>

                    <FormField
                      label="Launch template"
                      description="EC2 Auto Scaling uses the launch template's latest version ($Latest) when launching instances in this simulator."
                      errorText={stepAttempted[0] ? ltSelectionError : null}
                    >
                      <SpaceBetween size="xs">
                        {ltError && (
                          <Alert type="warning" header="Could not load launch templates">
                            {ltError}
                          </Alert>
                        )}
                        {loadingOptions ? (
                          <Box padding={{ vertical: 'xxs' }}>
                            <Spinner /> Loading launch templates in {region}...
                          </Box>
                        ) : (
                          <SpaceBetween direction="horizontal" size="xs" alignItems="center">
                            <div style={{ minWidth: 320, flex: 1 }}>
                              <Select
                                selectedOption={
                                  ltOptions.find((o) => o.value === launchTemplateId) ?? null
                                }
                                onChange={({ detail }) => {
                                  setLaunchTemplateId(detail.selectedOption.value || '');
                                  if (stepError) setStepError(null);
                                }}
                                options={ltOptions}
                                placeholder="Choose a launch template"
                                empty={`No launch templates found in ${region}.`}
                                filteringType="auto"
                              />
                            </div>
                            <Button
                              wrapText={false}
                              onClick={() => navigate('/ec2/launch-templates/create')}
                            >
                              Create a launch template
                            </Button>
                          </SpaceBetween>
                        )}
                      </SpaceBetween>
                    </FormField>

                    {selectedTemplate && (
                      <Container
                        header={<Header variant="h3">Selected launch template summary</Header>}
                      >
                        <KeyValuePairs
                          columns={3}
                          items={[
                            {
                              label: 'Launch template ID',
                              value: <code>{selectedTemplate.launchTemplateId}</code>,
                            },
                            { label: 'Name', value: selectedTemplate.launchTemplateName },
                            {
                              label: 'Version used',
                              value: `$Latest (v${selectedTemplate.latestVersionNumber})`,
                            },
                          ]}
                        />
                      </Container>
                    )}
                  </SpaceBetween>
                </Container>
              ),
            },
            {
              title: 'Choose instance launch options',
              description: 'Select the VPC, Availability Zones, and subnets for your instances.',
              errorText: stepError ?? undefined,
              content: (
                <Container
                  header={
                    <Header
                      variant="h2"
                      description="Select one or more subnets within the same VPC where Auto Scaling will launch instances."
                    >
                      Network
                    </Header>
                  }
                >
                  <SpaceBetween size="l">
                    <FormField
                      label="VPC"
                      description="Filter the subnet list to a specific VPC in this Region."
                    >
                      <SpaceBetween size="xs">
                        {vpcError && (
                          <Alert type="warning" header="Could not load VPCs">
                            {vpcError}
                          </Alert>
                        )}
                        <Select
                          selectedOption={vpcOptions.find((o) => o.value === vpcId) ?? vpcOptions[0]}
                          onChange={({ detail }) => {
                            const nextVpc = detail.selectedOption.value || ALL_VPCS_VALUE;
                            setVpcId(nextVpc);
                            if (nextVpc !== ALL_VPCS_VALUE) {
                              setSelectedSubnets((prev) =>
                                prev.filter((opt) => {
                                  const match = subnets.find((s) => s.subnetId === opt.value);
                                  return match ? match.vpcId === nextVpc : false;
                                })
                              );
                            }
                            if (stepError) setStepError(null);
                          }}
                          options={vpcOptions}
                          disabled={loadingOptions}
                          placeholder="Choose a VPC"
                        />
                      </SpaceBetween>
                    </FormField>

                    <FormField
                      label="Availability Zones and subnets"
                      description="Choose at least one subnet. All selected subnets must be in the same VPC."
                      errorText={stepAttempted[1] ? subnetSelectionError : null}
                    >
                      <SpaceBetween size="xs">
                        {subnetError && (
                          <Alert type="warning" header="Could not load subnets">
                            {subnetError}
                          </Alert>
                        )}
                        {loadingOptions ? (
                          <Box padding={{ vertical: 'xxs' }}>
                            <Spinner /> Loading subnets in {region}...
                          </Box>
                        ) : (
                          <Multiselect
                            selectedOptions={selectedSubnets}
                            onChange={({ detail }) => {
                              setSelectedSubnets(detail.selectedOptions);
                              if (stepError) setStepError(null);
                            }}
                            options={subnetOptions}
                            placeholder="Select subnets"
                            empty="No subnets available for the selected VPC."
                            filteringType="auto"
                          />
                        )}
                      </SpaceBetween>
                    </FormField>

                    {selectedSubnetItems.length > 0 && (
                      <KeyValuePairs
                        columns={2}
                        items={[
                          {
                            label: 'Selected Availability Zones',
                            value: selectedAzs.join(', ') || '-',
                          },
                          {
                            label: 'Selected subnets',
                            value: <code>{selectedSubnetItems.map((s) => s.subnetId).join(', ')}</code>,
                          },
                        ]}
                      />
                    )}
                  </SpaceBetween>
                </Container>
              ),
            },
            {
              title: 'Configure group size and scaling',
              description: 'Set initial desired, minimum, and maximum instance counts.',
              errorText: stepError ?? undefined,
              content: (
                <SpaceBetween size="m">
                  <Container
                    header={
                      <Header
                        variant="h2"
                        description="Define the starting number of instances and the bounds for your Auto Scaling group."
                      >
                        Group size
                      </Header>
                    }
                  >
                    <SpaceBetween size="m">
                      <ColumnLayout columns={3}>
                        <FormField
                          label="Desired capacity"
                          description="Initial number of running instances (0–100)."
                          errorText={
                            stepAttempted[2] && !capacityCheck.ok
                              ? capacityCheck.desiredError
                              : null
                          }
                        >
                          <Input
                            type="number"
                            value={desiredCap}
                            onChange={({ detail }) => {
                              setDesiredCap(detail.value);
                              if (stepError) setStepError(null);
                            }}
                          />
                        </FormField>

                        <FormField
                          label="Min desired capacity"
                          description="Minimum instances to maintain (0–100)."
                          errorText={
                            stepAttempted[2] && !capacityCheck.ok ? capacityCheck.minError : null
                          }
                        >
                          <Input
                            type="number"
                            value={minSize}
                            onChange={({ detail }) => {
                              setMinSize(detail.value);
                              if (stepError) setStepError(null);
                            }}
                          />
                        </FormField>

                        <FormField
                          label="Max desired capacity"
                          description="Maximum instances allowed (0–100)."
                          errorText={
                            stepAttempted[2] && !capacityCheck.ok ? capacityCheck.maxError : null
                          }
                        >
                          <Input
                            type="number"
                            value={maxSize}
                            onChange={({ detail }) => {
                              setMaxSize(detail.value);
                              if (stepError) setStepError(null);
                            }}
                          />
                        </FormField>
                      </ColumnLayout>

                      <Alert type="info" header="Simulator scope note">
                        Advanced scaling policies, target group attachments, and custom health check
                        grace periods are not configurable on{' '}
                        <code>POST /api/services/autoscaling/groups</code> yet. Default EC2 health
                        checks apply upon creation.
                      </Alert>
                    </SpaceBetween>
                  </Container>
                </SpaceBetween>
              ),
            },
            {
              title: 'Review and create',
              description: 'Verify your Auto Scaling group configuration before creating it.',
              errorText: stepError ?? undefined,
              content: (
                <SpaceBetween size="m">
                  <Container
                    header={
                      <Header
                        variant="h2"
                        actions={
                          <Button wrapText={false} onClick={() => setActiveStepIndex(0)}>
                            Edit
                          </Button>
                        }
                      >
                        Step 1: Choose launch template or configuration
                      </Header>
                    }
                  >
                    <KeyValuePairs
                      columns={3}
                      items={[
                        { label: 'Auto Scaling group name', value: asgName.trim() || '-' },
                        {
                          label: 'Launch template',
                          value: selectedTemplate
                            ? `${selectedTemplate.launchTemplateName} (${selectedTemplate.launchTemplateId})`
                            : launchTemplateId || '-',
                        },
                        {
                          label: 'Version',
                          value: selectedTemplate
                            ? `$Latest (v${selectedTemplate.latestVersionNumber})`
                            : '$Latest',
                        },
                      ]}
                    />
                  </Container>

                  <Container
                    header={
                      <Header
                        variant="h2"
                        actions={
                          <Button wrapText={false} onClick={() => setActiveStepIndex(1)}>
                            Edit
                          </Button>
                        }
                      >
                        Step 2: Choose instance launch options
                      </Header>
                    }
                  >
                    <KeyValuePairs
                      columns={3}
                      items={[
                        {
                          label: 'VPC',
                          value: selectedVpcObj
                            ? `${selectedVpcObj.name ? `${selectedVpcObj.name} (` : ''}${selectedVpcObj.vpcId}${selectedVpcObj.name ? ')' : ''}`
                            : selectedSubnetItems[0]?.vpcId || '-',
                        },
                        {
                          label: 'Availability Zones',
                          value: selectedAzs.join(', ') || '-',
                        },
                        {
                          label: 'Subnets',
                          value:
                            selectedSubnetItems.length > 0 ? (
                              <code>{selectedSubnetItems.map((s) => s.subnetId).join(', ')}</code>
                            ) : (
                              '-'
                            ),
                        },
                      ]}
                    />
                  </Container>

                  <Container
                    header={
                      <Header
                        variant="h2"
                        actions={
                          <Button wrapText={false} onClick={() => setActiveStepIndex(2)}>
                            Edit
                          </Button>
                        }
                      >
                        Step 3: Configure group size and scaling
                      </Header>
                    }
                  >
                    <KeyValuePairs
                      columns={3}
                      items={[
                        { label: 'Desired capacity', value: desiredCap },
                        { label: 'Min desired capacity', value: minSize },
                        { label: 'Max desired capacity', value: maxSize },
                      ]}
                    />
                  </Container>
                </SpaceBetween>
              ),
            },
          ]}
        />
      </SpaceBetween>
    </ContentLayout>
  );
}
