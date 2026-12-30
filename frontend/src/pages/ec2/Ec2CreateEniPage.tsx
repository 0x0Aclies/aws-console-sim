import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import Form from '@cloudscape-design/components/form';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import KeyValuePairs from '@cloudscape-design/components/key-value-pairs';
import Multiselect, { MultiselectProps } from '@cloudscape-design/components/multiselect';
import RadioGroup from '@cloudscape-design/components/radio-group';
import Select, { SelectProps } from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Spinner from '@cloudscape-design/components/spinner';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type {
  AccessDeniedDetail,
  Ec2NetworkInterfaceItem,
  SecurityGroupItem,
  SubnetItem,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';

interface TagDraft {
  id: number;
  key: string;
  value: string;
}

type PrivateIpMode = 'auto' | 'custom';

const MAX_DESC_LENGTH = 255;
const MAX_SECURITY_GROUPS = 20;
const MAX_TAGS = 50;
const MAX_TAG_KEY_LENGTH = 128;
const MAX_TAG_VALUE_LENGTH = 256;

const IPV4_REGEX =
  /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;

function getErrorMessage(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message) return err.message;
  return fallback;
}

export default function Ec2CreateEniPage() {
  const navigate = useNavigate();
  const { region, activePrincipal, addFlash, bumpRefresh } = useConsole();

  const [description, setDescription] = useState('');
  const [subnetId, setSubnetId] = useState('');
  const [privateIpMode, setPrivateIpMode] = useState<PrivateIpMode>('auto');
  const [customPrivateIp, setCustomPrivateIp] = useState('');
  const [selectedSgs, setSelectedSgs] = useState<readonly MultiselectProps.Option[]>([]);
  const [tags, setTags] = useState<TagDraft[]>([]);

  const [subnets, setSubnets] = useState<SubnetItem[]>([]);
  const [securityGroups, setSecurityGroups] = useState<SecurityGroupItem[]>([]);
  const [loadingOptions, setLoadingOptions] = useState(true);
  const [subnetError, setSubnetError] = useState<string | null>(null);
  const [sgError, setSgError] = useState<string | null>(null);

  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [validationAttempted, setValidationAttempted] = useState(false);

  const genRef = useRef(0);
  const nextTagIdRef = useRef(1);

  const loadOptions = useCallback(async () => {
    const gen = ++genRef.current;
    setLoadingOptions(true);
    setSubnetError(null);
    setSgError(null);

    const [subRes, sgRes] = await Promise.allSettled([
      api.get<{ subnets: SubnetItem[] }>('/api/services/vpc/subnets'),
      api.get<{ securityGroups: SecurityGroupItem[] }>('/api/services/vpc/security-groups'),
    ]);
    if (gen !== genRef.current) return;

    const firstDenied = [subRes, sgRes].find(
      (r): r is PromiseRejectedResult =>
        r.status === 'rejected' &&
        r.reason instanceof ApiError &&
        (r.reason.status === 403 || Boolean(r.reason.denied))
    );
    if (firstDenied && firstDenied.reason instanceof ApiError && firstDenied.reason.denied) {
      setDenied(firstDenied.reason.denied);
    }

    if (subRes.status === 'fulfilled') {
      const list = Array.isArray(subRes.value.subnets) ? subRes.value.subnets : [];
      setSubnets(list);
      setSubnetId((prev) => (list.some((s) => s.subnetId === prev) ? prev : list[0]?.subnetId || ''));
    } else {
      setSubnets([]);
      setSubnetError(getErrorMessage(subRes.reason, 'Failed to load subnets.'));
    }

    if (sgRes.status === 'fulfilled') {
      const list = Array.isArray(sgRes.value.securityGroups) ? sgRes.value.securityGroups : [];
      setSecurityGroups(list);
      setSelectedSgs((prev) => prev.filter((o) => list.some((sg) => sg.groupId === o.value)));
    } else {
      setSecurityGroups([]);
      setSgError(getErrorMessage(sgRes.reason, 'Failed to load security groups.'));
    }

    setLoadingOptions(false);
  }, []);

  useEffect(() => {
    setDenied(null);
    setSubmitError(null);
    setSubnets([]);
    setSecurityGroups([]);
    setSubnetId('');
    setSelectedSgs([]);
    void loadOptions();
    return () => {
      genRef.current += 1;
    };
  }, [region, activePrincipal.arn, loadOptions]);

  const selectedSubnet = useMemo(
    () => subnets.find((s) => s.subnetId === subnetId) ?? null,
    [subnets, subnetId]
  );

  const subnetOptions: SelectProps.Option[] = useMemo(
    () =>
      subnets.map((s) => ({
        label: s.name ? `${s.name} (${s.subnetId})` : s.subnetId,
        value: s.subnetId,
        description: `${s.cidrBlock} • ${s.availabilityZone} • ${s.vpcId}`,
      })),
    [subnets]
  );

  const filteredSgs = useMemo(() => {
    if (!selectedSubnet?.vpcId) return securityGroups;
    return securityGroups.filter((sg) => sg.vpcId === selectedSubnet.vpcId);
  }, [securityGroups, selectedSubnet]);

  const sgOptions: MultiselectProps.Option[] = useMemo(
    () =>
      filteredSgs.map((sg) => ({
        label: `${sg.groupName} (${sg.groupId})`,
        value: sg.groupId,
        description: [sg.description, sg.vpcId].filter(Boolean).join(' • '),
      })),
    [filteredSgs]
  );

  const descriptionValidation = useMemo(() => {
    if (description.trim().length > MAX_DESC_LENGTH) {
      return `Description must be ${MAX_DESC_LENGTH} characters or fewer.`;
    }
    return null;
  }, [description]);

  const subnetValidation = useMemo(() => {
    if (!subnetId.trim()) return 'Select a subnet for the network interface.';
    return null;
  }, [subnetId]);

  const customIpValidation = useMemo(() => {
    if (privateIpMode !== 'custom') return null;
    const trimmed = customPrivateIp.trim();
    if (!trimmed) return 'Enter a custom IPv4 address or switch to Auto-assign.';
    if (!IPV4_REGEX.test(trimmed)) return 'Enter a valid IPv4 address (for example 10.0.1.25).';
    return null;
  }, [privateIpMode, customPrivateIp]);

  const sgValidation = useMemo(() => {
    if (selectedSgs.length > MAX_SECURITY_GROUPS) {
      return `You can attach up to ${MAX_SECURITY_GROUPS} security groups.`;
    }
    return null;
  }, [selectedSgs]);

  const tagValidation = useMemo(() => {
    const rowErrors: Record<number, string> = {};
    const seenKeys = new Set<string>();
    let globalError: string | null = null;

    if (tags.length > MAX_TAGS) {
      globalError = `You can specify up to ${MAX_TAGS} tags.`;
    }

    for (const tag of tags) {
      const k = tag.key.trim();
      const v = tag.value;
      if (!k) {
        rowErrors[tag.id] = 'Tag key is required.';
      } else if (k.length > MAX_TAG_KEY_LENGTH) {
        rowErrors[tag.id] = `Tag key must be ${MAX_TAG_KEY_LENGTH} characters or fewer.`;
      } else if (seenKeys.has(k)) {
        rowErrors[tag.id] = `Duplicate tag key "${k}".`;
      } else if (v.length > MAX_TAG_VALUE_LENGTH) {
        rowErrors[tag.id] = `Tag value must be ${MAX_TAG_VALUE_LENGTH} characters or fewer.`;
      }
      if (k) seenKeys.add(k);
    }

    return { rowErrors, globalError, hasErrors: Boolean(globalError) || Object.keys(rowErrors).length > 0 };
  }, [tags]);

  const handleAddTag = () => {
    if (tags.length >= MAX_TAGS) return;
    const id = nextTagIdRef.current++;
    setTags((prev) => [...prev, { id, key: '', value: '' }]);
  };

  const handleSubmit = async () => {
    setValidationAttempted(true);
    setSubmitError(null);
    setDenied(null);

    if (
      descriptionValidation ||
      subnetValidation ||
      customIpValidation ||
      sgValidation ||
      tagValidation.hasErrors
    ) {
      setSubmitError('Resolve the highlighted validation errors before creating the network interface.');
      return;
    }

    const gen = genRef.current;
    setSubmitting(true);
    try {
      const payload: {
        subnetId: string;
        description: string;
        securityGroupIds: string[];
        privateIpAddress?: string;
        tags?: Array<{ Key: string; Value: string }>;
      } = {
        subnetId: subnetId.trim(),
        description: description.trim(),
        securityGroupIds: selectedSgs
          .map((opt) => opt.value)
          .filter((val): val is string => Boolean(val)),
      };
      if (privateIpMode === 'custom' && customPrivateIp.trim()) {
        payload.privateIpAddress = customPrivateIp.trim();
      }
      if (tags.length > 0) {
        payload.tags = tags.map((t) => ({ Key: t.key.trim(), Value: t.value }));
      }
      const created = await api.post<Ec2NetworkInterfaceItem>(
        '/api/services/ec2/network-interfaces',
        payload
      );
      if (gen !== genRef.current) return;

      addFlash({
        type: 'success',
        header: 'Network interface created',
        content: (
          <span>
            Created <code>{created.networkInterfaceId}</code> ({created.privateIpAddress})
            {tags.length > 0 ? ` with ${tags.length} tag${tags.length === 1 ? '' : 's'}.` : '.'}
          </span>
        ),
      });
      bumpRefresh();
      navigate('/ec2/network-interfaces');
    } catch (e: unknown) {
      if (gen !== genRef.current) return;
      if (e instanceof ApiError && (e.status === 403 || Boolean(e.denied))) {
        if (e.denied) setDenied(e.denied);
        else setSubmitError(e.message);
      } else {
        setSubmitError(getErrorMessage(e, 'Failed to create network interface.'));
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
          description={`Region: ${region} — Create an Elastic Network Interface (ENI) that you can attach to an EC2 instance.`}
          actions={
            <Button
              iconName="refresh"
              wrapText={false}
              loading={loadingOptions}
              onClick={() => void loadOptions()}
            >
              Refresh options
            </Button>
          }
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="ec2" size={28} />
            <span>Create network interface</span>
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
              onClick={() => navigate('/ec2/network-interfaces')}
            >
              Cancel
            </Button>
            <Button
              variant="primary"
              wrapText={false}
              loading={submitting}
              disabled={loadingOptions}
              onClick={() => void handleSubmit()}
            >
              Create network interface
            </Button>
          </SpaceBetween>
        }
        errorText={submitError}
      >
        <SpaceBetween size="l">
          {denied && <AccessDeniedAlert denied={denied} />}

          <Container header={<Header variant="h2">Details</Header>}>
            <SpaceBetween size="m">
              <FormField
                label="Description - optional"
                description="A friendly description for the network interface."
                errorText={validationAttempted ? descriptionValidation : null}
              >
                <Input
                  value={description}
                  onChange={({ detail }) => {
                    setDescription(detail.value);
                    if (submitError) setSubmitError(null);
                  }}
                  placeholder="e.g. secondary-app-eni"
                />
              </FormField>

              <FormField
                label="Subnet"
                description="The subnet in which to create the network interface."
                errorText={validationAttempted ? subnetValidation : null}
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
                    <Select
                      selectedOption={subnetOptions.find((o) => o.value === subnetId) ?? null}
                      onChange={({ detail }) => {
                        const nextId = detail.selectedOption.value || '';
                        setSubnetId(nextId);
                        const nextSub = subnets.find((s) => s.subnetId === nextId);
                        if (nextSub) {
                          setSelectedSgs((prev) =>
                            prev.filter((opt) => {
                              const sg = securityGroups.find((item) => item.groupId === opt.value);
                              return sg ? sg.vpcId === nextSub.vpcId : false;
                            })
                          );
                        }
                        if (submitError) setSubmitError(null);
                      }}
                      options={subnetOptions}
                      placeholder="Select a subnet"
                      empty={`No subnets found in ${region}.`}
                      filteringType="auto"
                    />
                  )}
                </SpaceBetween>
              </FormField>

              {selectedSubnet && (
                <KeyValuePairs
                  columns={3}
                  items={[
                    { label: 'VPC ID', value: <code>{selectedSubnet.vpcId}</code> },
                    { label: 'IPv4 CIDR block', value: <code>{selectedSubnet.cidrBlock}</code> },
                    { label: 'Availability Zone', value: selectedSubnet.availabilityZone },
                  ]}
                />
              )}

              <FormField
                label="Private IPv4 address"
                description="Choose how the primary private IPv4 address is assigned."
              >
                <SpaceBetween size="s">
                  <RadioGroup
                    value={privateIpMode}
                    onChange={({ detail }) => {
                      setPrivateIpMode(detail.value as PrivateIpMode);
                      if (submitError) setSubmitError(null);
                    }}
                    items={[
                      {
                        value: 'auto',
                        label: 'Auto-assign',
                        description: 'Automatically assign an available IPv4 address from the subnet.',
                      },
                      {
                        value: 'custom',
                        label: 'Custom',
                        description: 'Specify a private IPv4 address from the subnet CIDR range.',
                      },
                    ]}
                  />

                  {privateIpMode === 'custom' && (
                    <FormField
                      label="IPv4 address"
                      description="Must fall within the selected subnet CIDR block."
                      errorText={validationAttempted ? customIpValidation : null}
                    >
                      <Input
                        value={customPrivateIp}
                        onChange={({ detail }) => {
                          setCustomPrivateIp(detail.value);
                          if (submitError) setSubmitError(null);
                        }}
                        placeholder="e.g. 10.0.1.25"
                      />
                    </FormField>
                  )}
                </SpaceBetween>
              </FormField>
            </SpaceBetween>
          </Container>

          <Container
            header={
              <Header
                variant="h2"
                counter={`(${selectedSgs.length}/${MAX_SECURITY_GROUPS})`}
                description="Assign one or more security groups from the selected subnet's VPC."
              >
                Security groups
              </Header>
            }
          >
            <SpaceBetween size="xs">
              {sgError && (
                <Alert type="warning" header="Could not load security groups">
                  {sgError}
                </Alert>
              )}
              <FormField
                label="Security groups - optional"
                description="If none are selected, EC2 assigns the VPC default security group."
                errorText={validationAttempted ? sgValidation : null}
              >
                {loadingOptions ? (
                  <Box padding={{ vertical: 'xxs' }}>
                    <Spinner /> Loading security groups...
                  </Box>
                ) : (
                  <Multiselect
                    selectedOptions={selectedSgs}
                    onChange={({ detail }) => {
                      setSelectedSgs(detail.selectedOptions);
                      if (submitError) setSubmitError(null);
                    }}
                    options={sgOptions}
                    placeholder="Select security groups"
                    empty={
                      selectedSubnet
                        ? `No security groups found in VPC ${selectedSubnet.vpcId}.`
                        : 'Select a subnet to view VPC security groups.'
                    }
                    filteringType="auto"
                  />
                )}
              </FormField>
            </SpaceBetween>
          </Container>

          <Container
            header={
              <Header
                variant="h2"
                counter={`(${tags.length}/${MAX_TAGS})`}
                description="Add tags to categorize and track this network interface."
              >
                Tags - optional
              </Header>
            }
          >
            <SpaceBetween size="s">
              {validationAttempted && tagValidation.globalError && (
                <Alert type="error">{tagValidation.globalError}</Alert>
              )}
              {tags.length === 0 ? (
                <Box color="text-body-secondary">No tags associated with the resource.</Box>
              ) : (
                <SpaceBetween size="xs">
                  {tags.map((tag) => {
                    const rowError = validationAttempted ? tagValidation.rowErrors[tag.id] : null;
                    return (
                      <FormField key={tag.id} errorText={rowError}>
                        <div
                          style={{
                            display: 'grid',
                            gridTemplateColumns: 'minmax(0, 1fr) minmax(0, 1fr) auto',
                            gap: 8,
                            alignItems: 'center',
                          }}
                        >
                          <Input
                            value={tag.key}
                            ariaLabel="Tag key"
                            placeholder="Key (e.g. Name)"
                            onChange={({ detail }) => {
                              setTags((prev) =>
                                prev.map((r) => (r.id === tag.id ? { ...r, key: detail.value } : r))
                              );
                              if (submitError) setSubmitError(null);
                            }}
                          />
                          <Input
                            value={tag.value}
                            ariaLabel="Tag value"
                            placeholder="Value - optional"
                            onChange={({ detail }) => {
                              setTags((prev) =>
                                prev.map((r) =>
                                  r.id === tag.id ? { ...r, value: detail.value } : r
                                )
                              );
                              if (submitError) setSubmitError(null);
                            }}
                          />
                          <Button
                            wrapText={false}
                            onClick={() => setTags((prev) => prev.filter((r) => r.id !== tag.id))}
                          >
                            Remove
                          </Button>
                        </div>
                      </FormField>
                    );
                  })}
                </SpaceBetween>
              )}
              <SpaceBetween direction="horizontal" size="s" alignItems="center">
                <Button
                  wrapText={false}
                  disabled={tags.length >= MAX_TAGS}
                  onClick={handleAddTag}
                >
                  Add new tag
                </Button>
                <Box fontSize="body-s" color="text-body-secondary">
                  You can add up to {MAX_TAGS - tags.length} more tag
                  {MAX_TAGS - tags.length === 1 ? '' : 's'}.
                </Box>
              </SpaceBetween>
            </SpaceBetween>
          </Container>
        </SpaceBetween>
      </Form>
    </ContentLayout>
  );
}
