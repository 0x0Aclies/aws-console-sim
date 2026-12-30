import { useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import Form from '@cloudscape-design/components/form';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import Multiselect, { MultiselectProps } from '@cloudscape-design/components/multiselect';
import Select, { SelectProps } from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Spinner from '@cloudscape-design/components/spinner';
import Textarea from '@cloudscape-design/components/textarea';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type {
  AccessDeniedDetail,
  Ec2LaunchTemplateItem,
  SecurityGroupItem,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';

interface CatalogAmi {
  imageId: string;
  name: string;
  description?: string;
}

interface Ec2CatalogResponse {
  amis: CatalogAmi[];
  instanceTypes: string[];
}

interface KeyPairOption {
  keyName: string;
}

const MAX_LT_NAME_LENGTH = 128;
const MAX_LT_DESC_LENGTH = 255;
const MAX_USER_DATA_LENGTH = 16384;

function getErrorMessage(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message) return err.message;
  return fallback;
}

export default function Ec2CreateLaunchTemplatePage() {
  const navigate = useNavigate();
  const { region, activePrincipal, addFlash, bumpRefresh } = useConsole();

  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [imageId, setImageId] = useState('');
  const [instanceType, setInstanceType] = useState('t3.micro');
  const [keyName, setKeyName] = useState('');
  const [selectedSgs, setSelectedSgs] = useState<readonly MultiselectProps.Option[]>([]);
  const [userData, setUserData] = useState('');

  const [amis, setAmis] = useState<CatalogAmi[]>([]);
  const [instanceTypes, setInstanceTypes] = useState<string[]>([]);
  const [keyPairs, setKeyPairs] = useState<KeyPairOption[]>([]);
  const [securityGroups, setSecurityGroups] = useState<SecurityGroupItem[]>([]);

  const [loadingOptions, setLoadingOptions] = useState(true);
  const [catalogError, setCatalogError] = useState<string | null>(null);
  const [keyPairError, setKeyPairError] = useState<string | null>(null);
  const [sgError, setSgError] = useState<string | null>(null);

  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [validationAttempted, setValidationAttempted] = useState(false);

  const genRef = useRef(0);

  useEffect(() => {
    const gen = ++genRef.current;
    setDenied(null);
    setSubmitError(null);
    setCatalogError(null);
    setKeyPairError(null);
    setSgError(null);
    setLoadingOptions(true);
    setAmis([]);
    setInstanceTypes([]);
    setKeyPairs([]);
    setSecurityGroups([]);
    setSelectedSgs([]);
    setKeyName('');

    Promise.allSettled([
      api.get<Ec2CatalogResponse>('/api/services/ec2/catalog'),
      api.get<{ keyPairs: KeyPairOption[] }>('/api/services/ec2/key-pairs'),
      api.get<{ securityGroups: SecurityGroupItem[] }>('/api/services/vpc/security-groups'),
    ]).then(([catRes, kpRes, sgRes]) => {
      if (gen !== genRef.current) return;

      const firstDenied = [catRes, kpRes, sgRes].find(
        (r): r is PromiseRejectedResult =>
          r.status === 'rejected' &&
          r.reason instanceof ApiError &&
          r.reason.status === 403 &&
          Boolean(r.reason.denied)
      );
      if (firstDenied && firstDenied.reason instanceof ApiError && firstDenied.reason.denied) {
        setDenied(firstDenied.reason.denied);
      }

      if (catRes.status === 'fulfilled') {
        const nextAmis = Array.isArray(catRes.value.amis) ? catRes.value.amis : [];
        const nextTypes = Array.isArray(catRes.value.instanceTypes) ? catRes.value.instanceTypes : [];
        setAmis(nextAmis);
        setInstanceTypes(nextTypes);
        setImageId((prev) => prev || nextAmis[0]?.imageId || '');
        setInstanceType((prev) => {
          if (nextTypes.includes(prev)) return prev;
          if (nextTypes.includes('t3.micro')) return 't3.micro';
          return nextTypes[0] || prev || 't3.micro';
        });
      } else {
        const err: unknown = catRes.reason;
        setCatalogError(getErrorMessage(err, 'Failed to load AMIs and instance types catalog.'));
      }

      if (kpRes.status === 'fulfilled') {
        setKeyPairs(Array.isArray(kpRes.value.keyPairs) ? kpRes.value.keyPairs : []);
      } else {
        const err: unknown = kpRes.reason;
        setKeyPairError(getErrorMessage(err, 'Failed to load key pairs.'));
      }

      if (sgRes.status === 'fulfilled') {
        setSecurityGroups(
          Array.isArray(sgRes.value.securityGroups) ? sgRes.value.securityGroups : []
        );
      } else {
        const err: unknown = sgRes.reason;
        setSgError(getErrorMessage(err, 'Failed to load security groups.'));
      }

      setLoadingOptions(false);
    });
  }, [region, activePrincipal.arn]);

  const amiOptions: SelectProps.Option[] = useMemo(
    () =>
      amis.map((a) => ({
        label: `${a.name} (${a.imageId})`,
        value: a.imageId,
        description: a.description || a.imageId,
      })),
    [amis]
  );

  const instanceTypeOptions: SelectProps.Option[] = useMemo(
    () => instanceTypes.map((t) => ({ label: t, value: t })),
    [instanceTypes]
  );

  const keyPairOptions: SelectProps.Option[] = useMemo(
    () => [
      { label: "Don't include in launch template", value: '' },
      ...keyPairs.map((k) => ({ label: k.keyName, value: k.keyName })),
    ],
    [keyPairs]
  );

  const sgOptions: MultiselectProps.Option[] = useMemo(
    () =>
      securityGroups.map((sg) => ({
        label: `${sg.groupName} (${sg.groupId})`,
        value: sg.groupId,
        description: sg.vpcId ? `VPC: ${sg.vpcId}` : undefined,
      })),
    [securityGroups]
  );

  const nameError = useMemo(() => {
    const clean = name.trim();
    if (!clean) return 'Launch template name is required.';
    if (clean.length > MAX_LT_NAME_LENGTH) {
      return `Launch template name must be ${MAX_LT_NAME_LENGTH} characters or fewer.`;
    }
    if (clean.includes('/') || clean.includes('..') || clean.includes('*')) {
      return "Launch template name must not contain '/', '..', or '*'.";
    }
    return null;
  }, [name]);

  const descriptionError = useMemo(() => {
    if (description.trim().length > MAX_LT_DESC_LENGTH) {
      return `Template version description must be ${MAX_LT_DESC_LENGTH} characters or fewer.`;
    }
    return null;
  }, [description]);

  const userDataError = useMemo(() => {
    if (userData.length > MAX_USER_DATA_LENGTH) {
      return `User data must be ${MAX_USER_DATA_LENGTH} characters or fewer.`;
    }
    return null;
  }, [userData]);

  const handleSubmit = async () => {
    setValidationAttempted(true);
    setSubmitError(null);
    setDenied(null);

    if (nameError || descriptionError || userDataError) {
      setSubmitError('Resolve the highlighted validation errors before creating the launch template.');
      return;
    }

    const payload: {
      launchTemplateName: string;
      versionDescription?: string;
      imageId?: string;
      instanceType?: string;
      keyName?: string;
      securityGroupIds: string[];
      userData?: string;
    } = {
      launchTemplateName: name.trim(),
      securityGroupIds: selectedSgs
        .map((opt) => opt.value)
        .filter((val): val is string => Boolean(val)),
    };

    if (description.trim()) payload.versionDescription = description.trim();
    if (imageId.trim()) payload.imageId = imageId.trim();
    if (instanceType.trim()) payload.instanceType = instanceType.trim();
    if (keyName.trim()) payload.keyName = keyName.trim();
    if (userData) payload.userData = userData;

    const gen = genRef.current;
    setSubmitting(true);
    try {
      const created = await api.post<Ec2LaunchTemplateItem>(
        '/api/services/ec2/launch-templates',
        payload
      );
      if (gen !== genRef.current) return;
      addFlash({
        type: 'success',
        header: 'Launch template created',
        content: (
          <span>
            Created launch template <code>{created.launchTemplateName}</code> (
            <code>{created.launchTemplateId}</code>) in <code>{region}</code>.
          </span>
        ),
      });
      bumpRefresh();
      navigate('/ec2/launch-templates');
    } catch (e: unknown) {
      if (gen !== genRef.current) return;
      if (e instanceof ApiError && e.status === 403) {
        if (e.denied) setDenied(e.denied);
        else setSubmitError(e.message || 'Access denied creating launch template.');
      } else {
        setSubmitError(getErrorMessage(e, 'Failed to create launch template.'));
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
          description={`Region: ${region} — Create a reusable EC2 launch template with AMI, instance type, security groups, and user data.`}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="ec2" size={28} />
            <span>Create launch template</span>
          </span>
        </Header>
      }
    >
      <Form
        actions={
          <SpaceBetween direction="horizontal" size="xs">
            <Button
              wrapText={false}
              onClick={() => navigate('/ec2/launch-templates')}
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
              Create launch template
            </Button>
          </SpaceBetween>
        }
        errorText={submitError}
      >
        <SpaceBetween size="l">
          {denied && <AccessDeniedAlert denied={denied} />}

          <Container header={<Header variant="h2">Launch template name and description</Header>}>
            <SpaceBetween size="m">
              <FormField
                label="Launch template name"
                description="Give your launch template a descriptive name."
                constraintText={`1–${MAX_LT_NAME_LENGTH} characters. Cannot contain '/', '..', or '*'.`}
                errorText={validationAttempted ? nameError : null}
              >
                <Input
                  value={name}
                  onChange={({ detail }) => {
                    setName(detail.value);
                    if (submitError) setSubmitError(null);
                  }}
                  placeholder="e.g. web-app-template"
                />
              </FormField>

              <FormField
                label="Template version description - optional"
                constraintText={`Max ${MAX_LT_DESC_LENGTH} characters.`}
                errorText={validationAttempted ? descriptionError : null}
              >
                <Input
                  value={description}
                  onChange={({ detail }) => {
                    setDescription(detail.value);
                    if (submitError) setSubmitError(null);
                  }}
                  placeholder="e.g. Initial baseline web server configuration"
                />
              </FormField>

              <Alert type="info" header="Auto Scaling guidance">
                In AWS, Auto Scaling guidance checks templates against EC2 Auto Scaling requirements.
                In this local simulator, launch template metadata and version data are persisted
                locally without automated Auto Scaling compatibility validation.
              </Alert>
            </SpaceBetween>
          </Container>

          <Container
            header={
              <Header
                variant="h2"
                description="Choose the operating system and software image for instances launched from this template."
              >
                Application and OS Images (Amazon Machine Image)
              </Header>
            }
          >
            <SpaceBetween size="s">
              {catalogError && (
                <Alert type="warning" header="EC2 catalog unavailable">
                  {catalogError}
                </Alert>
              )}
              <FormField label="Amazon Machine Image (AMI)">
                {loadingOptions ? (
                  <Box padding={{ vertical: 'xxs' }}>
                    <Spinner /> Loading AMIs in {region}...
                  </Box>
                ) : amiOptions.length > 0 ? (
                  <Select
                    selectedOption={amiOptions.find((opt) => opt.value === imageId) ?? null}
                    onChange={({ detail }) => setImageId(detail.selectedOption.value || '')}
                    options={amiOptions}
                    placeholder="Select an AMI"
                    filteringType="auto"
                    empty="No AMIs available"
                  />
                ) : (
                  <Input
                    value={imageId}
                    onChange={({ detail }) => setImageId(detail.value)}
                    placeholder="ami-0c55b159cbfafe1f0"
                  />
                )}
              </FormField>
            </SpaceBetween>
          </Container>

          <Container
            header={
              <Header
                variant="h2"
                description="Select the virtual hardware sizing for instances launched from this template."
              >
                Instance type
              </Header>
            }
          >
            <FormField label="Instance type">
              {loadingOptions ? (
                <Box padding={{ vertical: 'xxs' }}>
                  <Spinner /> Loading instance types...
                </Box>
              ) : instanceTypeOptions.length > 0 ? (
                <Select
                  selectedOption={
                    instanceTypeOptions.find((opt) => opt.value === instanceType) ?? {
                      label: instanceType,
                      value: instanceType,
                    }
                  }
                  onChange={({ detail }) =>
                    setInstanceType(detail.selectedOption.value || 't3.micro')
                  }
                  options={instanceTypeOptions}
                  filteringType="auto"
                  placeholder="Select an instance type"
                />
              ) : (
                <Input
                  value={instanceType}
                  onChange={({ detail }) => setInstanceType(detail.value)}
                  placeholder="t3.micro"
                />
              )}
            </FormField>
          </Container>

          <Container
            header={
              <Header
                variant="h2"
                description="Optionally specify a key pair to associate with instances launched from this template."
              >
                Key pair (login)
              </Header>
            }
          >
            <SpaceBetween size="s">
              {keyPairError && (
                <Alert type="warning" header="Could not load key pairs">
                  {keyPairError}
                </Alert>
              )}
              <FormField label="Key pair name - optional">
                {loadingOptions ? (
                  <Box padding={{ vertical: 'xxs' }}>
                    <Spinner /> Loading key pairs...
                  </Box>
                ) : (
                  <Select
                    selectedOption={
                      keyPairOptions.find((opt) => opt.value === keyName) ?? keyPairOptions[0]
                    }
                    onChange={({ detail }) => setKeyName(detail.selectedOption.value || '')}
                    options={keyPairOptions}
                    placeholder="Select a key pair"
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
                description="Attach one or more security groups to control inbound and outbound instance traffic."
              >
                Network settings
              </Header>
            }
          >
            <SpaceBetween size="s">
              {sgError && (
                <Alert type="warning" header="Could not load security groups">
                  {sgError}
                </Alert>
              )}
              <FormField label="Security groups - optional">
                {loadingOptions ? (
                  <Box padding={{ vertical: 'xxs' }}>
                    <Spinner /> Loading security groups...
                  </Box>
                ) : (
                  <Multiselect
                    selectedOptions={selectedSgs}
                    onChange={({ detail }) => setSelectedSgs(detail.selectedOptions)}
                    options={sgOptions}
                    placeholder="Select security groups"
                    empty="No security groups found in this region."
                    filteringType="auto"
                  />
                )}
              </FormField>
            </SpaceBetween>
          </Container>

          <Container header={<Header variant="h2">Advanced details</Header>}>
            <FormField
              label="User data - optional"
              description="Plaintext startup script. Automatically base64-encoded by the simulator backend."
              constraintText={`Max ${MAX_USER_DATA_LENGTH.toLocaleString()} characters.`}
              errorText={validationAttempted ? userDataError : null}
            >
              <Textarea
                value={userData}
                onChange={({ detail }) => {
                  setUserData(detail.value);
                  if (submitError) setSubmitError(null);
                }}
                rows={8}
                placeholder={'#!/bin/bash\n# Bootstrap script executed on first boot\necho "Hello from launch template" > /tmp/startup.txt'}
              />
            </FormField>
          </Container>
        </SpaceBetween>
      </Form>
    </ContentLayout>
  );
}
