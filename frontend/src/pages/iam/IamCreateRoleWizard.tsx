import { useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Box from '@cloudscape-design/components/box';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import KeyValuePairs from '@cloudscape-design/components/key-value-pairs';
import Select from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Table from '@cloudscape-design/components/table';
import TextFilter from '@cloudscape-design/components/text-filter';
import Wizard from '@cloudscape-design/components/wizard';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type { AccessDeniedDetail, IamPolicy } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import JsonPolicyEditor from '../../components/JsonPolicyEditor';
import ServiceIcon from '../../components/ServiceIcon';
import { formatAccountId, useConsole } from '../../state/ConsoleContext';

const ROLE_NAME_RE = /^[\w+=,.@-]{1,64}$/;

const SERVICE_OPTIONS = [
  { label: 'EC2 (ec2.amazonaws.com)', value: 'ec2.amazonaws.com', description: 'Allows EC2 instances to call AWS services on your behalf.' },
  { label: 'Lambda (lambda.amazonaws.com)', value: 'lambda.amazonaws.com', description: 'Allows Lambda functions to call AWS services on your behalf.' },
  { label: 'ECS Tasks (ecs-tasks.amazonaws.com)', value: 'ecs-tasks.amazonaws.com', description: 'Allows ECS containers/tasks to assume this role.' },
];

export default function IamCreateRoleWizard() {
  const navigate = useNavigate();
  const { accountId, activePrincipal, addFlash, bumpRefresh } = useConsole();

  const [step, setStep] = useState(0);
  const [entityType, setEntityType] = useState<'service' | 'account' | 'custom'>('service');
  const [servicePrincipal, setServicePrincipal] = useState('ec2.amazonaws.com');
  const [externalId, setExternalId] = useState('');
  const [customTrustJson, setCustomTrustJson] = useState(
    JSON.stringify(
      {
        Version: '2012-10-17',
        Statement: [
          {
            Effect: 'Allow',
            Principal: { Service: 'ec2.amazonaws.com' },
            Action: 'sts:AssumeRole',
          },
        ],
      },
      null,
      2
    )
  );

  const [policies, setPolicies] = useState<IamPolicy[]>([]);
  const [policiesError, setPoliciesError] = useState<string | null>(null);
  const [selectedPolicies, setSelectedPolicies] = useState<IamPolicy[]>([]);
  const [policyFilter, setPolicyFilter] = useState('');
  const [loadingPolicies, setLoadingPolicies] = useState(false);

  const [roleName, setRoleName] = useState('');
  const [description, setDescription] = useState('');

  const [submitting, setSubmitting] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [stepError, setStepError] = useState<string | null>(null);

  const reqRef = useRef(0);

  useEffect(() => {
    setDenied(null);
    setStepError(null);
    setSelectedPolicies([]);
    setPoliciesError(null);
    const reqId = ++reqRef.current;
    setLoadingPolicies(true);
    api
      .get<{ policies: IamPolicy[] }>('/api/services/iam/policies?scope=All')
      .then((res) => {
        if (reqId === reqRef.current) setPolicies(res.policies || []);
      })
      .catch((err: any) => {
        if (reqId !== reqRef.current) return;
        setPolicies([]);
        setPoliciesError(
          err instanceof ApiError && err.denied
            ? `Access denied listing policies (${err.denied.code}: ${err.denied.message})`
            : err?.message || 'Failed to load IAM policies.'
        );
      })
      .finally(() => {
        if (reqId === reqRef.current) setLoadingPolicies(false);
      });
  }, [activePrincipal.arn]);

  const builtTrustPolicy = useMemo(() => {
    if (entityType === 'service') {
      return {
        Version: '2012-10-17',
        Statement: [
          {
            Effect: 'Allow',
            Principal: { Service: servicePrincipal },
            Action: 'sts:AssumeRole',
          },
        ],
      };
    }
    if (entityType === 'account') {
      const stmt: Record<string, unknown> = {
        Effect: 'Allow',
        Principal: { AWS: `arn:aws:iam::${accountId}:root` },
        Action: 'sts:AssumeRole',
      };
      if (externalId.trim()) {
        stmt.Condition = {
          StringEquals: { 'sts:ExternalId': externalId.trim() },
        };
      }
      return { Version: '2012-10-17', Statement: [stmt] };
    }
    try {
      const p = JSON.parse(customTrustJson);
      return typeof p === 'object' && p !== null && !Array.isArray(p) ? p : null;
    } catch {
      return null;
    }
  }, [entityType, servicePrincipal, accountId, externalId, customTrustJson]);

  const handleNavigate = (requested: number) => {
    setStepError(null);
    if (requested > 0 && entityType === 'custom' && !builtTrustPolicy) {
      setStepError('Custom trust policy must be a valid JSON object before proceeding.');
      return;
    }
    setStep(requested);
  };

  const trimmedRoleName = roleName.trim();
  const isNameValid = ROLE_NAME_RE.test(trimmedRoleName);

  const handleSubmit = async () => {
    setStepError(null);
    setDenied(null);
    if (!isNameValid) {
      setStepError('Enter a valid role name (1–64 characters: letters, digits, or +=,.@-_)');
      return;
    }
    if (!builtTrustPolicy) {
      setStep(0);
      setStepError('Custom trust policy must be a valid JSON object.');
      return;
    }
    setSubmitting(true);
    try {
      await api.post('/api/services/iam/roles', {
        roleName: trimmedRoleName,
        description: description.trim(),
        assumeRolePolicyDocument: builtTrustPolicy,
      });
    } catch (e: any) {
      setSubmitting(false);
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else addFlash({ type: 'error', header: 'Failed to create role', content: e?.message || 'Error' });
      return;
    }

    const partialErrors: string[] = [];
    for (const pol of selectedPolicies) {
      try {
        await api.post(`/api/services/iam/roles/${encodeURIComponent(trimmedRoleName)}/policies/attach`, {
          policyArn: pol.arn,
        });
      } catch (e: any) {
        const reason =
          e instanceof ApiError && e.denied ? `${e.denied.code}: ${e.denied.message}` : e?.message || 'Failed';
        partialErrors.push(`${pol.policyName}: ${reason}`);
      }
    }

    setSubmitting(false);
    bumpRefresh();

    if (partialErrors.length > 0) {
      addFlash({
        type: 'warning',
        header: `Role ${trimmedRoleName} created with partial policy errors`,
        content: `Attached policy failures: ${partialErrors.join('; ')}`,
      });
    } else {
      addFlash({ type: 'success', header: 'Role created', content: `Created IAM role ${trimmedRoleName}.` });
    }
    navigate(`/iam/roles/${encodeURIComponent(trimmedRoleName)}`);
  };

  const q = policyFilter.trim().toLowerCase();
  const filteredPolicies = policies.filter(
    (p) => !q || p.policyName.toLowerCase().includes(q) || (p.description || '').toLowerCase().includes(q)
  );

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description="Create an IAM role with a trust relationship policy and optional managed permissions."
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="iam" size={28} />
            <span>Create role</span>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="m">
        {denied && <AccessDeniedAlert denied={denied} />}
        {stepError && <Alert type="error">{stepError}</Alert>}

        <Wizard
          activeStepIndex={step}
          isLoadingNextStep={submitting}
          onNavigate={({ detail }) => handleNavigate(detail.requestedStepIndex)}
          onCancel={() => navigate('/iam/roles')}
          onSubmit={handleSubmit}
          i18nStrings={{
            stepNumberLabel: (n) => `Step ${n}`,
            collapsedStepsLabel: (n, total) => `Step ${n} of ${total}`,
            cancelButton: 'Cancel',
            previousButton: 'Previous',
            nextButton: 'Next',
            submitButton: 'Create role',
          }}
          steps={[
            {
              title: 'Select trusted entity',
              description: 'Choose the entity that can assume this role.',
              content: (
                <SpaceBetween size="l">
                  <Container header={<Header variant="h2">Trusted entity type</Header>}>
                    <div className="sim-radio-card-grid-3">
                      <button
                        type="button"
                        className={`sim-radio-card ${entityType === 'service' ? 'is-selected' : ''}`}
                        onClick={() => setEntityType('service')}
                      >
                        <span className="sim-radio-dot" aria-hidden="true" />
                        <span className="sim-radio-card-body">
                          <span className="sim-radio-card-title">AWS service</span>
                          <span className="sim-radio-card-desc">
                            Allow an AWS service like EC2, Lambda, or ECS tasks to assume this role.
                          </span>
                        </span>
                      </button>

                      <button
                        type="button"
                        className={`sim-radio-card ${entityType === 'account' ? 'is-selected' : ''}`}
                        onClick={() => setEntityType('account')}
                      >
                        <span className="sim-radio-dot" aria-hidden="true" />
                        <span className="sim-radio-card-body">
                          <span className="sim-radio-card-title">AWS account</span>
                          <span className="sim-radio-card-desc">
                            Allow principals in synthetic account {formatAccountId(accountId)} to assume this role.
                          </span>
                        </span>
                      </button>

                      <button
                        type="button"
                        className={`sim-radio-card ${entityType === 'custom' ? 'is-selected' : ''}`}
                        onClick={() => setEntityType('custom')}
                      >
                        <span className="sim-radio-dot" aria-hidden="true" />
                        <span className="sim-radio-card-body">
                          <span className="sim-radio-card-title">Custom trust policy</span>
                          <span className="sim-radio-card-desc">
                            Author a custom JSON AssumeRolePolicyDocument with fine-grained conditions.
                          </span>
                        </span>
                      </button>
                    </div>
                  </Container>

                  {entityType === 'service' && (
                    <Container header={<Header variant="h2">Use case</Header>}>
                      <FormField label="Service or use case">
                        <Select
                          selectedOption={
                            SERVICE_OPTIONS.find((o) => o.value === servicePrincipal) || SERVICE_OPTIONS[0]
                          }
                          onChange={({ detail }) =>
                            setServicePrincipal(detail.selectedOption.value || 'ec2.amazonaws.com')
                          }
                          options={SERVICE_OPTIONS}
                        />
                      </FormField>
                    </Container>
                  )}

                  {entityType === 'account' && (
                    <Container header={<Header variant="h2">AWS account options</Header>}>
                      <SpaceBetween size="m">
                        <FormField label="Trusted AWS account">
                          <Input value={formatAccountId(accountId)} readOnly />
                        </FormField>
                        <FormField
                          label="External ID (optional)"
                          description="Require a matching sts:ExternalId condition when assuming this role."
                        >
                          <Input
                            value={externalId}
                            onChange={({ detail }) => setExternalId(detail.value)}
                            placeholder="e.g., partner-ext-123"
                          />
                        </FormField>
                      </SpaceBetween>
                    </Container>
                  )}

                  {entityType === 'custom' && (
                    <Container header={<Header variant="h2">Custom trust policy</Header>}>
                      <JsonPolicyEditor
                        value={customTrustJson}
                        onChange={setCustomTrustJson}
                        label="AssumeRolePolicyDocument (JSON)"
                        height="280px"
                      />
                    </Container>
                  )}
                </SpaceBetween>
              ),
            },
            {
              title: 'Add permissions',
              description: 'Optionally attach managed policies to grant permissions to this role.',
              content: (
                <SpaceBetween size="s">
                  {policiesError && <Alert type="warning">{policiesError}</Alert>}
                  <Table
                    selectionType="multi"
                    selectedItems={selectedPolicies}
                    onSelectionChange={({ detail }) => setSelectedPolicies(detail.selectedItems)}
                    trackBy="arn"
                    loading={loadingPolicies}
                    header={
                      <Header
                        variant="h2"
                        counter={
                          selectedPolicies.length
                            ? `(${selectedPolicies.length}/${policies.length})`
                            : `(${policies.length})`
                        }
                      >
                        Permissions policies
                      </Header>
                    }
                    filter={
                      <TextFilter
                        filteringText={policyFilter}
                        onChange={({ detail }) => setPolicyFilter(detail.filteringText)}
                        filteringPlaceholder="Search policies"
                      />
                    }
                    items={filteredPolicies}
                    columnDefinitions={[
                      { id: 'name', header: 'Policy name', cell: (p) => p.policyName },
                      {
                        id: 'type',
                        header: 'Type',
                        cell: (p) => (p.isAwsManaged ? 'AWS managed' : 'Customer managed'),
                      },
                      { id: 'desc', header: 'Description', cell: (p) => p.description || '-' },
                    ]}
                    empty={policiesError || 'No policies found.'}
                  />
                </SpaceBetween>
              ),
            },
            {
              title: 'Name, review, and create',
              description: 'Provide a role name, review the trust policy and attached permissions, then create.',
              content: (
                <SpaceBetween size="m">
                  <Container header={<Header variant="h2">Role details</Header>}>
                    <SpaceBetween size="m">
                      <FormField
                        label="Role name"
                        constraintText="1–64 characters. Valid characters: A-Z, a-z, 0-9, and +=,.@-_"
                        errorText={
                          roleName && !isNameValid ? 'Use 1–64 valid IAM characters.' : undefined
                        }
                      >
                        <Input
                          value={roleName}
                          onChange={({ detail }) => setRoleName(detail.value)}
                          placeholder="e.g., AppRuntimeRole"
                        />
                      </FormField>
                      <FormField label="Description (optional)">
                        <Input
                          value={description}
                          onChange={({ detail }) => setDescription(detail.value)}
                          placeholder="Allows application workload to read required resources"
                        />
                      </FormField>
                    </SpaceBetween>
                  </Container>

                  <Container header={<Header variant="h2">Trust policy review</Header>}>
                    <pre className="sim-log-pre">
                      {builtTrustPolicy ? JSON.stringify(builtTrustPolicy, null, 2) : 'Invalid JSON'}
                    </pre>
                  </Container>

                  <Container header={<Header variant="h2">Permissions summary</Header>}>
                    <KeyValuePairs
                      columns={2}
                      items={[
                        {
                          label: 'Trusted entity',
                          value:
                            entityType === 'service'
                              ? `AWS service (${servicePrincipal})`
                              : entityType === 'account'
                              ? `AWS account (${formatAccountId(accountId)})`
                              : 'Custom trust policy',
                        },
                        {
                          label: 'Attached policies',
                          value:
                            selectedPolicies.length > 0
                              ? selectedPolicies.map((p) => p.policyName).join(', ')
                              : 'None',
                        },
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
