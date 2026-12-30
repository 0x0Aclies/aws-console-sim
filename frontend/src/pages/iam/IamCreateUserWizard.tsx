import { useEffect, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Box from '@cloudscape-design/components/box';
import Checkbox from '@cloudscape-design/components/checkbox';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import KeyValuePairs from '@cloudscape-design/components/key-value-pairs';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Table from '@cloudscape-design/components/table';
import TextFilter from '@cloudscape-design/components/text-filter';
import Wizard from '@cloudscape-design/components/wizard';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type { AccessDeniedDetail, IamGroupSummary, IamPolicy } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';

const USER_NAME_RE = /^[\w+=,.@-]{1,64}$/;
const IAM_PATH_NONROOT_RE = /^\/[A-Za-z0-9_.,=@/-]+\/$/;

function isValidIamPath(p: string): boolean {
  if (p.includes('..') || p.includes('//')) return false;
  return p === '/' || IAM_PATH_NONROOT_RE.test(p);
}

export default function IamCreateUserWizard() {
  const navigate = useNavigate();
  const { accountId, activePrincipal, addFlash, bumpRefresh } = useConsole();

  const [step, setStep] = useState(0);
  const [userName, setUserName] = useState('');
  const [path, setPath] = useState('/');
  const [permMode, setPermMode] = useState<'group' | 'direct'>('group');

  const [groups, setGroups] = useState<IamGroupSummary[]>([]);
  const [groupsError, setGroupsError] = useState<string | null>(null);
  const [selectedGroupNames, setSelectedGroupNames] = useState<string[]>([]);

  const [policies, setPolicies] = useState<IamPolicy[]>([]);
  const [policiesError, setPoliciesError] = useState<string | null>(null);
  const [selectedPolicies, setSelectedPolicies] = useState<IamPolicy[]>([]);
  const [policyFilter, setPolicyFilter] = useState('');

  const [loadingOptions, setLoadingOptions] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [stepError, setStepError] = useState<string | null>(null);

  const reqRef = useRef(0);

  useEffect(() => {
    setDenied(null);
    setStepError(null);
    setSelectedGroupNames([]);
    setSelectedPolicies([]);
    const reqId = ++reqRef.current;
    setLoadingOptions(true);
    setGroupsError(null);
    setPoliciesError(null);

    Promise.allSettled([
      api.get<{ groups: IamGroupSummary[] }>('/api/services/iam/groups'),
      api.get<{ policies: IamPolicy[] }>('/api/services/iam/policies?scope=All'),
    ]).then(([gRes, pRes]) => {
      if (reqId !== reqRef.current) return;
      if (gRes.status === 'fulfilled') {
        setGroups(gRes.value.groups || []);
      } else {
        setGroups([]);
        const err = gRes.reason;
        setGroupsError(
          err instanceof ApiError && err.denied
            ? `Access denied listing groups (${err.denied.code})`
            : err?.message || 'Failed to load IAM groups.'
        );
      }
      if (pRes.status === 'fulfilled') {
        setPolicies(pRes.value.policies || []);
      } else {
        setPolicies([]);
        const err = pRes.reason;
        setPoliciesError(
          err instanceof ApiError && err.denied
            ? `Access denied listing policies (${err.denied.code})`
            : err?.message || 'Failed to load IAM policies.'
        );
      }
      setLoadingOptions(false);
    });
  }, [activePrincipal.arn]);

  const trimmedName = userName.trim();
  const isNameValid = USER_NAME_RE.test(trimmedName);

  const trimmedPath = path.trim() || '/';
  const isPathValid = isValidIamPath(trimmedPath);
  const previewPathWithLead = trimmedPath.startsWith('/') ? trimmedPath : `/${trimmedPath}`;
  const previewPath = previewPathWithLead.endsWith('/') ? previewPathWithLead : `${previewPathWithLead}/`;

  const toggleGroup = (gname: string, checked: boolean) => {
    setSelectedGroupNames((prev) =>
      checked ? (prev.includes(gname) ? prev : [...prev, gname]) : prev.filter((x) => x !== gname)
    );
  };

  const handleNavigate = (requestedStep: number) => {
    setStepError(null);
    if (requestedStep > 0 && !isNameValid) {
      setStepError('Enter a valid user name (1–64 characters: alphanumeric or +=,.@-_) before continuing.');
      return;
    }
    if (requestedStep > 0 && !isPathValid) {
      setStepError('IAM path must be / or start and end with / (e.g., /team/), using only A-Z, a-z, 0-9, _.,=@/- without .. or //.');
      return;
    }
    setStep(requestedStep);
  };

  const handleSubmit = async () => {
    if (!isNameValid) {
      setStep(0);
      setStepError('Enter a valid IAM user name.');
      return;
    }
    if (!isPathValid) {
      setStep(0);
      setStepError('IAM path must be / or start and end with / (e.g., /team/), without .. or //.');
      return;
    }
    setDenied(null);
    setStepError(null);
    setSubmitting(true);

    try {
      await api.post('/api/services/iam/users', {
        userName: trimmedName,
        path: trimmedPath,
      });
    } catch (e: any) {
      setSubmitting(false);
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else addFlash({ type: 'error', header: 'Failed to create IAM user', content: e?.message || 'Error' });
      return;
    }

    const partialErrors: string[] = [];

    if (permMode === 'group') {
      for (const gname of selectedGroupNames) {
        try {
          await api.post(`/api/services/iam/groups/${encodeURIComponent(gname)}/users`, {
            userName: trimmedName,
          });
        } catch (e: any) {
          const reason =
            e instanceof ApiError && e.denied ? `${e.denied.code}: ${e.denied.message}` : e?.message || 'Failed';
          partialErrors.push(`Group "${gname}": ${reason}`);
        }
      }
    } else {
      for (const pol of selectedPolicies) {
        try {
          await api.post(`/api/services/iam/users/${encodeURIComponent(trimmedName)}/policies/attach`, {
            policyArn: pol.arn,
          });
        } catch (e: any) {
          const reason =
            e instanceof ApiError && e.denied ? `${e.denied.code}: ${e.denied.message}` : e?.message || 'Failed';
          partialErrors.push(`Policy "${pol.policyName}": ${reason}`);
        }
      }
    }

    setSubmitting(false);
    bumpRefresh();

    if (partialErrors.length > 0) {
      addFlash({
        type: 'warning',
        header: `User ${trimmedName} created with partial permission failures`,
        content: `Created user, but ${partialErrors.length} assignment(s) failed: ${partialErrors.join('; ')}`,
      });
    } else {
      addFlash({
        type: 'success',
        header: 'User created',
        content: `Created IAM user ${trimmedName}.`,
      });
    }

    navigate(`/iam/users/${encodeURIComponent(trimmedName)}`);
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
          description="Create an IAM user identity and assign group memberships or managed policies."
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="iam" size={28} />
            <span>Create user</span>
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
          onCancel={() => navigate('/iam/users')}
          onSubmit={handleSubmit}
          i18nStrings={{
            stepNumberLabel: (n) => `Step ${n}`,
            collapsedStepsLabel: (n, total) => `Step ${n} of ${total}`,
            cancelButton: 'Cancel',
            previousButton: 'Previous',
            nextButton: 'Next',
            submitButton: 'Create user',
          }}
          steps={[
            {
              title: 'Specify user details',
              description: 'Provide the IAM user name and optional path.',
              content: (
                <Container header={<Header variant="h2">User details</Header>}>
                  <SpaceBetween size="m">
                    <FormField
                      label="User name"
                      description="The user name can have up to 64 characters. Valid characters: A-Z, a-z, 0-9, and +=,.@-_"
                      errorText={userName && !isNameValid ? 'Use 1–64 valid IAM characters (letters, digits, +=,.@-_).' : undefined}
                    >
                      <Input
                        value={userName}
                        onChange={({ detail }) => {
                          setUserName(detail.value);
                          if (stepError) setStepError(null);
                        }}
                        placeholder="e.g., dev-alex"
                      />
                    </FormField>

                    <FormField
                      label="IAM path (optional)"
                      description="Organizational path prefix for the user ARN (default is /)."
                      errorText={
                        path.trim() && !isPathValid
                          ? 'Must be / or match /^\\/[A-Za-z0-9_.,=@/-]+\\/$/ without .. or //.'
                          : undefined
                      }
                    >
                      <Input
                        value={path}
                        onChange={({ detail }) => {
                          setPath(detail.value);
                          if (stepError) setStepError(null);
                        }}
                        placeholder="/"
                      />
                    </FormField>
                  </SpaceBetween>
                </Container>
              ),
            },
            {
              title: 'Set permissions',
              description: 'Add the user to an existing group or attach managed policies directly.',
              content: (
                <SpaceBetween size="l">
                  <Container header={<Header variant="h2">Permissions options</Header>}>
                    <div className="sim-radio-card-grid">
                      <button
                        type="button"
                        className={`sim-radio-card ${permMode === 'group' ? 'is-selected' : ''}`}
                        onClick={() => setPermMode('group')}
                      >
                        <span className="sim-radio-dot" aria-hidden="true" />
                        <span className="sim-radio-card-body">
                          <span className="sim-radio-card-title">Add user to group</span>
                          <span className="sim-radio-card-desc">
                            Add user to one or more existing IAM user groups to inherit group permissions.
                          </span>
                        </span>
                      </button>

                      <button
                        type="button"
                        className={`sim-radio-card ${permMode === 'direct' ? 'is-selected' : ''}`}
                        onClick={() => setPermMode('direct')}
                      >
                        <span className="sim-radio-dot" aria-hidden="true" />
                        <span className="sim-radio-card-body">
                          <span className="sim-radio-card-title">Attach policies directly</span>
                          <span className="sim-radio-card-desc">
                            Attach AWS managed or customer managed policies directly to this user.
                          </span>
                        </span>
                      </button>
                    </div>
                  </Container>

                  {permMode === 'group' ? (
                    <Container
                      header={
                        <Header variant="h2" counter={`(${selectedGroupNames.length}/${groups.length})`}>
                          User groups
                        </Header>
                      }
                    >
                      <SpaceBetween size="s">
                        {groupsError && <Alert type="warning">{groupsError}</Alert>}
                        {loadingOptions ? (
                          <Box>Loading user groups...</Box>
                        ) : groups.length === 0 ? (
                          <Box color="text-body-secondary">
                            No IAM user groups found. You can create a user now and assign groups later.
                          </Box>
                        ) : (
                          groups.map((g) => (
                            <Checkbox
                              key={g.groupName}
                              checked={selectedGroupNames.includes(g.groupName)}
                              onChange={({ detail }) => toggleGroup(g.groupName, detail.checked)}
                              description={`${g.userCount} user(s) • ${g.attachedPolicyCount} attached policy(ies)`}
                            >
                              <strong>{g.groupName}</strong>
                            </Checkbox>
                          ))
                        )}
                      </SpaceBetween>
                    </Container>
                  ) : (
                    <Table
                      selectionType="multi"
                      selectedItems={selectedPolicies}
                      onSelectionChange={({ detail }) => setSelectedPolicies(detail.selectedItems)}
                      trackBy="arn"
                      loading={loadingOptions}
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
                          filteringPlaceholder="Filter policies by name"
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
                      empty={policiesError || 'No policies match your filter.'}
                    />
                  )}
                </SpaceBetween>
              ),
            },
            {
              title: 'Review and create',
              description: 'Review user details and permissions before creating the user.',
              content: (
                <SpaceBetween size="m">
                  <Container header={<Header variant="h2">User details</Header>}>
                    <KeyValuePairs
                      columns={2}
                      items={[
                        { label: 'User name', value: trimmedName || '-' },
                        { label: 'Path', value: <code>{trimmedPath}</code> },
                        {
                          label: 'Permissions option',
                          value: permMode === 'group' ? 'Add user to group' : 'Attach policies directly',
                        },
                        {
                          label: 'Expected ARN',
                          value: (
                            <code>
                              arn:aws:iam::{accountId}:user{previewPath}
                              {trimmedName}
                            </code>
                          ),
                        },
                      ]}
                    />
                  </Container>

                  <Container header={<Header variant="h2">Permissions summary</Header>}>
                    {permMode === 'group' ? (
                      selectedGroupNames.length === 0 ? (
                        <Box color="text-body-secondary">No groups selected (user will start with no permissions).</Box>
                      ) : (
                        <SpaceBetween size="xxs">
                          {selectedGroupNames.map((gn) => (
                            <Box key={gn}>
                              • Group: <strong>{gn}</strong>
                            </Box>
                          ))}
                        </SpaceBetween>
                      )
                    ) : selectedPolicies.length === 0 ? (
                      <Box color="text-body-secondary">No policies selected (user will start with no permissions).</Box>
                    ) : (
                      <SpaceBetween size="xxs">
                        {selectedPolicies.map((p) => (
                          <Box key={p.arn}>
                            • Policy: <strong>{p.policyName}</strong> <code>({p.arn})</code>
                          </Box>
                        ))}
                      </SpaceBetween>
                    )}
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
