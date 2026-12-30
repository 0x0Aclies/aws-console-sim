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
import Pagination from '@cloudscape-design/components/pagination';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Table from '@cloudscape-design/components/table';
import TextFilter from '@cloudscape-design/components/text-filter';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type { AccessDeniedDetail, IamPolicy, IamUser } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';
import {
  IAM_ENTITY_NAME_REGEX,
  formatIamDate,
  getErrorMessage,
  isAccessDeniedError,
  validateIamPath,
} from './iamUtils';

const PAGE_SIZE = 10;

interface SoftLoadIssue {
  isDenied: boolean;
  message: string;
}

function describeFailure(err: unknown, fallback: string): string {
  if (err instanceof ApiError && err.denied) {
    return `${err.denied.code}: ${err.denied.message}`;
  }
  return getErrorMessage(err, fallback);
}

function toSoftLoadIssue(err: unknown, actionLabel: string, fallback: string): SoftLoadIssue {
  if (err instanceof ApiError && err.denied) {
    return {
      isDenied: true,
      message: `Access denied for ${actionLabel} (${err.denied.code}: ${err.denied.message}). You can still create the user group and assign items later.`,
    };
  }
  if (isAccessDeniedError(err)) {
    return {
      isDenied: true,
      message: `Access denied for ${actionLabel}. You can still create the user group and assign items later.`,
    };
  }
  return {
    isDenied: false,
    message: `${getErrorMessage(err, fallback)} You can still create the user group and assign items later.`,
  };
}

export default function IamCreateGroupPage() {
  const navigate = useNavigate();
  const { accountId, region, activePrincipal, addFlash, bumpRefresh } = useConsole();

  const [groupName, setGroupName] = useState('');
  const [groupPath, setGroupPath] = useState('/');
  const [nameTouched, setNameTouched] = useState(false);
  const [pathTouched, setPathTouched] = useState(false);

  const [users, setUsers] = useState<IamUser[]>([]);
  const [selectedUsers, setSelectedUsers] = useState<IamUser[]>([]);
  const [userFilter, setUserFilter] = useState('');
  const [userPage, setUserPage] = useState(1);
  const [usersLoading, setUsersLoading] = useState(false);
  const [usersIssue, setUsersIssue] = useState<SoftLoadIssue | null>(null);

  const [policies, setPolicies] = useState<IamPolicy[]>([]);
  const [selectedPolicies, setSelectedPolicies] = useState<IamPolicy[]>([]);
  const [policyFilter, setPolicyFilter] = useState('');
  const [policyPage, setPolicyPage] = useState(1);
  const [policiesLoading, setPoliciesLoading] = useState(false);
  const [policiesIssue, setPoliciesIssue] = useState<SoftLoadIssue | null>(null);

  const [submitting, setSubmitting] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [submitError, setSubmitError] = useState<string | null>(null);

  const usersReqRef = useRef(0);
  const policiesReqRef = useRef(0);
  const contextGenRef = useRef(0);

  const loadUsers = useCallback(async () => {
    const reqId = ++usersReqRef.current;
    const gen = contextGenRef.current;
    setUsersLoading(true);
    setUsersIssue(null);
    try {
      const res = await api.get<{ users: IamUser[] }>('/api/services/iam/users');
      if (reqId !== usersReqRef.current || gen !== contextGenRef.current) return;
      const nextUsers = res.users || [];
      setUsers(nextUsers);
      setSelectedUsers((prev) =>
        prev
          .map((item) => nextUsers.find((u) => u.userName === item.userName))
          .filter((u): u is IamUser => Boolean(u))
      );
    } catch (e: unknown) {
      if (reqId !== usersReqRef.current || gen !== contextGenRef.current) return;
      setUsers([]);
      setSelectedUsers([]);
      setUsersIssue(toSoftLoadIssue(e, 'iam:ListUsers', 'Failed to load IAM users.'));
    } finally {
      if (reqId === usersReqRef.current && gen === contextGenRef.current) {
        setUsersLoading(false);
      }
    }
  }, []);

  const loadPolicies = useCallback(async () => {
    const reqId = ++policiesReqRef.current;
    const gen = contextGenRef.current;
    setPoliciesLoading(true);
    setPoliciesIssue(null);
    try {
      const res = await api.get<{ policies: IamPolicy[] }>('/api/services/iam/policies?scope=All');
      if (reqId !== policiesReqRef.current || gen !== contextGenRef.current) return;
      const nextPolicies = res.policies || [];
      setPolicies(nextPolicies);
      setSelectedPolicies((prev) =>
        prev
          .map((item) => nextPolicies.find((p) => p.arn === item.arn))
          .filter((p): p is IamPolicy => Boolean(p))
      );
    } catch (e: unknown) {
      if (reqId !== policiesReqRef.current || gen !== contextGenRef.current) return;
      setPolicies([]);
      setSelectedPolicies([]);
      setPoliciesIssue(toSoftLoadIssue(e, 'iam:ListPolicies', 'Failed to load IAM policies.'));
    } finally {
      if (reqId === policiesReqRef.current && gen === contextGenRef.current) {
        setPoliciesLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    contextGenRef.current += 1;
    setDenied(null);
    setSubmitError(null);
    setSelectedUsers([]);
    setSelectedPolicies([]);
    setUserPage(1);
    setPolicyPage(1);
    void loadUsers();
    void loadPolicies();
  }, [region, activePrincipal.arn, loadUsers, loadPolicies]);

  const trimmedName = groupName.trim();
  const isNameValid = IAM_ENTITY_NAME_REGEX.test(trimmedName);
  const nameErrorText =
    nameTouched && !trimmedName
      ? 'User group name is required.'
      : (nameTouched || groupName.length > 0) && !isNameValid
        ? 'Group name must be 1–128 characters using letters, digits, or +=,.@-_'
        : undefined;

  const trimmedPath = groupPath.trim();
  const effectivePath = trimmedPath || '/';
  const pathValidationError = trimmedPath ? validateIamPath(trimmedPath) : undefined;
  const pathErrorText =
    pathTouched || trimmedPath.length > 0 ? pathValidationError : undefined;

  const filteredUsers = useMemo(() => {
    const q = userFilter.trim().toLowerCase();
    if (!q) return users;
    return users.filter(
      (u) =>
        u.userName.toLowerCase().includes(q) ||
        u.arn.toLowerCase().includes(q) ||
        (u.groups || []).some((g) => g.toLowerCase().includes(q))
    );
  }, [users, userFilter]);

  const filteredPolicies = useMemo(() => {
    const q = policyFilter.trim().toLowerCase();
    if (!q) return policies;
    return policies.filter(
      (p) =>
        p.policyName.toLowerCase().includes(q) ||
        p.arn.toLowerCase().includes(q) ||
        (p.description || '').toLowerCase().includes(q)
    );
  }, [policies, policyFilter]);

  const userPageCount = Math.max(1, Math.ceil(filteredUsers.length / PAGE_SIZE));
  const clampedUserPage = Math.min(userPage, userPageCount);
  const pagedUsers = filteredUsers.slice(
    (clampedUserPage - 1) * PAGE_SIZE,
    clampedUserPage * PAGE_SIZE
  );

  const policyPageCount = Math.max(1, Math.ceil(filteredPolicies.length / PAGE_SIZE));
  const clampedPolicyPage = Math.min(policyPage, policyPageCount);
  const pagedPolicies = filteredPolicies.slice(
    (clampedPolicyPage - 1) * PAGE_SIZE,
    clampedPolicyPage * PAGE_SIZE
  );

  const handleSubmit = async () => {
    setNameTouched(true);
    setPathTouched(true);
    setDenied(null);
    setSubmitError(null);

    if (!trimmedName) {
      setSubmitError('Enter a user group name before creating the group.');
      return;
    }
    if (!isNameValid) {
      setSubmitError(
        "Group name must be 1–128 characters using letters, digits, or '+=,.@-_' characters."
      );
      return;
    }
    if (pathValidationError) {
      setSubmitError(pathValidationError);
      return;
    }

    const gen = contextGenRef.current;
    setSubmitting(true);

    try {
      await api.post('/api/services/iam/groups', {
        groupName: trimmedName,
        path: effectivePath,
      });
    } catch (e: unknown) {
      if (gen !== contextGenRef.current) return;
      setSubmitting(false);
      if (e instanceof ApiError && e.denied) {
        setDenied(e.denied);
      } else {
        setSubmitError(getErrorMessage(e, 'Failed to create IAM user group.'));
      }
      return;
    }

    const partialFailures: string[] = [];

    for (const user of selectedUsers) {
      try {
        await api.post(`/api/services/iam/groups/${encodeURIComponent(trimmedName)}/users`, {
          userName: user.userName,
        });
      } catch (e: unknown) {
        partialFailures.push(
          `Add user "${user.userName}": ${describeFailure(e, 'Failed to add user.')}`
        );
      }
    }

    for (const policy of selectedPolicies) {
      try {
        await api.post(`/api/services/iam/groups/${encodeURIComponent(trimmedName)}/policies`, {
          policyArn: policy.arn,
        });
      } catch (e: unknown) {
        partialFailures.push(
          `Attach policy "${policy.policyName}": ${describeFailure(e, 'Failed to attach policy.')}`
        );
      }
    }

    if (gen !== contextGenRef.current) return;
    setSubmitting(false);
    bumpRefresh();

    if (partialFailures.length > 0) {
      addFlash({
        type: 'warning',
        header: `User group ${trimmedName} created with partial failures`,
        content: (
          <SpaceBetween size="xs">
            <Box>
              Created user group <strong>{trimmedName}</strong>, but {partialFailures.length}{' '}
              secondary assignment(s) failed:
            </Box>
            <SpaceBetween size="xxs">
              {partialFailures.map((msg) => (
                <Box key={msg}>• {msg}</Box>
              ))}
            </SpaceBetween>
          </SpaceBetween>
        ),
      });
    } else {
      const details: string[] = [];
      if (selectedUsers.length > 0) {
        details.push(
          `${selectedUsers.length} user${selectedUsers.length === 1 ? '' : 's'} added`
        );
      }
      if (selectedPolicies.length > 0) {
        details.push(
          `${selectedPolicies.length} polic${selectedPolicies.length === 1 ? 'y' : 'ies'} attached`
        );
      }
      addFlash({
        type: 'success',
        header: 'User group created',
        content:
          details.length > 0
            ? `Created IAM user group ${trimmedName} (${details.join(', ')}).`
            : `Created IAM user group ${trimmedName}.`,
      });
    }

    navigate(`/iam/groups/${encodeURIComponent(trimmedName)}`);
  };

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description="A user group is a collection of IAM users. Use groups to specify permissions for a collection of users."
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="iam" size={28} />
            <span>Create user group</span>
          </span>
        </Header>
      }
    >
      <form
        onSubmit={(event) => {
          event.preventDefault();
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
                onClick={() => navigate('/iam/groups')}
              >
                Cancel
              </Button>
              <Button
                variant="primary"
                wrapText={false}
                loading={submitting}
                formAction="submit"
              >
                Create user group
              </Button>
            </SpaceBetween>
          }
          secondaryActions={
            selectedUsers.length > 0 || selectedPolicies.length > 0 ? (
              <Box color="text-body-secondary" fontSize="body-s">
                Selected: {selectedUsers.length} user{selectedUsers.length === 1 ? '' : 's'},{' '}
                {selectedPolicies.length} polic{selectedPolicies.length === 1 ? 'y' : 'ies'}
              </Box>
            ) : undefined
          }
        >
          <SpaceBetween size="l">
            {denied && <AccessDeniedAlert denied={denied} />}
            {submitError && (
              <Alert
                type="error"
                header="Unable to create user group"
                dismissible
                onDismiss={() => setSubmitError(null)}
              >
                {submitError}
              </Alert>
            )}

            <Container header={<Header variant="h2">Name the group</Header>}>
              <SpaceBetween size="m">
                <FormField
                  label="User group name"
                  description="Use a meaningful name to help identify this group."
                  constraintText="Maximum 128 characters. Use alphanumeric and '+=,.@-_' characters."
                  errorText={nameErrorText}
                >
                  <Input
                    value={groupName}
                    onChange={({ detail }) => {
                      setGroupName(detail.value);
                      if (submitError) setSubmitError(null);
                    }}
                    onBlur={() => setNameTouched(true)}
                    placeholder="e.g., Developers"
                    disabled={submitting}
                  />
                </FormField>

                <FormField
                  label="Path - optional"
                  description="Organizational path prefix for the group ARN. Default is /."
                  constraintText="Must start and end with '/' (for example, /engineering/) or be '/'."
                  errorText={pathErrorText}
                >
                  <Input
                    value={groupPath}
                    onChange={({ detail }) => {
                      setGroupPath(detail.value);
                      if (submitError) setSubmitError(null);
                    }}
                    onBlur={() => setPathTouched(true)}
                    placeholder="/"
                    disabled={submitting}
                  />
                </FormField>

                {trimmedName && isNameValid && !pathValidationError && (
                  <Box color="text-body-secondary" fontSize="body-s">
                    Expected ARN:{' '}
                    <code>
                      arn:aws:iam::{accountId}:group{effectivePath}
                      {trimmedName}
                    </code>
                  </Box>
                )}
              </SpaceBetween>
            </Container>

            <Container
              header={
                <Header
                  variant="h2"
                  counter={
                    selectedUsers.length > 0
                      ? `(${selectedUsers.length}/${users.length})`
                      : `(${users.length})`
                  }
                  description="Choose existing IAM users to add to this group."
                  actions={
                    <Button
                      iconName="refresh"
                      ariaLabel="Refresh IAM users"
                      wrapText={false}
                      loading={usersLoading}
                      disabled={submitting}
                      onClick={() => void loadUsers()}
                    />
                  }
                >
                  Add users to the group - optional
                </Header>
              }
            >
              <SpaceBetween size="m">
                {usersIssue && (
                  <Alert
                    type={usersIssue.isDenied ? 'info' : 'warning'}
                    header={
                      usersIssue.isDenied
                        ? 'Unable to list IAM users (access denied)'
                        : 'Unable to load IAM users'
                    }
                    action={
                      <Button wrapText={false} onClick={() => void loadUsers()}>
                        Retry
                      </Button>
                    }
                  >
                    {usersIssue.message}
                  </Alert>
                )}

                <Table
                  variant="embedded"
                  selectionType="multi"
                  selectedItems={selectedUsers}
                  onSelectionChange={({ detail }) => {
                    if (submitting) return;
                    setSelectedUsers(detail.selectedItems);
                  }}
                  trackBy="userName"
                  loading={usersLoading}
                  loadingText="Loading IAM users..."
                  items={pagedUsers}
                  filter={
                    <TextFilter
                      filteringText={userFilter}
                      onChange={({ detail }) => {
                        setUserFilter(detail.filteringText);
                        setUserPage(1);
                      }}
                      filteringPlaceholder="Search users"
                      filteringAriaLabel="Search IAM users"
                    />
                  }
                  pagination={
                    <Pagination
                      currentPageIndex={clampedUserPage}
                      pagesCount={userPageCount}
                      onChange={({ detail }) => setUserPage(detail.currentPageIndex)}
                    />
                  }
                  columnDefinitions={[
                    {
                      id: 'userName',
                      header: 'User name',
                      cell: (u) => u.userName,
                      isRowHeader: true,
                    },
                    {
                      id: 'groups',
                      header: 'Groups',
                      cell: (u) => (u.groups && u.groups.length > 0 ? u.groups.join(', ') : 'None'),
                    },
                    {
                      id: 'arn',
                      header: 'ARN',
                      cell: (u) => <code>{u.arn}</code>,
                    },
                    {
                      id: 'createDate',
                      header: 'Creation time',
                      cell: (u) => formatIamDate(u.createDate),
                    },
                  ]}
                  empty={
                    <Box textAlign="center" color="inherit" padding="m">
                      {usersIssue
                        ? 'User list is unavailable. You can still create the group without adding users.'
                        : users.length === 0
                          ? 'No IAM users found in this account.'
                          : 'No users match your search.'}
                    </Box>
                  }
                />
              </SpaceBetween>
            </Container>

            <Container
              header={
                <Header
                  variant="h2"
                  counter={
                    selectedPolicies.length > 0
                      ? `(${selectedPolicies.length}/${policies.length})`
                      : `(${policies.length})`
                  }
                  description="Choose managed policies to attach directly to this user group."
                  actions={
                    <Button
                      iconName="refresh"
                      ariaLabel="Refresh IAM policies"
                      wrapText={false}
                      loading={policiesLoading}
                      disabled={submitting}
                      onClick={() => void loadPolicies()}
                    />
                  }
                >
                  Attach permissions policies - optional
                </Header>
              }
            >
              <SpaceBetween size="m">
                {policiesIssue && (
                  <Alert
                    type={policiesIssue.isDenied ? 'info' : 'warning'}
                    header={
                      policiesIssue.isDenied
                        ? 'Unable to list IAM policies (access denied)'
                        : 'Unable to load IAM policies'
                    }
                    action={
                      <Button wrapText={false} onClick={() => void loadPolicies()}>
                        Retry
                      </Button>
                    }
                  >
                    {policiesIssue.message}
                  </Alert>
                )}

                <Table
                  variant="embedded"
                  selectionType="multi"
                  selectedItems={selectedPolicies}
                  onSelectionChange={({ detail }) => {
                    if (submitting) return;
                    setSelectedPolicies(detail.selectedItems);
                  }}
                  trackBy="arn"
                  loading={policiesLoading}
                  loadingText="Loading IAM policies..."
                  items={pagedPolicies}
                  filter={
                    <TextFilter
                      filteringText={policyFilter}
                      onChange={({ detail }) => {
                        setPolicyFilter(detail.filteringText);
                        setPolicyPage(1);
                      }}
                      filteringPlaceholder="Search policies"
                      filteringAriaLabel="Search IAM policies"
                    />
                  }
                  pagination={
                    <Pagination
                      currentPageIndex={clampedPolicyPage}
                      pagesCount={policyPageCount}
                      onChange={({ detail }) => setPolicyPage(detail.currentPageIndex)}
                    />
                  }
                  columnDefinitions={[
                    {
                      id: 'policyName',
                      header: 'Policy name',
                      cell: (p) => p.policyName,
                      isRowHeader: true,
                    },
                    {
                      id: 'type',
                      header: 'Type',
                      cell: (p) => (p.isAwsManaged ? 'AWS managed' : 'Customer managed'),
                    },
                    {
                      id: 'attachmentCount',
                      header: 'Attached entities',
                      cell: (p) => String(p.attachmentCount),
                    },
                    {
                      id: 'description',
                      header: 'Description',
                      cell: (p) => p.description || '-',
                    },
                  ]}
                  empty={
                    <Box textAlign="center" color="inherit" padding="m">
                      {policiesIssue
                        ? 'Policy list is unavailable. You can still create the group without attaching policies.'
                        : policies.length === 0
                          ? 'No IAM policies found in this account.'
                          : 'No policies match your search.'}
                    </Box>
                  }
                />
              </SpaceBetween>
            </Container>
          </SpaceBetween>
        </Form>
      </form>
    </ContentLayout>
  );
}
