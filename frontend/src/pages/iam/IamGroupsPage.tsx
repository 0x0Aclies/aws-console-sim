import { useEffect, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import KeyValuePairs from '@cloudscape-design/components/key-value-pairs';
import Select from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Table from '@cloudscape-design/components/table';
import Tabs from '@cloudscape-design/components/tabs';
import TextFilter from '@cloudscape-design/components/text-filter';
import { useNavigate, useParams } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type {
  AccessDeniedDetail,
  IamGroupDetail,
  IamGroupSummary,
  IamPolicy,
  IamUser,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';
import { formatIamDate, getErrorMessage } from './iamUtils';

export default function IamGroupsPage() {
  const { groupName } = useParams();
  const navigate = useNavigate();
  const { region, activePrincipal, addFlash, refreshNonce, bumpRefresh } = useConsole();

  const [groups, setGroups] = useState<IamGroupSummary[]>([]);
  const [selectedGroups, setSelectedGroups] = useState<IamGroupSummary[]>([]);
  const [detail, setDetail] = useState<IamGroupDetail | null>(null);
  const [allUsers, setAllUsers] = useState<IamUser[]>([]);
  const [usersError, setUsersError] = useState<string | null>(null);
  const [allPolicies, setAllPolicies] = useState<IamPolicy[]>([]);
  const [policiesError, setPoliciesError] = useState<string | null>(null);

  const [filter, setFilter] = useState('');
  const [loading, setLoading] = useState(false);
  const [detailLoading, setDetailLoading] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);

  const [userToAdd, setUserToAdd] = useState('');
  const [policyToAttach, setPolicyToAttach] = useState('');

  const listReqRef = useRef(0);
  const detailReqRef = useRef(0);

  // Reset state cleanly when active principal or region switches
  useEffect(() => {
    setDenied(null);
    setLoadError(null);
    setUsersError(null);
    setPoliciesError(null);
    setSelectedGroups([]);
    setUserToAdd('');
    setPolicyToAttach('');
  }, [region, activePrincipal.arn]);

  const loadList = async () => {
    const reqId = ++listReqRef.current;
    setLoading(true);
    setDenied(null);
    setLoadError(null);
    try {
      const res = await api.get<{ groups: IamGroupSummary[] }>('/api/services/iam/groups');
      if (reqId !== listReqRef.current) return;
      setGroups(res.groups || []);
      setSelectedGroups((prev) =>
        prev
          .map((item) => (res.groups || []).find((g) => g.groupName === item.groupName))
          .filter((g): g is IamGroupSummary => Boolean(g))
      );
    } catch (e: unknown) {
      if (reqId !== listReqRef.current) return;
      setGroups([]);
      setSelectedGroups([]);
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else setLoadError(getErrorMessage(e, 'Failed to load IAM user groups.'));
    } finally {
      if (reqId === listReqRef.current) setLoading(false);
    }
  };

  const loadDetail = async (gname: string) => {
    const reqId = ++detailReqRef.current;
    setDetailLoading(true);
    setDenied(null);
    setLoadError(null);
    setUsersError(null);
    setPoliciesError(null);
    try {
      const [dRes, uRes, pRes] = await Promise.allSettled([
        api.get<IamGroupDetail>(`/api/services/iam/groups/${encodeURIComponent(gname)}`),
        api.get<{ users: IamUser[] }>('/api/services/iam/users'),
        api.get<{ policies: IamPolicy[] }>('/api/services/iam/policies?scope=All'),
      ]);
      if (reqId !== detailReqRef.current) return;
      if (dRes.status === 'fulfilled') {
        setDetail(dRes.value);
      } else {
        setDetail(null);
        const err: unknown = dRes.reason;
        if (err instanceof ApiError && err.denied) setDenied(err.denied);
        else setLoadError(getErrorMessage(err, `Failed to load user group "${gname}".`));
      }
      if (uRes.status === 'fulfilled') {
        setAllUsers(uRes.value.users || []);
      } else {
        setAllUsers([]);
        const err: unknown = uRes.reason;
        setUsersError(
          err instanceof ApiError && err.denied
            ? `Access denied listing users (${err.denied.code}: ${err.denied.message})`
            : getErrorMessage(err, 'Failed to load IAM users for dropdown.')
        );
      }
      if (pRes.status === 'fulfilled') {
        setAllPolicies(pRes.value.policies || []);
      } else {
        setAllPolicies([]);
        const err: unknown = pRes.reason;
        setPoliciesError(
          err instanceof ApiError && err.denied
            ? `Access denied listing policies (${err.denied.code}: ${err.denied.message})`
            : getErrorMessage(err, 'Failed to load IAM policies for dropdown.')
        );
      }
    } finally {
      if (reqId === detailReqRef.current) setDetailLoading(false);
    }
  };

  useEffect(() => {
    if (!groupName) {
      setDetail(null);
      loadList();
    } else {
      loadDetail(groupName);
    }
  }, [groupName, refreshNonce, region, activePrincipal.arn]);

  const handleDeleteGroups = async (names: string[]) => {
    if (names.length === 0) return;
    setDenied(null);
    let deletedCount = 0;
    for (const name of names) {
      try {
        await api.delete(`/api/services/iam/groups/${encodeURIComponent(name)}`);
        deletedCount += 1;
      } catch (e: unknown) {
        if (e instanceof ApiError && e.denied) {
          setDenied(e.denied);
          break;
        }
        addFlash({
          type: 'error',
          header: `Failed to delete ${name}`,
          content: getErrorMessage(e, 'Delete failed.'),
        });
      }
    }
    if (deletedCount > 0) {
      addFlash({
        type: 'success',
        content: `Deleted ${deletedCount} user group${deletedCount === 1 ? '' : 's'}.`,
      });
      if (groupName && names.includes(groupName)) {
        navigate('/iam/groups');
      }
      setSelectedGroups([]);
      bumpRefresh();
    }
  };

  if (groupName) {
    if (detailLoading && !detail) {
      return (
        <ContentLayout
          header={
            <Header
              variant="h1"
              actions={<Button onClick={() => navigate('/iam/groups')}>Back to user groups</Button>}
            >
              {groupName}
            </Header>
          }
        >
          <Box>Loading user group...</Box>
        </ContentLayout>
      );
    }

    if (!detail) {
      return (
        <ContentLayout
          header={
            <Header
              variant="h1"
              actions={<Button onClick={() => navigate('/iam/groups')}>Back to user groups</Button>}
            >
              {groupName}
            </Header>
          }
        >
          <SpaceBetween size="m">
            {denied && <AccessDeniedAlert denied={denied} />}
            {loadError && (
              <Alert
                type="error"
                header="Failed to load user group"
                action={<Button onClick={() => loadDetail(groupName)}>Retry</Button>}
              >
                {loadError}
              </Alert>
            )}
          </SpaceBetween>
        </ContentLayout>
      );
    }

    const memberNames = new Set(detail.users.map((u) => u.userName));
    const availableUserOpts = allUsers
      .filter((u) => !memberNames.has(u.userName))
      .map((u) => ({ label: u.userName, value: u.userName, description: u.arn }));

    const attachedArns = new Set(detail.attachedPolicies.map((p) => p.PolicyArn));
    const availablePolicyOpts = allPolicies
      .filter((p) => !attachedArns.has(p.arn))
      .map((p) => ({
        label: p.policyName,
        value: p.arn,
        description: p.isAwsManaged ? 'AWS managed' : 'Customer managed',
      }));

    return (
      <ContentLayout
        header={
          <Header
            variant="h1"
            description="A user group is a collection of IAM users. Use groups to specify permissions for a collection of users."
            actions={
              <SpaceBetween direction="horizontal" size="xs">
                <Button iconName="refresh" ariaLabel="Refresh group" onClick={() => loadDetail(detail.groupName)} />
                <Button onClick={() => navigate('/iam/groups')}>Back to user groups</Button>
                <Button onClick={() => handleDeleteGroups([detail.groupName])}>Delete</Button>
              </SpaceBetween>
            }
          >
            {detail.groupName}
          </Header>
        }
      >
        <SpaceBetween size="l">
          {denied && <AccessDeniedAlert denied={denied} />}

          <Container header={<Header variant="h2">Summary</Header>}>
            <KeyValuePairs
              columns={3}
              items={[
                { label: 'ARN', value: <code>{detail.arn}</code> },
                { label: 'Group ID', value: <code>{detail.groupId}</code> },
                { label: 'Path', value: <code>{detail.path}</code> },
                { label: 'Users', value: String(detail.users.length) },
                { label: 'Permissions', value: String(detail.attachedPolicies.length) },
                { label: 'Creation time', value: formatIamDate(detail.createDate) },
              ]}
            />
          </Container>

          <Tabs
            tabs={[
              {
                id: 'users',
                label: `Users (${detail.users.length})`,
                content: (
                  <SpaceBetween size="m">
                    <Container header={<Header variant="h2">Add users to group</Header>}>
                      <SpaceBetween size="s">
                        {usersError && <Alert type="warning">{usersError}</Alert>}
                        <div style={{ display: 'flex', gap: 8, alignItems: 'flex-end', flexWrap: 'wrap' }}>
                        <div style={{ flex: 1, minWidth: 240 }}>
                          <FormField label="IAM user">
                            <Select
                              selectedOption={
                                availableUserOpts.find((o) => o.value === userToAdd) || null
                              }
                              onChange={({ detail: s }) => setUserToAdd(s.selectedOption.value || '')}
                              options={availableUserOpts}
                              filteringType="auto"
                              placeholder={
                                availableUserOpts.length > 0
                                  ? 'Select user to add'
                                  : 'No additional IAM users available'
                              }
                              empty="No matching users"
                            />
                          </FormField>
                        </div>
                        <Button
                          variant="primary"
                          wrapText={false}
                          disabled={!userToAdd}
                          onClick={async () => {
                            setDenied(null);
                            try {
                              await api.post(
                                `/api/services/iam/groups/${encodeURIComponent(detail.groupName)}/users`,
                                { userName: userToAdd }
                              );
                              addFlash({
                                type: 'success',
                                content: `Added user ${userToAdd} to ${detail.groupName}.`,
                              });
                              setUserToAdd('');
                              loadDetail(detail.groupName);
                            } catch (e: unknown) {
                              if (e instanceof ApiError && e.denied) setDenied(e.denied);
                              else addFlash({ type: 'error', content: getErrorMessage(e, 'Failed to add user.') });
                            }
                          }}
                        >
                          Add user
                        </Button>
                      </div>
                      </SpaceBetween>
                    </Container>

                    <Table
                      header={<Header variant="h2" counter={`(${detail.users.length})`}>Group users</Header>}
                      items={detail.users}
                      trackBy="userName"
                      columnDefinitions={[
                        {
                          id: 'name',
                          header: 'User name',
                          cell: (u) => (
                            <button
                              type="button"
                              className="sim-underlined-link"
                              onClick={() => navigate(`/iam/users/${encodeURIComponent(u.userName)}`)}
                            >
                              {u.userName}
                            </button>
                          ),
                        },
                        { id: 'arn', header: 'ARN', cell: (u) => <code>{u.arn}</code> },
                        { id: 'created', header: 'Creation time', cell: (u) => formatIamDate(u.createDate) },
                        {
                          id: 'actions',
                          header: 'Actions',
                          cell: (u) => (
                            <Button
                              variant="inline-link"
                              onClick={async () => {
                                setDenied(null);
                                try {
                                  await api.delete(
                                    `/api/services/iam/groups/${encodeURIComponent(
                                      detail.groupName
                                    )}/users/${encodeURIComponent(u.userName)}`
                                  );
                                  addFlash({
                                    type: 'success',
                                    content: `Removed ${u.userName} from ${detail.groupName}.`,
                                  });
                                  loadDetail(detail.groupName);
                                } catch (e: unknown) {
                                  if (e instanceof ApiError && e.denied) setDenied(e.denied);
                                  else
                                    addFlash({
                                      type: 'error',
                                      content: getErrorMessage(e, 'Failed to remove user.'),
                                    });
                                }
                              }}
                            >
                              Remove
                            </Button>
                          ),
                        },
                      ]}
                      empty="No users in this group."
                    />
                  </SpaceBetween>
                ),
              },
              {
                id: 'permissions',
                label: `Permissions (${detail.attachedPolicies.length})`,
                content: (
                  <SpaceBetween size="m">
                    {detail.attachedPoliciesDenied && (
                      <Alert type="warning" header="Access denied listing attached policies">
                        Your active principal is not permitted to list managed policies attached to this group (<code>iam:ListAttachedGroupPolicies</code>).
                      </Alert>
                    )}
                    {detail.inlinePoliciesDenied && (
                      <Alert type="warning" header="Access denied listing inline policies">
                        Your active principal is not permitted to list inline policies on this group (<code>iam:ListGroupPolicies</code>).
                      </Alert>
                    )}
                    <Container header={<Header variant="h2">Attach managed policy</Header>}>
                      <SpaceBetween size="s">
                        {policiesError && <Alert type="warning">{policiesError}</Alert>}
                        <div style={{ display: 'flex', gap: 8, alignItems: 'flex-end', flexWrap: 'wrap' }}>
                        <div style={{ flex: 1, minWidth: 260 }}>
                          <FormField label="Policy">
                            <Select
                              selectedOption={
                                availablePolicyOpts.find((o) => o.value === policyToAttach) || null
                              }
                              onChange={({ detail: s }) =>
                                setPolicyToAttach(s.selectedOption.value || '')
                              }
                              options={availablePolicyOpts}
                              filteringType="auto"
                              filteringPlaceholder="Filter policies..."
                              filteringAriaLabel="Filter policies"
                              filteringResultsText={(matchesCount, totalCount) =>
                                `${matchesCount} of ${totalCount} policies`
                              }
                              placeholder="Choose a policy to attach"
                              empty="No matching policies"
                            />
                          </FormField>
                        </div>
                        <Button
                          variant="primary"
                          wrapText={false}
                          disabled={!policyToAttach}
                          onClick={async () => {
                            setDenied(null);
                            try {
                              await api.post(
                                `/api/services/iam/groups/${encodeURIComponent(detail.groupName)}/policies`,
                                { policyArn: policyToAttach }
                              );
                              addFlash({
                                type: 'success',
                                content: `Attached policy to ${detail.groupName}.`,
                              });
                              setPolicyToAttach('');
                              loadDetail(detail.groupName);
                            } catch (e: unknown) {
                              if (e instanceof ApiError && e.denied) setDenied(e.denied);
                              else
                                addFlash({
                                  type: 'error',
                                  content: getErrorMessage(e, 'Failed to attach policy.'),
                                });
                            }
                          }}
                        >
                          Attach policy
                        </Button>
                      </div>
                      </SpaceBetween>
                    </Container>

                    <Table
                      header={
                        <Header variant="h2" counter={`(${detail.attachedPolicies.length})`}>
                          Attached policies
                        </Header>
                      }
                      items={detail.attachedPolicies}
                      trackBy="PolicyArn"
                      columnDefinitions={[
                        { id: 'name', header: 'Policy name', cell: (p) => p.PolicyName },
                        { id: 'arn', header: 'ARN', cell: (p) => <code>{p.PolicyArn}</code> },
                        {
                          id: 'actions',
                          header: 'Actions',
                          cell: (p) => (
                            <Button
                              variant="inline-link"
                              onClick={async () => {
                                setDenied(null);
                                try {
                                  await api.delete(
                                    `/api/services/iam/groups/${encodeURIComponent(
                                      detail.groupName
                                    )}/policies?policyArn=${encodeURIComponent(p.PolicyArn)}`
                                  );
                                  addFlash({
                                    type: 'success',
                                    content: `Detached ${p.PolicyName} from ${detail.groupName}.`,
                                  });
                                  loadDetail(detail.groupName);
                                } catch (e: unknown) {
                                  if (e instanceof ApiError && e.denied) setDenied(e.denied);
                                  else
                                    addFlash({
                                      type: 'error',
                                      content: getErrorMessage(e, 'Failed to detach policy.'),
                                    });
                                }
                              }}
                            >
                              Detach
                            </Button>
                          ),
                        },
                      ]}
                      empty={
                        detail.attachedPoliciesDenied
                          ? 'Unable to list attached policies (access denied).'
                          : 'No managed policies attached to this group.'
                      }
                    />
                  </SpaceBetween>
                ),
              },
            ]}
          />
        </SpaceBetween>
      </ContentLayout>
    );
  }

  const q = filter.trim().toLowerCase();
  const filteredGroups = groups.filter(
    (g) => !q || g.groupName.toLowerCase().includes(q) || g.arn.toLowerCase().includes(q)
  );

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description="A user group is a collection of IAM users. Use groups to specify permissions for a collection of users."
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="iam" size={28} />
            <span>IAM user groups</span>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="m">
        {denied && <AccessDeniedAlert denied={denied} />}
        {loadError && (
          <Alert type="error" header="Failed to load IAM user groups" action={<Button onClick={loadList}>Retry</Button>}>
            {loadError}
          </Alert>
        )}

        <Table
          selectionType="multi"
          selectedItems={selectedGroups}
          onSelectionChange={({ detail: d }) => setSelectedGroups(d.selectedItems)}
          trackBy="groupName"
          loading={loading}
          header={
            <Header
              variant="h2"
              counter={
                selectedGroups.length
                  ? `(${selectedGroups.length}/${groups.length})`
                  : `(${groups.length})`
              }
              actions={
                <SpaceBetween direction="horizontal" size="xs">
                  <Button iconName="refresh" ariaLabel="Refresh user groups" onClick={loadList} />
                  <Button
                    wrapText={false}
                    disabled={selectedGroups.length === 0}
                    onClick={() => handleDeleteGroups(selectedGroups.map((g) => g.groupName))}
                  >
                    Delete
                  </Button>
                  <Button
                    variant="primary"
                    wrapText={false}
                    onClick={() => navigate('/iam/groups/create')}
                  >
                    Create group
                  </Button>
                </SpaceBetween>
              }
            >
              IAM user groups
            </Header>
          }
          filter={
            <TextFilter
              filteringText={filter}
              onChange={({ detail: d }) => setFilter(d.filteringText)}
              filteringPlaceholder="Search user groups"
            />
          }
          items={filteredGroups}
          columnDefinitions={[
            {
              id: 'name',
              header: 'Group name',
              cell: (g) => (
                <button
                  type="button"
                  className="sim-underlined-link"
                  onClick={() => navigate(`/iam/groups/${encodeURIComponent(g.groupName)}`)}
                >
                  {g.groupName}
                </button>
              ),
            },
            { id: 'users', header: 'Users', cell: (g) => String(g.userCount) },
            {
              id: 'permissions',
              header: 'Permissions',
              cell: (g) =>
                g.attachedPolicyCount > 0 ? `${g.attachedPolicyCount} attached` : 'None',
            },
            { id: 'created', header: 'Creation time', cell: (g) => formatIamDate(g.createDate) },
          ]}
          empty={
            <Box textAlign="center" color="inherit" padding="l">
              <b>No resources to display</b>
            </Box>
          }
        />
      </SpaceBetween>
    </ContentLayout>
  );
}
