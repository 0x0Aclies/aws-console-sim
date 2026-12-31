import { useCallback, useEffect, useRef, useState } from 'react';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import KeyValuePairs from '@cloudscape-design/components/key-value-pairs';
import Select from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Table from '@cloudscape-design/components/table';
import Tabs from '@cloudscape-design/components/tabs';
import TextFilter from '@cloudscape-design/components/text-filter';
import { useNavigate, useParams } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type { AccessDeniedDetail, IamPolicy, IamUser } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import JsonPolicyEditor from '../../components/JsonPolicyEditor';
import { useConsole } from '../../state/ConsoleContext';
import { getErrorMessage } from './iamUtils';

export default function IamUsersPage() {
  const { username } = useParams();
  const navigate = useNavigate();
  const { activePrincipal, addFlash, refreshNonce, bumpRefresh } = useConsole();

  const reqRef = useRef(0);
  const detailReqRef = useRef(0);

  const [users, setUsers] = useState<IamUser[]>([]);
  const [selectedUsers, setSelectedUsers] = useState<IamUser[]>([]);
  const [policies, setPolicies] = useState<IamPolicy[]>([]);
  const [detail, setDetail] = useState<IamUser | null>(null);
  const [filter, setFilter] = useState('');
  const [loading, setLoading] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);

  const [attachArn, setAttachArn] = useState('');
  const [boundaryArn, setBoundaryArn] = useState('');
  const [inlineName, setInlineName] = useState('CustomInlinePolicy');
  const [inlineJson, setInlineJson] = useState(
    JSON.stringify(
      {
        Version: '2012-10-17',
        Statement: [{ Effect: 'Allow', Action: 's3:ListAllMyBuckets', Resource: '*' }],
      },
      null,
      2
    )
  );
  const [newKeyResult, setNewKeyResult] = useState<{ accessKeyId: string; secretAccessKey: string } | null>(null);

  const loadList = useCallback(async () => {
    const reqId = ++reqRef.current;
    setLoading(true);
    setDenied(null);
    try {
      const [uRes, pRes] = await Promise.all([
        api.get<{ users: IamUser[] }>('/api/services/iam/users'),
        api.get<{ policies: IamPolicy[] }>('/api/services/iam/policies?scope=All'),
      ]);
      if (reqId !== reqRef.current) return;
      setUsers(uRes.users);
      setPolicies(pRes.policies);
    } catch (e: unknown) {
      if (reqId !== reqRef.current) return;
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else addFlash({ type: 'error', content: getErrorMessage(e, 'Failed to load IAM users.') });
    } finally {
      if (reqId === reqRef.current) setLoading(false);
    }
  }, [addFlash]);

  const loadDetail = useCallback(
    async (uname: string) => {
      const reqId = ++detailReqRef.current;
      setLoading(true);
      setDenied(null);
      try {
        const d = await api.get<IamUser>(`/api/services/iam/users/${encodeURIComponent(uname)}`);
        if (reqId !== detailReqRef.current) return;
        setDetail(d);
        setBoundaryArn(d.permissionsBoundary || '');
        if (d.inlinePolicies && d.inlinePolicies.length > 0) {
          setInlineName(d.inlinePolicies[0].policyName);
          setInlineJson(JSON.stringify(d.inlinePolicies[0].document, null, 2));
        }
      } catch (e: unknown) {
        if (reqId !== detailReqRef.current) return;
        if (e instanceof ApiError && e.denied) setDenied(e.denied);
        else addFlash({ type: 'error', content: getErrorMessage(e, `Failed to load user ${uname}.`) });
      } finally {
        if (reqId === detailReqRef.current) setLoading(false);
      }
    },
    [addFlash]
  );

  useEffect(() => {
    setDenied(null);
    setSelectedUsers([]);
    setDetail(null);
    setNewKeyResult(null);
    setAttachArn('');
    setBoundaryArn('');
    setUsers([]);
    setPolicies([]);
  }, [activePrincipal.arn]);

  useEffect(() => {
    loadList();
  }, [refreshNonce, activePrincipal.arn, loadList]);

  useEffect(() => {
    setNewKeyResult(null);
    setAttachArn('');
    setBoundaryArn('');
  }, [username]);

  useEffect(() => {
    if (username) {
      loadDetail(username);
    } else {
      detailReqRef.current += 1;
      setDetail(null);
    }
  }, [username, refreshNonce, activePrincipal.arn, loadDetail]);

  const handleDelete = async (uname: string) => {
    try {
      await api.delete(`/api/services/iam/users/${encodeURIComponent(uname)}`);
      addFlash({ type: 'success', content: `Deleted user ${uname}.` });
      navigate('/iam/users');
      bumpRefresh();
    } catch (e: unknown) {
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else addFlash({ type: 'error', content: getErrorMessage(e, `Failed to delete user ${uname}.`) });
    }
  };

  if (username && detail) {
    const polOptions = policies.map((p) => ({
      label: p.policyName,
      value: p.arn,
      description: p.isAwsManaged ? 'AWS managed' : 'Customer managed',
    }));

    return (
      <ContentLayout
        header={
          <Header
            variant="h1"
            actions={
              <SpaceBetween direction="horizontal" size="xs">
                <Button onClick={() => navigate('/iam/users')}>Back to Users</Button>
                <Button onClick={() => handleDelete(detail.userName)}>Delete User</Button>
              </SpaceBetween>
            }
          >
            {detail.userName}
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
                { label: 'User ID', value: detail.userId },
                { label: 'Permissions Boundary', value: detail.permissionsBoundary || 'None' },
              ]}
            />
          </Container>
          <Tabs
            tabs={[
              {
                id: 'permissions',
                label: 'Permissions',
                content: (
                  <SpaceBetween size="l">
                    <Container
                      header={<Header variant="h2">Attached Managed Policies</Header>}
                    >
                      <SpaceBetween size="s">
                        <div style={{ display: 'flex', gap: 8, alignItems: 'flex-end' }}>
                          <div style={{ flex: 1 }}>
                            <FormField label="Attach managed policy">
                              <Select
                                selectedOption={polOptions.find((o) => o.value === attachArn) || null}
                                onChange={({ detail: s }) => setAttachArn(s.selectedOption.value || '')}
                                options={polOptions}
                                filteringType="auto"
                                placeholder="Choose policy"
                              />
                            </FormField>
                          </div>
                          <Button
                            disabled={!attachArn}
                            onClick={async () => {
                              setDenied(null);
                              try {
                                await api.post(`/api/services/iam/users/${encodeURIComponent(detail.userName)}/policies/attach`, {
                                  policyArn: attachArn,
                                });
                                addFlash({ type: 'success', content: 'Policy attached.' });
                                loadDetail(detail.userName);
                              } catch (e: unknown) {
                                if (e instanceof ApiError && e.denied) setDenied(e.denied);
                                else addFlash({ type: 'error', content: getErrorMessage(e, 'Failed to attach policy.') });
                              }
                            }}
                          >
                            Attach
                          </Button>
                        </div>
                        <Table
                          items={detail.attachedPolicies}
                          columnDefinitions={[
                            { id: 'name', header: 'Policy Name', cell: (p) => p.PolicyName },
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
                                      await api.post(`/api/services/iam/users/${encodeURIComponent(detail.userName)}/policies/detach`, {
                                        policyArn: p.PolicyArn,
                                      });
                                      addFlash({ type: 'success', content: `Detached ${p.PolicyName}.` });
                                      loadDetail(detail.userName);
                                    } catch (e: unknown) {
                                      if (e instanceof ApiError && e.denied) setDenied(e.denied);
                                      else addFlash({ type: 'error', content: getErrorMessage(e, 'Failed to detach policy.') });
                                    }
                                  }}
                                >
                                  Detach
                                </Button>
                              ),
                            },
                          ]}
                          empty="No managed policies attached."
                        />
                      </SpaceBetween>
                    </Container>

                    <Container header={<Header variant="h2">Inline Policies (JSON)</Header>}>
                      <SpaceBetween size="s">
                        {(detail.inlinePolicies || []).length > 0 && (
                          <SpaceBetween direction="horizontal" size="xs">
                            {(detail.inlinePolicies || []).map((ip) => (
                              <Button
                                key={ip.policyName}
                                onClick={() => {
                                  setInlineName(ip.policyName);
                                  setInlineJson(JSON.stringify(ip.document, null, 2));
                                }}
                              >
                                Load: {ip.policyName}
                              </Button>
                            ))}
                          </SpaceBetween>
                        )}
                        <FormField label="Inline policy name">
                          <Input value={inlineName} onChange={({ detail: s }) => setInlineName(s.value)} />
                        </FormField>
                        <JsonPolicyEditor value={inlineJson} onChange={setInlineJson} height="240px" />
                        <Button
                          variant="primary"
                          onClick={async () => {
                            setDenied(null);
                            try {
                              const doc = JSON.parse(inlineJson);
                              await api.put(`/api/services/iam/users/${encodeURIComponent(detail.userName)}/inline-policies`, {
                                policyName: inlineName,
                                document: doc,
                              });
                              addFlash({ type: 'success', content: `Saved inline policy ${inlineName}.` });
                              loadDetail(detail.userName);
                            } catch (e: unknown) {
                              if (e instanceof ApiError && e.denied) setDenied(e.denied);
                              else addFlash({ type: 'error', content: getErrorMessage(e, 'Failed to save inline policy.') });
                            }
                          }}
                        >
                          Save Inline Policy
                        </Button>
                      </SpaceBetween>
                    </Container>

                    <Container header={<Header variant="h2">Permissions Boundary</Header>}>
                      <SpaceBetween size="s">
                        <FormField label="Boundary policy ARN (leave blank to clear)">
                          <Select
                            selectedOption={
                              boundaryArn
                                ? polOptions.find((o) => o.value === boundaryArn) || { label: boundaryArn, value: boundaryArn }
                                : { label: 'None (Remove boundary)', value: '' }
                            }
                            onChange={({ detail: s }) => setBoundaryArn(s.selectedOption.value || '')}
                            options={[{ label: 'None (Remove boundary)', value: '' }, ...polOptions]}
                            filteringType="auto"
                          />
                        </FormField>
                        <Button
                          onClick={async () => {
                            setDenied(null);
                            try {
                              await api.put(`/api/services/iam/users/${encodeURIComponent(detail.userName)}/boundary`, {
                                permissionsBoundaryArn: boundaryArn || null,
                              });
                              addFlash({ type: 'success', content: 'Updated permissions boundary.' });
                              loadDetail(detail.userName);
                            } catch (e: unknown) {
                              if (e instanceof ApiError && e.denied) setDenied(e.denied);
                              else addFlash({ type: 'error', content: getErrorMessage(e, 'Failed to update permissions boundary.') });
                            }
                          }}
                        >
                          Update Boundary
                        </Button>
                      </SpaceBetween>
                    </Container>
                  </SpaceBetween>
                ),
              },
              {
                id: 'creds',
                label: 'Security Credentials',
                content: (
                  <Container
                    header={
                      <Header
                        variant="h2"
                        actions={
                          <Button
                            onClick={async () => {
                              setDenied(null);
                              try {
                                const k = await api.post<{ accessKeyId: string; secretAccessKey: string }>(
                                  `/api/services/iam/users/${encodeURIComponent(detail.userName)}/access-keys`
                                );
                                setNewKeyResult(k);
                                loadDetail(detail.userName);
                              } catch (e: unknown) {
                                if (e instanceof ApiError && e.denied) setDenied(e.denied);
                                else addFlash({ type: 'error', content: getErrorMessage(e, 'Failed to create access key.') });
                              }
                            }}
                          >
                            Create Access Key
                          </Button>
                        }
                      >
                        Synthetic Access Keys (for CLI IAM testing)
                      </Header>
                    }
                  >
                    <SpaceBetween size="s">
                      {newKeyResult && (
                        <Box padding="s">
                          <pre className="sim-code-block">
                            {`AWS_ACCESS_KEY_ID=${newKeyResult.accessKeyId}\nAWS_SECRET_ACCESS_KEY=${newKeyResult.secretAccessKey}`}
                          </pre>
                        </Box>
                      )}
                      <Table
                        items={detail.accessKeys}
                        columnDefinitions={[
                          { id: 'id', header: 'Access Key ID', cell: (k) => <code>{k.accessKeyId}</code> },
                          { id: 'status', header: 'Status', cell: (k) => k.status },
                          { id: 'created', header: 'Created', cell: (k) => k.createDate },
                        ]}
                        empty="No access keys created."
                      />
                    </SpaceBetween>
                  </Container>
                ),
              },
            ]}
          />
        </SpaceBetween>
      </ContentLayout>
    );
  }

  const filtered = users.filter((u) => u.userName.toLowerCase().includes(filter.toLowerCase()));
  const activeListUser = selectedUsers[0] || null;

  return (
    <ContentLayout
      header={
        <Header variant="h1">
          Users
        </Header>
      }
    >
      <SpaceBetween size="m">
        {denied && <AccessDeniedAlert denied={denied} />}
        <Table
          selectionType="multi"
          selectedItems={selectedUsers}
          onSelectionChange={({ detail: d }) => setSelectedUsers(d.selectedItems)}
          trackBy="userName"
          loading={loading}
          header={
            <Header
              variant="h2"
              counter={selectedUsers.length ? `(${selectedUsers.length}/${users.length})` : `(${users.length})`}
              actions={
                <SpaceBetween direction="horizontal" size="xs">
                  <Button iconName="refresh" ariaLabel="Refresh users" onClick={loadList} />
                  <Button
                    disabled={selectedUsers.length !== 1}
                    onClick={() => activeListUser && handleDelete(activeListUser.userName)}
                  >
                    Delete
                  </Button>
                  <Button variant="primary" onClick={() => navigate('/iam/users/create')}>
                    Create user
                  </Button>
                </SpaceBetween>
              }
            >
              Users
            </Header>
          }
          filter={
            <TextFilter
              filteringText={filter}
              onChange={({ detail: d }) => setFilter(d.filteringText)}
              filteringPlaceholder="Find users"
            />
          }
          items={filtered}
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
            {
              id: 'policies',
              header: 'Policies',
              cell: (u) => `${u.attachedPolicies.length} managed / ${u.inlinePolicyNames?.length || 0} inline`,
            },
            {
              id: 'boundary',
              header: 'Boundary',
              cell: (u) => (u.permissionsBoundary ? u.permissionsBoundary.split('/').pop() : 'None'),
            },
          ]}
          empty="No IAM users found."
        />
        {activeListUser && (
          <Container
            header={
              <Header
                variant="h2"
                actions={
                  <Button variant="primary" onClick={() => navigate(`/iam/users/${encodeURIComponent(activeListUser.userName)}`)}>
                    Open user details
                  </Button>
                }
              >
                {activeListUser.userName}
              </Header>
            }
          >
            <KeyValuePairs
              columns={3}
              items={[
                { label: 'ARN', value: <code>{activeListUser.arn}</code> },
                { label: 'Attached policies', value: activeListUser.attachedPolicies.map((p) => p.PolicyName).join(', ') || 'None' },
                { label: 'Permissions boundary', value: activeListUser.permissionsBoundary || 'None' },
              ]}
            />
          </Container>
        )}
      </SpaceBetween>
    </ContentLayout>
  );
}
