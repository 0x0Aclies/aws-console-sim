import { useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Checkbox from '@cloudscape-design/components/checkbox';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import KeyValuePairs from '@cloudscape-design/components/key-value-pairs';
import Link from '@cloudscape-design/components/link';
import Modal from '@cloudscape-design/components/modal';
import Select from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table from '@cloudscape-design/components/table';
import Tabs from '@cloudscape-design/components/tabs';
import TextFilter from '@cloudscape-design/components/text-filter';
import { useNavigate, useParams } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type {
  AccessDeniedDetail,
  CognitoAppClient,
  CognitoAppClientCreated,
  CognitoAuthResult,
  CognitoGroup,
  CognitoUser,
  CognitoUserPool,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';

const AUTH_FLOW_OPTIONS = [
  { label: 'ADMIN_USER_PASSWORD_AUTH', value: 'ADMIN_USER_PASSWORD_AUTH' },
  { label: 'USER_PASSWORD_AUTH', value: 'USER_PASSWORD_AUTH' },
];

function fmtDate(iso: string | null): string {
  if (!iso) return '—';
  try {
    return new Date(iso).toLocaleString();
  } catch {
    return iso;
  }
}

function getErrorMessage(err: unknown, fallback = 'Operation failed.'): string {
  if (err instanceof Error && err.message) return err.message;
  return fallback;
}

export default function CognitoPage() {
  const { poolId } = useParams<{ poolId?: string }>();
  const navigate = useNavigate();
  const { region, activePrincipal, refreshNonce, bumpRefresh, addFlash } = useConsole();

  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [pools, setPools] = useState<CognitoUserPool[]>([]);
  const [selectedPools, setSelectedPools] = useState<CognitoUserPool[]>([]);
  const [filter, setFilter] = useState('');
  const [loading, setLoading] = useState(false);

  // Pool detail state
  const [poolDetail, setPoolDetail] = useState<CognitoUserPool | null>(null);
  const [users, setUsers] = useState<CognitoUser[]>([]);
  const [selectedUsers, setSelectedUsers] = useState<CognitoUser[]>([]);
  const [groups, setGroups] = useState<CognitoGroup[]>([]);
  const [selectedGroups, setSelectedGroups] = useState<CognitoGroup[]>([]);
  const [clients, setClients] = useState<CognitoAppClient[]>([]);
  const [selectedClients, setSelectedClients] = useState<CognitoAppClient[]>([]);
  const [activeTab, setActiveTab] = useState('users');
  const [loadingDetail, setLoadingDetail] = useState(false);
  const listReqIdRef = useRef(0);
  const detailReqIdRef = useRef(0);
  const actionCtxRef = useRef(0);
  const authReqIdRef = useRef(0);

  // Delete pool modal
  const [deletePoolOpen, setDeletePoolOpen] = useState(false);
  const [poolsToDelete, setPoolsToDelete] = useState<CognitoUserPool[]>([]);

  // Create user modal (sensitive temp password cleared immediately on submit/close/context change!)
  const [createUserOpen, setCreateUserOpen] = useState(false);
  const [newUsername, setNewUsername] = useState('');
  const [newUserEmail, setNewUserEmail] = useState('');
  const [newUserEmailVerified, setNewUserEmailVerified] = useState(true);
  const [newUserTempPass, setNewUserTempPass] = useState('');
  const [newUserPermanent, setNewUserPermanent] = useState(false);

  // Set permanent password modal (sensitive password cleared immediately!)
  const [setPassOpen, setSetPassOpen] = useState(false);
  const [targetPassUsername, setTargetPassUsername] = useState('');
  const [newPassValue, setNewPassValue] = useState('');
  const [newPassPermanent, setNewPassPermanent] = useState(true);

  // Groups modals
  const [createGroupOpen, setCreateGroupOpen] = useState(false);
  const [newGroupName, setNewGroupName] = useState('');
  const [newGroupDesc, setNewGroupDesc] = useState('');
  const [newGroupPrecedence, setNewGroupPrecedence] = useState('');
  const [memberModalOpen, setMemberModalOpen] = useState(false);
  const [memberAction, setMemberAction] = useState<'add' | 'remove'>('add');
  const [memberGroup, setMemberGroup] = useState('');
  const [memberUsername, setMemberUsername] = useState('');

  // App client modal (one-time secret display, cleared on close/context change!)
  const [createClientOpen, setCreateClientOpen] = useState(false);
  const [newClientName, setNewClientName] = useState('');
  const [newClientGenSecret, setNewClientGenSecret] = useState(false);
  const [createdClientSecret, setCreatedClientSecret] = useState<{
    clientName: string;
    clientId: string;
    clientSecret: string;
  } | null>(null);

  // Test sign-in tab (password & decoded claims cleared on submit/switch/context change!)
  const [authClientId, setAuthClientId] = useState('');
  const [authFlow, setAuthFlow] = useState('ADMIN_USER_PASSWORD_AUTH');
  const [authUsername, setAuthUsername] = useState('');
  const [authPassword, setAuthPassword] = useState('');
  const [authLoading, setAuthLoading] = useState(false);
  const [authResult, setAuthResult] = useState<CognitoAuthResult | null>(null);
  const [authError, setAuthError] = useState<string | null>(null);

  const [submitting, setSubmitting] = useState(false);

  const clearAllSecrets = () => {
    setNewUserTempPass('');
    setNewPassValue('');
    setCreatedClientSecret(null);
    setAuthPassword('');
    setAuthResult(null);
    setAuthError(null);
  };

  const closeCreateUserModal = () => {
    setCreateUserOpen(false);
    setNewUsername('');
    setNewUserEmail('');
    setNewUserTempPass('');
    setNewUserPermanent(false);
  };

  const closeSetPassModal = () => {
    setSetPassOpen(false);
    setTargetPassUsername('');
    setNewPassValue('');
    setNewPassPermanent(true);
  };

  const closeCreateClientModal = () => {
    setCreateClientOpen(false);
    setNewClientName('');
    setNewClientGenSecret(false);
    setCreatedClientSecret(null);
  };

  const loadPools = async () => {
    const reqId = ++listReqIdRef.current;
    setLoading(true);
    setDenied(null);
    try {
      const res = await api.get<{ userPools: CognitoUserPool[] }>('/api/services/cognito/pools');
      if (reqId !== listReqIdRef.current) return;
      setPools(res.userPools);
      setSelectedPools((prev) =>
        prev
          .map((p) => res.userPools.find((x) => x.id === p.id))
          .filter((x): x is CognitoUserPool => Boolean(x))
      );
    } catch (e: unknown) {
      if (reqId !== listReqIdRef.current) return;
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else addFlash({ type: 'error', header: 'Failed to load user pools', content: getErrorMessage(e) });
    } finally {
      if (reqId === listReqIdRef.current) setLoading(false);
    }
  };

  const loadPoolDetail = async (id: string) => {
    const reqId = ++detailReqIdRef.current;
    const enc = encodeURIComponent(id);
    setLoadingDetail(true);
    setDenied(null);
    try {
      const [meta, usersRes, groupsRes, clientsRes] = await Promise.all([
        api.get<CognitoUserPool>(`/api/services/cognito/pools/${enc}`),
        api.get<{ users: CognitoUser[] }>(`/api/services/cognito/pools/${enc}/users`),
        api.get<{ groups: CognitoGroup[] }>(`/api/services/cognito/pools/${enc}/groups`),
        api.get<{ clients: CognitoAppClient[] }>(`/api/services/cognito/pools/${enc}/clients`),
      ]);
      if (reqId !== detailReqIdRef.current) return;
      setPoolDetail(meta);
      setUsers(usersRes.users);
      setGroups(groupsRes.groups);
      setClients(clientsRes.clients);
      setSelectedUsers([]);
      setSelectedGroups([]);
      setSelectedClients([]);
      setAuthClientId((prev) =>
        prev && clientsRes.clients.some((c) => c.clientId === prev)
          ? prev
          : clientsRes.clients[0]?.clientId || ''
      );
    } catch (e: unknown) {
      if (reqId !== detailReqIdRef.current) return;
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else addFlash({ type: 'error', header: 'Failed to load user pool', content: getErrorMessage(e) });
    } finally {
      if (reqId === detailReqIdRef.current) setLoadingDetail(false);
    }
  };

  useEffect(() => {
    actionCtxRef.current += 1;
    authReqIdRef.current += 1;
    clearAllSecrets();
    setDeletePoolOpen(false);
    setCreateUserOpen(false);
    setSetPassOpen(false);
    setCreateGroupOpen(false);
    setMemberModalOpen(false);
    setCreateClientOpen(false);
    setDenied(null);
    setPoolDetail(null);
    setUsers([]);
    setGroups([]);
    setClients([]);
    setAuthLoading(false);
    if (poolId) {
      setActiveTab('users');
      loadPoolDetail(poolId);
    } else {
      loadPools();
    }
    return () => {
      listReqIdRef.current += 1;
      detailReqIdRef.current += 1;
    };
  }, [poolId, region, activePrincipal.arn, refreshNonce]);

  // Clear auth secrets / claims when leaving Test Sign-in tab or switching tabs
  useEffect(() => {
    authReqIdRef.current += 1;
    setAuthPassword('');
    setAuthResult(null);
    setAuthError(null);
    setAuthLoading(false);
    setCreatedClientSecret(null);
  }, [activeTab]);

  // Clear auth password / claims when sign-in parameters change
  useEffect(() => {
    authReqIdRef.current += 1;
    setAuthPassword('');
    setAuthResult(null);
    setAuthError(null);
    setAuthLoading(false);
  }, [authClientId, authFlow, authUsername]);

  const filteredPools = useMemo(() => {
    const q = filter.trim().toLowerCase();
    if (!q) return pools;
    return pools.filter(
      (p) => p.name.toLowerCase().includes(q) || p.id.toLowerCase().includes(q)
    );
  }, [pools, filter]);

  const handleDeletePools = async () => {
    if (poolsToDelete.length === 0) return;
    setSubmitting(true);
    setDenied(null);
    let deleted = 0;
    try {
      for (const p of poolsToDelete) {
        await api.delete(`/api/services/cognito/pools/${encodeURIComponent(p.id)}`);
        deleted += 1;
      }
      addFlash({
        type: 'success',
        content: `Deleted ${deleted} user pool${deleted === 1 ? '' : 's'}.`,
      });
      setDeletePoolOpen(false);
      setPoolsToDelete([]);
      setSelectedPools([]);
      if (poolId) navigate('/cognito/user-pools');
      else bumpRefresh();
    } catch (e: unknown) {
      if (e instanceof ApiError && e.denied) {
        setDeletePoolOpen(false);
        setDenied(e.denied);
      } else {
        addFlash({ type: 'error', header: 'Delete user pool failed', content: getErrorMessage(e) });
      }
      if (deleted > 0) bumpRefresh();
    } finally {
      setSubmitting(false);
    }
  };

  const handleCreateUser = async () => {
    if (!poolId || !newUsername.trim()) {
      addFlash({ type: 'error', content: 'Username is required.' });
      return;
    }
    const tempPassToSend = newUserTempPass;
    setNewUserTempPass(''); // Clear immediately from state
    setSubmitting(true);
    setDenied(null);
    try {
      const payload: Record<string, unknown> = {
        username: newUsername.trim(),
        emailVerified: newUserEmailVerified,
        permanent: Boolean(tempPassToSend && newUserPermanent),
      };
      if (newUserEmail.trim()) payload.email = newUserEmail.trim();
      if (tempPassToSend) payload.temporaryPassword = tempPassToSend;
      await api.post(`/api/services/cognito/pools/${encodeURIComponent(poolId)}/users`, payload);
      addFlash({ type: 'success', content: `Created user ${newUsername.trim()}.` });
      closeCreateUserModal();
      await loadPoolDetail(poolId);
    } catch (e: unknown) {
      if (e instanceof ApiError && e.denied) {
        closeCreateUserModal();
        setDenied(e.denied);
      } else {
        addFlash({ type: 'error', header: 'Create user failed', content: getErrorMessage(e) });
      }
    } finally {
      setSubmitting(false);
    }
  };

  const handleSetPassword = async () => {
    if (!poolId || !targetPassUsername || !newPassValue) {
      addFlash({ type: 'error', content: 'Password is required.' });
      return;
    }
    const passToSend = newPassValue;
    setNewPassValue(''); // Clear immediately from state
    setSubmitting(true);
    setDenied(null);
    try {
      await api.post(
        `/api/services/cognito/pools/${encodeURIComponent(poolId)}/users/${encodeURIComponent(targetPassUsername)}/password`,
        { password: passToSend, permanent: newPassPermanent }
      );
      addFlash({
        type: 'success',
        content: `Updated ${newPassPermanent ? 'permanent' : 'temporary'} password for ${targetPassUsername}.`,
      });
      closeSetPassModal();
      await loadPoolDetail(poolId);
    } catch (e: unknown) {
      if (e instanceof ApiError && e.denied) {
        closeSetPassModal();
        setDenied(e.denied);
      } else {
        addFlash({ type: 'error', header: 'Set password failed', content: getErrorMessage(e) });
      }
    } finally {
      setSubmitting(false);
    }
  };

  const handleDeleteUser = async (user: CognitoUser) => {
    if (!poolId) return;
    setDenied(null);
    try {
      await api.delete(
        `/api/services/cognito/pools/${encodeURIComponent(poolId)}/users/${encodeURIComponent(user.username)}`
      );
      addFlash({ type: 'success', content: `Deleted user ${user.username}.` });
      await loadPoolDetail(poolId);
    } catch (e: unknown) {
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else addFlash({ type: 'error', header: 'Delete user failed', content: getErrorMessage(e) });
    }
  };

  const handleCreateGroup = async () => {
    if (!poolId || !newGroupName.trim()) {
      addFlash({ type: 'error', content: 'Group name is required.' });
      return;
    }
    setSubmitting(true);
    setDenied(null);
    try {
      const payload: Record<string, unknown> = {
        groupName: newGroupName.trim(),
        description: newGroupDesc.trim(),
      };
      if (newGroupPrecedence.trim()) payload.precedence = Number(newGroupPrecedence);
      await api.post(`/api/services/cognito/pools/${encodeURIComponent(poolId)}/groups`, payload);
      addFlash({ type: 'success', content: `Created group ${newGroupName.trim()}.` });
      setCreateGroupOpen(false);
      setNewGroupName('');
      setNewGroupDesc('');
      setNewGroupPrecedence('');
      await loadPoolDetail(poolId);
    } catch (e: unknown) {
      if (e instanceof ApiError && e.denied) {
        setCreateGroupOpen(false);
        setDenied(e.denied);
      } else {
        addFlash({ type: 'error', header: 'Create group failed', content: getErrorMessage(e) });
      }
    } finally {
      setSubmitting(false);
    }
  };

  const handleDeleteGroup = async (group: CognitoGroup) => {
    if (!poolId) return;
    setDenied(null);
    try {
      await api.delete(
        `/api/services/cognito/pools/${encodeURIComponent(poolId)}/groups/${encodeURIComponent(group.groupName)}`
      );
      addFlash({ type: 'success', content: `Deleted group ${group.groupName}.` });
      await loadPoolDetail(poolId);
    } catch (e: unknown) {
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else addFlash({ type: 'error', header: 'Delete group failed', content: getErrorMessage(e) });
    }
  };

  const handleGroupMember = async () => {
    if (!poolId || !memberGroup.trim() || !memberUsername.trim()) {
      addFlash({ type: 'error', content: 'Group name and username are required.' });
      return;
    }
    setSubmitting(true);
    setDenied(null);
    try {
      const encPool = encodeURIComponent(poolId);
      const encGroup = encodeURIComponent(memberGroup.trim());
      if (memberAction === 'add') {
        await api.post(`/api/services/cognito/pools/${encPool}/groups/${encGroup}/users`, {
          username: memberUsername.trim(),
        });
        addFlash({
          type: 'success',
          content: `Added ${memberUsername.trim()} to ${memberGroup.trim()}.`,
        });
      } else {
        await api.delete(
          `/api/services/cognito/pools/${encPool}/groups/${encGroup}/users/${encodeURIComponent(memberUsername.trim())}`
        );
        addFlash({
          type: 'success',
          content: `Removed ${memberUsername.trim()} from ${memberGroup.trim()}.`,
        });
      }
      setMemberModalOpen(false);
    } catch (e: unknown) {
      if (e instanceof ApiError && e.denied) {
        setMemberModalOpen(false);
        setDenied(e.denied);
      } else {
        addFlash({ type: 'error', header: 'Group membership update failed', content: getErrorMessage(e) });
      }
    } finally {
      setSubmitting(false);
    }
  };

  const handleCreateClient = async () => {
    if (!poolId || !newClientName.trim()) {
      addFlash({ type: 'error', content: 'App client name is required.' });
      return;
    }
    const ctxToken = actionCtxRef.current;
    setSubmitting(true);
    setDenied(null);
    try {
      const created = await api.post<CognitoAppClientCreated>(
        `/api/services/cognito/pools/${encodeURIComponent(poolId)}/clients`,
        {
          clientName: newClientName.trim(),
          generateSecret: newClientGenSecret,
        }
      );
      if (ctxToken !== actionCtxRef.current) return;
      addFlash({
        type: 'success',
        content: `Created app client ${created.clientName} (${created.clientId}).`,
      });
      await loadPoolDetail(poolId);
      if (ctxToken !== actionCtxRef.current) return;
      if (created.clientSecret) {
        setCreatedClientSecret({
          clientName: created.clientName,
          clientId: created.clientId,
          clientSecret: created.clientSecret,
        });
      } else {
        closeCreateClientModal();
      }
    } catch (e: unknown) {
      if (ctxToken !== actionCtxRef.current) return;
      if (e instanceof ApiError && e.denied) {
        closeCreateClientModal();
        setDenied(e.denied);
      } else {
        addFlash({ type: 'error', header: 'Create app client failed', content: getErrorMessage(e) });
      }
    } finally {
      if (ctxToken === actionCtxRef.current) setSubmitting(false);
    }
  };

  const handleDeleteClient = async (client: CognitoAppClient) => {
    if (!poolId) return;
    setDenied(null);
    try {
      await api.delete(
        `/api/services/cognito/pools/${encodeURIComponent(poolId)}/clients/${encodeURIComponent(client.clientId)}`
      );
      addFlash({ type: 'success', content: `Deleted app client ${client.clientName}.` });
      await loadPoolDetail(poolId);
    } catch (e: unknown) {
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else addFlash({ type: 'error', header: 'Delete app client failed', content: getErrorMessage(e) });
    }
  };

  const handleTestAuth = async () => {
    if (!poolId || !authClientId.trim() || !authUsername.trim() || !authPassword) {
      addFlash({
        type: 'error',
        content: 'App client ID, username, and password are required.',
      });
      return;
    }
    const ctxToken = actionCtxRef.current;
    const reqId = ++authReqIdRef.current;
    const passwordToSend = authPassword;
    setAuthPassword(''); // Clear password immediately upon submit!
    setAuthResult(null);
    setAuthError(null);
    setAuthLoading(true);
    setDenied(null);
    try {
      const res = await api.post<CognitoAuthResult>(
        `/api/services/cognito/pools/${encodeURIComponent(poolId)}/auth`,
        {
          clientId: authClientId.trim(),
          username: authUsername.trim(),
          password: passwordToSend,
          authFlow,
        }
      );
      if (ctxToken !== actionCtxRef.current || reqId !== authReqIdRef.current) return;
      setAuthResult(res);
    } catch (e: unknown) {
      if (ctxToken !== actionCtxRef.current || reqId !== authReqIdRef.current) return;
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else setAuthError(getErrorMessage(e));
    } finally {
      if (ctxToken === actionCtxRef.current && reqId === authReqIdRef.current) {
        setAuthLoading(false);
      }
    }
  };

  if (poolId) {
    const idGroups = authResult?.idTokenClaims?.['cognito:groups'];
    return (
      <ContentLayout
        header={
          <Header
            variant="h1"
            description={`Region: ${region} • Pool ID: ${poolId}`}
            actions={
              <SpaceBetween direction="horizontal" size="xs">
                <Button onClick={() => navigate('/cognito/user-pools')}>User pools</Button>
                <Button onClick={() => loadPoolDetail(poolId)} loading={loadingDetail}>
                  Refresh
                </Button>
                <Button
                  disabled={!poolDetail}
                  onClick={() => {
                    if (poolDetail) {
                      setPoolsToDelete([poolDetail]);
                      setDeletePoolOpen(true);
                    }
                  }}
                >
                  Delete pool
                </Button>
              </SpaceBetween>
            }
          >
            <span className="sim-service-heading">
              <ServiceIcon serviceId="cognito" size={26} />
              <span>{poolDetail?.name || poolId}</span>
            </span>
          </Header>
        }
      >
        <SpaceBetween size="l">
          {denied && <AccessDeniedAlert denied={denied} />}

          {poolDetail && (
            <Container header={<Header variant="h2">User pool overview</Header>}>
              <KeyValuePairs
                columns={3}
                items={[
                  { label: 'User pool ID', value: <code>{poolDetail.id}</code> },
                  { label: 'ARN', value: <code>{poolDetail.arn}</code> },
                  { label: 'Status', value: poolDetail.status || 'Active' },
                  { label: 'MFA configuration', value: poolDetail.mfaConfiguration },
                  {
                    label: 'Auto-verified attributes',
                    value: poolDetail.autoVerifiedAttributes.join(', ') || 'None',
                  },
                  { label: 'Created', value: fmtDate(poolDetail.creationDate) },
                ]}
              />
            </Container>
          )}

          <Tabs
            activeTabId={activeTab}
            onChange={({ detail: d }) => setActiveTab(d.activeTabId)}
            tabs={[
              {
                id: 'users',
                label: `Users (${users.length})`,
                content: (
                  <Table
                    loading={loadingDetail}
                    selectionType="single"
                    selectedItems={selectedUsers}
                    onSelectionChange={({ detail: d }) => setSelectedUsers(d.selectedItems)}
                    trackBy="username"
                    items={users}
                    empty={
                      <Box textAlign="center" padding="m">
                        No users in this pool yet.
                      </Box>
                    }
                    header={
                      <Header
                        variant="h2"
                        counter={`(${users.length})`}
                        actions={
                          <SpaceBetween direction="horizontal" size="xs">
                            <Button
                              disabled={selectedUsers.length !== 1}
                              onClick={() => {
                                setTargetPassUsername(selectedUsers[0].username);
                                setNewPassValue('');
                                setNewPassPermanent(true);
                                setSetPassOpen(true);
                              }}
                            >
                              Set permanent password
                            </Button>
                            <Button
                              disabled={selectedUsers.length !== 1 || groups.length === 0}
                              onClick={() => {
                                setMemberAction('add');
                                setMemberUsername(selectedUsers[0].username);
                                setMemberGroup(groups[0]?.groupName || '');
                                setMemberModalOpen(true);
                              }}
                            >
                              Add to group
                            </Button>
                            <Button
                              disabled={selectedUsers.length !== 1}
                              onClick={() => handleDeleteUser(selectedUsers[0])}
                            >
                              Delete
                            </Button>
                            <Button
                              variant="primary"
                              onClick={() => {
                                setNewUserTempPass('');
                                setCreateUserOpen(true);
                              }}
                            >
                              Create user
                            </Button>
                          </SpaceBetween>
                        }
                      >
                        Users
                      </Header>
                    }
                    columnDefinitions={[
                      { id: 'username', header: 'Username', cell: (u) => <code>{u.username}</code> },
                      { id: 'email', header: 'Email', cell: (u) => u.email || '—' },
                      {
                        id: 'status',
                        header: 'Status',
                        cell: (u) => (
                          <StatusIndicator
                            type={
                              u.status === 'CONFIRMED'
                                ? 'success'
                                : u.status === 'FORCE_CHANGE_PASSWORD'
                                ? 'warning'
                                : 'info'
                            }
                          >
                            {u.status}
                          </StatusIndicator>
                        ),
                      },
                      {
                        id: 'groups',
                        header: 'Groups',
                        cell: () => (
                          <Box variant="small" color="text-body-secondary">
                            See Groups tab / Test Sign-in claims
                          </Box>
                        ),
                      },
                      { id: 'created', header: 'Created', cell: (u) => fmtDate(u.createDate) },
                    ]}
                  />
                ),
              },
              {
                id: 'groups',
                label: `Groups (${groups.length})`,
                content: (
                  <Table
                    loading={loadingDetail}
                    selectionType="single"
                    selectedItems={selectedGroups}
                    onSelectionChange={({ detail: d }) => setSelectedGroups(d.selectedItems)}
                    trackBy="groupName"
                    items={groups}
                    empty={
                      <Box textAlign="center" padding="m">
                        No groups in this pool yet.
                      </Box>
                    }
                    header={
                      <Header
                        variant="h2"
                        counter={`(${groups.length})`}
                        actions={
                          <SpaceBetween direction="horizontal" size="xs">
                            <Button
                              disabled={selectedGroups.length !== 1}
                              onClick={() => {
                                setMemberAction('add');
                                setMemberGroup(selectedGroups[0].groupName);
                                setMemberUsername(users[0]?.username || '');
                                setMemberModalOpen(true);
                              }}
                            >
                              Add user
                            </Button>
                            <Button
                              disabled={selectedGroups.length !== 1}
                              onClick={() => {
                                setMemberAction('remove');
                                setMemberGroup(selectedGroups[0].groupName);
                                setMemberUsername(users[0]?.username || '');
                                setMemberModalOpen(true);
                              }}
                            >
                              Remove user
                            </Button>
                            <Button
                              disabled={selectedGroups.length !== 1}
                              onClick={() => handleDeleteGroup(selectedGroups[0])}
                            >
                              Delete
                            </Button>
                            <Button variant="primary" onClick={() => setCreateGroupOpen(true)}>
                              Create group
                            </Button>
                          </SpaceBetween>
                        }
                      >
                        Groups
                      </Header>
                    }
                    columnDefinitions={[
                      { id: 'name', header: 'Group name', cell: (g) => <code>{g.groupName}</code> },
                      { id: 'desc', header: 'Description', cell: (g) => g.description || '—' },
                      {
                        id: 'prec',
                        header: 'Precedence',
                        cell: (g) => (g.precedence !== null ? g.precedence : '—'),
                      },
                      { id: 'created', header: 'Created', cell: (g) => fmtDate(g.creationDate) },
                    ]}
                  />
                ),
              },
              {
                id: 'clients',
                label: `App clients (${clients.length})`,
                content: (
                  <Table
                    loading={loadingDetail}
                    selectionType="single"
                    selectedItems={selectedClients}
                    onSelectionChange={({ detail: d }) => setSelectedClients(d.selectedItems)}
                    trackBy="clientId"
                    items={clients}
                    empty={
                      <Box textAlign="center" padding="m">
                        No app clients configured yet.
                      </Box>
                    }
                    header={
                      <Header
                        variant="h2"
                        counter={`(${clients.length})`}
                        actions={
                          <SpaceBetween direction="horizontal" size="xs">
                            <Button
                              disabled={selectedClients.length !== 1}
                              onClick={() => handleDeleteClient(selectedClients[0])}
                            >
                              Delete
                            </Button>
                            <Button
                              variant="primary"
                              onClick={() => {
                                setCreatedClientSecret(null);
                                setCreateClientOpen(true);
                              }}
                            >
                              Create app client
                            </Button>
                          </SpaceBetween>
                        }
                      >
                        App clients
                      </Header>
                    }
                    columnDefinitions={[
                      { id: 'name', header: 'Client name', cell: (c) => c.clientName },
                      { id: 'id', header: 'Client ID', cell: (c) => <code>{c.clientId}</code> },
                    ]}
                  />
                ),
              },
              {
                id: 'auth',
                label: 'Test Sign-in',
                content: (
                  <Container
                    header={
                      <Header
                        variant="h2"
                        description="Test authentication and inspect decoded JWT claims (passwords and claim previews are cleared on submit/switch)."
                      >
                        Test Sign-in
                      </Header>
                    }
                  >
                    <SpaceBetween size="m">
                      <FormField label="App client">
                        {clients.length > 0 ? (
                          <Select
                            selectedOption={
                              clients
                                .map((c) => ({
                                  label: `${c.clientName} (${c.clientId})`,
                                  value: c.clientId,
                                }))
                                .find((o) => o.value === authClientId) || null
                            }
                            onChange={({ detail: d }) => {
                              if (d.selectedOption.value) setAuthClientId(d.selectedOption.value);
                            }}
                            options={clients.map((c) => ({
                              label: `${c.clientName} (${c.clientId})`,
                              value: c.clientId,
                            }))}
                            placeholder="Select an app client"
                          />
                        ) : (
                          <Input
                            value={authClientId}
                            onChange={({ detail: d }) => setAuthClientId(d.value)}
                            placeholder="Create an app client first"
                          />
                        )}
                      </FormField>
                      <FormField label="Auth flow">
                        <Select
                          selectedOption={
                            AUTH_FLOW_OPTIONS.find((o) => o.value === authFlow) ||
                            AUTH_FLOW_OPTIONS[0]
                          }
                          onChange={({ detail: d }) => {
                            if (d.selectedOption.value) setAuthFlow(d.selectedOption.value);
                          }}
                          options={AUTH_FLOW_OPTIONS}
                        />
                      </FormField>
                      <FormField label="Username">
                        <Input
                          value={authUsername}
                          onChange={({ detail: d }) => setAuthUsername(d.value)}
                          placeholder="alice"
                        />
                      </FormField>
                      <FormField
                        label="Password"
                        description="Masked and cleared immediately upon submit."
                      >
                        <Input
                          type="password"
                          value={authPassword}
                          onChange={({ detail: d }) => setAuthPassword(d.value)}
                          autoComplete="off"
                          placeholder="Enter user password"
                        />
                      </FormField>
                      <SpaceBetween direction="horizontal" size="xs">
                        <Button
                          variant="primary"
                          loading={authLoading}
                          onClick={handleTestAuth}
                        >
                          Sign in &amp; inspect claims
                        </Button>
                        {authResult && (
                          <Button onClick={() => setAuthResult(null)}>Clear results</Button>
                        )}
                      </SpaceBetween>

                      {authError && (
                        <Alert type="error" header="Sign-in failed">
                          {authError}
                        </Alert>
                      )}

                      {authResult && !authResult.authenticated && (
                        <Alert
                          type="warning"
                          header={`Authentication challenge: ${authResult.challengeName || 'CHALLENGE_REQUIRED'}`}
                        >
                          <SpaceBetween size="xs">
                            <Box>
                              {authResult.challengeName === 'NEW_PASSWORD_REQUIRED'
                                ? 'This user has a temporary password and must set a permanent password (use the Users tab -> Set permanent password).'
                                : 'Complete the requested Cognito authentication challenge.'}
                            </Box>
                            {authResult.challengeParameters &&
                              Object.keys(authResult.challengeParameters).length > 0 && (
                                <pre className="sim-code-block">
                                  {JSON.stringify(authResult.challengeParameters, null, 2)}
                                </pre>
                              )}
                          </SpaceBetween>
                        </Alert>
                      )}

                      {authResult && authResult.authenticated && (
                        <SpaceBetween size="m">
                          <Alert type="success" header="Authenticated successfully">
                            Flow: <code>{authResult.authFlow}</code> • Token type:{' '}
                            <code>{authResult.tokenType || 'Bearer'}</code> • Expires in:{' '}
                            <code>{authResult.expiresIn ?? '—'}s</code>
                            {Array.isArray(idGroups) && idGroups.length > 0 && (
                              <>
                                {' '}
                                • Groups: <strong>{idGroups.join(', ')}</strong>
                              </>
                            )}
                          </Alert>
                          <Box>
                            <Box fontWeight="bold" fontSize="body-s" margin={{ bottom: 'xs' }}>
                              ID Token Claims (decoded preview — raw token not persisted)
                            </Box>
                            <pre className="sim-code-block">
                              {JSON.stringify(authResult.idTokenClaims || {}, null, 2)}
                            </pre>
                          </Box>
                          <Box>
                            <Box fontWeight="bold" fontSize="body-s" margin={{ bottom: 'xs' }}>
                              Access Token Claims (decoded preview — raw token not persisted)
                            </Box>
                            <pre className="sim-code-block">
                              {JSON.stringify(authResult.accessTokenClaims || {}, null, 2)}
                            </pre>
                          </Box>
                        </SpaceBetween>
                      )}
                    </SpaceBetween>
                  </Container>
                ),
              },
            ]}
          />
        </SpaceBetween>

        {/* Create User Modal */}
        <Modal
          visible={createUserOpen}
          onDismiss={closeCreateUserModal}
          header="Create user"
          footer={
            <Box float="right">
              <SpaceBetween direction="horizontal" size="xs">
                <Button onClick={closeCreateUserModal}>Cancel</Button>
                <Button variant="primary" loading={submitting} onClick={handleCreateUser}>
                  Create user
                </Button>
              </SpaceBetween>
            </Box>
          }
        >
          <SpaceBetween size="m">
            <FormField label="Username">
              <Input
                value={newUsername}
                onChange={({ detail: d }) => setNewUsername(d.value)}
                placeholder="alice"
              />
            </FormField>
            <FormField label="Email (optional)">
              <Input
                value={newUserEmail}
                onChange={({ detail: d }) => setNewUserEmail(d.value)}
                placeholder="alice@example.local"
              />
            </FormField>
            <Checkbox
              checked={newUserEmailVerified}
              onChange={({ detail: d }) => setNewUserEmailVerified(d.checked)}
            >
              Mark email as verified
            </Checkbox>
            <FormField
              label="Temporary password (optional)"
              description="Masked and cleared immediately on submit or close."
            >
              <Input
                type="password"
                value={newUserTempPass}
                onChange={({ detail: d }) => {
                  setNewUserTempPass(d.value);
                  if (!d.value) setNewUserPermanent(false);
                }}
                autoComplete="new-password"
              />
            </FormField>
            <Checkbox
              checked={newUserPermanent}
              disabled={!newUserTempPass}
              description={
                !newUserTempPass
                  ? 'Enter a password above to set it as permanent immediately.'
                  : undefined
              }
              onChange={({ detail: d }) => setNewUserPermanent(d.checked)}
            >
              Set as permanent password immediately (skip NEW_PASSWORD_REQUIRED)
            </Checkbox>
          </SpaceBetween>
        </Modal>

        {/* Set Password Modal */}
        <Modal
          visible={setPassOpen}
          onDismiss={closeSetPassModal}
          header={`Set password for ${targetPassUsername}`}
          footer={
            <Box float="right">
              <SpaceBetween direction="horizontal" size="xs">
                <Button onClick={closeSetPassModal}>Cancel</Button>
                <Button variant="primary" loading={submitting} onClick={handleSetPassword}>
                  Save password
                </Button>
              </SpaceBetween>
            </Box>
          }
        >
          <SpaceBetween size="m">
            <FormField
              label="New password"
              description="Masked and cleared immediately on submit or close."
            >
              <Input
                type="password"
                value={newPassValue}
                onChange={({ detail: d }) => setNewPassValue(d.value)}
                autoComplete="new-password"
              />
            </FormField>
            <Checkbox
              checked={newPassPermanent}
              onChange={({ detail: d }) => setNewPassPermanent(d.checked)}
            >
              Permanent password
            </Checkbox>
          </SpaceBetween>
        </Modal>

        {/* Create Group Modal */}
        <Modal
          visible={createGroupOpen}
          onDismiss={() => setCreateGroupOpen(false)}
          header="Create group"
          footer={
            <Box float="right">
              <SpaceBetween direction="horizontal" size="xs">
                <Button onClick={() => setCreateGroupOpen(false)}>Cancel</Button>
                <Button variant="primary" loading={submitting} onClick={handleCreateGroup}>
                  Create group
                </Button>
              </SpaceBetween>
            </Box>
          }
        >
          <SpaceBetween size="m">
            <FormField label="Group name">
              <Input
                value={newGroupName}
                onChange={({ detail: d }) => setNewGroupName(d.value)}
                placeholder="admins"
              />
            </FormField>
            <FormField label="Description (optional)">
              <Input
                value={newGroupDesc}
                onChange={({ detail: d }) => setNewGroupDesc(d.value)}
              />
            </FormField>
            <FormField label="Precedence (optional)">
              <Input
                type="number"
                value={newGroupPrecedence}
                onChange={({ detail: d }) => setNewGroupPrecedence(d.value)}
              />
            </FormField>
          </SpaceBetween>
        </Modal>

        {/* Add/Remove Group Member Modal */}
        <Modal
          visible={memberModalOpen}
          onDismiss={() => setMemberModalOpen(false)}
          header={memberAction === 'add' ? 'Add user to group' : 'Remove user from group'}
          footer={
            <Box float="right">
              <SpaceBetween direction="horizontal" size="xs">
                <Button onClick={() => setMemberModalOpen(false)}>Cancel</Button>
                <Button variant="primary" loading={submitting} onClick={handleGroupMember}>
                  {memberAction === 'add' ? 'Add user' : 'Remove user'}
                </Button>
              </SpaceBetween>
            </Box>
          }
        >
          <SpaceBetween size="m">
            <FormField label="Group">
              {groups.length > 0 ? (
                <Select
                  selectedOption={
                    groups
                      .map((g) => ({ label: g.groupName, value: g.groupName }))
                      .find((o) => o.value === memberGroup) || null
                  }
                  onChange={({ detail: d }) => {
                    if (d.selectedOption.value) setMemberGroup(d.selectedOption.value);
                  }}
                  options={groups.map((g) => ({ label: g.groupName, value: g.groupName }))}
                />
              ) : (
                <Input
                  value={memberGroup}
                  onChange={({ detail: d }) => setMemberGroup(d.value)}
                />
              )}
            </FormField>
            <FormField label="Username">
              {users.length > 0 ? (
                <Select
                  selectedOption={
                    users
                      .map((u) => ({ label: u.username, value: u.username }))
                      .find((o) => o.value === memberUsername) || null
                  }
                  onChange={({ detail: d }) => {
                    if (d.selectedOption.value) setMemberUsername(d.selectedOption.value);
                  }}
                  options={users.map((u) => ({ label: u.username, value: u.username }))}
                />
              ) : (
                <Input
                  value={memberUsername}
                  onChange={({ detail: d }) => setMemberUsername(d.value)}
                />
              )}
            </FormField>
          </SpaceBetween>
        </Modal>

        {/* Create App Client Modal (with one-time secret display!) */}
        <Modal
          visible={createClientOpen}
          onDismiss={closeCreateClientModal}
          header={createdClientSecret ? 'App client created — save secret now' : 'Create app client'}
          footer={
            <Box float="right">
              {createdClientSecret ? (
                <SpaceBetween direction="horizontal" size="xs">
                  <Button
                    onClick={async () => {
                      try {
                        await navigator.clipboard.writeText(createdClientSecret.clientSecret);
                        addFlash({ type: 'info', content: 'Copied client secret to clipboard.' });
                      } catch {
                        addFlash({
                          type: 'error',
                          content: 'Clipboard unavailable — copy the secret manually.',
                        });
                      }
                    }}
                  >
                    Copy secret
                  </Button>
                  <Button variant="primary" onClick={closeCreateClientModal}>
                    Done &amp; clear secret
                  </Button>
                </SpaceBetween>
              ) : (
                <SpaceBetween direction="horizontal" size="xs">
                  <Button onClick={closeCreateClientModal}>Cancel</Button>
                  <Button variant="primary" loading={submitting} onClick={handleCreateClient}>
                    Create app client
                  </Button>
                </SpaceBetween>
              )}
            </Box>
          }
        >
          {createdClientSecret ? (
            <SpaceBetween size="m">
              <Alert type="warning" header="One-time client secret display">
                This client secret is shown <strong>only once</strong> and will be cleared from
                browser memory as soon as you close this dialog.
              </Alert>
              <KeyValuePairs
                columns={1}
                items={[
                  { label: 'Client name', value: createdClientSecret.clientName },
                  { label: 'Client ID', value: <code>{createdClientSecret.clientId}</code> },
                  {
                    label: 'Client secret',
                    value: (
                      <pre className="sim-code-block" style={{ margin: 0 }}>
                        {createdClientSecret.clientSecret}
                      </pre>
                    ),
                  },
                ]}
              />
            </SpaceBetween>
          ) : (
            <SpaceBetween size="m">
              <FormField label="App client name">
                <Input
                  value={newClientName}
                  onChange={({ detail: d }) => setNewClientName(d.value)}
                  placeholder="web-frontend"
                />
              </FormField>
              <Checkbox
                checked={newClientGenSecret}
                onChange={({ detail: d }) => setNewClientGenSecret(d.checked)}
              >
                Generate client secret (shown once after creation)
              </Checkbox>
            </SpaceBetween>
          )}
        </Modal>

        {/* Delete Pool Modal */}
        <Modal
          visible={deletePoolOpen}
          onDismiss={() => setDeletePoolOpen(false)}
          header="Delete user pool"
          footer={
            <Box float="right">
              <SpaceBetween direction="horizontal" size="xs">
                <Button onClick={() => setDeletePoolOpen(false)}>Cancel</Button>
                <Button variant="primary" loading={submitting} onClick={handleDeletePools}>
                  Delete
                </Button>
              </SpaceBetween>
            </Box>
          }
        >
          <Box>
            Delete user pool{' '}
            <strong>{poolsToDelete.map((p) => p.name).join(', ')}</strong>?
          </Box>
        </Modal>
      </ContentLayout>
    );
  }

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} • Live Cognito user pools, groups, app clients & JWT sign-in testing`}
          counter={`(${pools.length})`}
          actions={
            <SpaceBetween direction="horizontal" size="xs">
              <Button onClick={loadPools} loading={loading}>
                Refresh
              </Button>
              <Button
                disabled={selectedPools.length === 0}
                onClick={() => {
                  setPoolsToDelete(selectedPools);
                  setDeletePoolOpen(true);
                }}
              >
                Delete ({selectedPools.length})
              </Button>
              <Button
                variant="primary"
                wrapText={false}
                onClick={() => navigate('/cognito/user-pools/create')}
              >
                Create user pool
              </Button>
            </SpaceBetween>
          }
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="cognito" size={26} />
            <span>User pools</span>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="l">
        {denied && <AccessDeniedAlert denied={denied} />}

        <Table
          loading={loading}
          loadingText="Loading user pools..."
          selectionType="multi"
          selectedItems={selectedPools}
          onSelectionChange={({ detail: d }) => setSelectedPools(d.selectedItems)}
          trackBy="id"
          items={filteredPools}
          empty={
            <Box textAlign="center" padding="l">
              <SpaceBetween size="s">
                <b>No user pools in {region}</b>
                <Button
                  variant="primary"
                  wrapText={false}
                  onClick={() => navigate('/cognito/user-pools/create')}
                >
                  Create user pool
                </Button>
              </SpaceBetween>
            </Box>
          }
          filter={
            <TextFilter
              filteringText={filter}
              onChange={({ detail: d }) => setFilter(d.filteringText)}
              filteringPlaceholder="Filter user pools by name or ID"
            />
          }
          columnDefinitions={[
            {
              id: 'name',
              header: 'Pool name',
              cell: (p) => (
                <Link
                  onFollow={(e) => {
                    e.preventDefault();
                    navigate(`/cognito/user-pools/${encodeURIComponent(p.id)}`);
                  }}
                >
                  {p.name}
                </Link>
              ),
              sortingField: 'name',
            },
            { id: 'id', header: 'Pool ID', cell: (p) => <code>{p.id}</code> },
            {
              id: 'status',
              header: 'Status',
              cell: (p) => <StatusIndicator type="success">{p.status || 'Active'}</StatusIndicator>,
            },
            { id: 'users', header: 'Estimated users', cell: (p) => p.estimatedNumberOfUsers },
            { id: 'created', header: 'Created', cell: (p) => fmtDate(p.creationDate) },
          ]}
        />
      </SpaceBetween>

      {/* Delete Pools Modal */}
      <Modal
        visible={deletePoolOpen}
        onDismiss={() => setDeletePoolOpen(false)}
        header="Delete user pools"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button onClick={() => setDeletePoolOpen(false)}>Cancel</Button>
              <Button variant="primary" loading={submitting} onClick={handleDeletePools}>
                Delete
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <Box>
          Delete <strong>{poolsToDelete.length}</strong> user pool(s)?{' '}
          {poolsToDelete.map((p) => p.name).join(', ')}
        </Box>
      </Modal>
    </ContentLayout>
  );
}
