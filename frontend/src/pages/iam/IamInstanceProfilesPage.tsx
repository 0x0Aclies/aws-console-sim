import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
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
import Spinner from '@cloudscape-design/components/spinner';
import Table from '@cloudscape-design/components/table';
import TextFilter from '@cloudscape-design/components/text-filter';
import { useNavigate } from 'react-router-dom';
import { api } from '../../api/client';
import type {
  AccessDeniedDetail,
  IamInstanceProfileItem,
  IamInstanceProfileRole,
  IamInstanceProfilesResponse,
  IamRole,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';
import {
  IAM_ENTITY_NAME_REGEX,
  copyToClipboard,
  formatIamDate,
  getErrorMessage,
  isAccessDeniedError,
  validateIamPath,
} from './iamUtils';

export default function IamInstanceProfilesPage() {
  const { activePrincipal, addFlash, refreshNonce } = useConsole();
  const navigate = useNavigate();

  const [profiles, setProfiles] = useState<IamInstanceProfileItem[]>([]);
  const [selected, setSelected] = useState<IamInstanceProfileItem[]>([]);
  const [filter, setFilter] = useState('');
  const [loading, setLoading] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);

  // Aux roles state (for Create & Attach role modals)
  const [roles, setRoles] = useState<IamRole[]>([]);
  const [auxLoading, setAuxLoading] = useState(false);
  const [auxError, setAuxError] = useState<string | null>(null);

  // Create modal
  const [createOpen, setCreateOpen] = useState(false);
  const [newName, setNewName] = useState('');
  const [newPath, setNewPath] = useState('/');
  const [newRoleName, setNewRoleName] = useState('');
  const [formError, setFormError] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);

  // Attach role modal
  const [attachOpen, setAttachOpen] = useState(false);
  const [attachRoleName, setAttachRoleName] = useState('');
  const [attachError, setAttachError] = useState<string | null>(null);
  const [attaching, setAttaching] = useState(false);

  // Remove role modal
  const [roleToRemove, setRoleToRemove] = useState<IamInstanceProfileRole | null>(null);
  const [removingRole, setRemovingRole] = useState(false);

  // Delete profile modal
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [deleting, setDeleting] = useState(false);

  const reqRef = useRef(0);
  const auxReqRef = useRef(0);

  const activeProfile = selected[0] ?? null;

  // Clear state cleanly on principal switch
  useEffect(() => {
    reqRef.current += 1;
    auxReqRef.current += 1;
    setProfiles([]);
    setSelected([]);
    setRoles([]);
    setFilter('');
    setLoading(false);
    setCreating(false);
    setAttaching(false);
    setRemovingRole(false);
    setDeleting(false);
    setDenied(null);
    setLoadError(null);
    setAuxError(null);
    setAuxLoading(false);
    setCreateOpen(false);
    setAttachOpen(false);
    setRoleToRemove(null);
    setDeleteOpen(false);
    setFormError(null);
    setAttachError(null);
    setNewName('');
    setNewPath('/');
    setNewRoleName('');
    setAttachRoleName('');
  }, [activePrincipal.arn]);

  const loadProfiles = useCallback(async () => {
    const reqId = ++reqRef.current;
    setLoading(true);
    setDenied(null);
    setLoadError(null);
    try {
      const res = await api.get<IamInstanceProfilesResponse>(
        '/api/services/iam/instance-profiles'
      );
      if (reqId !== reqRef.current) return;
      const list = res.instanceProfiles || [];
      setProfiles(list);
      setSelected((prev) => {
        if (prev.length === 0) return [];
        const match = list.find((p) => p.name === prev[0].name);
        return match ? [match] : [];
      });
    } catch (e: unknown) {
      if (reqId !== reqRef.current) return;
      setProfiles([]);
      setSelected([]);
      if (isAccessDeniedError(e) && e.denied) {
        setDenied(e.denied);
      } else {
        setLoadError(getErrorMessage(e, 'Failed to load instance profiles.'));
      }
    } finally {
      if (reqId === reqRef.current) setLoading(false);
    }
  }, []);

  const loadRoles = useCallback(async () => {
    const auxId = ++auxReqRef.current;
    setAuxLoading(true);
    setAuxError(null);
    try {
      const res = await api.get<{ roles: IamRole[] }>('/api/services/iam/roles');
      if (auxId !== auxReqRef.current) return;
      setRoles(res.roles || []);
    } catch (e: unknown) {
      if (auxId !== auxReqRef.current) return;
      setRoles([]);
      if (isAccessDeniedError(e) && e.denied) {
        setAuxError(`Access denied listing roles (${e.denied.code}: ${e.denied.message})`);
      } else {
        setAuxError(getErrorMessage(e, 'Failed to load IAM roles.'));
      }
    } finally {
      if (auxId === auxReqRef.current) setAuxLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadProfiles();
  }, [loadProfiles, refreshNonce, activePrincipal.arn]);

  const filteredProfiles = useMemo(() => {
    const q = filter.trim().toLowerCase();
    if (!q) return profiles;
    return profiles.filter((p) => {
      const roleNames = (p.roles || []).map((r) => r.roleName).join(' ').toLowerCase();
      return (
        p.name.toLowerCase().includes(q) ||
        p.arn.toLowerCase().includes(q) ||
        p.path.toLowerCase().includes(q) ||
        roleNames.includes(q)
      );
    });
  }, [profiles, filter]);

  const roleOptions = useMemo(
    () =>
      roles.map((r) => ({
        label: r.roleName,
        value: r.roleName,
        description: r.description || r.arn,
      })),
    [roles]
  );

  const openCreateModal = () => {
    setFormError(null);
    setNewName('');
    setNewPath('/');
    setNewRoleName('');
    setCreateOpen(true);
    void loadRoles();
  };

  const closeCreateModal = () => {
    auxReqRef.current += 1;
    setAuxLoading(false);
    setCreateOpen(false);
  };

  const openAttachModal = () => {
    setAttachError(null);
    setAttachRoleName('');
    setAttachOpen(true);
    void loadRoles();
  };

  const closeAttachModal = () => {
    auxReqRef.current += 1;
    setAuxLoading(false);
    setAttachOpen(false);
  };

  const handleCreate = async () => {
    setFormError(null);
    setDenied(null);
    const trimmedName = newName.trim();
    const trimmedPath = newPath.trim() || '/';
    if (!IAM_ENTITY_NAME_REGEX.test(trimmedName)) {
      setFormError(
        'Instance profile name must be 1–128 characters using letters, digits, or +=,.@-_'
      );
      return;
    }
    const pathErr = validateIamPath(trimmedPath);
    if (pathErr) {
      setFormError(pathErr);
      return;
    }

    const reqId = reqRef.current;
    setCreating(true);
    try {
      await api.post('/api/services/iam/instance-profiles', {
        name: trimmedName,
        path: trimmedPath,
        ...(newRoleName ? { roleName: newRoleName } : {}),
      });
      if (reqId !== reqRef.current) return;
      setCreating(false);
      addFlash({
        type: 'success',
        header: 'Instance profile created',
        content: `Created instance profile ${trimmedName}${newRoleName ? ` with role ${newRoleName}` : ''}.`,
      });
      closeCreateModal();
      await loadProfiles();
    } catch (e: unknown) {
      if (reqId !== reqRef.current) return;
      if (isAccessDeniedError(e) && e.denied) {
        closeCreateModal();
        setDenied(e.denied);
      } else {
        setFormError(getErrorMessage(e, 'Failed to create instance profile.'));
      }
    } finally {
      if (reqId === reqRef.current) setCreating(false);
    }
  };

  const handleAttachRole = async () => {
    if (!activeProfile) return;
    if (!attachRoleName) {
      setAttachError('Select an IAM role to attach.');
      return;
    }
    const reqId = reqRef.current;
    setAttaching(true);
    setAttachError(null);
    setDenied(null);
    try {
      await api.post(
        `/api/services/iam/instance-profiles/${encodeURIComponent(activeProfile.name)}/role`,
        { roleName: attachRoleName }
      );
      if (reqId !== reqRef.current) return;
      setAttaching(false);
      addFlash({
        type: 'success',
        header: 'Role attached',
        content: `Attached role ${attachRoleName} to ${activeProfile.name}.`,
      });
      closeAttachModal();
      await loadProfiles();
    } catch (e: unknown) {
      if (reqId !== reqRef.current) return;
      if (isAccessDeniedError(e) && e.denied) {
        closeAttachModal();
        setDenied(e.denied);
      } else {
        setAttachError(getErrorMessage(e, 'Failed to attach role.'));
      }
    } finally {
      if (reqId === reqRef.current) setAttaching(false);
    }
  };

  const handleRemoveRole = async () => {
    if (!activeProfile || !roleToRemove) return;
    const reqId = reqRef.current;
    setRemovingRole(true);
    setDenied(null);
    try {
      await api.delete(
        `/api/services/iam/instance-profiles/${encodeURIComponent(activeProfile.name)}/role?roleName=${encodeURIComponent(roleToRemove.roleName)}`
      );
      if (reqId !== reqRef.current) return;
      setRemovingRole(false);
      addFlash({
        type: 'success',
        header: 'Role removed',
        content: `Removed role ${roleToRemove.roleName} from ${activeProfile.name}.`,
      });
      setRoleToRemove(null);
      await loadProfiles();
    } catch (e: unknown) {
      if (reqId !== reqRef.current) return;
      if (isAccessDeniedError(e) && e.denied) {
        setRoleToRemove(null);
        setDenied(e.denied);
      } else {
        addFlash({
          type: 'error',
          header: 'Failed to remove role',
          content: getErrorMessage(e, 'Could not remove role from instance profile.'),
        });
      }
    } finally {
      if (reqId === reqRef.current) setRemovingRole(false);
    }
  };

  const handleDeleteProfile = async () => {
    if (!activeProfile) return;
    const reqId = reqRef.current;
    setDeleting(true);
    setDenied(null);
    try {
      await api.delete(
        `/api/services/iam/instance-profiles/${encodeURIComponent(activeProfile.name)}`
      );
      if (reqId !== reqRef.current) return;
      setDeleting(false);
      addFlash({
        type: 'success',
        header: 'Instance profile deleted',
        content: `Deleted instance profile ${activeProfile.name}.`,
      });
      setDeleteOpen(false);
      setSelected([]);
      await loadProfiles();
    } catch (e: unknown) {
      if (reqId !== reqRef.current) return;
      if (isAccessDeniedError(e) && e.denied) {
        setDeleteOpen(false);
        setDenied(e.denied);
      } else {
        addFlash({
          type: 'error',
          header: 'Delete failed',
          content: getErrorMessage(e, 'Failed to delete instance profile.'),
        });
      }
    } finally {
      if (reqId === reqRef.current) setDeleting(false);
    }
  };

  const handleCopy = async (label: string, text: string) => {
    try {
      await copyToClipboard(text);
      addFlash({ type: 'info', content: `Copied ${label}.` });
    } catch (e: unknown) {
      addFlash({
        type: 'error',
        header: 'Copy failed',
        content: getErrorMessage(e, 'Could not copy value.'),
      });
    }
  };

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description="Global service — Manage EC2 instance profiles and pass IAM roles to EC2 instances."
          actions={
            <SpaceBetween direction="horizontal" size="xs">
              <Button iconName="refresh" loading={loading} onClick={() => void loadProfiles()}>
                Refresh
              </Button>
              <Button disabled={!activeProfile} onClick={() => setDeleteOpen(true)}>
                Delete
              </Button>
              <Button variant="primary" onClick={openCreateModal}>
                Create instance profile
              </Button>
            </SpaceBetween>
          }
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="iam" size={28} />
            <span>Instance profiles</span>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="m">
        {denied && <AccessDeniedAlert denied={denied} />}
        {loadError && (
          <Alert type="error" header="Failed to load instance profiles">
            {loadError}
          </Alert>
        )}

        <Table<IamInstanceProfileItem>
          loading={loading}
          loadingText="Loading instance profiles..."
          selectionType="single"
          selectedItems={selected}
          onSelectionChange={({ detail }) => setSelected(detail.selectedItems)}
          trackBy="name"
          items={filteredProfiles}
          wrapLines
          header={
            <Header counter={`(${filteredProfiles.length})`}>
              Instance profiles
            </Header>
          }
          filter={
            <TextFilter
              filteringText={filter}
              onChange={({ detail }) => setFilter(detail.filteringText)}
              filteringPlaceholder="Search by name, path, role, or ARN"
              countText={`${filteredProfiles.length} match${filteredProfiles.length === 1 ? '' : 'es'}`}
            />
          }
          columnDefinitions={[
            {
              id: 'name',
              header: 'Instance profile name',
              cell: (item) => <Box fontWeight="bold">{item.name}</Box>,
              sortingField: 'name',
            },
            {
              id: 'roles',
              header: 'Attached role',
              cell: (item) =>
                item.roles.length > 0 ? (
                  <SpaceBetween size="xxxs">
                    {item.roles.map((r) => (
                      <Link
                        key={r.arn}
                        onFollow={(e) => {
                          e.preventDefault();
                          navigate(`/iam/roles/${encodeURIComponent(r.roleName)}`);
                        }}
                      >
                        {r.roleName}
                      </Link>
                    ))}
                  </SpaceBetween>
                ) : (
                  <Box color="text-body-secondary">None</Box>
                ),
            },
            {
              id: 'path',
              header: 'Path',
              cell: (item) => <code>{item.path}</code>,
            },
            {
              id: 'arn',
              header: 'ARN',
              cell: (item) => (
                <code style={{ fontSize: 12, wordBreak: 'break-all' }}>{item.arn}</code>
              ),
            },
            {
              id: 'created',
              header: 'Created',
              cell: (item) => formatIamDate(item.createDate),
              sortingField: 'createDate',
            },
          ]}
          empty={
            <Box textAlign="center" color="text-body-secondary" padding={{ vertical: 'l' }}>
              <SpaceBetween size="xs">
                <Box variant="strong">No instance profiles</Box>
                <Box variant="p" color="text-body-secondary">
                  Create an instance profile to attach an IAM role to EC2 instances.
                </Box>
                <Button onClick={openCreateModal}>Create instance profile</Button>
              </SpaceBetween>
            </Box>
          }
        />

        {activeProfile && (
          <SpaceBetween size="m">
            <Container
              header={
                <Header
                  variant="h2"
                  actions={
                    <SpaceBetween direction="horizontal" size="xs">
                      <Button
                        iconName="copy"
                        onClick={() => void handleCopy('instance profile ARN', activeProfile.arn)}
                      >
                        Copy ARN
                      </Button>
                      <Button onClick={openAttachModal}>Attach role</Button>
                      <Button onClick={() => setDeleteOpen(true)}>Delete profile</Button>
                    </SpaceBetween>
                  }
                >
                  {activeProfile.name}
                </Header>
              }
            >
              <KeyValuePairs
                columns={2}
                items={[
                  { label: 'Instance profile ID', value: <code>{activeProfile.instanceProfileId}</code> },
                  { label: 'Path', value: <code>{activeProfile.path}</code> },
                  {
                    label: 'ARN',
                    value: (
                      <code style={{ fontSize: 12, wordBreak: 'break-all' }}>
                        {activeProfile.arn}
                      </code>
                    ),
                  },
                  { label: 'Created', value: formatIamDate(activeProfile.createDate) },
                ]}
              />
            </Container>

            <Table<IamInstanceProfileRole>
              items={activeProfile.roles}
              trackBy="roleName"
              header={
                <Header
                  variant="h3"
                  counter={`(${activeProfile.roles.length})`}
                  actions={<Button onClick={openAttachModal}>Attach role</Button>}
                >
                  Attached roles
                </Header>
              }
              columnDefinitions={[
                {
                  id: 'roleName',
                  header: 'Role name',
                  cell: (r) => (
                    <Link
                      onFollow={(e) => {
                        e.preventDefault();
                        navigate(`/iam/roles/${encodeURIComponent(r.roleName)}`);
                      }}
                    >
                      {r.roleName}
                    </Link>
                  ),
                },
                {
                  id: 'arn',
                  header: 'Role ARN',
                  cell: (r) => (
                    <code style={{ fontSize: 12, wordBreak: 'break-all' }}>{r.arn}</code>
                  ),
                },
                {
                  id: 'actions',
                  header: 'Actions',
                  cell: (r) => (
                    <Button variant="inline-link" onClick={() => setRoleToRemove(r)}>
                      Remove role
                    </Button>
                  ),
                },
              ]}
              empty="No IAM role attached to this instance profile."
            />
          </SpaceBetween>
        )}
      </SpaceBetween>

      {/* Create instance profile modal */}
      <Modal
        visible={createOpen}
        onDismiss={closeCreateModal}
        header="Create instance profile"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button variant="link" onClick={closeCreateModal}>
                Cancel
              </Button>
              <Button
                variant="primary"
                loading={creating}
                disabled={auxLoading}
                onClick={() => void handleCreate()}
              >
                Create instance profile
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="m">
          {formError && <Alert type="error">{formError}</Alert>}
          {auxError && <Alert type="warning">{auxError}</Alert>}

          <FormField
            label="Instance profile name"
            description="1–128 characters using letters, digits, or +=,.@-_"
          >
            <Input
              value={newName}
              onChange={({ detail }) => setNewName(detail.value)}
              placeholder="web-server-profile"
            />
          </FormField>

          <FormField label="Path" description='Optional. Defaults to "/".'>
            <Input
              value={newPath}
              onChange={({ detail }) => setNewPath(detail.value)}
              placeholder="/"
            />
          </FormField>

          <FormField
            label="Attach IAM role (optional)"
            description="Optionally attach an existing IAM role right away."
          >
            {auxLoading ? (
              <Spinner />
            ) : (
              <Select
                selectedOption={roleOptions.find((o) => o.value === newRoleName) || null}
                onChange={({ detail }) => setNewRoleName(detail.selectedOption.value || '')}
                options={[{ label: 'None', value: '' }, ...roleOptions]}
                filteringType="auto"
                placeholder="Choose a role (optional)"
              />
            )}
          </FormField>
        </SpaceBetween>
      </Modal>

      {/* Attach role modal */}
      <Modal
        visible={attachOpen}
        onDismiss={closeAttachModal}
        header={`Attach role to ${activeProfile?.name || ''}`}
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button variant="link" onClick={closeAttachModal}>
                Cancel
              </Button>
              <Button
                variant="primary"
                loading={attaching}
                disabled={auxLoading || !attachRoleName}
                onClick={() => void handleAttachRole()}
              >
                Attach role
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="m">
          {attachError && <Alert type="error">{attachError}</Alert>}
          {auxError && <Alert type="warning">{auxError}</Alert>}

          <FormField label="IAM role">
            {auxLoading ? (
              <Spinner />
            ) : (
              <Select
                selectedOption={roleOptions.find((o) => o.value === attachRoleName) || null}
                onChange={({ detail }) => setAttachRoleName(detail.selectedOption.value || '')}
                options={roleOptions}
                filteringType="auto"
                placeholder="Select an IAM role"
              />
            )}
          </FormField>
        </SpaceBetween>
      </Modal>

      {/* Remove role modal */}
      <Modal
        visible={Boolean(roleToRemove)}
        onDismiss={() => setRoleToRemove(null)}
        header="Remove role from instance profile"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button variant="link" onClick={() => setRoleToRemove(null)}>
                Cancel
              </Button>
              <Button
                variant="primary"
                loading={removingRole}
                onClick={() => void handleRemoveRole()}
              >
                Remove role
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        {activeProfile && roleToRemove ? (
          <Box>
            Remove role <strong>{roleToRemove.roleName}</strong> from instance profile{' '}
            <strong>{activeProfile.name}</strong>?
          </Box>
        ) : null}
      </Modal>

      {/* Delete instance profile modal */}
      <Modal
        visible={deleteOpen}
        onDismiss={() => setDeleteOpen(false)}
        header="Delete instance profile"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button variant="link" onClick={() => setDeleteOpen(false)}>
                Cancel
              </Button>
              <Button variant="primary" loading={deleting} onClick={() => void handleDeleteProfile()}>
                Delete instance profile
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        {activeProfile ? (
          <SpaceBetween size="s">
            {activeProfile.roles.length > 0 && (
              <Alert type="warning">
                This profile currently has {activeProfile.roles.length} attached role
                {activeProfile.roles.length === 1 ? '' : 's'}. Attached roles are detached
                automatically when deleting (requiring <code>iam:RemoveRoleFromInstanceProfile</code>).
              </Alert>
            )}
            <Box>
              Delete instance profile <strong>{activeProfile.name}</strong>?
            </Box>
          </SpaceBetween>
        ) : null}
      </Modal>
    </ContentLayout>
  );
}
