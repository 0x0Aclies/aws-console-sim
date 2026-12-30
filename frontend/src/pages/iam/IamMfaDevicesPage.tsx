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
import SpaceBetween from '@cloudscape-design/components/space-between';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table from '@cloudscape-design/components/table';
import TextFilter from '@cloudscape-design/components/text-filter';
import { useNavigate } from 'react-router-dom';
import { api } from '../../api/client';
import type {
  AccessDeniedDetail,
  IamCreateMfaDeviceResponse,
  IamMfaDeviceItem,
  IamMfaDevicesResponse,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';
import {
  IAM_MFA_NAME_REGEX,
  copyToClipboard,
  formatIamDate,
  getErrorMessage,
  isAccessDeniedError,
  validateIamPath,
} from './iamUtils';

export default function IamMfaDevicesPage() {
  const { activePrincipal, addFlash, refreshNonce } = useConsole();
  const navigate = useNavigate();

  const [devices, setDevices] = useState<IamMfaDeviceItem[]>([]);
  const [selected, setSelected] = useState<IamMfaDeviceItem[]>([]);
  const [filter, setFilter] = useState('');
  const [loading, setLoading] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);

  // Create virtual MFA device modal
  const [createOpen, setCreateOpen] = useState(false);
  const [newName, setNewName] = useState('');
  const [newPath, setNewPath] = useState('/');
  const [formError, setFormError] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);

  // ONE-TIME secret reveal state — NEVER persisted, immediately wiped on close/unmount/principal change
  const [revealedSecret, setRevealedSecret] = useState<IamCreateMfaDeviceResponse | null>(null);

  // Delete modal
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [deleting, setDeleting] = useState(false);

  const reqRef = useRef(0);

  const activeDevice = selected[0] ?? null;

  const clearRevealedSecret = useCallback(() => {
    setRevealedSecret(null);
  }, []);

  // Wipe secret seed on unmount
  useEffect(() => {
    return () => {
      setRevealedSecret(null);
    };
  }, []);

  // Clear state & secret seed cleanly on principal switch
  useEffect(() => {
    reqRef.current += 1;
    setDevices([]);
    setSelected([]);
    setFilter('');
    setLoading(false);
    setCreating(false);
    setDeleting(false);
    setDenied(null);
    setLoadError(null);
    setCreateOpen(false);
    setDeleteOpen(false);
    setFormError(null);
    setNewName('');
    setNewPath('/');
    setRevealedSecret(null);
  }, [activePrincipal.arn]);

  const loadDevices = useCallback(async () => {
    const reqId = ++reqRef.current;
    setLoading(true);
    setDenied(null);
    setLoadError(null);
    try {
      const res = await api.get<IamMfaDevicesResponse>('/api/services/iam/mfa-devices');
      if (reqId !== reqRef.current) return;
      const list = res.devices || [];
      setDevices(list);
      setSelected((prev) => {
        if (prev.length === 0) return [];
        const match = list.find((d) => d.serialNumber === prev[0].serialNumber);
        return match ? [match] : [];
      });
    } catch (e: unknown) {
      if (reqId !== reqRef.current) return;
      setDevices([]);
      setSelected([]);
      if (isAccessDeniedError(e) && e.denied) {
        setDenied(e.denied);
      } else {
        setLoadError(getErrorMessage(e, 'Failed to load virtual MFA devices.'));
      }
    } finally {
      if (reqId === reqRef.current) setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadDevices();
  }, [loadDevices, refreshNonce, activePrincipal.arn]);

  const filteredDevices = useMemo(() => {
    const q = filter.trim().toLowerCase();
    if (!q) return devices;
    return devices.filter(
      (d) =>
        d.serialNumber.toLowerCase().includes(q) ||
        (d.userName || '').toLowerCase().includes(q) ||
        (d.userArn || '').toLowerCase().includes(q)
    );
  }, [devices, filter]);

  const openCreateModal = () => {
    setFormError(null);
    setNewName('');
    setNewPath('/');
    setCreateOpen(true);
  };

  const handleCreate = async () => {
    setFormError(null);
    setDenied(null);
    const trimmedName = newName.trim();
    const trimmedPath = newPath.trim() || '/';
    if (!IAM_MFA_NAME_REGEX.test(trimmedName)) {
      setFormError(
        'Virtual MFA device name must be 1–64 characters using letters, digits, or +=,.@-_'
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
      const created = await api.post<IamCreateMfaDeviceResponse>(
        '/api/services/iam/mfa-devices',
        { name: trimmedName, path: trimmedPath }
      );
      if (reqId !== reqRef.current) return;
      setCreating(false);
      setCreateOpen(false);
      setNewName('');
      setNewPath('/');
      setRevealedSecret(created);
      addFlash({
        type: 'success',
        header: 'Virtual MFA device created',
        content: 'Copy the one-time Base32 secret seed now; it will not be shown again.',
      });
      await loadDevices();
    } catch (e: unknown) {
      if (reqId !== reqRef.current) return;
      if (isAccessDeniedError(e) && e.denied) {
        setCreateOpen(false);
        setDenied(e.denied);
      } else {
        setFormError(getErrorMessage(e, 'Failed to create virtual MFA device.'));
      }
    } finally {
      if (reqId === reqRef.current) setCreating(false);
    }
  };

  const handleDelete = async () => {
    if (!activeDevice) return;
    const reqId = reqRef.current;
    setDeleting(true);
    setDenied(null);
    try {
      await api.delete(
        `/api/services/iam/mfa-devices?serialNumber=${encodeURIComponent(activeDevice.serialNumber)}`
      );
      if (reqId !== reqRef.current) return;
      setDeleting(false);
      addFlash({
        type: 'success',
        header: 'Virtual MFA device deleted',
        content: `Deleted ${activeDevice.serialNumber}.`,
      });
      setDeleteOpen(false);
      setSelected([]);
      await loadDevices();
    } catch (e: unknown) {
      if (reqId !== reqRef.current) return;
      if (isAccessDeniedError(e) && e.denied) {
        setDeleteOpen(false);
        setDenied(e.denied);
      } else {
        addFlash({
          type: 'error',
          header: 'Delete failed',
          content: getErrorMessage(e, 'Failed to delete virtual MFA device.'),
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
          description="Global service — Provision and manage virtual MFA devices for synthetic IAM identities."
          actions={
            <SpaceBetween direction="horizontal" size="xs">
              <Button iconName="refresh" loading={loading} onClick={() => void loadDevices()}>
                Refresh
              </Button>
              <Button disabled={!activeDevice} onClick={() => setDeleteOpen(true)}>
                Delete
              </Button>
              <Button variant="primary" onClick={openCreateModal}>
                Create virtual MFA device
              </Button>
            </SpaceBetween>
          }
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="iam" size={28} />
            <span>MFA devices</span>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="m">
        {denied && <AccessDeniedAlert denied={denied} />}
        {loadError && (
          <Alert type="error" header="Failed to load MFA devices">
            {loadError}
          </Alert>
        )}

        <Table<IamMfaDeviceItem>
          loading={loading}
          loadingText="Loading MFA devices..."
          selectionType="single"
          selectedItems={selected}
          onSelectionChange={({ detail }) => setSelected(detail.selectedItems)}
          trackBy="serialNumber"
          items={filteredDevices}
          wrapLines
          header={
            <Header counter={`(${filteredDevices.length})`}>
              Virtual MFA devices
            </Header>
          }
          filter={
            <TextFilter
              filteringText={filter}
              onChange={({ detail }) => setFilter(detail.filteringText)}
              filteringPlaceholder="Search by serial number or user"
              countText={`${filteredDevices.length} match${filteredDevices.length === 1 ? '' : 'es'}`}
            />
          }
          columnDefinitions={[
            {
              id: 'serialNumber',
              header: 'Serial number (ARN)',
              cell: (item) => (
                <code style={{ fontSize: 12, wordBreak: 'break-all' }}>{item.serialNumber}</code>
              ),
              sortingField: 'serialNumber',
            },
            {
              id: 'user',
              header: 'Associated user',
              cell: (item) =>
                item.userName ? (
                  <Link
                    onFollow={(e) => {
                      e.preventDefault();
                      navigate(`/iam/users/${encodeURIComponent(item.userName!)}`);
                    }}
                  >
                    {item.userName}
                  </Link>
                ) : (
                  <StatusIndicator type="pending">Unassigned</StatusIndicator>
                ),
            },
            {
              id: 'enableDate',
              header: 'Enable date',
              cell: (item) => formatIamDate(item.enableDate),
              sortingField: 'enableDate',
            },
          ]}
          empty={
            <Box textAlign="center" color="text-body-secondary" padding={{ vertical: 'l' }}>
              <SpaceBetween size="xs">
                <Box variant="strong">No virtual MFA devices</Box>
                <Box variant="p" color="text-body-secondary">
                  Create a virtual MFA device to generate a one-time Base32 TOTP seed.
                </Box>
                <Button onClick={openCreateModal}>Create virtual MFA device</Button>
              </SpaceBetween>
            </Box>
          }
        />

        {activeDevice && (
          <Container
            header={
              <Header
                variant="h2"
                actions={
                  <SpaceBetween direction="horizontal" size="xs">
                    <Button
                      iconName="copy"
                      onClick={() => void handleCopy('serial number', activeDevice.serialNumber)}
                    >
                      Copy serial number
                    </Button>
                    <Button onClick={() => setDeleteOpen(true)}>Delete device</Button>
                  </SpaceBetween>
                }
              >
                Virtual MFA device details
              </Header>
            }
          >
            <KeyValuePairs
              columns={2}
              items={[
                {
                  label: 'Serial number',
                  value: (
                    <code style={{ fontSize: 12, wordBreak: 'break-all' }}>
                      {activeDevice.serialNumber}
                    </code>
                  ),
                },
                { label: 'Enable date', value: formatIamDate(activeDevice.enableDate) },
                { label: 'Associated user', value: activeDevice.userName || 'Unassigned' },
                {
                  label: 'User ARN',
                  value: activeDevice.userArn ? (
                    <code style={{ fontSize: 12, wordBreak: 'break-all' }}>
                      {activeDevice.userArn}
                    </code>
                  ) : (
                    '-'
                  ),
                },
              ]}
            />
          </Container>
        )}
      </SpaceBetween>

      {/* Create virtual MFA device modal */}
      <Modal
        visible={createOpen}
        onDismiss={() => setCreateOpen(false)}
        header="Create virtual MFA device"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button variant="link" onClick={() => setCreateOpen(false)}>
                Cancel
              </Button>
              <Button variant="primary" loading={creating} onClick={() => void handleCreate()}>
                Create device
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="m">
          {formError && <Alert type="error">{formError}</Alert>}
          <FormField
            label="Device name"
            description="1–64 characters using letters, digits, or +=,.@-_"
          >
            <Input
              value={newName}
              onChange={({ detail }) => setNewName(detail.value)}
              placeholder="alice-phone-mfa"
            />
          </FormField>
          <FormField label="Path" description='Optional. Defaults to "/".'>
            <Input
              value={newPath}
              onChange={({ detail }) => setNewPath(detail.value)}
              placeholder="/"
            />
          </FormField>
        </SpaceBetween>
      </Modal>

      {/* ONE-TIME Base32 seed reveal modal */}
      <Modal
        visible={Boolean(revealedSecret)}
        onDismiss={clearRevealedSecret}
        header="Virtual MFA secret seed (shown once)"
        footer={
          <Box float="right">
            <Button variant="primary" onClick={clearRevealedSecret}>
              Done — clear secret
            </Button>
          </Box>
        }
      >
        {revealedSecret ? (
          <SpaceBetween size="m">
            <Alert type="warning" header="Save this Base32 seed now">
              This secret key is displayed <strong>only once</strong> and is never stored by the
              console UI. Closing this dialog clears it from memory immediately.
            </Alert>

            <div>
              <Box variant="awsui-key-label">Serial number (ARN)</Box>
              <div style={{ display: 'flex', alignItems: 'center', gap: 6, marginTop: 4 }}>
                <code style={{ fontSize: 12, wordBreak: 'break-all' }}>
                  {revealedSecret.serialNumber}
                </code>
                <Button
                  variant="icon"
                  iconName="copy"
                  ariaLabel="Copy serial number"
                  onClick={() => void handleCopy('serial number', revealedSecret.serialNumber)}
                />
              </div>
            </div>

            <div>
              <Box variant="awsui-key-label">Base32 string seed</Box>
              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  gap: 8,
                  marginTop: 4,
                  padding: '10px 12px',
                  borderRadius: 6,
                  border: '1px solid var(--sim-divider-color)',
                  background: 'var(--sim-tag-bg)',
                }}
              >
                <code
                  style={{
                    fontSize: 13,
                    letterSpacing: '0.04em',
                    wordBreak: 'break-all',
                    flex: 1,
                  }}
                >
                  {revealedSecret.base32StringSeed}
                </code>
                <Button
                  iconName="copy"
                  onClick={() => void handleCopy('Base32 seed', revealedSecret.base32StringSeed)}
                >
                  Copy seed
                </Button>
              </div>
            </div>
          </SpaceBetween>
        ) : null}
      </Modal>

      {/* Delete virtual MFA device modal */}
      <Modal
        visible={deleteOpen}
        onDismiss={() => setDeleteOpen(false)}
        header="Delete virtual MFA device"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button variant="link" onClick={() => setDeleteOpen(false)}>
                Cancel
              </Button>
              <Button variant="primary" loading={deleting} onClick={() => void handleDelete()}>
                Delete device
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        {activeDevice ? (
          <SpaceBetween size="s">
            <Alert type="warning">
              Deleting this MFA device cannot be undone.
            </Alert>
            <Box>
              Delete virtual MFA device <code>{activeDevice.serialNumber}</code>?
            </Box>
          </SpaceBetween>
        ) : null}
      </Modal>
    </ContentLayout>
  );
}
