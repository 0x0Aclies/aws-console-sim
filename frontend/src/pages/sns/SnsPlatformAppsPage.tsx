import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import ContentLayout from '@cloudscape-design/components/content-layout';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import Modal from '@cloudscape-design/components/modal';
import Select from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table from '@cloudscape-design/components/table';
import TextFilter from '@cloudscape-design/components/text-filter';
import { ApiError, api } from '../../api/client';
import type { AccessDeniedDetail, SnsPlatformApplicationItem } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';
import { SNS_PUSH_PLATFORMS, getErrorMessage, parsePlatformApp } from './snsUtils';

export default function SnsPlatformAppsPage() {
  const { region, activePrincipal, addFlash, refreshNonce } = useConsole();

  const ctxGenRef = useRef(0);
  const reqIdRef = useRef(0);

  const [apps, setApps] = useState<SnsPlatformApplicationItem[]>([]);
  const [selected, setSelected] = useState<SnsPlatformApplicationItem[]>([]);
  const [filter, setFilter] = useState('');
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  // Create platform application modal (credential cleared immediately on submit/cancel/403/context-switch)
  const [createOpen, setCreateOpen] = useState(false);
  const [appName, setAppName] = useState('');
  const [platform, setPlatform] = useState('GCM');
  const [platformCredential, setPlatformCredential] = useState('');
  const [creating, setCreating] = useState(false);
  const [createDenied, setCreateDenied] = useState<AccessDeniedDetail | null>(null);
  const [createError, setCreateError] = useState<string | null>(null);

  const clearSensitiveModal = useCallback(() => {
    setPlatformCredential('');
  }, []);

  const loadApps = useCallback(async () => {
    const gen = ctxGenRef.current;
    const reqId = ++reqIdRef.current;
    setLoading(true);
    setDenied(null);
    setErrorMsg(null);
    try {
      const res = await api.get<{ platformApplications: SnsPlatformApplicationItem[] }>(
        '/api/services/sns/platform-applications'
      );
      if (gen !== ctxGenRef.current || reqId !== reqIdRef.current) return;
      const list = Array.isArray(res.platformApplications) ? res.platformApplications : [];
      setApps(list);
      setSelected((prev) =>
        prev.filter((item) =>
          list.some((row) => row.platformApplicationArn === item.platformApplicationArn)
        )
      );
    } catch (err: unknown) {
      if (gen !== ctxGenRef.current || reqId !== reqIdRef.current) return;
      setApps([]);
      setSelected([]);
      if (err instanceof ApiError && err.status === 403 && err.denied) {
        setDenied(err.denied);
      } else {
        setErrorMsg(getErrorMessage(err, 'Failed to load platform applications.'));
      }
    } finally {
      if (gen === ctxGenRef.current && reqId === reqIdRef.current) {
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    ctxGenRef.current += 1;
    reqIdRef.current += 1;
    clearSensitiveModal();
    setCreateOpen(false);
    setCreateDenied(null);
    setCreateError(null);
    setAppName('');
    setPlatform('GCM');
    setApps([]);
    setSelected([]);
    setDenied(null);
    setErrorMsg(null);
    void loadApps();
  }, [region, activePrincipal.arn, refreshNonce, loadApps, clearSensitiveModal]);

  const handleCloseCreate = () => {
    if (creating) return;
    clearSensitiveModal();
    setCreateDenied(null);
    setCreateError(null);
    setCreateOpen(false);
  };

  const handleCreate = async () => {
    const cleanName = appName.trim();
    const cred = platformCredential.trim();
    if (!cleanName) {
      setCreateError('Platform application name is required.');
      return;
    }
    if (!cred) {
      setCreateError('Synthetic platform credential is required.');
      return;
    }

    const gen = ctxGenRef.current;
    setCreating(true);
    setCreateDenied(null);
    setCreateError(null);

    try {
      await api.post('/api/services/sns/platform-applications', {
        name: cleanName,
        platform,
        platformCredential: cred,
      });
      // Immediately clear credential from component state on submit completion
      clearSensitiveModal();
      if (gen !== ctxGenRef.current) return;
      setCreateOpen(false);
      setAppName('');
      setPlatform('GCM');
      addFlash({
        type: 'success',
        header: 'Platform application created',
        content: `Created ${platform} platform application "${cleanName}".`,
      });
      void loadApps();
    } catch (err: unknown) {
      // Clear credential on 403 and after submission attempt
      if (err instanceof ApiError && err.status === 403) {
        clearSensitiveModal();
      } else {
        clearSensitiveModal();
      }
      if (gen !== ctxGenRef.current) return;
      if (err instanceof ApiError && err.status === 403 && err.denied) {
        setCreateDenied(err.denied);
      } else {
        setCreateError(getErrorMessage(err, 'Failed to create platform application.'));
      }
    } finally {
      if (gen === ctxGenRef.current) {
        setCreating(false);
      }
    }
  };

  const handleDelete = async () => {
    if (selected.length === 0) return;
    const gen = ctxGenRef.current;
    setBusy(true);
    setDenied(null);
    setErrorMsg(null);
    try {
      for (const app of selected) {
        try {
          await api.delete(
            `/api/services/sns/platform-applications?platformApplicationArn=${encodeURIComponent(app.platformApplicationArn)}`
          );
          if (gen !== ctxGenRef.current) return;
          const parsed = parsePlatformApp(app);
          addFlash({
            type: 'success',
            content: `Deleted platform application ${parsed.name}.`,
          });
        } catch (err: unknown) {
          if (gen !== ctxGenRef.current) return;
          if (err instanceof ApiError && err.status === 403 && err.denied) {
            setDenied(err.denied);
            break;
          }
          setErrorMsg(getErrorMessage(err, 'Failed to delete platform application.'));
        }
      }
      if (gen !== ctxGenRef.current) return;
      setSelected([]);
      void loadApps();
    } finally {
      if (gen === ctxGenRef.current) {
        setBusy(false);
      }
    }
  };

  const rows = useMemo(() => {
    const q = filter.trim().toLowerCase();
    return apps
      .map((item) => ({ raw: item, ...parsePlatformApp(item) }))
      .filter((row) => {
        if (!q) return true;
        return (
          row.name.toLowerCase().includes(q) ||
          row.platform.toLowerCase().includes(q) ||
          row.arn.toLowerCase().includes(q)
        );
      });
  }, [apps, filter]);

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Manage mobile push notification platform applications.`}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="sns" size={28} />
            <span>Push notifications</span>
            <Badge color="green">Live</Badge>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="m">
        <Alert type="info" header="Synthetic credentials only">
          This local sandbox accepts synthetic placeholder credentials for testing mobile push
          platform applications. Never enter real APNS certificates or FCM/GCM API keys.
        </Alert>

        {denied && <AccessDeniedAlert denied={denied} />}
        {errorMsg && (
          <Alert type="error" header="SNS error" dismissible onDismiss={() => setErrorMsg(null)}>
            {errorMsg}
          </Alert>
        )}

        <Table
          wrapLines
          selectionType="multi"
          selectedItems={selected}
          onSelectionChange={({ detail }) => setSelected(detail.selectedItems)}
          trackBy="platformApplicationArn"
          loading={loading}
          loadingText="Loading platform applications..."
          header={
            <Header
              variant="h2"
              counter={
                selected.length > 0 ? `(${selected.length}/${apps.length})` : `(${apps.length})`
              }
              actions={
                <SpaceBetween direction="horizontal" size="xs">
                  <Button
                    iconName="refresh"
                    ariaLabel="Refresh platform applications"
                    wrapText={false}
                    loading={loading}
                    onClick={() => void loadApps()}
                  />
                  <Button
                    wrapText={false}
                    loading={busy}
                    disabled={selected.length === 0}
                    onClick={() => void handleDelete()}
                  >
                    Delete
                  </Button>
                  <Button
                    variant="primary"
                    wrapText={false}
                    onClick={() => {
                      clearSensitiveModal();
                      setCreateDenied(null);
                      setCreateError(null);
                      setCreateOpen(true);
                    }}
                  >
                    Create platform application
                  </Button>
                </SpaceBetween>
              }
            >
              Platform applications
            </Header>
          }
          filter={
            <TextFilter
              filteringText={filter}
              onChange={({ detail }) => setFilter(detail.filteringText)}
              filteringPlaceholder="Search platform applications"
            />
          }
          items={rows.map((r) => r.raw)}
          columnDefinitions={[
            {
              id: 'name',
              header: 'Application name',
              minWidth: 165,
              width: 190,
              cell: (item) => {
                const name = parsePlatformApp(item).name;
                return (
                  <span
                    className="sim-arn-ellipsis"
                    style={{ maxWidth: 150, fontSize: 'inherit' }}
                    title={name}
                  >
                    {name}
                  </span>
                );
              },
            },
            {
              id: 'platform',
              header: 'Platform',
              minWidth: 110,
              width: 130,
              cell: (item) => <Badge color="grey">{parsePlatformApp(item).platform}</Badge>,
            },
            {
              id: 'status',
              header: 'Status',
              minWidth: 105,
              width: 115,
              cell: (item) => {
                const enabled = parsePlatformApp(item).enabled === 'Enabled';
                return (
                  <StatusIndicator type={enabled ? 'success' : 'stopped'}>
                    {enabled ? 'Enabled' : 'Disabled'}
                  </StatusIndicator>
                );
              },
            },
            {
              id: 'arn',
              header: 'Platform application ARN',
              minWidth: 200,
              width: 260,
              cell: (item) => (
                <code
                  className="sim-arn-ellipsis"
                  style={{ maxWidth: 220 }}
                  title={item.platformApplicationArn}
                >
                  {item.platformApplicationArn}
                </code>
              ),
            },
            {
              id: 'actions',
              header: 'Actions',
              minWidth: 100,
              width: 110,
              cell: (item) => (
                <Button
                  wrapText={false}
                  loading={busy}
                  onClick={async () => {
                    const gen = ctxGenRef.current;
                    setBusy(true);
                    setDenied(null);
                    setErrorMsg(null);
                    try {
                      await api.delete(
                        `/api/services/sns/platform-applications?platformApplicationArn=${encodeURIComponent(item.platformApplicationArn)}`
                      );
                      if (gen !== ctxGenRef.current) return;
                      addFlash({
                        type: 'success',
                        content: `Deleted platform application ${parsePlatformApp(item).name}.`,
                      });
                      void loadApps();
                    } catch (err: unknown) {
                      if (gen !== ctxGenRef.current) return;
                      if (err instanceof ApiError && err.status === 403 && err.denied) {
                        setDenied(err.denied);
                      } else {
                        setErrorMsg(
                          getErrorMessage(err, 'Failed to delete platform application.')
                        );
                      }
                    } finally {
                      if (gen === ctxGenRef.current) setBusy(false);
                    }
                  }}
                >
                  Delete
                </Button>
              ),
            },
          ]}
          empty={
            <div className="sim-empty-centered">
              <strong>No platform applications</strong>
              <Box color="text-body-secondary">
                Create a platform application with synthetic credentials to test mobile push
                workflows.
              </Box>
              <Button
                variant="primary"
                wrapText={false}
                onClick={() => {
                  clearSensitiveModal();
                  setCreateDenied(null);
                  setCreateError(null);
                  setCreateOpen(true);
                }}
              >
                Create platform application
              </Button>
            </div>
          }
        />
      </SpaceBetween>

      <Modal
        visible={createOpen}
        onDismiss={handleCloseCreate}
        header="Create platform application"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button wrapText={false} disabled={creating} onClick={handleCloseCreate}>
                Cancel
              </Button>
              <Button
                variant="primary"
                wrapText={false}
                loading={creating}
                onClick={() => void handleCreate()}
              >
                Create platform application
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="m">
          {createDenied && <AccessDeniedAlert denied={createDenied} />}
          {createError && (
            <Alert
              type="error"
              header="Could not create platform application"
              dismissible
              onDismiss={() => setCreateError(null)}
            >
              {createError}
            </Alert>
          )}
          <FormField
            label="Application name"
            description="Unique name for your platform application in this region."
          >
            <Input
              value={appName}
              disabled={creating}
              placeholder="test-mobile-app"
              onChange={({ detail }) => setAppName(detail.value)}
            />
          </FormField>
          <FormField label="Push notification platform">
            <Select
              selectedOption={
                SNS_PUSH_PLATFORMS.find((p) => p.value === platform) || SNS_PUSH_PLATFORMS[0]
              }
              disabled={creating}
              onChange={({ detail }) => setPlatform(detail.selectedOption.value || 'GCM')}
              options={SNS_PUSH_PLATFORMS}
            />
          </FormField>
          <FormField
            label="Platform credential (synthetic)"
            description="Cleared from browser memory immediately on submit, cancel, 403, or context switch."
          >
            <Input
              type="password"
              value={platformCredential}
              disabled={creating}
              placeholder="synthetic-test-credential"
              autoComplete="off"
              onChange={({ detail }) => setPlatformCredential(detail.value)}
            />
          </FormField>
        </SpaceBetween>
      </Modal>
    </ContentLayout>
  );
}
