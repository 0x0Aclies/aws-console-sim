import { useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import ButtonDropdown from '@cloudscape-design/components/button-dropdown';
import Checkbox from '@cloudscape-design/components/checkbox';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import KeyValuePairs from '@cloudscape-design/components/key-value-pairs';
import Modal from '@cloudscape-design/components/modal';
import SpaceBetween from '@cloudscape-design/components/space-between';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table from '@cloudscape-design/components/table';
import Tabs from '@cloudscape-design/components/tabs';
import TextFilter from '@cloudscape-design/components/text-filter';
import Textarea from '@cloudscape-design/components/textarea';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type { AccessDeniedDetail, SecretMeta, SecretValue } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';

function formatDate(iso: string | null): string {
  if (!iso) return '—';
  try {
    return new Date(iso).toLocaleString();
  } catch {
    return iso;
  }
}

export default function SecretsManagerPage() {
  const { region, activePrincipal, refreshNonce, bumpRefresh, addFlash } = useConsole();
  const navigate = useNavigate();

  const [secrets, setSecrets] = useState<SecretMeta[]>([]);
  const [selected, setSelected] = useState<SecretMeta[]>([]);
  const [filter, setFilter] = useState('');
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);

  const [revealed, setRevealed] = useState<SecretValue | null>(null);
  const [activeTab, setActiveTab] = useState('overview');
  const revealReqIdRef = useRef(0);

  // Modals
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [forceDelete, setForceDelete] = useState(true);
  const [rotateOpen, setRotateOpen] = useState(false);
  const [rotateDays, setRotateDays] = useState('30');
  const [updateOpen, setUpdateOpen] = useState(false);
  const [updateVal, setUpdateVal] = useState('');

  const activeSecret = selected[0] || null;

  const load = async () => {
    setDenied(null);
    try {
      const res = await api.get<{ secrets: SecretMeta[] }>('/api/services/secretsmanager/secrets');
      setSecrets(res.secrets);
      setSelected((prev) =>
        prev
          .map((p) => res.secrets.find((s) => s.arn === p.arn))
          .filter((s): s is SecretMeta => Boolean(s))
      );
    } catch (e: any) {
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else addFlash({ type: 'error', content: e.message });
    }
  };

  useEffect(() => {
    load();
  }, [region, refreshNonce]);

  useEffect(() => {
    revealReqIdRef.current += 1;
    setRevealed(null);
    setActiveTab('overview');
  }, [activeSecret?.arn, activePrincipal.arn, region]);

  const filtered = useMemo(() => {
    const q = filter.trim().toLowerCase();
    if (!q) return secrets;
    return secrets.filter(
      (s) => s.name.toLowerCase().includes(q) || s.description.toLowerCase().includes(q)
    );
  }, [secrets, filter]);

  const handleReveal = async () => {
    if (!activeSecret) return;
    const reqId = ++revealReqIdRef.current;
    const targetArn = activeSecret.arn;
    const targetName = activeSecret.name;
    setDenied(null);
    try {
      const res = await api.get<SecretValue>(
        `/api/services/secretsmanager/secrets/value?secretId=${encodeURIComponent(targetArn)}`
      );
      if (reqId !== revealReqIdRef.current) return;
      setRevealed(res);
      addFlash({
        type: 'info',
        content: `Retrieved secret value for ${targetName} (logged to CloudTrail with value redacted).`,
      });
    } catch (e: any) {
      if (reqId !== revealReqIdRef.current) return;
      setRevealed(null);
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else addFlash({ type: 'error', content: e.message });
    }
  };

  const versionEntries = useMemo(() => {
    if (!activeSecret?.versionIdsToStages) return [];
    return Object.entries(activeSecret.versionIdsToStages).map(([versionId, stages]) => ({
      versionId,
      stages,
    }));
  }, [activeSecret]);

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Manage encrypted secrets, version stages, on-demand GetSecretValue reveals, and simulated rotation.`}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="secrets-manager" size={28} />
            <span>Secrets</span>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="m">
        {denied && <AccessDeniedAlert denied={denied} />}

        <Table
          selectionType="multi"
          selectedItems={selected}
          onSelectionChange={({ detail }) => setSelected(detail.selectedItems)}
          trackBy="arn"
          header={
            <Header
              variant="h2"
              counter={
                selected.length
                  ? `(${selected.length}/${secrets.length})`
                  : `(${secrets.length})`
              }
              actions={
                <SpaceBetween direction="horizontal" size="xs">
                  <Button iconName="refresh" ariaLabel="Refresh secrets" onClick={load} />
                  <ButtonDropdown
                    disabled={!activeSecret}
                    items={[
                      { id: 'reveal', text: 'Retrieve secret value' },
                      { id: 'update', text: 'Update secret value' },
                      { id: 'rotate', text: 'Simulate rotation' },
                      { id: 'delete', text: 'Delete secret' },
                    ]}
                    onItemClick={({ detail }) => {
                      if (detail.id === 'reveal') {
                        setActiveTab('value');
                        handleReveal();
                      } else if (detail.id === 'update') {
                        setUpdateVal(revealed?.secretString || '');
                        setUpdateOpen(true);
                      } else if (detail.id === 'rotate') {
                        setRotateOpen(true);
                      } else if (detail.id === 'delete') {
                        setDeleteOpen(true);
                      }
                    }}
                  >
                    Actions
                  </ButtonDropdown>
                  <Button variant="primary" onClick={() => navigate('/secretsmanager/create')}>
                    Store a new secret
                  </Button>
                </SpaceBetween>
              }
            >
              Secrets
            </Header>
          }
          filter={
            <TextFilter
              filteringText={filter}
              onChange={({ detail }) => setFilter(detail.filteringText)}
              filteringPlaceholder="Search secrets by name or description"
            />
          }
          items={filtered}
          columnDefinitions={[
            {
              id: 'name',
              header: 'Secret name',
              cell: (s) => (
                <button
                  type="button"
                  className="sim-underlined-link"
                  onClick={(e) => {
                    e.stopPropagation();
                    setSelected([s]);
                  }}
                >
                  {s.name}
                </button>
              ),
            },
            { id: 'desc', header: 'Description', cell: (s) => s.description || '—' },
            { id: 'lastAccessed', header: 'Last retrieved', cell: (s) => formatDate(s.lastAccessedDate) },
            { id: 'created', header: 'Created on', cell: (s) => formatDate(s.createdDate) },
          ]}
          empty={
            <div className="sim-empty-centered">
              <strong>No secrets</strong>
              <Box variant="small" color="text-body-secondary">
                Store database credentials, API keys, or plaintext secrets with live IAM access enforcement.
              </Box>
              <Button variant="primary" onClick={() => navigate('/secretsmanager/create')}>
                Store a new secret
              </Button>
            </div>
          }
        />

        {activeSecret && (
          <Container
            header={
              <Header
                variant="h2"
                description={activeSecret.description || 'No description'}
                actions={
                  <SpaceBetween direction="horizontal" size="xs">
                    <Button onClick={() => setRotateOpen(true)}>Simulate rotation</Button>
                    <Button onClick={() => setDeleteOpen(true)}>Delete secret</Button>
                  </SpaceBetween>
                }
              >
                {activeSecret.name}
              </Header>
            }
          >
            <Tabs
              activeTabId={activeTab}
              onChange={({ detail }) => setActiveTab(detail.activeTabId)}
              tabs={[
                {
                  id: 'overview',
                  label: 'Overview',
                  content: (
                    <SpaceBetween size="m">
                      <KeyValuePairs
                        columns={2}
                        items={[
                          { label: 'Secret ARN', value: <code>{activeSecret.arn}</code> },
                          { label: 'Encryption key (KMS)', value: <code>{activeSecret.kmsKeyId || 'aws/secretsmanager (default)'}</code> },
                          {
                            label: 'Rotation status',
                            value: activeSecret.rotationEnabled ? (
                              <StatusIndicator type="success">
                                Enabled ({activeSecret.rotationRules?.AutomaticallyAfterDays || '—'}d schedule)
                              </StatusIndicator>
                            ) : (
                              <StatusIndicator type="stopped">Disabled</StatusIndicator>
                            ),
                          },
                          { label: 'Last rotated', value: formatDate(activeSecret.lastRotatedDate) },
                          { label: 'Last changed', value: formatDate(activeSecret.lastChangedDate) },
                          { label: 'Created on', value: formatDate(activeSecret.createdDate) },
                        ]}
                      />

                      <Box variant="h3">Version stages</Box>
                      <Table
                        items={versionEntries}
                        columnDefinitions={[
                          { id: 'ver', header: 'Version ID', cell: (v) => <code>{v.versionId}</code> },
                          {
                            id: 'stages',
                            header: 'Stages',
                            cell: (v) => (
                              <SpaceBetween direction="horizontal" size="xxs">
                                {v.stages.map((st) => (
                                  <Badge key={st} color={st === 'AWSCURRENT' ? 'blue' : 'grey'}>
                                    {st}
                                  </Badge>
                                ))}
                              </SpaceBetween>
                            ),
                          },
                        ]}
                        empty="No version stage metadata available."
                      />
                    </SpaceBetween>
                  ),
                },
                {
                  id: 'value',
                  label: 'Secret value',
                  content: (
                    <SpaceBetween size="m">
                      <Alert type="info" header="On-demand secret retrieval">
                        Secrets are never fetched automatically. Clicking{' '}
                        <strong>Retrieve secret value</strong> invokes{' '}
                        <code>secretsmanager:GetSecretValue</code> and logs the access in CloudTrail
                        (with secret material redacted).
                      </Alert>

                      <SpaceBetween direction="horizontal" size="xs">
                        <Button variant="primary" onClick={handleReveal}>
                          Retrieve secret value
                        </Button>
                        <Button
                          onClick={() => {
                            setUpdateVal(revealed?.secretString || '');
                            setUpdateOpen(true);
                          }}
                        >
                          Update value
                        </Button>
                        {revealed && (
                          <Button onClick={() => setRevealed(null)}>Close</Button>
                        )}
                      </SpaceBetween>

                      {revealed && (
                        <Container header={<Header variant="h3">Current value (version {revealed.versionId || 'latest'})</Header>}>
                          {revealed.secretKeyValues ? (
                            <Table
                              items={Object.entries(revealed.secretKeyValues).map(([k, v]) => ({
                                key: k,
                                value: typeof v === 'string' ? v : JSON.stringify(v),
                              }))}
                              columnDefinitions={[
                                { id: 'key', header: 'Key', cell: (r) => <code>{r.key}</code> },
                                { id: 'val', header: 'Value', cell: (r) => <code>{r.value}</code> },
                              ]}
                            />
                          ) : (
                            <pre className="sim-log-pre">{revealed.secretString || ''}</pre>
                          )}
                        </Container>
                      )}
                    </SpaceBetween>
                  ),
                },
              ]}
            />
          </Container>
        )}
      </SpaceBetween>

      {/* Simulate Rotation Modal */}
      <Modal
        visible={rotateOpen}
        onDismiss={() => setRotateOpen(false)}
        header={`Simulate rotation for ${activeSecret?.name || ''}`}
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button variant="link" onClick={() => setRotateOpen(false)}>Cancel</Button>
              <Button
                variant="primary"
                onClick={async () => {
                  if (!activeSecret) return;
                  setDenied(null);
                  try {
                    await api.post('/api/services/secretsmanager/secrets/rotate', {
                      secretId: activeSecret.arn,
                      automaticallyAfterDays: rotateDays ? Number(rotateDays) : undefined,
                    });
                    addFlash({
                      type: 'success',
                      header: 'Rotation simulated',
                      content: `Rotated version metadata for ${activeSecret.name} (AWSCURRENT/AWSPREVIOUS).`,
                    });
                    setRotateOpen(false);
                    bumpRefresh();
                  } catch (e: any) {
                    setRotateOpen(false);
                    if (e instanceof ApiError && e.denied) setDenied(e.denied);
                    else addFlash({ type: 'error', content: e.message });
                  }
                }}
              >
                Simulate rotation
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="m">
          <Box>
            Triggers a local simulated <code>secretsmanager:RotateSecret</code> call without executing any external Lambda function.
          </Box>
          <FormField label="Schedule interval (days)">
            <Input type="number" value={rotateDays} onChange={({ detail }) => setRotateDays(detail.value)} />
          </FormField>
        </SpaceBetween>
      </Modal>

      {/* Update Secret Value Modal */}
      <Modal
        visible={updateOpen}
        onDismiss={() => setUpdateOpen(false)}
        header={`Update secret value: ${activeSecret?.name || ''}`}
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button variant="link" onClick={() => setUpdateOpen(false)}>Cancel</Button>
              <Button
                variant="primary"
                disabled={!updateVal.trim()}
                onClick={async () => {
                  if (!activeSecret) return;
                  setDenied(null);
                  try {
                    await api.put('/api/services/secretsmanager/secrets/value', {
                      secretId: activeSecret.arn,
                      secretString: updateVal,
                    });
                    addFlash({ type: 'success', content: `Updated secret value for ${activeSecret.name}.` });
                    setRevealed(null);
                    setUpdateOpen(false);
                    bumpRefresh();
                  } catch (e: any) {
                    setUpdateOpen(false);
                    if (e instanceof ApiError && e.denied) setDenied(e.denied);
                    else addFlash({ type: 'error', content: e.message });
                  }
                }}
              >
                Save new version
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <FormField label="New secret value (JSON or plaintext)">
          <Textarea
            rows={6}
            value={updateVal}
            onChange={({ detail }) => setUpdateVal(detail.value)}
            placeholder='{"username":"app","password":"new-synthetic-value"}'
          />
        </FormField>
      </Modal>

      {/* Delete Secret Modal */}
      <Modal
        visible={deleteOpen}
        onDismiss={() => setDeleteOpen(false)}
        header={`Delete secret ${activeSecret?.name || ''}?`}
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button variant="link" onClick={() => setDeleteOpen(false)}>Cancel</Button>
              <Button
                variant="primary"
                onClick={async () => {
                  if (!activeSecret) return;
                  setDenied(null);
                  try {
                    await api.delete(
                      `/api/services/secretsmanager/secrets?secretId=${encodeURIComponent(activeSecret.arn)}&forceDelete=${forceDelete}`
                    );
                    addFlash({
                      type: 'success',
                      content: forceDelete
                        ? `Permanently deleted ${activeSecret.name}.`
                        : `Scheduled ${activeSecret.name} for deletion (7-day recovery window).`,
                    });
                    setDeleteOpen(false);
                    setSelected([]);
                    bumpRefresh();
                  } catch (e: any) {
                    setDeleteOpen(false);
                    if (e instanceof ApiError && e.denied) setDenied(e.denied);
                    else addFlash({ type: 'error', content: e.message });
                  }
                }}
              >
                Delete secret
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="m">
          <Box>
            Choose whether to immediately delete <code>{activeSecret?.name}</code> without recovery or schedule deletion.
          </Box>
          <Checkbox
            checked={forceDelete}
            onChange={({ detail }) => setForceDelete(detail.checked)}
          >
            Force delete immediately without recovery window
          </Checkbox>
        </SpaceBetween>
      </Modal>
    </ContentLayout>
  );
}
