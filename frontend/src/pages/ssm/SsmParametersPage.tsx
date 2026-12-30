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
import Modal from '@cloudscape-design/components/modal';
import Select from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Table from '@cloudscape-design/components/table';
import Tabs from '@cloudscape-design/components/tabs';
import TextFilter from '@cloudscape-design/components/text-filter';
import Textarea from '@cloudscape-design/components/textarea';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type {
  AccessDeniedDetail,
  KmsKeyItem,
  SsmParameter,
  SsmParameterHistoryItem,
} from '../../api/types';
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

function getErrorMessage(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message) return err.message;
  return fallback;
}

export default function SsmParametersPage() {
  const { region, activePrincipal, refreshNonce, bumpRefresh, addFlash } = useConsole();
  const navigate = useNavigate();

  const [params, setParams] = useState<SsmParameter[]>([]);
  const [selected, setSelected] = useState<SsmParameter[]>([]);
  const [filterText, setFilterText] = useState('');
  const [pathFilter, setPathFilter] = useState('');
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [kmsKeys, setKmsKeys] = useState<KmsKeyItem[]>([]);

  // Inspector state
  const [activeTab, setActiveTab] = useState('overview');
  const [loadedValue, setLoadedValue] = useState<SsmParameter | null>(null);
  const [showDecrypted, setShowDecrypted] = useState(false);
  const [history, setHistory] = useState<SsmParameterHistoryItem[]>([]);
  const valueReqIdRef = useRef(0);
  const historyReqIdRef = useRef(0);

  // Edit modal (kept for editing existing parameters; creation uses /ssm/parameters/create)
  const [editorOpen, setEditorOpen] = useState(false);
  const [savingEdit, setSavingEdit] = useState(false);
  const [editError, setEditError] = useState<string | null>(null);
  const [pName, setPName] = useState('');
  const [pType, setPType] = useState<'String' | 'StringList' | 'SecureString'>('String');
  const [pTier, setPTier] = useState<'Standard' | 'Advanced'>('Standard');
  const [pValue, setPValue] = useState('');
  const [pDesc, setPDesc] = useState('');
  const [pKeyId, setPKeyId] = useState('');
  const [pOverwrite, setPOverwrite] = useState(true);

  // Delete modal
  const [deleteOpen, setDeleteOpen] = useState(false);

  const activeParam = selected[0] || null;

  const load = async (overridePath?: string) => {
    setDenied(null);
    const activePath = overridePath !== undefined ? overridePath : pathFilter;
    const qs = activePath.trim()
      ? `?path=${encodeURIComponent(activePath.trim())}&recursive=true&withDecryption=false`
      : '';
    try {
      const res = await api.get<{ parameters: SsmParameter[] }>(
        `/api/services/ssm/parameters${qs}`
      );
      setParams(res.parameters);
      setSelected((prev) =>
        prev
          .map((p) => res.parameters.find((r) => r.name === p.name))
          .filter((r): r is SsmParameter => Boolean(r))
      );
    } catch (e: unknown) {
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else addFlash({ type: 'error', content: getErrorMessage(e, 'Failed to load parameters.') });
    }
  };

  useEffect(() => {
    load();
    api
      .get<{ keys: KmsKeyItem[] }>('/api/services/kms/keys')
      .then((res) => setKmsKeys(res.keys || []))
      .catch(() => {});
  }, [region, refreshNonce]);

  const loadParamValue = async (name: string, withDecryption: boolean) => {
    const reqId = ++valueReqIdRef.current;
    setDenied(null);
    try {
      const res = await api.get<SsmParameter>(
        `/api/services/ssm/parameters/value?name=${encodeURIComponent(name)}&withDecryption=${withDecryption}`
      );
      if (reqId !== valueReqIdRef.current) return;
      setLoadedValue(res);
      setShowDecrypted(withDecryption);
    } catch (e: unknown) {
      if (reqId !== valueReqIdRef.current) return;
      setLoadedValue(null);
      setShowDecrypted(false);
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else addFlash({ type: 'error', content: getErrorMessage(e, 'Failed to load parameter value.') });
    }
  };

  const loadParamHistory = async (name: string, withDecryption = false) => {
    const reqId = ++historyReqIdRef.current;
    setDenied(null);
    try {
      const res = await api.get<{ history: SsmParameterHistoryItem[] }>(
        `/api/services/ssm/parameters/history?name=${encodeURIComponent(name)}&withDecryption=${withDecryption}`
      );
      if (reqId !== historyReqIdRef.current) return;
      setHistory(res.history);
    } catch (e: unknown) {
      if (reqId !== historyReqIdRef.current) return;
      setHistory([]);
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else addFlash({ type: 'error', content: getErrorMessage(e, 'Failed to load parameter history.') });
    }
  };

  useEffect(() => {
    valueReqIdRef.current += 1;
    historyReqIdRef.current += 1;
    setShowDecrypted(false);
    setLoadedValue(null);
    setHistory([]);
    setActiveTab('overview');
    if (activeParam) {
      loadParamValue(activeParam.name, false);
      loadParamHistory(activeParam.name, false);
    }
  }, [activeParam?.name, activePrincipal.arn, region]);

  const filtered = useMemo(() => {
    const q = filterText.trim().toLowerCase();
    if (!q) return params;
    return params.filter(
      (p) =>
        p.name.toLowerCase().includes(q) ||
        p.type.toLowerCase().includes(q) ||
        (p.description || '').toLowerCase().includes(q)
    );
  }, [params, filterText]);

  const closeEditor = () => {
    setEditorOpen(false);
    setEditError(null);
    setPValue('');
  };

  const openEditModal = (p: SsmParameter) => {
    setEditError(null);
    setPName(p.name);
    setPType(p.type as 'String' | 'StringList' | 'SecureString');
    setPTier((p.tier === 'Advanced' ? 'Advanced' : 'Standard') as 'Standard' | 'Advanced');
    setPValue(p.type === 'SecureString' ? '' : (loadedValue?.value || p.value || ''));
    setPDesc(p.description || '');
    setPKeyId(p.keyId || '');
    setPOverwrite(true);
    setEditorOpen(true);
  };

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Hierarchical Parameter Store with masked SecureString values and live kms:Decrypt enforcement.`}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="ssm" size={28} />
            <span>Parameter Store</span>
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
          trackBy="name"
          header={
            <Header
              variant="h2"
              counter={
                selected.length
                  ? `(${selected.length}/${params.length})`
                  : `(${params.length})`
              }
              actions={
                <SpaceBetween direction="horizontal" size="xs">
                  <Button iconName="refresh" ariaLabel="Refresh parameters" onClick={() => load()} />
                  <Button
                    disabled={selected.length !== 1}
                    onClick={() => activeParam && openEditModal(activeParam)}
                  >
                    Edit
                  </Button>
                  <Button
                    disabled={selected.length !== 1}
                    onClick={() => setDeleteOpen(true)}
                  >
                    Delete
                  </Button>
                  <Button
                    variant="primary"
                    wrapText={false}
                    onClick={() => navigate('/ssm/parameters/create')}
                  >
                    Create parameter
                  </Button>
                </SpaceBetween>
              }
            >
              My parameters
            </Header>
          }
          filter={
            <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', alignItems: 'center' }}>
              <div style={{ flex: 1, minWidth: 220 }}>
                <TextFilter
                  filteringText={filterText}
                  onChange={({ detail }) => setFilterText(detail.filteringText)}
                  filteringPlaceholder="Filter visible parameters"
                />
              </div>
              <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
                <Input
                  value={pathFilter}
                  onChange={({ detail }) => setPathFilter(detail.value)}
                  placeholder="Path prefix e.g. /prod/app"
                  onKeyDown={(e) => {
                    if (e.detail.key === 'Enter') load(pathFilter);
                  }}
                />
                <Button onClick={() => load(pathFilter)}>Query path</Button>
                {pathFilter && (
                  <Button
                    onClick={() => {
                      setPathFilter('');
                      load('');
                    }}
                  >
                    Clear
                  </Button>
                )}
              </div>
            </div>
          }
          items={filtered}
          columnDefinitions={[
            {
              id: 'name',
              header: 'Name',
              cell: (p) => (
                <button
                  type="button"
                  className="sim-underlined-link"
                  onClick={(e) => {
                    e.stopPropagation();
                    setSelected([p]);
                  }}
                >
                  <code>{p.name}</code>
                </button>
              ),
            },
            {
              id: 'type',
              header: 'Type',
              cell: (p) => (
                <Badge color={p.type === 'SecureString' ? 'blue' : 'grey'}>{p.type}</Badge>
              ),
            },
            { id: 'tier', header: 'Tier', cell: (p) => p.tier || 'Standard' },
            { id: 'version', header: 'Version', cell: (p) => String(p.version) },
            { id: 'modified', header: 'Last modified', cell: (p) => formatDate(p.lastModifiedDate) },
            {
              id: 'value',
              header: 'Value',
              cell: (p) =>
                p.type === 'SecureString' ? (
                  <span className="sim-secret-masked">[encrypted]</span>
                ) : p.value !== undefined ? (
                  <code>{p.value}</code>
                ) : (
                  <Box color="text-body-secondary" fontSize="body-s">Select to view</Box>
                ),
            },
          ]}
          empty={
            <div className="sim-empty-centered">
              <strong>No parameters</strong>
              <Box variant="small" color="text-body-secondary">
                Create String, StringList, or KMS-encrypted SecureString parameters.
              </Box>
              <Button
                variant="primary"
                wrapText={false}
                onClick={() => navigate('/ssm/parameters/create')}
              >
                Create parameter
              </Button>
            </div>
          }
        />

        {activeParam && (
          <Container
            header={
              <Header
                variant="h2"
                description={activeParam.arn}
                actions={
                  <SpaceBetween direction="horizontal" size="xs">
                    <Button onClick={() => openEditModal(activeParam)}>Edit</Button>
                    <Button onClick={() => setDeleteOpen(true)}>Delete</Button>
                  </SpaceBetween>
                }
              >
                <code>{activeParam.name}</code>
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
                        columns={3}
                        items={[
                          { label: 'Name', value: <code>{activeParam.name}</code> },
                          {
                            label: 'Type',
                            value: (
                              <Badge color={activeParam.type === 'SecureString' ? 'blue' : 'grey'}>
                                {activeParam.type}
                              </Badge>
                            ),
                          },
                          { label: 'Tier', value: activeParam.tier || 'Standard' },
                          { label: 'Version', value: String(activeParam.version) },
                          { label: 'Key ID', value: <code>{activeParam.keyId || 'alias/aws/ssm (default)'}</code> },
                          { label: 'Last modified', value: formatDate(activeParam.lastModifiedDate) },
                        ]}
                      />

                      <Container
                        header={
                          <Header
                            variant="h3"
                            actions={
                              activeParam.type === 'SecureString' ? (
                                <Button
                                  variant={showDecrypted ? 'normal' : 'primary'}
                                  onClick={() => {
                                    const next = !showDecrypted;
                                    loadParamValue(activeParam.name, next);
                                    loadParamHistory(activeParam.name, next);
                                  }}
                                >
                                  {showDecrypted ? 'Hide decrypted value' : 'Show decrypted value'}
                                </Button>
                              ) : undefined
                            }
                          >
                            Value
                          </Header>
                        }
                      >
                        <SpaceBetween size="xs">
                          {activeParam.type === 'SecureString' && !showDecrypted && (
                            <Alert type="info">
                              Encrypted parameter value is masked as <code>[encrypted]</code>. Click{' '}
                              <strong>Show decrypted value</strong> to call{' '}
                              <code>?withDecryption=true</code> (enforces <code>kms:Decrypt</code> for CMKs and logs in CloudTrail).
                            </Alert>
                          )}
                          <pre className="sim-log-pre">
                            {activeParam.type === 'SecureString' && !showDecrypted
                              ? '[encrypted]'
                              : loadedValue?.value ?? '—'}
                          </pre>
                        </SpaceBetween>
                      </Container>
                    </SpaceBetween>
                  ),
                },
                {
                  id: 'history',
                  label: `History (${history.length})`,
                  content: (
                    <Table
                      items={history}
                      columnDefinitions={[
                        { id: 'ver', header: 'Version', cell: (h) => String(h.version) },
                        { id: 'type', header: 'Type', cell: (h) => h.type },
                        {
                          id: 'value',
                          header: 'Value',
                          cell: (h) =>
                            h.type === 'SecureString' && !h.decrypted ? (
                              <span className="sim-secret-masked">[encrypted]</span>
                            ) : (
                              <code>{h.value || '—'}</code>
                            ),
                        },
                        { id: 'desc', header: 'Description', cell: (h) => h.description || '—' },
                        { id: 'mod', header: 'Last modified', cell: (h) => formatDate(h.lastModifiedDate) },
                      ]}
                      empty="No parameter history returned."
                    />
                  ),
                },
              ]}
            />
          </Container>
        )}
      </SpaceBetween>

      {/* Edit Modal */}
      <Modal
        visible={editorOpen}
        onDismiss={closeEditor}
        header={`Edit parameter ${pName}`}
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button variant="link" wrapText={false} disabled={savingEdit} onClick={closeEditor}>
                Cancel
              </Button>
              <Button
                variant="primary"
                wrapText={false}
                loading={savingEdit}
                disabled={!pName.trim() || !pValue}
                onClick={async () => {
                  const savedName = pName.trim();
                  setSavingEdit(true);
                  setEditError(null);
                  setDenied(null);
                  try {
                    await api.put('/api/services/ssm/parameters', {
                      name: savedName,
                      value: pValue,
                      type: pType,
                      tier: pTier,
                      description: pDesc.trim(),
                      overwrite: pOverwrite,
                      keyId: pType === 'SecureString' && pKeyId ? pKeyId : null,
                    });
                    addFlash({
                      type: 'success',
                      header: 'Parameter updated',
                      content: savedName,
                    });
                    closeEditor();
                    bumpRefresh();
                    setShowDecrypted(false);
                    loadParamValue(savedName, false);
                    loadParamHistory(savedName, false);
                  } catch (e: unknown) {
                    if (e instanceof ApiError && e.denied) {
                      closeEditor();
                      setDenied(e.denied);
                    } else {
                      setEditError(getErrorMessage(e, 'Failed to update parameter.'));
                    }
                  } finally {
                    setSavingEdit(false);
                  }
                }}
              >
                Save changes
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="s">
          {editError && (
            <Alert type="error" header="Could not update parameter" dismissible onDismiss={() => setEditError(null)}>
              {editError}
            </Alert>
          )}
          <FormField label="Name" description="Use forward slashes for hierarchy, e.g. /prod/api/url">
            <Input
              value={pName}
              disabled
              onChange={({ detail }) => setPName(detail.value)}
            />
          </FormField>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
            <FormField label="Type">
              <Select
                selectedOption={{ label: pType, value: pType }}
                onChange={({ detail }) =>
                  setPType((detail.selectedOption.value || 'String') as 'String' | 'StringList' | 'SecureString')
                }
                options={[
                  { label: 'String', value: 'String' },
                  { label: 'StringList', value: 'StringList' },
                  { label: 'SecureString', value: 'SecureString' },
                ]}
              />
            </FormField>
            <FormField label="Tier">
              <Select
                selectedOption={{ label: pTier, value: pTier }}
                onChange={({ detail }) =>
                  setPTier((detail.selectedOption.value || 'Standard') as 'Standard' | 'Advanced')
                }
                options={[
                  { label: 'Standard', value: 'Standard' },
                  { label: 'Advanced', value: 'Advanced' },
                ]}
              />
            </FormField>
          </div>
          {pType === 'SecureString' && (
            <FormField label="KMS key ID (optional)" description="Leave default or choose a CMK to test kms:Decrypt enforcement.">
              <Select
                selectedOption={
                  pKeyId
                    ? { label: pKeyId, value: pKeyId }
                    : { label: 'alias/aws/ssm (default)', value: '' }
                }
                onChange={({ detail }) => setPKeyId(detail.selectedOption.value || '')}
                options={[
                  { label: 'alias/aws/ssm (default)', value: '' },
                  ...kmsKeys.map((k) => ({
                    label: k.aliases[0] || k.keyId,
                    value: k.keyId,
                    description: k.description || k.arn,
                  })),
                ]}
              />
            </FormField>
          )}
          <FormField label="Value">
            <Textarea
              rows={4}
              value={pValue}
              onChange={({ detail }) => setPValue(detail.value)}
              placeholder={pType === 'StringList' ? 'item1,item2,item3' : 'Enter parameter value'}
            />
          </FormField>
          <FormField label="Description (optional)">
            <Input value={pDesc} onChange={({ detail }) => setPDesc(detail.value)} />
          </FormField>
          <Checkbox
            checked={pOverwrite}
            onChange={({ detail }) => setPOverwrite(detail.checked)}
          >
            Overwrite existing parameter version
          </Checkbox>
        </SpaceBetween>
      </Modal>

      {/* Delete Modal */}
      <Modal
        visible={deleteOpen}
        onDismiss={() => setDeleteOpen(false)}
        header={`Delete parameter ${activeParam?.name || ''}?`}
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button variant="link" onClick={() => setDeleteOpen(false)}>Cancel</Button>
              <Button
                variant="primary"
                onClick={async () => {
                  if (!activeParam) return;
                  setDenied(null);
                  try {
                    await api.delete(
                      `/api/services/ssm/parameters?name=${encodeURIComponent(activeParam.name)}`
                    );
                    addFlash({ type: 'success', content: `Deleted parameter ${activeParam.name}.` });
                    setDeleteOpen(false);
                    setSelected([]);
                    bumpRefresh();
                  } catch (e: unknown) {
                    setDeleteOpen(false);
                    if (e instanceof ApiError && e.denied) setDenied(e.denied);
                    else addFlash({ type: 'error', content: getErrorMessage(e, 'Failed to delete parameter.') });
                  }
                }}
              >
                Delete
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <Box>Parameter <code>{activeParam?.name}</code> will be permanently deleted.</Box>
      </Modal>
    </ContentLayout>
  );
}
