import { useCallback, useEffect, useRef, useState } from 'react';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import ButtonDropdown from '@cloudscape-design/components/button-dropdown';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import KeyValuePairs from '@cloudscape-design/components/key-value-pairs';
import SpaceBetween from '@cloudscape-design/components/space-between';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table from '@cloudscape-design/components/table';
import Tabs from '@cloudscape-design/components/tabs';
import TextFilter from '@cloudscape-design/components/text-filter';
import Textarea from '@cloudscape-design/components/textarea';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type { AccessDeniedDetail, KmsKeyItem } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import JsonPolicyEditor from '../../components/JsonPolicyEditor';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';
import { getErrorMessage } from '../iam/iamUtils';

export default function KmsPage() {
  const navigate = useNavigate();
  const { region, activePrincipal, addFlash, refreshNonce } = useConsole();
  const reqRef = useRef(0);
  const [keys, setKeys] = useState<KmsKeyItem[]>([]);
  const [selected, setSelected] = useState<KmsKeyItem[]>([]);
  const [filter, setFilter] = useState('');
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [detailTab, setDetailTab] = useState('general');

  const [policyJson, setPolicyJson] = useState('');
  const [plaintext, setPlaintext] = useState('hello-local-kms');
  const [ciphertext, setCiphertext] = useState('');
  const [decrypted, setDecrypted] = useState('');

  const load = useCallback(async () => {
    const reqId = ++reqRef.current;
    setDenied(null);
    try {
      const res = await api.get<{ keys: KmsKeyItem[] }>('/api/services/kms/keys');
      if (reqId !== reqRef.current) return;
      setKeys(res.keys);
      setSelected((prev) =>
        prev
          .map((item) => res.keys.find((k) => k.keyId === item.keyId))
          .filter((k): k is KmsKeyItem => Boolean(k))
      );
    } catch (e: unknown) {
      if (reqId !== reqRef.current) return;
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else addFlash({ type: 'error', content: getErrorMessage(e, 'Failed to load KMS keys.') });
    }
  }, [addFlash]);

  useEffect(() => {
    setDenied(null);
    setSelected([]);
    setKeys([]);
    setPolicyJson('');
    setCiphertext('');
    setDecrypted('');
  }, [region, activePrincipal.arn]);

  useEffect(() => {
    load();
  }, [region, activePrincipal.arn, refreshNonce, load]);

  const activeKey = selected[0] || null;

  useEffect(() => {
    if (activeKey) {
      setPolicyJson(JSON.stringify(activeKey.policy || {}, null, 2));
      setCiphertext('');
      setDecrypted('');
    } else {
      setPolicyJson('');
      setCiphertext('');
      setDecrypted('');
    }
  }, [activeKey?.keyId]);

  const toggleKey = async (k: KmsKeyItem) => {
    setDenied(null);
    try {
      await api.post(`/api/services/kms/keys/${k.keyId}/toggle`);
      addFlash({ type: 'success', content: `${k.enabled ? 'Disabled' : 'Enabled'} key ${k.keyId}.` });
      load();
    } catch (e: unknown) {
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else addFlash({ type: 'error', content: getErrorMessage(e, 'Failed to update key state.') });
    }
  };

  const filteredKeys = keys.filter((k) => {
    const q = filter.trim().toLowerCase();
    if (!q) return true;
    return (
      k.keyId.toLowerCase().includes(q) ||
      (k.description || '').toLowerCase().includes(q) ||
      k.aliases.some((a) => a.toLowerCase().includes(q)) ||
      k.keyState.toLowerCase().includes(q)
    );
  });

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Manage KMS customer-managed keys, aliases, key policies, and encrypt/decrypt tests.`}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="kms" size={28} />
            <span>Customer managed keys</span>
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
          trackBy="keyId"
          header={
            <Header
              variant="h2"
              counter={selected.length ? `(${selected.length}/${keys.length})` : `(${keys.length})`}
              actions={
                <SpaceBetween direction="horizontal" size="xs">
                  <Button iconName="refresh" ariaLabel="Refresh keys" onClick={load} />
                  <ButtonDropdown
                    disabled={!activeKey}
                    items={[
                      { id: 'toggle', text: activeKey?.enabled ? 'Disable' : 'Enable' },
                      { id: 'policy', text: 'Edit key policy' },
                      { id: 'crypto', text: 'Encrypt / Decrypt test' },
                    ]}
                    onItemClick={({ detail }) => {
                      if (!activeKey) return;
                      if (detail.id === 'toggle') toggleKey(activeKey);
                      else if (detail.id === 'policy') setDetailTab('policy');
                      else if (detail.id === 'crypto') setDetailTab('crypto');
                    }}
                  >
                    Key actions
                  </ButtonDropdown>
                  <Button variant="primary" onClick={() => navigate('/kms/keys/create')}>
                    Create key
                  </Button>
                </SpaceBetween>
              }
            >
              Customer managed keys
            </Header>
          }
          filter={
            <TextFilter
              filteringText={filter}
              onChange={({ detail }) => setFilter(detail.filteringText)}
              filteringPlaceholder="Filter keys by properties or tags"
            />
          }
          items={filteredKeys}
          columnDefinitions={[
            {
              id: 'alias',
              header: 'Alias',
              cell: (k) => (k.aliases.length > 0 ? k.aliases.join(', ') : '-'),
            },
            {
              id: 'id',
              header: 'Key ID',
              cell: (k) => (
                <button
                  type="button"
                  className="sim-underlined-link"
                  onClick={(e) => {
                    e.stopPropagation();
                    setSelected([k]);
                    setDetailTab('general');
                  }}
                >
                  <code>{k.keyId}</code>
                </button>
              ),
            },
            {
              id: 'state',
              header: 'Status',
              cell: (k) => (
                <StatusIndicator type={k.enabled ? 'success' : 'stopped'}>
                  {k.keyState}
                </StatusIndicator>
              ),
            },
            { id: 'usage', header: 'Key usage', cell: (k) => k.keyUsage || 'ENCRYPT_DECRYPT' },
            { id: 'desc', header: 'Description', cell: (k) => k.description || '-' },
          ]}
          empty="No KMS keys in this region."
        />

        {activeKey && (
          <Container
            header={
              <Header
                variant="h2"
                description={activeKey.aliases.join(', ') || 'No alias'}
                actions={
                  <Button onClick={() => toggleKey(activeKey)}>
                    {activeKey.enabled ? 'Disable' : 'Enable'}
                  </Button>
                }
              >
                {activeKey.keyId}
              </Header>
            }
          >
            <Tabs
              activeTabId={detailTab}
              onChange={({ detail }) => setDetailTab(detail.activeTabId)}
              tabs={[
                {
                  id: 'general',
                  label: 'General configuration',
                  content: (
                    <KeyValuePairs
                      columns={2}
                      items={[
                        { label: 'Key ID', value: <code>{activeKey.keyId}</code> },
                        { label: 'ARN', value: <code>{activeKey.arn}</code> },
                        {
                          label: 'Status',
                          value: (
                            <StatusIndicator type={activeKey.enabled ? 'success' : 'stopped'}>
                              {activeKey.keyState}
                            </StatusIndicator>
                          ),
                        },
                        { label: 'Key manager', value: activeKey.keyManager || 'CUSTOMER' },
                        { label: 'Key usage', value: activeKey.keyUsage || 'ENCRYPT_DECRYPT' },
                        { label: 'Creation date', value: activeKey.creationDate || '-' },
                        { label: 'Aliases', value: activeKey.aliases.join(', ') || '-' },
                        { label: 'Description', value: activeKey.description || '-' },
                      ]}
                    />
                  ),
                },
                {
                  id: 'policy',
                  label: 'Key policy',
                  content: (
                    <SpaceBetween size="s">
                      <JsonPolicyEditor value={policyJson} onChange={setPolicyJson} height="280px" />
                      <Button
                        variant="primary"
                        onClick={async () => {
                          setDenied(null);
                          try {
                            await api.put(`/api/services/kms/keys/${activeKey.keyId}/policy`, {
                              policy: JSON.parse(policyJson),
                            });
                            addFlash({ type: 'success', content: 'Updated KMS key policy.' });
                            load();
                          } catch (e: unknown) {
                            if (e instanceof ApiError && e.denied) setDenied(e.denied);
                            else addFlash({ type: 'error', content: getErrorMessage(e, 'Failed to update KMS key policy.') });
                          }
                        }}
                      >
                        Save key policy
                      </Button>
                    </SpaceBetween>
                  ),
                },
                {
                  id: 'crypto',
                  label: 'Encrypt / Decrypt',
                  content: (
                    <SpaceBetween size="s">
                      <FormField label="Plaintext">
                        <Textarea value={plaintext} onChange={({ detail }) => setPlaintext(detail.value)} rows={3} />
                      </FormField>
                      <Button
                        variant="primary"
                        onClick={async () => {
                          setDenied(null);
                          try {
                            const r = await api.post<{ ciphertextBlob: string }>(
                              `/api/services/kms/keys/${activeKey.keyId}/encrypt`,
                              { plaintext }
                            );
                            setCiphertext(r.ciphertextBlob);
                            setDecrypted('');
                          } catch (e: unknown) {
                            if (e instanceof ApiError && e.denied) setDenied(e.denied);
                            else addFlash({ type: 'error', content: getErrorMessage(e, 'Failed to encrypt plaintext.') });
                          }
                        }}
                      >
                        Encrypt
                      </Button>
                      <FormField label="Ciphertext (base64)">
                        <Textarea value={ciphertext} onChange={({ detail }) => setCiphertext(detail.value)} rows={3} />
                      </FormField>
                      <Button
                        disabled={!ciphertext}
                        onClick={async () => {
                          setDenied(null);
                          try {
                            const r = await api.post<{ plaintext: string }>(
                              `/api/services/kms/keys/${activeKey.keyId}/decrypt`,
                              { ciphertextBlob: ciphertext }
                            );
                            setDecrypted(r.plaintext);
                          } catch (e: unknown) {
                            if (e instanceof ApiError && e.denied) setDenied(e.denied);
                            else addFlash({ type: 'error', content: getErrorMessage(e, 'Failed to decrypt ciphertext.') });
                          }
                        }}
                      >
                        Decrypt
                      </Button>
                      {decrypted && (
                        <Box>
                          <strong>Decrypted output:</strong> <code>{decrypted}</code>
                        </Box>
                      )}
                    </SpaceBetween>
                  ),
                },
              ]}
            />
          </Container>
        )}
      </SpaceBetween>
    </ContentLayout>
  );
}
