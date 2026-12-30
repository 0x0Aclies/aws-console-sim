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
import Modal from '@cloudscape-design/components/modal';
import RadioGroup from '@cloudscape-design/components/radio-group';
import SpaceBetween from '@cloudscape-design/components/space-between';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table from '@cloudscape-design/components/table';
import TextFilter from '@cloudscape-design/components/text-filter';
import Textarea from '@cloudscape-design/components/textarea';
import { api } from '../../api/client';
import type {
  AccessDeniedDetail,
  IamIdentityProviderItem,
  IamIdentityProvidersResponse,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';
import {
  OIDC_THUMBPRINT_REGEX,
  SAML_PROVIDER_NAME_REGEX,
  copyToClipboard,
  formatIamDate,
  getErrorMessage,
  isAccessDeniedError,
  parseCsvOrNewlineList,
} from './iamUtils';

type ProviderType = 'OIDC' | 'SAML';

export default function IamIdentityProvidersPage() {
  const { activePrincipal, addFlash, refreshNonce } = useConsole();

  const [providers, setProviders] = useState<IamIdentityProviderItem[]>([]);
  const [selected, setSelected] = useState<IamIdentityProviderItem[]>([]);
  const [filter, setFilter] = useState('');
  const [loading, setLoading] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);

  // Add provider modal
  const [createOpen, setCreateOpen] = useState(false);
  const [providerType, setProviderType] = useState<ProviderType>('OIDC');
  const [oidcUrl, setOidcUrl] = useState('');
  const [oidcAudiences, setOidcAudiences] = useState('');
  const [oidcThumbprints, setOidcThumbprints] = useState('');
  const [samlName, setSamlName] = useState('');
  const [samlMetadata, setSamlMetadata] = useState('');
  const [formError, setFormError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  // Delete modal
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [deleting, setDeleting] = useState(false);

  const reqRef = useRef(0);

  const activeProvider = selected[0] ?? null;

  // Clear state cleanly on principal change
  useEffect(() => {
    reqRef.current += 1;
    setProviders([]);
    setSelected([]);
    setFilter('');
    setLoading(false);
    setSubmitting(false);
    setDeleting(false);
    setDenied(null);
    setLoadError(null);
    setCreateOpen(false);
    setDeleteOpen(false);
    setFormError(null);
    setOidcUrl('');
    setOidcAudiences('');
    setOidcThumbprints('');
    setSamlName('');
    setSamlMetadata('');
  }, [activePrincipal.arn]);

  const loadProviders = useCallback(async () => {
    const reqId = ++reqRef.current;
    setLoading(true);
    setDenied(null);
    setLoadError(null);
    try {
      const res = await api.get<IamIdentityProvidersResponse>(
        '/api/services/iam/identity-providers'
      );
      if (reqId !== reqRef.current) return;
      const list = res.providers || [];
      setProviders(list);
      setSelected((prev) => {
        if (prev.length === 0) return [];
        const match = list.find((p) => p.arn === prev[0].arn);
        return match ? [match] : [];
      });
    } catch (e: unknown) {
      if (reqId !== reqRef.current) return;
      setProviders([]);
      setSelected([]);
      if (isAccessDeniedError(e) && e.denied) {
        setDenied(e.denied);
      } else {
        setLoadError(getErrorMessage(e, 'Failed to load identity providers.'));
      }
    } finally {
      if (reqId === reqRef.current) setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadProviders();
  }, [loadProviders, refreshNonce, activePrincipal.arn]);

  const filteredProviders = useMemo(() => {
    const q = filter.trim().toLowerCase();
    if (!q) return providers;
    return providers.filter((p) => {
      const clients = (p.clientIdList || []).join(' ').toLowerCase();
      return (
        p.name.toLowerCase().includes(q) ||
        p.type.toLowerCase().includes(q) ||
        p.arn.toLowerCase().includes(q) ||
        (p.url || '').toLowerCase().includes(q) ||
        clients.includes(q)
      );
    });
  }, [providers, filter]);

  const openCreateModal = () => {
    setFormError(null);
    setProviderType('OIDC');
    setOidcUrl('');
    setOidcAudiences('');
    setOidcThumbprints('');
    setSamlName('');
    setSamlMetadata('');
    setCreateOpen(true);
  };

  const handleCreate = async () => {
    setFormError(null);
    setDenied(null);

    if (providerType === 'OIDC') {
      const trimmedUrl = oidcUrl.trim();
      if (!trimmedUrl) {
        setFormError('Provider URL is required.');
        return;
      }
      if (trimmedUrl.length < 9 || trimmedUrl.length > 255) {
        setFormError('OIDC provider URL must be between 9 and 255 characters.');
        return;
      }
      let parsed: URL;
      try {
        parsed = new URL(trimmedUrl);
      } catch {
        setFormError('Enter a valid HTTPS URL (for example, https://token.actions.githubusercontent.com).');
        return;
      }
      if (parsed.protocol !== 'https:') {
        setFormError('OIDC provider URL must use https://.');
        return;
      }
      if (parsed.username || parsed.password) {
        setFormError('OIDC provider URL cannot contain embedded credentials.');
        return;
      }
      const clientIdList = parseCsvOrNewlineList(oidcAudiences);
      if (clientIdList.length === 0) {
        setFormError('Provide at least one audience (client ID).');
        return;
      }
      if (clientIdList.length > 100) {
        setFormError('Provide at most 100 audiences (client IDs).');
        return;
      }
      const thumbprintList = parseCsvOrNewlineList(oidcThumbprints).map((t) => t.toLowerCase());
      if (thumbprintList.length === 0) {
        setFormError('Provide at least one 40-character hexadecimal SHA-1 thumbprint.');
        return;
      }
      if (thumbprintList.length > 5) {
        setFormError('Provide at most 5 SHA-1 thumbprints.');
        return;
      }
      const invalidThumbprint = thumbprintList.find((t) => !OIDC_THUMBPRINT_REGEX.test(t));
      if (invalidThumbprint) {
        setFormError(
          `Invalid thumbprint "${invalidThumbprint}". Each thumbprint must be exactly 40 hexadecimal characters.`
        );
        return;
      }

      const reqId = reqRef.current;
      setSubmitting(true);
      try {
        await api.post('/api/services/iam/identity-providers/oidc', {
          url: trimmedUrl,
          clientIdList,
          thumbprintList,
        });
        if (reqId !== reqRef.current) return;
        setSubmitting(false);
        addFlash({
          type: 'success',
          header: 'Identity provider created',
          content: `Added OIDC identity provider ${trimmedUrl}.`,
        });
        setCreateOpen(false);
        await loadProviders();
      } catch (e: unknown) {
        if (reqId !== reqRef.current) return;
        if (isAccessDeniedError(e) && e.denied) {
          setCreateOpen(false);
          setDenied(e.denied);
        } else {
          setFormError(getErrorMessage(e, 'Failed to create OIDC identity provider.'));
        }
      } finally {
        if (reqId === reqRef.current) setSubmitting(false);
      }
      return;
    }

    // SAML
    const trimmedName = samlName.trim();
    const trimmedXml = samlMetadata.trim();
    if (!SAML_PROVIDER_NAME_REGEX.test(trimmedName)) {
      setFormError(
        'SAML provider name must be 1–128 characters using letters, digits, dots (.), underscores (_), or hyphens (-).'
      );
      return;
    }
    const xmlByteLength = new TextEncoder().encode(trimmedXml).length;
    if (xmlByteLength < 1000 || xmlByteLength > 262144) {
      setFormError(
        'SAML 2.0 XML metadata document must be between 1,000 and 262,144 UTF-8 bytes.'
      );
      return;
    }
    if (/<!\s*(doctype|entity)\b/i.test(trimmedXml)) {
      setFormError(
        'SAML 2.0 XML metadata document cannot contain DOCTYPE or ENTITY declarations.'
      );
      return;
    }
    if (!trimmedXml.startsWith('<') || !trimmedXml.includes('EntityDescriptor')) {
      setFormError(
        'Provide a valid SAML 2.0 XML metadata document containing an EntityDescriptor element.'
      );
      return;
    }

    const reqId = reqRef.current;
    setSubmitting(true);
    try {
      await api.post('/api/services/iam/identity-providers/saml', {
        name: trimmedName,
        samlMetadataDocument: trimmedXml,
      });
      if (reqId !== reqRef.current) return;
      setSubmitting(false);
      addFlash({
        type: 'success',
        header: 'Identity provider created',
        content: `Added SAML identity provider ${trimmedName}.`,
      });
      setCreateOpen(false);
      await loadProviders();
    } catch (e: unknown) {
      if (reqId !== reqRef.current) return;
      if (isAccessDeniedError(e) && e.denied) {
        setCreateOpen(false);
        setDenied(e.denied);
      } else {
        setFormError(getErrorMessage(e, 'Failed to create SAML identity provider.'));
      }
    } finally {
      if (reqId === reqRef.current) setSubmitting(false);
    }
  };

  const handleDelete = async () => {
    if (!activeProvider) return;
    const reqId = reqRef.current;
    setDeleting(true);
    setDenied(null);
    try {
      await api.delete(
        `/api/services/iam/identity-providers?arn=${encodeURIComponent(activeProvider.arn)}`
      );
      if (reqId !== reqRef.current) return;
      setDeleting(false);
      addFlash({
        type: 'success',
        header: 'Identity provider deleted',
        content: `Deleted ${activeProvider.type} provider ${activeProvider.name}.`,
      });
      setDeleteOpen(false);
      setSelected([]);
      await loadProviders();
    } catch (e: unknown) {
      if (reqId !== reqRef.current) return;
      if (isAccessDeniedError(e) && e.denied) {
        setDeleteOpen(false);
        setDenied(e.denied);
      } else {
        addFlash({
          type: 'error',
          header: 'Delete failed',
          content: getErrorMessage(e, 'Failed to delete identity provider.'),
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
          description="Global service — Configure OpenID Connect (OIDC) and SAML 2.0 federation identity providers."
          actions={
            <SpaceBetween direction="horizontal" size="xs">
              <Button iconName="refresh" loading={loading} onClick={() => void loadProviders()}>
                Refresh
              </Button>
              <Button disabled={!activeProvider} onClick={() => setDeleteOpen(true)}>
                Delete
              </Button>
              <Button variant="primary" onClick={openCreateModal}>
                Add provider
              </Button>
            </SpaceBetween>
          }
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="iam" size={28} />
            <span>Identity providers</span>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="m">
        {denied && <AccessDeniedAlert denied={denied} />}
        {loadError && (
          <Alert type="error" header="Failed to load identity providers">
            {loadError}
          </Alert>
        )}

        <Table<IamIdentityProviderItem>
          loading={loading}
          loadingText="Loading identity providers..."
          selectionType="single"
          selectedItems={selected}
          onSelectionChange={({ detail }) => setSelected(detail.selectedItems)}
          trackBy="arn"
          items={filteredProviders}
          wrapLines
          header={
            <Header counter={`(${filteredProviders.length})`}>
              Identity providers
            </Header>
          }
          filter={
            <TextFilter
              filteringText={filter}
              onChange={({ detail }) => setFilter(detail.filteringText)}
              filteringPlaceholder="Search by name, type, URL, or ARN"
              countText={`${filteredProviders.length} match${filteredProviders.length === 1 ? '' : 'es'}`}
            />
          }
          columnDefinitions={[
            {
              id: 'name',
              header: 'Provider',
              cell: (item) => (
                <Box fontWeight="bold">{item.name}</Box>
              ),
              sortingField: 'name',
            },
            {
              id: 'type',
              header: 'Type',
              cell: (item) => (
                <StatusIndicator type="info">{item.type}</StatusIndicator>
              ),
              sortingField: 'type',
            },
            {
              id: 'endpoint',
              header: 'Provider URL / ARN',
              cell: (item) => (
                <code style={{ fontSize: 12, wordBreak: 'break-all' }}>
                  {item.url || item.arn}
                </code>
              ),
            },
            {
              id: 'audiences',
              header: 'Audiences',
              cell: (item) =>
                item.type === 'OIDC' ? String((item.clientIdList || []).length) : '-',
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
                <Box variant="strong">No identity providers</Box>
                <Box variant="p" color="text-body-secondary">
                  Add an OIDC or SAML 2.0 provider to allow federated users and workloads to assume IAM roles.
                </Box>
                <Button onClick={openCreateModal}>Add provider</Button>
              </SpaceBetween>
            </Box>
          }
        />

        {activeProvider && (
          <Container
            header={
              <Header
                variant="h2"
                actions={
                  <SpaceBetween direction="horizontal" size="xs">
                    <Button
                      iconName="copy"
                      onClick={() => void handleCopy('provider ARN', activeProvider.arn)}
                    >
                      Copy ARN
                    </Button>
                    <Button onClick={() => setDeleteOpen(true)}>Delete provider</Button>
                  </SpaceBetween>
                }
              >
                {activeProvider.name}
              </Header>
            }
          >
            <KeyValuePairs
              columns={2}
              items={[
                { label: 'Provider type', value: activeProvider.type },
                { label: 'Created', value: formatIamDate(activeProvider.createDate) },
                {
                  label: 'ARN',
                  value: (
                    <code style={{ fontSize: 12, wordBreak: 'break-all' }}>
                      {activeProvider.arn}
                    </code>
                  ),
                },
                {
                  label: 'Provider URL',
                  value: activeProvider.url ? (
                    <code style={{ fontSize: 12, wordBreak: 'break-all' }}>
                      {activeProvider.url}
                    </code>
                  ) : (
                    '-'
                  ),
                },
                {
                  label: 'Audiences (Client IDs)',
                  value:
                    (activeProvider.clientIdList || []).length > 0 ? (
                      <SpaceBetween size="xxxs">
                        {activeProvider.clientIdList.map((cid) => (
                          <code key={cid} style={{ fontSize: 12 }}>
                            {cid}
                          </code>
                        ))}
                      </SpaceBetween>
                    ) : (
                      '-'
                    ),
                },
                {
                  label: 'Thumbprints (SHA-1)',
                  value:
                    (activeProvider.thumbprintList || []).length > 0 ? (
                      <SpaceBetween size="xxxs">
                        {activeProvider.thumbprintList.map((tp) => (
                          <code key={tp} style={{ fontSize: 12, wordBreak: 'break-all' }}>
                            {tp}
                          </code>
                        ))}
                      </SpaceBetween>
                    ) : (
                      '-'
                    ),
                },
              ]}
            />
          </Container>
        )}
      </SpaceBetween>

      {/* Add provider modal */}
      <Modal
        visible={createOpen}
        onDismiss={() => setCreateOpen(false)}
        header="Add identity provider"
        size="large"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button variant="link" onClick={() => setCreateOpen(false)}>
                Cancel
              </Button>
              <Button variant="primary" loading={submitting} onClick={() => void handleCreate()}>
                Add provider
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="m">
          {formError && <Alert type="error">{formError}</Alert>}

          <FormField label="Provider type">
            <RadioGroup
              value={providerType}
              onChange={({ detail }) => {
                setProviderType(detail.value as ProviderType);
                setFormError(null);
              }}
              items={[
                {
                  value: 'OIDC',
                  label: 'OpenID Connect (OIDC)',
                  description: 'For GitHub Actions, EKS IRSA, Google, or any OIDC-compliant IdP.',
                },
                {
                  value: 'SAML',
                  label: 'SAML 2.0',
                  description: 'For enterprise SSO providers supplying a SAML metadata XML document.',
                },
              ]}
            />
          </FormField>

          {providerType === 'OIDC' ? (
            <SpaceBetween size="m">
              <FormField
                label="Provider URL"
                description="HTTPS URL, 9–255 characters, no embedded credentials (for example, https://token.actions.githubusercontent.com)."
              >
                <Input
                  value={oidcUrl}
                  onChange={({ detail }) => setOidcUrl(detail.value)}
                  placeholder="https://token.actions.githubusercontent.com"
                />
              </FormField>

              <FormField
                label="Audience(s)"
                description="1–100 client IDs separated by commas or newlines (for example, sts.amazonaws.com)."
              >
                <Textarea
                  value={oidcAudiences}
                  onChange={({ detail }) => setOidcAudiences(detail.value)}
                  placeholder="sts.amazonaws.com"
                  rows={2}
                />
              </FormField>

              <FormField
                label="SHA-1 Thumbprint(s)"
                description="1–5 40-character hexadecimal root CA thumbprints, separated by commas or newlines."
              >
                <Textarea
                  value={oidcThumbprints}
                  onChange={({ detail }) => setOidcThumbprints(detail.value)}
                  placeholder="6938fd4d98bab03faadb97b34396831e3780aea1"
                  rows={2}
                />
              </FormField>
            </SpaceBetween>
          ) : (
            <SpaceBetween size="m">
              <FormField
                label="Provider name"
                description="1–128 characters using letters, digits, dots (.), underscores (_), or hyphens (-)."
              >
                <Input
                  value={samlName}
                  onChange={({ detail }) => setSamlName(detail.value)}
                  placeholder="CorpSsoIdP"
                />
              </FormField>

              <FormField
                label="Metadata document (XML)"
                description="Paste a SAML 2.0 XML metadata document (1,000–262,144 UTF-8 bytes) containing an EntityDescriptor element. DOCTYPE and ENTITY declarations are not allowed."
              >
                <Textarea
                  value={samlMetadata}
                  onChange={({ detail }) => setSamlMetadata(detail.value)}
                  placeholder='<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example.com">...</EntityDescriptor>'
                  rows={8}
                />
              </FormField>
            </SpaceBetween>
          )}
        </SpaceBetween>
      </Modal>

      {/* Delete confirmation modal */}
      <Modal
        visible={deleteOpen}
        onDismiss={() => setDeleteOpen(false)}
        header="Delete identity provider"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button variant="link" onClick={() => setDeleteOpen(false)}>
                Cancel
              </Button>
              <Button variant="primary" loading={deleting} onClick={() => void handleDelete()}>
                Delete provider
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        {activeProvider ? (
          <SpaceBetween size="s">
            <Alert type="warning">
              Deleting this provider prevents federated principals from assuming roles that trust{' '}
              <code>{activeProvider.arn}</code>.
            </Alert>
            <Box>
              Are you sure you want to delete <strong>{activeProvider.name}</strong> (
              {activeProvider.type})?
            </Box>
          </SpaceBetween>
        ) : null}
      </Modal>
    </ContentLayout>
  );
}
