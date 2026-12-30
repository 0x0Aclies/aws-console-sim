import { useEffect, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Checkbox from '@cloudscape-design/components/checkbox';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import Header from '@cloudscape-design/components/header';
import KeyValuePairs from '@cloudscape-design/components/key-value-pairs';
import SpaceBetween from '@cloudscape-design/components/space-between';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import { ApiError, api } from '../../api/client';
import type {
  AccessDeniedDetail,
  S3AccountBpaResponse,
  S3PublicAccessBlockConfig,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { formatAccountId, useConsole } from '../../state/ConsoleContext';
import { getErrorMessage } from './s3Utils';

const DEFAULT_BPA: S3PublicAccessBlockConfig = {
  BlockPublicAcls: false,
  IgnorePublicAcls: false,
  BlockPublicPolicy: false,
  RestrictPublicBuckets: false,
};

export default function S3AccountBpaPage() {
  const { accountId, activePrincipal, addFlash, refreshNonce } = useConsole();

  const [bpa, setBpa] = useState<S3PublicAccessBlockConfig>(DEFAULT_BPA);
  const [draft, setDraft] = useState<S3PublicAccessBlockConfig>(DEFAULT_BPA);
  const [configured, setConfigured] = useState(false);
  const [editing, setEditing] = useState(false);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);

  const reqRef = useRef(0);

  useEffect(() => {
    reqRef.current++;
    setBpa(DEFAULT_BPA);
    setDraft(DEFAULT_BPA);
    setConfigured(false);
    setDenied(null);
    setLoadError(null);
    setEditing(false);
  }, [activePrincipal.arn]);

  const load = async () => {
    const reqId = ++reqRef.current;
    setLoading(true);
    setDenied(null);
    setLoadError(null);
    try {
      const res = await api.get<S3AccountBpaResponse>('/api/services/s3/account-bpa');
      if (reqId !== reqRef.current) return;
      const cfg = res.publicAccessBlock || DEFAULT_BPA;
      setBpa(cfg);
      setDraft(cfg);
      setConfigured(Boolean(res.configured));
    } catch (e: unknown) {
      if (reqId !== reqRef.current) return;
      setBpa(DEFAULT_BPA);
      setDraft(DEFAULT_BPA);
      setConfigured(false);
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else
        setLoadError(
          getErrorMessage(e, 'Failed to load account Block Public Access settings.')
        );
    } finally {
      if (reqId === reqRef.current) setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, [refreshNonce, activePrincipal.arn]);

  const handleSave = async () => {
    setDenied(null);
    setSaving(true);
    try {
      const res = await api.put<S3AccountBpaResponse>('/api/services/s3/account-bpa', draft);
      const saved = res.publicAccessBlock || draft;
      setBpa(saved);
      setDraft(saved);
      setConfigured(true);
      setEditing(false);
      addFlash({
        type: 'success',
        header: 'Account settings updated',
        content: 'Updated Block Public Access settings for this account.',
      });
    } catch (e: unknown) {
      if (e instanceof ApiError && e.denied) {
        setEditing(false);
        setDenied(e.denied);
      } else {
        addFlash({
          type: 'error',
          header: 'Save failed',
          content: getErrorMessage(e, 'Could not update account Block Public Access settings.'),
        });
      }
    } finally {
      setSaving(false);
    }
  };

  const activeCfg = editing ? draft : bpa;
  const allEnabled =
    activeCfg.BlockPublicAcls &&
    activeCfg.IgnorePublicAcls &&
    activeCfg.BlockPublicPolicy &&
    activeCfg.RestrictPublicBuckets;
  const anyEnabled =
    activeCfg.BlockPublicAcls ||
    activeCfg.IgnorePublicAcls ||
    activeCfg.BlockPublicPolicy ||
    activeCfg.RestrictPublicBuckets;

  const setAll = (checked: boolean) => {
    setDraft({
      BlockPublicAcls: checked,
      IgnorePublicAcls: checked,
      BlockPublicPolicy: checked,
      RestrictPublicBuckets: checked,
    });
  };

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description="Global setting — Manage account-level S3 public access guardrails via s3control."
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="s3" size={28} />
            <span>Account and organization settings</span>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="m">
        {denied && <AccessDeniedAlert denied={denied} />}
        {loadError && (
          <Alert
            type="error"
            header="Unable to load account settings"
            action={<Button onClick={load}>Retry</Button>}
          >
            {loadError}
          </Alert>
        )}

        <Container
          header={
            <Header
              variant="h2"
              description="Manage public access to buckets and objects granted through access control lists (ACLs), bucket policies, access point policies, or all."
              actions={
                <SpaceBetween direction="horizontal" size="xs">
                  <Button iconName="refresh" ariaLabel="Refresh account BPA" onClick={load} />
                  {!editing ? (
                    <Button
                      variant="primary"
                      disabled={loading || Boolean(denied)}
                      onClick={() => {
                        setDraft(bpa);
                        setEditing(true);
                      }}
                    >
                      Edit
                    </Button>
                  ) : (
                    <>
                      <Button
                        onClick={() => {
                          setDraft(bpa);
                          setEditing(false);
                        }}
                      >
                        Cancel
                      </Button>
                      <Button variant="primary" loading={saving} onClick={handleSave}>
                        Save changes
                      </Button>
                    </>
                  )}
                </SpaceBetween>
              }
            >
              Block Public Access settings for this account
            </Header>
          }
        >
          <SpaceBetween size="m">
            <KeyValuePairs
              columns={3}
              items={[
                { label: 'AWS Account ID', value: <code>{formatAccountId(accountId)}</code> },
                {
                  label: 'Overall status',
                  value: loading ? (
                    <StatusIndicator type="loading">Loading</StatusIndicator>
                  ) : allEnabled ? (
                    <StatusIndicator type="success">On</StatusIndicator>
                  ) : anyEnabled ? (
                    <StatusIndicator type="warning">Partial</StatusIndicator>
                  ) : (
                    <StatusIndicator type="info">Off</StatusIndicator>
                  ),
                },
                {
                  label: 'Configuration state',
                  value: configured ? 'Configured' : 'Not explicitly configured (default off)',
                },
              ]}
            />

            <Box padding={{ top: 'xs' }}>
              <SpaceBetween size="s">
                <Checkbox
                  checked={allEnabled}
                  indeterminate={anyEnabled && !allEnabled}
                  disabled={!editing}
                  onChange={({ detail }) => setAll(detail.checked)}
                >
                  <strong>Block <em>all</em> public access</strong>
                </Checkbox>

                <Box margin={{ left: 'l' }}>
                  <SpaceBetween size="s">
                    <Checkbox
                      checked={activeCfg.BlockPublicAcls}
                      disabled={!editing}
                      onChange={({ detail }) =>
                        setDraft((prev) => ({ ...prev, BlockPublicAcls: detail.checked }))
                      }
                      description="Amazon S3 will block public access permissions applied to newly added buckets or objects, and prevent the creation of new public access ACLs for existing buckets and objects."
                    >
                      Block public access to buckets and objects granted through <em>new</em> access control lists (ACLs)
                    </Checkbox>

                    <Checkbox
                      checked={activeCfg.IgnorePublicAcls}
                      disabled={!editing}
                      onChange={({ detail }) =>
                        setDraft((prev) => ({ ...prev, IgnorePublicAcls: detail.checked }))
                      }
                      description="Amazon S3 will ignore all public ACLs on buckets in this account and any objects that they contain."
                    >
                      Block public access to buckets and objects granted through <em>any</em> access control lists (ACLs)
                    </Checkbox>

                    <Checkbox
                      checked={activeCfg.BlockPublicPolicy}
                      disabled={!editing}
                      onChange={({ detail }) =>
                        setDraft((prev) => ({ ...prev, BlockPublicPolicy: detail.checked }))
                      }
                      description="Amazon S3 will reject calls to PUT Bucket policy if the specified bucket policy allows public access."
                    >
                      Block public access to buckets and objects granted through <em>new</em> public bucket or access point policies
                    </Checkbox>

                    <Checkbox
                      checked={activeCfg.RestrictPublicBuckets}
                      disabled={!editing}
                      onChange={({ detail }) =>
                        setDraft((prev) => ({ ...prev, RestrictPublicBuckets: detail.checked }))
                      }
                      description="Amazon S3 will restrict access to buckets with public policies to only AWS service principals and authorized users within this account."
                    >
                      Block public and cross-account access to buckets and objects through <em>any</em> public bucket or access point policies
                    </Checkbox>
                  </SpaceBetween>
                </Box>
              </SpaceBetween>
            </Box>

            {editing && (
              <Alert type="info" header="Recommended security posture">
                AWS recommends enabling all four Block Public Access settings at the account level unless you explicitly need public bucket access.
              </Alert>
            )}
          </SpaceBetween>
        </Container>
      </SpaceBetween>
    </ContentLayout>
  );
}
