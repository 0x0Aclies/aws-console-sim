import { useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import Header from '@cloudscape-design/components/header';
import KeyValuePairs from '@cloudscape-design/components/key-value-pairs';
import Link from '@cloudscape-design/components/link';
import Modal from '@cloudscape-design/components/modal';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Spinner from '@cloudscape-design/components/spinner';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table from '@cloudscape-design/components/table';
import Tabs from '@cloudscape-design/components/tabs';
import TextFilter from '@cloudscape-design/components/text-filter';
import { useNavigate } from 'react-router-dom';
import { api } from '../../api/client';
import type {
  AccessDeniedDetail,
  S3AccessPointItem,
  S3AccessPointPolicyResponse,
  S3AccessPointsResponse,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import JsonPolicyEditor from '../../components/JsonPolicyEditor';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';
import {
  buildDefaultAccessPointPolicy,
  copyToClipboard,
  getErrorMessage,
  isAccessDeniedError,
} from './s3Utils';

export default function S3AccessPointsPage() {
  const { region, accountId, activePrincipal, addFlash, refreshNonce } = useConsole();
  const navigate = useNavigate();

  const [accessPoints, setAccessPoints] = useState<S3AccessPointItem[]>([]);
  const [selected, setSelected] = useState<S3AccessPointItem[]>([]);
  const [filter, setFilter] = useState('');
  const [loading, setLoading] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);

  // Detail policy state
  const [activeTab, setActiveTab] = useState('details');
  const [policyLoading, setPolicyLoading] = useState(false);
  const [policySaving, setPolicySaving] = useState(false);
  const [policyDeleting, setPolicyDeleting] = useState(false);
  const [hasPolicy, setHasPolicy] = useState(false);
  const [policyJson, setPolicyJson] = useState('');
  const [policyError, setPolicyError] = useState<string | null>(null);

  // Delete modal state
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [deleting, setDeleting] = useState(false);

  const reqRef = useRef(0);
  const policyReqRef = useRef(0);

  const activeAp = selected[0] || null;

  useEffect(() => {
    reqRef.current++;
    policyReqRef.current++;
    setAccessPoints([]);
    setSelected([]);
    setFilter('');
    setDenied(null);
    setLoadError(null);
    setDeleteOpen(false);
    setPolicyLoading(false);
    setPolicyError(null);
    setHasPolicy(false);
    setPolicyJson('');
    setActiveTab('details');
  }, [region, activePrincipal.arn]);

  const load = async () => {
    const reqId = ++reqRef.current;
    setLoading(true);
    setDenied(null);
    setLoadError(null);
    try {
      const res = await api.get<S3AccessPointsResponse>('/api/services/s3/access-points');
      if (reqId !== reqRef.current) return;
      const list = res.accessPoints || [];
      setAccessPoints(list);
      setSelected((prev) =>
        prev
          .map((item) => list.find((ap) => ap.name === item.name))
          .filter((item): item is S3AccessPointItem => Boolean(item))
      );
    } catch (e: unknown) {
      if (reqId !== reqRef.current) return;
      setAccessPoints([]);
      setSelected([]);
      if (isAccessDeniedError(e)) {
        if (e.denied) setDenied(e.denied);
        else setLoadError(e.message || 'Access denied listing access points.');
      } else {
        setLoadError(getErrorMessage(e, 'Failed to load access points.'));
      }
    } finally {
      if (reqId === reqRef.current) setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, [region, activePrincipal.arn, refreshNonce]);

  const loadPolicy = async (apName: string) => {
    const reqId = ++policyReqRef.current;
    setPolicyLoading(true);
    setPolicyError(null);
    try {
      const res = await api.get<S3AccessPointPolicyResponse>(
        `/api/services/s3/access-points/${encodeURIComponent(apName)}/policy`
      );
      if (reqId !== policyReqRef.current) return;
      const exists = Boolean(res.hasPolicy && res.policy);
      setHasPolicy(exists);
      setPolicyJson(
        JSON.stringify(
          exists && res.policy
            ? res.policy
            : buildDefaultAccessPointPolicy(accountId, region, apName),
          null,
          2
        )
      );
    } catch (e: unknown) {
      if (reqId !== policyReqRef.current) return;
      setHasPolicy(false);
      if (isAccessDeniedError(e)) {
        if (e.denied) setDenied(e.denied);
        setPolicyError(e.message || 'Access denied reading access point policy.');
      } else {
        setPolicyError(getErrorMessage(e, 'Failed to load access point policy.'));
      }
    } finally {
      if (reqId === policyReqRef.current) setPolicyLoading(false);
    }
  };

  useEffect(() => {
    if (!activeAp) {
      policyReqRef.current++;
      setHasPolicy(false);
      setPolicyJson('');
      setPolicyError(null);
      setPolicyLoading(false);
      return;
    }
    loadPolicy(activeAp.name);
  }, [activeAp?.name, region, activePrincipal.arn]);

  const handleCopy = async (label: string, value: string) => {
    try {
      await copyToClipboard(value);
      addFlash({ type: 'info', content: `Copied ${label}: ${value}` });
    } catch (e: unknown) {
      addFlash({ type: 'error', header: 'Copy failed', content: getErrorMessage(e) });
    }
  };

  const handleDelete = async () => {
    if (!activeAp) return;
    setDeleting(true);
    setDenied(null);
    try {
      await api.delete(`/api/services/s3/access-points/${encodeURIComponent(activeAp.name)}`);
      setDeleteOpen(false);
      addFlash({
        type: 'success',
        header: 'Access point deleted',
        content: `Deleted access point "${activeAp.name}".`,
      });
      setSelected([]);
      await load();
    } catch (e: unknown) {
      setDeleteOpen(false);
      if (isAccessDeniedError(e)) {
        if (e.denied) setDenied(e.denied);
        else addFlash({ type: 'error', header: 'Access denied', content: e.message });
      } else {
        addFlash({
          type: 'error',
          header: 'Failed to delete access point',
          content: getErrorMessage(e),
        });
      }
    } finally {
      setDeleting(false);
    }
  };

  const handleSavePolicy = async () => {
    if (!activeAp) return;
    let parsed: Record<string, unknown>;
    try {
      const value: unknown = JSON.parse(policyJson);
      if (typeof value !== 'object' || value === null || Array.isArray(value)) {
        throw new Error('Policy document must be a JSON object.');
      }
      parsed = value as Record<string, unknown>;
    } catch (e: unknown) {
      addFlash({
        type: 'error',
        header: 'Invalid JSON',
        content: getErrorMessage(e, 'Policy must be a valid JSON object.'),
      });
      return;
    }

    setPolicySaving(true);
    setDenied(null);
    setPolicyError(null);
    try {
      await api.put(`/api/services/s3/access-points/${encodeURIComponent(activeAp.name)}/policy`, {
        policy: parsed,
      });
      setHasPolicy(true);
      addFlash({
        type: 'success',
        header: 'Access point policy saved',
        content: `Updated policy for "${activeAp.name}".`,
      });
      await loadPolicy(activeAp.name);
    } catch (e: unknown) {
      if (isAccessDeniedError(e)) {
        if (e.denied) setDenied(e.denied);
        else setPolicyError(e.message);
      } else {
        addFlash({
          type: 'error',
          header: 'Failed to save policy',
          content: getErrorMessage(e),
        });
      }
    } finally {
      setPolicySaving(false);
    }
  };

  const handleDeletePolicy = async () => {
    if (!activeAp) return;
    setPolicyDeleting(true);
    setDenied(null);
    setPolicyError(null);
    try {
      await api.delete(`/api/services/s3/access-points/${encodeURIComponent(activeAp.name)}/policy`);
      setHasPolicy(false);
      addFlash({
        type: 'success',
        header: 'Access point policy deleted',
        content: `Removed policy from "${activeAp.name}".`,
      });
      await loadPolicy(activeAp.name);
    } catch (e: unknown) {
      if (isAccessDeniedError(e)) {
        if (e.denied) setDenied(e.denied);
        else setPolicyError(e.message);
      } else {
        addFlash({
          type: 'error',
          header: 'Failed to delete policy',
          content: getErrorMessage(e),
        });
      }
    } finally {
      setPolicyDeleting(false);
    }
  };

  const filtered = useMemo(() => {
    const q = filter.trim().toLowerCase();
    if (!q) return accessPoints;
    return accessPoints.filter(
      (ap) =>
        ap.name.toLowerCase().includes(q) ||
        ap.bucket.toLowerCase().includes(q) ||
        (ap.vpcId || '').toLowerCase().includes(q) ||
        ap.networkOrigin.toLowerCase().includes(q)
    );
  }, [accessPoints, filter]);

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description="Named network endpoints with dedicated access policies for managing access to shared datasets in S3 buckets."
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="s3" size={28} />
            <span>Access Points</span>
            <span className="sim-region-pill">{region}</span>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="l">
        {denied && <AccessDeniedAlert denied={denied} />}
        {loadError && (
          <Alert
            type="error"
            header="Unable to load access points"
            action={<Button onClick={load}>Retry</Button>}
          >
            {loadError}
          </Alert>
        )}

        <Table
          loading={loading}
          selectionType="single"
          selectedItems={selected}
          onSelectionChange={({ detail }) => setSelected(detail.selectedItems)}
          trackBy="name"
          header={
            <Header
              variant="h2"
              counter={
                selected.length > 0
                  ? `(${selected.length}/${accessPoints.length})`
                  : `(${accessPoints.length})`
              }
              actions={
                <SpaceBetween direction="horizontal" size="xs">
                  <Button
                    iconName="refresh"
                    ariaLabel="Refresh access points"
                    wrapText={false}
                    onClick={load}
                  />
                  <Button
                    disabled={!activeAp}
                    wrapText={false}
                    onClick={() => setDeleteOpen(true)}
                  >
                    Delete
                  </Button>
                  <Button
                    variant="primary"
                    wrapText={false}
                    onClick={() => navigate('/s3/access-points/create')}
                  >
                    Create access point
                  </Button>
                </SpaceBetween>
              }
            >
              Access Points
            </Header>
          }
          filter={
            <TextFilter
              filteringText={filter}
              onChange={({ detail }) => setFilter(detail.filteringText)}
              filteringPlaceholder="Find access points by name, bucket, or VPC"
            />
          }
          items={filtered}
          columnDefinitions={[
            {
              id: 'name',
              header: 'Name',
              cell: (ap) => <strong>{ap.name}</strong>,
            },
            {
              id: 'bucket',
              header: 'Bucket',
              cell: (ap) => (
                <Link
                  onFollow={(ev) => {
                    ev.preventDefault();
                    navigate(`/s3/buckets/${encodeURIComponent(ap.bucket)}`);
                  }}
                  href={`/s3/buckets/${encodeURIComponent(ap.bucket)}`}
                >
                  {ap.bucket}
                </Link>
              ),
            },
            {
              id: 'networkOrigin',
              header: 'Network origin',
              cell: (ap) => (
                <StatusIndicator type={ap.networkOrigin === 'VPC' ? 'success' : 'info'}>
                  {ap.networkOrigin}
                </StatusIndicator>
              ),
            },
            {
              id: 'vpcId',
              header: 'VPC ID',
              cell: (ap) => (ap.vpcId ? <code>{ap.vpcId}</code> : '-'),
            },
            {
              id: 'alias',
              header: 'Alias',
              cell: (ap) => <code>{ap.alias || '-'}</code>,
            },
          ]}
          empty={
            <Box textAlign="center" color="inherit">
              <b>No access points</b>
              <Box variant="p" color="inherit">
                No S3 Access Points exist in {region}.
              </Box>
              <Button
                wrapText={false}
                onClick={() => navigate('/s3/access-points/create')}
              >
                Create access point
              </Button>
            </Box>
          }
        />

        {activeAp && (
          <Container
            header={
              <Header
                variant="h2"
                description={activeAp.accessPointArn}
                actions={
                  <SpaceBetween direction="horizontal" size="xs">
                    <Button
                      iconName="copy"
                      onClick={() => handleCopy('ARN', activeAp.accessPointArn)}
                    >
                      Copy ARN
                    </Button>
                    <Button
                      iconName="copy"
                      disabled={!activeAp.alias}
                      onClick={() => handleCopy('Alias', activeAp.alias)}
                    >
                      Copy alias
                    </Button>
                  </SpaceBetween>
                }
              >
                {activeAp.name}
              </Header>
            }
          >
            <Tabs
              activeTabId={activeTab}
              onChange={({ detail }) => setActiveTab(detail.activeTabId)}
              tabs={[
                {
                  id: 'details',
                  label: 'Details',
                  content: (
                    <KeyValuePairs
                      columns={3}
                      items={[
                        { label: 'Access point name', value: activeAp.name },
                        {
                          label: 'Bucket',
                          value: (
                            <Link
                              onFollow={(ev) => {
                                ev.preventDefault();
                                navigate(`/s3/buckets/${encodeURIComponent(activeAp.bucket)}`);
                              }}
                              href={`/s3/buckets/${encodeURIComponent(activeAp.bucket)}`}
                            >
                              {activeAp.bucket}
                            </Link>
                          ),
                        },
                        { label: 'Network origin', value: activeAp.networkOrigin },
                        {
                          label: 'VPC ID',
                          value: activeAp.vpcId ? <code>{activeAp.vpcId}</code> : 'N/A (Internet)',
                        },
                        { label: 'Alias', value: <code>{activeAp.alias || '-'}</code> },
                        {
                          label: 'Access point ARN',
                          value: <code>{activeAp.accessPointArn}</code>,
                        },
                      ]}
                    />
                  ),
                },
                {
                  id: 'permissions',
                  label: 'Permissions',
                  content: (
                    <SpaceBetween size="m">
                      {policyError && (
                        <Alert
                          type="error"
                          header="Policy error"
                          action={<Button onClick={() => loadPolicy(activeAp.name)}>Retry</Button>}
                        >
                          {policyError}
                        </Alert>
                      )}
                      <Box>
                        <StatusIndicator type={hasPolicy ? 'success' : 'info'}>
                          {hasPolicy
                            ? 'Access point policy attached'
                            : 'No policy attached — showing starter template'}
                        </StatusIndicator>
                      </Box>
                      {policyLoading ? (
                        <Box padding="m">
                          <Spinner /> Loading access point policy...
                        </Box>
                      ) : (
                        <>
                          <JsonPolicyEditor
                            value={policyJson}
                            onChange={setPolicyJson}
                            height="300px"
                            label="Access point policy (JSON)"
                          />
                          <SpaceBetween direction="horizontal" size="xs">
                            <Button
                              variant="primary"
                              loading={policySaving}
                              onClick={handleSavePolicy}
                            >
                              Save policy
                            </Button>
                            {hasPolicy && (
                              <Button loading={policyDeleting} onClick={handleDeletePolicy}>
                                Delete policy
                              </Button>
                            )}
                            <Button
                              iconName="refresh"
                              onClick={() => loadPolicy(activeAp.name)}
                            >
                              Reload policy
                            </Button>
                          </SpaceBetween>
                        </>
                      )}
                    </SpaceBetween>
                  ),
                },
              ]}
            />
          </Container>
        )}
      </SpaceBetween>

      <Modal
        visible={deleteOpen}
        onDismiss={() => setDeleteOpen(false)}
        header={`Delete access point ${activeAp?.name || ''}?`}
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button variant="link" wrapText={false} onClick={() => setDeleteOpen(false)}>
                Cancel
              </Button>
              <Button
                variant="primary"
                wrapText={false}
                loading={deleting}
                onClick={handleDelete}
              >
                Delete access point
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <Box>
          Deleting <strong>{activeAp?.name}</strong> calls{' '}
          <code>DELETE /api/services/s3/access-points/{activeAp?.name}</code> and revokes its
          endpoint alias. The underlying bucket <strong>{activeAp?.bucket}</strong> is not deleted.
        </Box>
      </Modal>
    </ContentLayout>
  );
}
