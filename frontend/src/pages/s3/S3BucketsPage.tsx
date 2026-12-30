import { useEffect, useMemo, useRef, useState } from 'react';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import Header from '@cloudscape-design/components/header';
import Modal from '@cloudscape-design/components/modal';
import SpaceBetween from '@cloudscape-design/components/space-between';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table from '@cloudscape-design/components/table';
import Tabs from '@cloudscape-design/components/tabs';
import TextFilter from '@cloudscape-design/components/text-filter';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type { AccessDeniedDetail, S3BucketSummary, S3ObjectItem } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';
import { copyToClipboard, getErrorMessage, isAccessDeniedError } from './s3Utils';

export default function S3BucketsPage() {
  const { region, activePrincipal, addFlash, refreshNonce, bumpRefresh } = useConsole();
  const navigate = useNavigate();
  const [buckets, setBuckets] = useState<S3BucketSummary[]>([]);
  const [selected, setSelected] = useState<S3BucketSummary[]>([]);
  const [totalObjects, setTotalObjects] = useState<number | null>(null);
  const [filter, setFilter] = useState('');
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [deleteOpen, setDeleteOpen] = useState(false);
  const reqRef = useRef(0);

  useEffect(() => {
    reqRef.current++;
    setBuckets([]);
    setSelected([]);
    setTotalObjects(null);
    setDenied(null);
    setDeleteOpen(false);
  }, [region, activePrincipal.arn]);

  const load = async () => {
    const reqId = ++reqRef.current;
    setDenied(null);
    try {
      const res = await api.get<{ buckets: S3BucketSummary[] }>('/api/services/s3/buckets');
      if (reqId !== reqRef.current) return;
      setBuckets(res.buckets);
      setSelected((prev) =>
        prev.filter((item) => res.buckets.some((b) => b.name === item.name))
      );

      // Compute honest object count across accessible buckets
      if (res.buckets.length === 0) {
        setTotalObjects(0);
      } else {
        const results = await Promise.allSettled(
          res.buckets.map((b) =>
            api.get<{ objects: S3ObjectItem[] }>(
              `/api/services/s3/buckets/${encodeURIComponent(b.name)}/objects`
            )
          )
        );
        if (reqId !== reqRef.current) return;
        const fulfilled = results.filter(
          (r): r is PromiseFulfilledResult<{ objects: S3ObjectItem[] }> =>
            r.status === 'fulfilled'
        );
        if (fulfilled.length > 0) {
          setTotalObjects(fulfilled.reduce((acc, r) => acc + (r.value.objects?.length || 0), 0));
        } else {
          setTotalObjects(null);
        }
      }
    } catch (e: unknown) {
      if (reqId !== reqRef.current) return;
      if (isAccessDeniedError(e) && e.denied) setDenied(e.denied);
      else addFlash({ type: 'error', content: getErrorMessage(e) });
    }
  };

  useEffect(() => {
    load();
  }, [region, activePrincipal.arn, refreshNonce]);

  const filtered = buckets.filter((b) => b.name.toLowerCase().includes(filter.toLowerCase()));
  const activeBucket = selected[0] || null;

  const bpaProtectedCount = useMemo(
    () => buckets.filter((b) => b.bpaAllEnabled).length,
    [buckets]
  );
  const publicRiskCount = useMemo(
    () => buckets.filter((b) => b.hasPublicPolicy || !b.bpaAllEnabled).length,
    [buckets]
  );

  const handleCopyArn = async () => {
    if (!activeBucket) return;
    try {
      await copyToClipboard(activeBucket.arn);
      addFlash({ type: 'info', content: `Copied ARN: ${activeBucket.arn}` });
    } catch (e: unknown) {
      addFlash({
        type: 'error',
        header: 'Copy failed',
        content: getErrorMessage(e, 'Could not copy ARN.'),
      });
    }
  };

  const handleDelete = async () => {
    if (!activeBucket) return;
    setDenied(null);
    try {
      await api.delete(`/api/services/s3/buckets/${encodeURIComponent(activeBucket.name)}`);
      addFlash({
        type: 'success',
        header: 'Bucket Deleted',
        content: `Deleted s3://${activeBucket.name}`,
      });
      setDeleteOpen(false);
      setSelected([]);
      bumpRefresh();
    } catch (e: unknown) {
      setDeleteOpen(false);
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else addFlash({ type: 'error', header: 'Delete failed', content: getErrorMessage(e) });
    }
  };

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description="Global bucket namespace with per-bucket region metadata, Block Public Access, and live bucket policy enforcement."
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="s3" size={28} />
            <span>Buckets</span>
            <span className="sim-region-pill">All AWS Regions</span>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="m">
        {denied && <AccessDeniedAlert denied={denied} />}

        <Tabs
          tabs={[
            {
              id: 'general-purpose',
              label: `General purpose buckets (${buckets.length})`,
              content: (
                <div className="sim-s3-grid">
                  <div className="sim-s3-table-wrap">
                    <Table
                      selectionType="multi"
                      selectedItems={selected}
                      onSelectionChange={({ detail }) => setSelected(detail.selectedItems)}
                      trackBy="name"
                      header={
                        <Header
                          variant="h2"
                          counter={selected.length > 0 ? `(${selected.length}/${buckets.length})` : `(${buckets.length})`}
                          actions={
                            <SpaceBetween direction="horizontal" size="xs">
                              <Button iconName="refresh" ariaLabel="Refresh buckets" onClick={load} />
                              <Button disabled={selected.length !== 1} onClick={handleCopyArn}>
                                Copy ARN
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
                                onClick={() => navigate('/s3/buckets/create')}
                              >
                                Create bucket
                              </Button>
                            </SpaceBetween>
                          }
                        >
                          General purpose buckets
                        </Header>
                      }
                      filter={
                        <TextFilter
                          filteringText={filter}
                          onChange={({ detail }) => setFilter(detail.filteringText)}
                          filteringPlaceholder="Find buckets by name"
                        />
                      }
                      items={filtered}
                      columnDefinitions={[
                        {
                          id: 'name',
                          header: 'Name',
                          cell: (b) => (
                            <button
                              type="button"
                              className="sim-underlined-link"
                              onClick={() => navigate(`/s3/buckets/${encodeURIComponent(b.name)}`)}
                            >
                              {b.name}
                            </button>
                          ),
                        },
                        { id: 'region', header: 'AWS Region', cell: (b) => b.region },
                        {
                          id: 'access',
                          header: 'Access',
                          cell: (b) => (
                            <StatusIndicator
                              type={
                                b.accessSummary === 'Public'
                                  ? 'error'
                                  : b.bpaAllEnabled
                                  ? 'success'
                                  : 'warning'
                              }
                            >
                              {b.accessSummary}
                            </StatusIndicator>
                          ),
                        },
                        { id: 'created', header: 'Creation date', cell: (b) => b.creationDate },
                      ]}
                      empty={
                        <Box textAlign="center" color="inherit">
                          <b>{filter.trim() ? 'No matching buckets' : 'No buckets'}</b>
                          <Box variant="p" color="inherit">
                            {filter.trim()
                              ? `No buckets match "${filter.trim()}".`
                              : 'Create a general purpose S3 bucket to store objects and configure policies.'}
                          </Box>
                          {!filter.trim() && (
                            <Button
                              wrapText={false}
                              onClick={() => navigate('/s3/buckets/create')}
                            >
                              Create bucket
                            </Button>
                          )}
                        </Box>
                      }
                    />
                  </div>

                  {/* Right Column (~28%): Account snapshot */}
                  <Container
                    header={
                      <Header
                        variant="h2"
                        description="Live summary across this account"
                      >
                        Account snapshot
                      </Header>
                    }
                  >
                    <div className="sim-s3-snapshot-stats">
                      <div className="sim-snapshot-stat">
                        <span className="sim-stat-label">Total buckets</span>
                        <span className="sim-snapshot-num">{buckets.length}</span>
                        <span className="sim-stat-sub">General purpose</span>
                      </div>
                      <div className="sim-snapshot-stat">
                        <span className="sim-stat-label">Total objects</span>
                        <span className="sim-snapshot-num">
                          {totalObjects === null ? '—' : totalObjects}
                        </span>
                        <span className="sim-stat-sub">
                          {totalObjects === null
                            ? 'Unavailable (access restricted)'
                            : 'Across accessible buckets'}
                        </span>
                      </div>
                      <div className="sim-snapshot-stat">
                        <span className="sim-stat-label">Block Public Access</span>
                        <Box margin={{ top: 'xxs' }}>
                          {publicRiskCount === 0 ? (
                            <StatusIndicator type="success">
                              {bpaProtectedCount}/{buckets.length} fully protected
                            </StatusIndicator>
                          ) : (
                            <StatusIndicator type="warning">
                              {publicRiskCount} bucket{publicRiskCount === 1 ? '' : 's'} need review
                            </StatusIndicator>
                          )}
                        </Box>
                        <span className="sim-stat-sub">
                          {bpaProtectedCount} enabled • {publicRiskCount} open or partial
                        </span>
                      </div>
                    </div>
                  </Container>
                </div>
              ),
            },
          ]}
        />
      </SpaceBetween>

      <Modal
        visible={deleteOpen}
        onDismiss={() => setDeleteOpen(false)}
        header={`Delete bucket ${activeBucket?.name || ''}?`}
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button variant="link" onClick={() => setDeleteOpen(false)}>
                Cancel
              </Button>
              <Button variant="primary" onClick={handleDelete}>
                Delete bucket
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <Box>
          This calls <code>DELETE /api/services/s3/buckets/{activeBucket?.name}</code> against the local simulator. Empty buckets will be removed; non-empty buckets may return an error.
        </Box>
      </Modal>
    </ContentLayout>
  );
}
