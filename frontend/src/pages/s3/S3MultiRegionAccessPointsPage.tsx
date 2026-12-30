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
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table from '@cloudscape-design/components/table';
import TextFilter from '@cloudscape-design/components/text-filter';
import { useNavigate } from 'react-router-dom';
import { api } from '../../api/client';
import type {
  AccessDeniedDetail,
  S3MultiRegionAccessPointItem,
  S3MultiRegionAccessPointsResponse,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';
import { copyToClipboard, getErrorMessage, isAccessDeniedError } from './s3Utils';

export default function S3MultiRegionAccessPointsPage() {
  const { region, activePrincipal, addFlash, refreshNonce } = useConsole();
  const navigate = useNavigate();

  const [items, setItems] = useState<S3MultiRegionAccessPointItem[]>([]);
  const [selected, setSelected] = useState<S3MultiRegionAccessPointItem[]>([]);
  const [filter, setFilter] = useState('');
  const [loading, setLoading] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);

  // Delete modal
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [deleting, setDeleting] = useState(false);

  const reqRef = useRef(0);

  const activeMrap = selected[0] || null;

  useEffect(() => {
    reqRef.current++;
    setItems([]);
    setSelected([]);
    setFilter('');
    setDenied(null);
    setLoadError(null);
    setDeleteOpen(false);
  }, [region, activePrincipal.arn]);

  const load = async () => {
    const reqId = ++reqRef.current;
    setLoading(true);
    setDenied(null);
    setLoadError(null);
    try {
      const res = await api.get<S3MultiRegionAccessPointsResponse>(
        '/api/services/s3/multi-region-access-points'
      );
      if (reqId !== reqRef.current) return;
      const list = res.multiRegionAccessPoints || [];
      setItems(list);
      setSelected((prev) =>
        prev
          .map((x) => list.find((y) => y.name === x.name))
          .filter((x): x is S3MultiRegionAccessPointItem => Boolean(x))
      );
    } catch (e: unknown) {
      if (reqId !== reqRef.current) return;
      setItems([]);
      setSelected([]);
      if (isAccessDeniedError(e)) {
        if (e.denied) setDenied(e.denied);
        else setLoadError(e.message || 'Access denied listing Multi-Region Access Points.');
      } else {
        setLoadError(getErrorMessage(e, 'Failed to load Multi-Region Access Points.'));
      }
    } finally {
      if (reqId === reqRef.current) setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, [region, activePrincipal.arn, refreshNonce]);

  const handleCopy = async (label: string, value: string) => {
    try {
      await copyToClipboard(value);
      addFlash({ type: 'info', content: `Copied ${label}: ${value}` });
    } catch (e: unknown) {
      addFlash({ type: 'error', header: 'Copy failed', content: getErrorMessage(e) });
    }
  };

  const handleDelete = async () => {
    if (!activeMrap) return;
    setDeleting(true);
    setDenied(null);
    try {
      await api.delete(
        `/api/services/s3/multi-region-access-points/${encodeURIComponent(activeMrap.name)}`
      );
      setDeleteOpen(false);
      addFlash({
        type: 'success',
        header: 'Multi-Region Access Point deleted',
        content: `Deleted "${activeMrap.name}".`,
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
          header: 'Failed to delete Multi-Region Access Point',
          content: getErrorMessage(e),
        });
      }
    } finally {
      setDeleting(false);
    }
  };

  const filtered = useMemo(() => {
    const q = filter.trim().toLowerCase();
    if (!q) return items;
    return items.filter(
      (item) =>
        item.name.toLowerCase().includes(q) ||
        item.alias.toLowerCase().includes(q) ||
        item.regions.some(
          (r) => r.bucket.toLowerCase().includes(q) || r.region.toLowerCase().includes(q)
        )
    );
  }, [items, filter]);

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description="Global endpoints that route S3 requests across multiple AWS Regions and associated general purpose buckets."
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="s3" size={28} />
            <span>Multi-Region Access Points</span>
            <span className="sim-region-pill">All AWS Regions</span>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="l">
        {denied && <AccessDeniedAlert denied={denied} />}
        {loadError && (
          <Alert
            type="error"
            header="Unable to load Multi-Region Access Points"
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
                selected.length > 0 ? `(${selected.length}/${items.length})` : `(${items.length})`
              }
              actions={
                <SpaceBetween direction="horizontal" size="xs">
                  <Button
                    iconName="refresh"
                    ariaLabel="Refresh Multi-Region Access Points"
                    wrapText={false}
                    onClick={load}
                  />
                  <Button
                    disabled={!activeMrap}
                    wrapText={false}
                    onClick={() => setDeleteOpen(true)}
                  >
                    Delete
                  </Button>
                  <Button
                    variant="primary"
                    wrapText={false}
                    onClick={() => navigate('/s3/multi-region-access-points/create')}
                  >
                    Create Multi-Region Access Point
                  </Button>
                </SpaceBetween>
              }
            >
              Multi-Region Access Points
            </Header>
          }
          filter={
            <TextFilter
              filteringText={filter}
              onChange={({ detail }) => setFilter(detail.filteringText)}
              filteringPlaceholder="Find by name, alias, bucket, or region"
            />
          }
          items={filtered}
          columnDefinitions={[
            {
              id: 'name',
              header: 'Name',
              cell: (item) => <strong>{item.name}</strong>,
            },
            {
              id: 'status',
              header: 'Status',
              cell: (item) => (
                <StatusIndicator
                  type={
                    item.status.toUpperCase() === 'READY'
                      ? 'success'
                      : item.status.toUpperCase().includes('FAIL')
                      ? 'error'
                      : 'in-progress'
                  }
                >
                  {item.status}
                </StatusIndicator>
              ),
            },
            {
              id: 'regions',
              header: 'Associated buckets',
              cell: (item) => `${item.regions.length} bucket${item.regions.length === 1 ? '' : 's'}`,
            },
            {
              id: 'alias',
              header: 'Alias',
              cell: (item) => <code>{item.alias || '-'}</code>,
            },
            {
              id: 'createdAt',
              header: 'Creation date',
              cell: (item) => item.createdAt || '-',
            },
          ]}
          empty={
            <Box textAlign="center" color="inherit">
              <b>No Multi-Region Access Points</b>
              <Box variant="p" color="inherit">
                Create a Multi-Region Access Point to span multiple S3 buckets across Regions.
              </Box>
              <Button
                wrapText={false}
                onClick={() => navigate('/s3/multi-region-access-points/create')}
              >
                Create Multi-Region Access Point
              </Button>
            </Box>
          }
        />

        {activeMrap && (
          <Container
            header={
              <Header
                variant="h2"
                description={activeMrap.arn}
                actions={
                  <SpaceBetween direction="horizontal" size="xs">
                    <Button iconName="copy" onClick={() => handleCopy('ARN', activeMrap.arn)}>
                      Copy ARN
                    </Button>
                    <Button
                      iconName="copy"
                      disabled={!activeMrap.alias}
                      onClick={() => handleCopy('Alias', activeMrap.alias)}
                    >
                      Copy alias
                    </Button>
                  </SpaceBetween>
                }
              >
                {activeMrap.name}
              </Header>
            }
          >
            <SpaceBetween size="m">
              <KeyValuePairs
                columns={3}
                items={[
                  { label: 'Name', value: activeMrap.name },
                  {
                    label: 'Status',
                    value: (
                      <StatusIndicator
                        type={activeMrap.status.toUpperCase() === 'READY' ? 'success' : 'info'}
                      >
                        {activeMrap.status}
                      </StatusIndicator>
                    ),
                  },
                  { label: 'Created', value: activeMrap.createdAt || '-' },
                  { label: 'Alias', value: <code>{activeMrap.alias || '-'}</code> },
                  { label: 'ARN', value: <code>{activeMrap.arn}</code> },
                ]}
              />

              <Table
                trackBy="bucket"
                header={
                  <Header variant="h3" counter={`(${activeMrap.regions.length})`}>
                    Associated buckets and Regions
                  </Header>
                }
                items={activeMrap.regions}
                columnDefinitions={[
                  {
                    id: 'bucket',
                    header: 'Bucket name',
                    cell: (r) => (
                      <Link
                        onFollow={(ev) => {
                          ev.preventDefault();
                          navigate(`/s3/buckets/${encodeURIComponent(r.bucket)}`);
                        }}
                        href={`/s3/buckets/${encodeURIComponent(r.bucket)}`}
                      >
                        {r.bucket}
                      </Link>
                    ),
                  },
                  {
                    id: 'region',
                    header: 'AWS Region',
                    cell: (r) => r.region,
                  },
                ]}
                empty="No associated buckets."
              />
            </SpaceBetween>
          </Container>
        )}
      </SpaceBetween>

      <Modal
        visible={deleteOpen}
        onDismiss={() => setDeleteOpen(false)}
        header={`Delete Multi-Region Access Point ${activeMrap?.name || ''}?`}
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
                Delete
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <Box>
          Deleting <strong>{activeMrap?.name}</strong> calls{' '}
          <code>DELETE /api/services/s3/multi-region-access-points/{activeMrap?.name}</code>.
          Associated buckets will not be deleted.
        </Box>
      </Modal>
    </ContentLayout>
  );
}
