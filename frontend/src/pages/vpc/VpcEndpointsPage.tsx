import { useEffect, useRef, useState } from 'react';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import Header from '@cloudscape-design/components/header';
import KeyValuePairs from '@cloudscape-design/components/key-value-pairs';
import Modal from '@cloudscape-design/components/modal';
import SpaceBetween from '@cloudscape-design/components/space-between';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table from '@cloudscape-design/components/table';
import TextFilter from '@cloudscape-design/components/text-filter';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type {
  AccessDeniedDetail,
  VpcEndpointItem,
  VpcEndpointServiceItem,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';

function getErrorMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

export default function VpcEndpointsPage({ mode }: { mode: 'endpoints' | 'services' }) {
  const navigate = useNavigate();
  const { region, activePrincipal, addFlash, refreshNonce } = useConsole();

  // Endpoints state
  const [endpoints, setEndpoints] = useState<VpcEndpointItem[]>([]);
  const [selectedEp, setSelectedEp] = useState<VpcEndpointItem[]>([]);

  // Services state
  const [services, setServices] = useState<VpcEndpointServiceItem[]>([]);
  const [totalCount, setTotalCount] = useState<number>(0);
  const [selectedSvc, setSelectedSvc] = useState<VpcEndpointServiceItem[]>([]);

  const [filter, setFilter] = useState('');
  const [loading, setLoading] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);

  // Delete modal
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [deleting, setDeleting] = useState(false);

  const reqRef = useRef(0);
  const lastScopeKeyRef = useRef('');
  const lastRefreshRef = useRef(refreshNonce);
  const lastQueriedFilterRef = useRef('');

  useEffect(() => {
    setDenied(null);
    setDeleteOpen(false);
    setEndpoints([]);
    setServices([]);
    setTotalCount(0);
    setSelectedEp([]);
    setSelectedSvc([]);
    setFilter('');
  }, [region, activePrincipal.arn, mode]);

  const loadEndpoints = async () => {
    const reqId = ++reqRef.current;
    setLoading(true);
    setDenied(null);
    try {
      const res = await api.get<{ endpoints: VpcEndpointItem[] }>('/api/services/vpc/endpoints');
      if (reqId !== reqRef.current) return;
      const list = res.endpoints || [];
      setEndpoints(list);
      setSelectedEp((prev) =>
        prev
          .map((x) => list.find((y) => y.vpcEndpointId === x.vpcEndpointId))
          .filter((x): x is VpcEndpointItem => Boolean(x))
      );
    } catch (e: unknown) {
      if (reqId !== reqRef.current) return;
      setEndpoints([]);
      setSelectedEp([]);
      if (e instanceof ApiError && (e.status === 403 || e.denied)) {
        if (e.denied) setDenied(e.denied);
        else addFlash({ type: 'error', content: e.message || 'Access denied.' });
      } else {
        addFlash({
          type: 'error',
          header: 'Failed to load VPC endpoints',
          content: getErrorMessage(e),
        });
      }
    } finally {
      if (reqId === reqRef.current) setLoading(false);
    }
  };

  const loadServices = async (searchText = filter) => {
    const reqId = ++reqRef.current;
    setLoading(true);
    setDenied(null);
    try {
      const params = new URLSearchParams({ maxResults: '200' });
      if (searchText.trim()) params.set('search', searchText.trim());
      const res = await api.get<{ services: VpcEndpointServiceItem[]; totalCount: number }>(
        `/api/services/vpc/endpoint-services?${params.toString()}`
      );
      if (reqId !== reqRef.current) return;
      const list = res.services || [];
      setServices(list);
      setTotalCount(typeof res.totalCount === 'number' ? res.totalCount : list.length);
      setSelectedSvc([]);
    } catch (e: unknown) {
      if (reqId !== reqRef.current) return;
      setServices([]);
      setTotalCount(0);
      if (e instanceof ApiError && (e.status === 403 || e.denied)) {
        if (e.denied) setDenied(e.denied);
        else addFlash({ type: 'error', content: e.message || 'Access denied.' });
      } else {
        addFlash({
          type: 'error',
          header: 'Failed to load endpoint services',
          content: getErrorMessage(e),
        });
      }
    } finally {
      if (reqId === reqRef.current) setLoading(false);
    }
  };

  useEffect(() => {
    if (mode === 'endpoints') {
      lastScopeKeyRef.current = '';
      lastQueriedFilterRef.current = '';
      lastRefreshRef.current = refreshNonce;
      loadEndpoints();
      return;
    }
    const scopeKey = `${region}|${activePrincipal.arn}|${mode}`;
    if (lastScopeKeyRef.current !== scopeKey) {
      lastScopeKeyRef.current = scopeKey;
      lastRefreshRef.current = refreshNonce;
      lastQueriedFilterRef.current = '';
      loadServices('');
      return;
    }
    if (lastRefreshRef.current !== refreshNonce) {
      lastRefreshRef.current = refreshNonce;
      lastQueriedFilterRef.current = filter;
      loadServices(filter);
      return;
    }
    if (filter === lastQueriedFilterRef.current) {
      return;
    }
    const handle = window.setTimeout(() => {
      lastQueriedFilterRef.current = filter;
      loadServices(filter);
    }, 250);
    return () => window.clearTimeout(handle);
  }, [region, activePrincipal.arn, refreshNonce, mode, filter]);

  const activeEp = selectedEp[0] || null;
  const activeSvc = selectedSvc[0] || null;

  const handleDelete = async () => {
    if (!activeEp) return;
    setDeleting(true);
    setDenied(null);
    try {
      await api.delete(
        `/api/services/vpc/endpoints/${encodeURIComponent(activeEp.vpcEndpointId)}`
      );
      setDeleteOpen(false);
      addFlash({ type: 'success', content: `Deleted VPC endpoint ${activeEp.vpcEndpointId}.` });
      await loadEndpoints();
    } catch (e: unknown) {
      if (e instanceof ApiError && (e.status === 403 || e.denied)) {
        setDeleteOpen(false);
        if (e.denied) setDenied(e.denied);
        else addFlash({ type: 'error', content: e.message || 'Access denied.' });
      } else {
        addFlash({
          type: 'error',
          header: 'Delete VPC endpoint failed',
          content: getErrorMessage(e),
        });
      }
    } finally {
      setDeleting(false);
    }
  };

  if (mode === 'services') {
    return (
      <ContentLayout
        header={
          <Header
            variant="h1"
            description={`Region: ${region} — Discover AWS service names available for PrivateLink and Gateway VPC endpoints.`}
          >
            <span className="sim-service-heading">
              <ServiceIcon serviceId="vpc" size={28} />
              <span>Endpoint services</span>
            </span>
          </Header>
        }
      >
        <SpaceBetween size="m">
          {denied && <AccessDeniedAlert denied={denied} />}

          <Table
            selectionType="single"
            selectedItems={selectedSvc}
            onSelectionChange={({ detail }) => setSelectedSvc(detail.selectedItems)}
            trackBy="serviceName"
            loading={loading}
            loadingText="Loading endpoint services..."
            header={
              <Header
                variant="h2"
                counter={`(${services.length} of ${totalCount})`}
                actions={
                  <Button
                    iconName="refresh"
                    ariaLabel="Refresh endpoint services"
                    onClick={() => loadServices(filter)}
                  />
                }
              >
                Available endpoint services
              </Header>
            }
            filter={
              <TextFilter
                filteringText={filter}
                onChange={({ detail }) => setFilter(detail.filteringText)}
                filteringPlaceholder="Search endpoint services (e.g. s3, dynamodb, ec2, ssm)"
              />
            }
            items={services}
            wrapLines
            columnDefinitions={[
              {
                id: 'name',
                header: 'Service name',
                width: 320,
                cell: (s) => <code style={{ wordBreak: 'break-all' }}>{s.serviceName}</code>,
              },
              {
                id: 'type',
                header: 'Service type',
                width: 110,
                cell: (s) => (s.serviceType || []).join(', ') || '-',
              },
              { id: 'owner', header: 'Owner', width: 90, cell: (s) => s.owner || 'amazon' },
              {
                id: 'policy',
                header: 'Policy supported',
                width: 120,
                cell: (s) => (s.vpcEndpointPolicySupported ? 'Yes' : 'No'),
              },
              {
                id: 'accept',
                header: 'Acceptance',
                width: 110,
                cell: (s) => (s.acceptanceRequired ? 'Yes' : 'No'),
              },
              {
                id: 'azs',
                header: 'Availability Zones',
                cell: (s) => (s.availabilityZones || []).join(', ') || '-',
              },
            ]}
            empty={
              <div className="sim-empty-centered">
                <strong>No matching endpoint services</strong>
                <Box color="text-body-secondary">Try clearing or changing your search query.</Box>
              </div>
            }
          />

          {activeSvc && (
            <Container header={<Header variant="h2">{activeSvc.serviceName}</Header>}>
              <KeyValuePairs
                columns={3}
                items={[
                  { label: 'Service name', value: <code>{activeSvc.serviceName}</code> },
                  { label: 'Service ID', value: <code>{activeSvc.serviceId || '-'}</code> },
                  { label: 'Service type', value: (activeSvc.serviceType || []).join(', ') || '-' },
                  { label: 'Owner', value: activeSvc.owner || 'amazon' },
                  { label: 'Private DNS name', value: activeSvc.privateDnsName || '-' },
                  {
                    label: 'Availability Zones',
                    value: (activeSvc.availabilityZones || []).join(', ') || '-',
                  },
                ]}
              />
            </Container>
          )}
        </SpaceBetween>
      </ContentLayout>
    );
  }

  const q = filter.trim().toLowerCase();
  const filteredEps = endpoints.filter(
    (ep) =>
      !q ||
      ep.vpcEndpointId.toLowerCase().includes(q) ||
      (ep.name || '').toLowerCase().includes(q) ||
      ep.serviceName.toLowerCase().includes(q) ||
      ep.vpcId.toLowerCase().includes(q) ||
      ep.vpcEndpointType.toLowerCase().includes(q)
  );

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Privately connect your VPC to supported AWS services via Gateway and Interface endpoints.`}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="vpc" size={28} />
            <span>Endpoints</span>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="m">
        {denied && <AccessDeniedAlert denied={denied} />}

        <Table
          selectionType="single"
          selectedItems={selectedEp}
          onSelectionChange={({ detail }) => setSelectedEp(detail.selectedItems)}
          trackBy="vpcEndpointId"
          loading={loading}
          loadingText="Loading VPC endpoints..."
          header={
            <Header
              variant="h2"
              counter={
                selectedEp.length
                  ? `(${selectedEp.length}/${endpoints.length})`
                  : `(${endpoints.length})`
              }
              actions={
                <SpaceBetween direction="horizontal" size="xs">
                  <Button
                    iconName="refresh"
                    ariaLabel="Refresh VPC endpoints"
                    onClick={loadEndpoints}
                  />
                  <Button disabled={!activeEp} onClick={() => setDeleteOpen(true)}>
                    Delete endpoint
                  </Button>
                  <Button
                    variant="primary"
                    wrapText={false}
                    onClick={() => navigate('/vpc/endpoints/create')}
                  >
                    Create endpoint
                  </Button>
                </SpaceBetween>
              }
            >
              Endpoints
            </Header>
          }
          filter={
            <TextFilter
              filteringText={filter}
              onChange={({ detail }) => setFilter(detail.filteringText)}
              filteringPlaceholder="Filter endpoints by ID, name, service, VPC, or type"
            />
          }
          items={filteredEps}
          columnDefinitions={[
            { id: 'name', header: 'Name', width: 130, cell: (ep) => ep.name || '-' },
            {
              id: 'id',
              header: 'VPC endpoint ID',
              width: 195,
              cell: (ep) => (
                <button
                  type="button"
                  className="sim-underlined-link"
                  onClick={(e) => {
                    e.stopPropagation();
                    setSelectedEp([ep]);
                  }}
                >
                  <code>{ep.vpcEndpointId}</code>
                </button>
              ),
            },
            { id: 'vpc', header: 'VPC ID', width: 190, cell: (ep) => <code>{ep.vpcId}</code> },
            {
              id: 'svc',
              header: 'Service name',
              width: 240,
              cell: (ep) => (
                <span
                  title={ep.serviceName}
                  style={{
                    display: 'inline-block',
                    maxWidth: '100%',
                    overflow: 'hidden',
                    textOverflow: 'ellipsis',
                    whiteSpace: 'nowrap',
                    verticalAlign: 'bottom',
                  }}
                >
                  <code>{ep.serviceName}</code>
                </span>
              ),
            },
            { id: 'type', header: 'Type', width: 100, cell: (ep) => ep.vpcEndpointType },
            {
              id: 'state',
              header: 'Status',
              width: 115,
              cell: (ep) => (
                <StatusIndicator
                  type={
                    ep.state === 'available'
                      ? 'success'
                      : ep.state === 'deleted' || ep.state === 'failed'
                      ? 'stopped'
                      : 'in-progress'
                  }
                >
                  {ep.state}
                </StatusIndicator>
              ),
            },
          ]}
          empty={
            <div className="sim-empty-centered">
              <strong>No VPC endpoints</strong>
              <Box color="text-body-secondary">
                Create a Gateway or Interface endpoint in {region}.
              </Box>
            </div>
          }
        />

        {activeEp && (
          <Container header={<Header variant="h2">{activeEp.vpcEndpointId}</Header>}>
            <KeyValuePairs
              columns={3}
              items={[
                { label: 'VPC endpoint ID', value: <code>{activeEp.vpcEndpointId}</code> },
                { label: 'Name', value: activeEp.name || '-' },
                { label: 'VPC ID', value: <code>{activeEp.vpcId}</code> },
                { label: 'Service name', value: <code>{activeEp.serviceName}</code> },
                { label: 'Endpoint type', value: activeEp.vpcEndpointType },
                { label: 'Status', value: activeEp.state },
                {
                  label: 'Route table IDs',
                  value: activeEp.routeTableIds?.length
                    ? activeEp.routeTableIds.join(', ')
                    : '-',
                },
                {
                  label: 'Subnet IDs',
                  value: activeEp.subnetIds?.length ? activeEp.subnetIds.join(', ') : '-',
                },
                {
                  label: 'Private DNS enabled',
                  value:
                    activeEp.vpcEndpointType === 'Interface'
                      ? activeEp.privateDnsEnabled
                        ? 'Yes'
                        : 'No'
                      : 'N/A (Gateway)',
                },
                {
                  label: 'Security groups',
                  value: activeEp.groups?.length
                    ? activeEp.groups.map((g) => g.groupId).join(', ')
                    : activeEp.securityGroupIds?.length
                    ? activeEp.securityGroupIds.join(', ')
                    : '-',
                },
              ]}
            />
          </Container>
        )}
      </SpaceBetween>

      <Modal
        visible={deleteOpen}
        onDismiss={() => setDeleteOpen(false)}
        header="Delete VPC endpoint"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button variant="link" onClick={() => setDeleteOpen(false)}>
                Cancel
              </Button>
              <Button variant="primary" loading={deleting} onClick={handleDelete}>
                Delete
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <Box>
          Delete VPC endpoint <code>{activeEp?.vpcEndpointId}</code>?
        </Box>
      </Modal>
    </ContentLayout>
  );
}
