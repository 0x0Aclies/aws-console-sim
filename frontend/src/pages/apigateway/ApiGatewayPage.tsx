import { useEffect, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import ContentLayout from '@cloudscape-design/components/content-layout';
import Header from '@cloudscape-design/components/header';
import SpaceBetween from '@cloudscape-design/components/space-between';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table from '@cloudscape-design/components/table';
import TextFilter from '@cloudscape-design/components/text-filter';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type { AccessDeniedDetail, ApiGatewaySummary } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';

function getErrorMessage(e: unknown, fallback = 'Operation failed.'): string {
  if (e instanceof Error && e.message) return e.message;
  if (typeof e === 'string' && e) return e;
  return fallback;
}

function isAccessDeniedError(e: unknown): e is ApiError {
  return e instanceof ApiError && (e.status === 403 || Boolean(e.denied));
}

export default function ApiGatewayPage() {
  const { region, activePrincipal, addFlash, refreshNonce } = useConsole();
  const navigate = useNavigate();
  const [apis, setApis] = useState<ApiGatewaySummary[]>([]);
  const [selected, setSelected] = useState<ApiGatewaySummary[]>([]);
  const [filter, setFilter] = useState('');
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [deleting, setDeleting] = useState(false);

  const reqRef = useRef(0);

  useEffect(() => {
    reqRef.current += 1;
    setApis([]);
    setSelected([]);
    setFilter('');
    setDenied(null);
    setLoadError(null);
  }, [region, activePrincipal.arn]);

  const load = async () => {
    const reqId = ++reqRef.current;
    setLoading(true);
    setDenied(null);
    setLoadError(null);
    try {
      const res = await api.get<{ apis: ApiGatewaySummary[] }>('/api/services/apigateway/apis');
      if (reqId !== reqRef.current) return;
      const list = res.apis || [];
      setApis(list);
      setSelected((prev) => prev.filter((item) => list.some((a) => a.id === item.id)));
    } catch (e: unknown) {
      if (reqId !== reqRef.current) return;
      setApis([]);
      setSelected([]);
      if (isAccessDeniedError(e)) {
        if (e.denied) setDenied(e.denied);
        else setLoadError(e.message || 'Access denied listing REST APIs.');
      } else {
        setLoadError(getErrorMessage(e, 'Failed to load APIs.'));
      }
    } finally {
      if (reqId === reqRef.current) setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, [region, activePrincipal.arn, refreshNonce]);

  const handleDelete = async () => {
    if (selected.length === 0) return;
    const reqId = reqRef.current;
    setDeleting(true);
    setDenied(null);
    try {
      for (const a of selected) {
        try {
          await api.delete(`/api/services/apigateway/apis/${encodeURIComponent(a.id)}`);
          if (reqId !== reqRef.current) return;
          addFlash({ type: 'success', content: `Deleted API ${a.name} (${a.id}).` });
        } catch (e: unknown) {
          if (reqId !== reqRef.current) return;
          if (isAccessDeniedError(e)) {
            if (e.denied) setDenied(e.denied);
            else addFlash({ type: 'error', header: 'Access denied', content: e.message });
            break;
          }
          addFlash({
            type: 'error',
            header: `Delete failed for ${a.name}`,
            content: getErrorMessage(e),
          });
        }
      }
      if (reqId !== reqRef.current) return;
      setSelected([]);
      await load();
    } finally {
      if (reqId === reqRef.current) setDeleting(false);
    }
  };

  const filtered = apis.filter((a) => {
    const q = filter.trim().toLowerCase();
    if (!q) return true;
    return (
      a.name.toLowerCase().includes(q) ||
      a.id.toLowerCase().includes(q) ||
      (a.description || '').toLowerCase().includes(q)
    );
  });

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — REST APIs backed by Moto metadata with local simulated test-invoke.`}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="api-gateway" size={28} />
            <span>APIs</span>
            <Badge color="blue">Modeled</Badge>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="m">
        <Alert type="info" header="Modeled invocation mode">
          REST APIs, resources, methods, integrations, and deployments persist in Moto. Test Invoke
          runs locally for MOCK and simulated Lambda integrations (HTTP proxy calls are modeled to
          prevent SSRF).
        </Alert>

        {denied && <AccessDeniedAlert denied={denied} />}
        {loadError && (
          <Alert
            type="error"
            header="Unable to load APIs"
            action={
              <Button wrapText={false} onClick={load}>
                Retry
              </Button>
            }
          >
            {loadError}
          </Alert>
        )}

        <Table
          selectionType="multi"
          selectedItems={selected}
          onSelectionChange={({ detail }) => setSelected(detail.selectedItems)}
          trackBy="id"
          loading={loading}
          loadingText="Loading APIs..."
          header={
            <Header
              variant="h2"
              counter={selected.length > 0 ? `(${selected.length}/${apis.length})` : `(${apis.length})`}
              actions={
                <SpaceBetween direction="horizontal" size="xs">
                  <Button
                    iconName="refresh"
                    ariaLabel="Refresh APIs"
                    wrapText={false}
                    onClick={load}
                  />
                  <Button
                    disabled={selected.length === 0}
                    loading={deleting}
                    wrapText={false}
                    onClick={handleDelete}
                  >
                    Delete
                  </Button>
                  <Button
                    variant="primary"
                    wrapText={false}
                    onClick={() => navigate('/apigateway/apis/create')}
                  >
                    Create API
                  </Button>
                </SpaceBetween>
              }
            >
              APIs
            </Header>
          }
          filter={
            <TextFilter
              filteringText={filter}
              onChange={({ detail }) => setFilter(detail.filteringText)}
              filteringPlaceholder="Find APIs"
            />
          }
          items={filtered}
          columnDefinitions={[
            {
              id: 'name',
              header: 'Name',
              cell: (a) => (
                <button
                  type="button"
                  className="sim-underlined-link"
                  onClick={() => navigate(`/apigateway/apis/${encodeURIComponent(a.id)}`)}
                >
                  {a.name}
                </button>
              ),
            },
            { id: 'desc', header: 'Description', cell: (a) => a.description || '-' },
            { id: 'id', header: 'ID', cell: (a) => <code>{a.id}</code> },
            { id: 'protocol', header: 'Protocol', cell: () => 'REST' },
            {
              id: 'endpointType',
              header: 'Endpoint type',
              cell: (a) => (a.endpointConfiguration?.types || ['REGIONAL']).join(', '),
            },
            { id: 'created', header: 'Created', cell: (a) => a.createdDate || '-' },
            {
              id: 'status',
              header: 'API status',
              cell: () => <StatusIndicator type="success">Available</StatusIndicator>,
            },
          ]}
          empty={
            <div className="sim-empty-centered">
              <strong>No API</strong>
              <Box color="text-body-secondary">You don&apos;t have any APIs.</Box>
              <Button
                variant="primary"
                wrapText={false}
                onClick={() => navigate('/apigateway/apis/create')}
              >
                Create API
              </Button>
            </div>
          }
        />
      </SpaceBetween>
    </ContentLayout>
  );
}
