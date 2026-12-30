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
import type { AccessDeniedDetail, VpcTransitGatewayItem } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';

function getErrorMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

export default function VpcTransitGatewaysPage() {
  const navigate = useNavigate();
  const { region, activePrincipal, addFlash, refreshNonce } = useConsole();
  const [items, setItems] = useState<VpcTransitGatewayItem[]>([]);
  const [selected, setSelected] = useState<VpcTransitGatewayItem[]>([]);
  const [filter, setFilter] = useState('');
  const [loading, setLoading] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);

  // Delete modal
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [deleting, setDeleting] = useState(false);

  const reqRef = useRef(0);

  useEffect(() => {
    setDenied(null);
    setDeleteOpen(false);
    setItems([]);
    setSelected([]);
  }, [region, activePrincipal.arn]);

  const load = async () => {
    const reqId = ++reqRef.current;
    setLoading(true);
    setDenied(null);
    try {
      const res = await api.get<{ transitGateways: VpcTransitGatewayItem[] }>(
        '/api/services/vpc/transit-gateways'
      );
      if (reqId !== reqRef.current) return;
      const list = res.transitGateways || [];
      setItems(list);
      setSelected((prev) =>
        prev
          .map((x) => list.find((y) => y.transitGatewayId === x.transitGatewayId))
          .filter((x): x is VpcTransitGatewayItem => Boolean(x))
      );
    } catch (e: unknown) {
      if (reqId !== reqRef.current) return;
      setItems([]);
      setSelected([]);
      if (e instanceof ApiError && (e.status === 403 || e.denied)) {
        if (e.denied) setDenied(e.denied);
        else addFlash({ type: 'error', content: e.message || 'Access denied.' });
      } else {
        addFlash({
          type: 'error',
          header: 'Failed to load transit gateways',
          content: getErrorMessage(e),
        });
      }
    } finally {
      if (reqId === reqRef.current) setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, [region, activePrincipal.arn, refreshNonce]);

  const active = selected[0] || null;

  const handleDelete = async () => {
    if (!active) return;
    setDeleting(true);
    setDenied(null);
    try {
      await api.delete(
        `/api/services/vpc/transit-gateways/${encodeURIComponent(active.transitGatewayId)}`
      );
      setDeleteOpen(false);
      addFlash({
        type: 'success',
        content: `Deleted transit gateway ${active.transitGatewayId}.`,
      });
      await load();
    } catch (e: unknown) {
      if (e instanceof ApiError && (e.status === 403 || e.denied)) {
        setDeleteOpen(false);
        if (e.denied) setDenied(e.denied);
        else addFlash({ type: 'error', content: e.message || 'Access denied.' });
      } else {
        addFlash({
          type: 'error',
          header: 'Delete transit gateway failed',
          content: getErrorMessage(e),
        });
      }
    } finally {
      setDeleting(false);
    }
  };

  const q = filter.trim().toLowerCase();
  const filtered = items.filter(
    (t) =>
      !q ||
      t.transitGatewayId.toLowerCase().includes(q) ||
      (t.name || '').toLowerCase().includes(q) ||
      (t.description || '').toLowerCase().includes(q) ||
      t.state.toLowerCase().includes(q)
  );

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Connect VPCs and on-premises networks through a central hub.`}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="vpc" size={28} />
            <span>Transit gateways</span>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="m">
        {denied && <AccessDeniedAlert denied={denied} />}

        <Table
          selectionType="single"
          selectedItems={selected}
          onSelectionChange={({ detail }) => setSelected(detail.selectedItems)}
          trackBy="transitGatewayId"
          loading={loading}
          loadingText="Loading transit gateways..."
          header={
            <Header
              variant="h2"
              counter={
                selected.length ? `(${selected.length}/${items.length})` : `(${items.length})`
              }
              actions={
                <SpaceBetween direction="horizontal" size="xs">
                  <Button
                    iconName="refresh"
                    ariaLabel="Refresh transit gateways"
                    onClick={load}
                  />
                  <Button disabled={!active} onClick={() => setDeleteOpen(true)}>
                    Delete
                  </Button>
                  <Button
                    variant="primary"
                    wrapText={false}
                    onClick={() => navigate('/vpc/transit-gateways/create')}
                  >
                    Create transit gateway
                  </Button>
                </SpaceBetween>
              }
            >
              Transit gateways
            </Header>
          }
          filter={
            <TextFilter
              filteringText={filter}
              onChange={({ detail }) => setFilter(detail.filteringText)}
              filteringPlaceholder="Filter transit gateways by ID, name, description, or state"
            />
          }
          items={filtered}
          columnDefinitions={[
            { id: 'name', header: 'Name', cell: (t) => t.name || '-' },
            {
              id: 'id',
              header: 'Transit gateway ID',
              cell: (t) => (
                <button
                  type="button"
                  className="sim-underlined-link"
                  onClick={(e) => {
                    e.stopPropagation();
                    setSelected([t]);
                  }}
                >
                  <code>{t.transitGatewayId}</code>
                </button>
              ),
            },
            {
              id: 'state',
              header: 'State',
              cell: (t) => (
                <StatusIndicator
                  type={
                    t.state === 'available'
                      ? 'success'
                      : t.state === 'deleted' || t.state === 'deleting'
                      ? 'stopped'
                      : 'in-progress'
                  }
                >
                  {t.state}
                </StatusIndicator>
              ),
            },
            { id: 'owner', header: 'Owner ID', cell: (t) => t.ownerId || '-' },
            { id: 'asn', header: 'Amazon side ASN', cell: (t) => t.amazonSideAsn ?? '-' },
            { id: 'desc', header: 'Description', cell: (t) => t.description || '-' },
          ]}
          empty={
            <div className="sim-empty-centered">
              <strong>No transit gateways</strong>
              <Box color="text-body-secondary">
                Create a transit gateway in {region} to interconnect VPCs and VPNs.
              </Box>
            </div>
          }
        />

        {active && (
          <Container header={<Header variant="h2">{active.transitGatewayId}</Header>}>
            <KeyValuePairs
              columns={3}
              items={[
                { label: 'Transit gateway ID', value: <code>{active.transitGatewayId}</code> },
                { label: 'Name', value: active.name || '-' },
                { label: 'State', value: active.state },
                { label: 'Amazon side ASN', value: String(active.amazonSideAsn ?? '-') },
                { label: 'Owner ID', value: active.ownerId || '-' },
                { label: 'DNS support', value: active.dnsSupport || '-' },
                { label: 'VPN ECMP support', value: active.vpnEcmpSupport || '-' },
                {
                  label: 'Default route table association',
                  value: active.defaultRouteTableAssociation || '-',
                },
                {
                  label: 'Default route table propagation',
                  value: active.defaultRouteTablePropagation || '-',
                },
                {
                  label: 'Auto accept shared attachments',
                  value: active.autoAcceptSharedAttachments || '-',
                },
                { label: 'Description', value: active.description || '-' },
                { label: 'ARN', value: <code>{active.transitGatewayArn || active.arn || '-'}</code> },
              ]}
            />
          </Container>
        )}
      </SpaceBetween>

      <Modal
        visible={deleteOpen}
        onDismiss={() => setDeleteOpen(false)}
        header="Delete transit gateway"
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
          Delete transit gateway <code>{active?.transitGatewayId}</code>?
        </Box>
      </Modal>
    </ContentLayout>
  );
}
