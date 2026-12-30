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
import Link from '@cloudscape-design/components/link';
import Modal from '@cloudscape-design/components/modal';
import Select from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table from '@cloudscape-design/components/table';
import TextFilter from '@cloudscape-design/components/text-filter';
import Textarea from '@cloudscape-design/components/textarea';
import { useNavigate, useParams } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type {
  AccessDeniedDetail,
  Route53HostedZone,
  Route53HostedZoneDetail,
  Route53RecordSet,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';

function getErrorMessage(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message) return err.message;
  return fallback;
}

const RECORD_TYPE_OPTIONS = [
  { label: 'A — IPv4 address', value: 'A' },
  { label: 'AAAA — IPv6 address', value: 'AAAA' },
  { label: 'CNAME — Canonical name', value: 'CNAME' },
  { label: 'TXT — Text record', value: 'TXT' },
  { label: 'MX — Mail exchange', value: 'MX' },
  { label: 'A (ALIAS) — IPv4 alias target (metadata)', value: 'A_ALIAS' },
  { label: 'AAAA (ALIAS) — IPv6 alias target (metadata)', value: 'AAAA_ALIAS' },
];

const isAliasType = (type: string) => type === 'A_ALIAS' || type === 'AAAA_ALIAS';
const underlyingRecordType = (type: string) =>
  type === 'AAAA_ALIAS' ? 'AAAA' : type === 'A_ALIAS' ? 'A' : type;

export default function Route53Page() {
  const { zoneId } = useParams<{ zoneId?: string }>();
  const navigate = useNavigate();
  const { region, activePrincipal, refreshNonce, bumpRefresh, addFlash } = useConsole();

  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [zones, setZones] = useState<Route53HostedZone[]>([]);
  const [selectedZones, setSelectedZones] = useState<Route53HostedZone[]>([]);
  const [zoneFilter, setZoneFilter] = useState('');
  const [loadingZones, setLoadingZones] = useState(false);

  // Zone detail state
  const [detail, setDetail] = useState<Route53HostedZoneDetail | null>(null);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [selectedRecords, setSelectedRecords] = useState<Route53RecordSet[]>([]);
  const [recordFilter, setRecordFilter] = useState('');
  const detailReqIdRef = useRef(0);
  const listReqIdRef = useRef(0);

  // Delete zone modal
  const [deleteZoneOpen, setDeleteZoneOpen] = useState(false);
  const [zonesToDelete, setZonesToDelete] = useState<Route53HostedZone[]>([]);
  const [deletingZones, setDeletingZones] = useState(false);

  // Create / Edit record modal
  const [recordModalOpen, setRecordModalOpen] = useState(false);
  const [recName, setRecName] = useState('');
  const [recType, setRecType] = useState<string>('A');
  const [recTtl, setRecTtl] = useState('300');
  const [recValues, setRecValues] = useState('');
  const [recAliasZoneId, setRecAliasZoneId] = useState('');
  const [recAliasDns, setRecAliasDns] = useState('');
  const [recAliasHealth, setRecAliasHealth] = useState(false);
  const [recComment, setRecComment] = useState('');
  const [submittingRecord, setSubmittingRecord] = useState(false);

  // Delete record modal
  const [deleteRecordOpen, setDeleteRecordOpen] = useState(false);
  const [deletingRecords, setDeletingRecords] = useState(false);

  const loadZones = async () => {
    const reqId = ++listReqIdRef.current;
    setLoadingZones(true);
    setDenied(null);
    try {
      const res = await api.get<{ hostedZones: Route53HostedZone[] }>(
        '/api/services/route53/hosted-zones'
      );
      if (reqId !== listReqIdRef.current) return;
      setZones(res.hostedZones);
      setSelectedZones((prev) =>
        prev
          .map((p) => res.hostedZones.find((z) => z.id === p.id))
          .filter((z): z is Route53HostedZone => Boolean(z))
      );
    } catch (e: unknown) {
      if (reqId !== listReqIdRef.current) return;
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else
        addFlash({
          type: 'error',
          header: 'Failed to list hosted zones',
          content: getErrorMessage(e, 'Unknown error'),
        });
    } finally {
      if (reqId === listReqIdRef.current) setLoadingZones(false);
    }
  };

  const loadDetail = async (id: string) => {
    const reqId = ++detailReqIdRef.current;
    setLoadingDetail(true);
    setDenied(null);
    try {
      const res = await api.get<Route53HostedZoneDetail>(
        `/api/services/route53/hosted-zones/${encodeURIComponent(id)}`
      );
      if (reqId !== detailReqIdRef.current) return;
      setDetail(res);
      setSelectedRecords([]);
    } catch (e: unknown) {
      if (reqId !== detailReqIdRef.current) return;
      setDetail(null);
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else
        addFlash({
          type: 'error',
          header: 'Failed to load hosted zone',
          content: getErrorMessage(e, 'Unknown error'),
        });
    } finally {
      if (reqId === detailReqIdRef.current) setLoadingDetail(false);
    }
  };

  useEffect(() => {
    setDenied(null);
    setDetail(null);
    setSelectedRecords([]);
    setDeleteZoneOpen(false);
    setRecordModalOpen(false);
    setDeleteRecordOpen(false);
    if (zoneId) {
      loadDetail(zoneId);
    } else {
      loadZones();
    }
    return () => {
      detailReqIdRef.current += 1;
      listReqIdRef.current += 1;
    };
  }, [zoneId, activePrincipal.arn, region, refreshNonce]);

  const filteredZones = useMemo(() => {
    const q = zoneFilter.trim().toLowerCase();
    if (!q) return zones;
    return zones.filter(
      (z) =>
        z.name.toLowerCase().includes(q) ||
        z.id.toLowerCase().includes(q) ||
        z.comment.toLowerCase().includes(q)
    );
  }, [zones, zoneFilter]);

  const filteredRecords = useMemo(() => {
    const list = detail?.recordSets || [];
    const q = recordFilter.trim().toLowerCase();
    if (!q) return list;
    return list.filter(
      (r) =>
        r.name.toLowerCase().includes(q) ||
        r.type.toLowerCase().includes(q) ||
        r.values.some((v) => v.toLowerCase().includes(q)) ||
        (r.aliasTarget?.dnsName || '').toLowerCase().includes(q)
    );
  }, [detail, recordFilter]);

  const openDeleteZones = (targets: Route53HostedZone[]) => {
    setZonesToDelete(targets);
    setDeleteZoneOpen(true);
  };

  const handleDeleteZones = async () => {
    if (zonesToDelete.length === 0) return;
    setDeletingZones(true);
    setDenied(null);
    let deleted = 0;
    try {
      for (const z of zonesToDelete) {
        await api.delete(`/api/services/route53/hosted-zones/${encodeURIComponent(z.id)}`);
        deleted += 1;
      }
      addFlash({
        type: 'success',
        content: `Deleted ${deleted} hosted zone${deleted === 1 ? '' : 's'}.`,
      });
      setDeleteZoneOpen(false);
      setZonesToDelete([]);
      setSelectedZones([]);
      if (zoneId) {
        navigate('/route53/hosted-zones');
      } else {
        bumpRefresh();
      }
    } catch (e: unknown) {
      if (e instanceof ApiError && e.denied) {
        setDeleteZoneOpen(false);
        setDenied(e.denied);
      } else {
        addFlash({
          type: 'error',
          header: 'Delete hosted zone failed',
          content: getErrorMessage(e, 'Unknown error'),
        });
      }
      if (deleted > 0) bumpRefresh();
    } finally {
      setDeletingZones(false);
    }
  };

  const openCreateRecord = () => {
    setRecName(detail?.hostedZone.name || '');
    setRecType('A');
    setRecTtl('300');
    setRecValues('');
    setRecAliasZoneId(detail?.hostedZone.id || '');
    setRecAliasDns('');
    setRecAliasHealth(false);
    setRecComment('');
    setRecordModalOpen(true);
  };

  const openEditRecord = (rec: Route53RecordSet) => {
    setRecName(rec.name);
    setRecType(rec.isAlias ? (rec.type === 'AAAA' ? 'AAAA_ALIAS' : 'A_ALIAS') : rec.type);
    setRecTtl(rec.ttl !== null && rec.ttl !== undefined ? String(rec.ttl) : '300');
    setRecValues(rec.values.join('\n'));
    setRecAliasZoneId(rec.aliasTarget?.hostedZoneId || detail?.hostedZone.id || '');
    setRecAliasDns(rec.aliasTarget?.dnsName || '');
    setRecAliasHealth(Boolean(rec.aliasTarget?.evaluateTargetHealth));
    setRecComment('');
    setRecordModalOpen(true);
  };

  const handleUpsertRecord = async () => {
    if (!zoneId) return;
    if (!recName.trim()) {
      addFlash({ type: 'error', content: 'Record name is required.' });
      return;
    }
    const isAlias = isAliasType(recType);
    const apiType = underlyingRecordType(recType);
    const values = recValues
      .split('\n')
      .map((l) => l.trim())
      .filter(Boolean);
    if (isAlias && (!recAliasZoneId.trim() || !recAliasDns.trim())) {
      addFlash({ type: 'error', content: 'Alias hosted zone ID and DNS target are required.' });
      return;
    }
    if (!isAlias && values.length === 0) {
      addFlash({ type: 'error', content: 'Enter at least one record value (one per line).' });
      return;
    }
    let parsedTtl = 300;
    if (!isAlias) {
      parsedTtl = recTtl.trim() === '' ? 300 : Number(recTtl);
      if (!Number.isFinite(parsedTtl) || parsedTtl < 0 || !Number.isInteger(parsedTtl)) {
        addFlash({ type: 'error', content: 'TTL must be a non-negative integer (0 or greater).' });
        return;
      }
    }
    setSubmittingRecord(true);
    setDenied(null);
    try {
      const payload: Record<string, unknown> = {
        action: 'UPSERT',
        name: recName.trim(),
        type: apiType,
        comment: recComment.trim(),
      };
      if (isAlias) {
        payload.aliasTarget = {
          hostedZoneId: recAliasZoneId.trim(),
          dnsName: recAliasDns.trim(),
          evaluateTargetHealth: recAliasHealth,
        };
      } else {
        payload.ttl = parsedTtl;
        payload.values = values;
      }
      await api.post(
        `/api/services/route53/hosted-zones/${encodeURIComponent(zoneId)}/records`,
        payload
      );
      addFlash({
        type: 'success',
        content: `Upserted ${isAlias ? `${apiType} (ALIAS)` : apiType} record ${recName.trim()}.`,
      });
      setRecordModalOpen(false);
      await loadDetail(zoneId);
    } catch (e: unknown) {
      if (e instanceof ApiError && e.denied) {
        setRecordModalOpen(false);
        setDenied(e.denied);
      } else {
        addFlash({
          type: 'error',
          header: 'Upsert record failed',
          content: getErrorMessage(e, 'Unknown error'),
        });
      }
    } finally {
      setSubmittingRecord(false);
    }
  };

  const handleDeleteRecords = async () => {
    if (!zoneId || selectedRecords.length === 0) return;
    setDeletingRecords(true);
    setDenied(null);
    let deleted = 0;
    try {
      for (const rec of selectedRecords) {
        const payload: Record<string, unknown> = {
          action: 'DELETE',
          name: rec.name,
          type: rec.type,
        };
        if (rec.isAlias && rec.aliasTarget) {
          payload.aliasTarget = {
            hostedZoneId: rec.aliasTarget.hostedZoneId,
            dnsName: rec.aliasTarget.dnsName,
            evaluateTargetHealth: rec.aliasTarget.evaluateTargetHealth,
          };
        } else {
          payload.ttl = rec.ttl ?? 300;
          payload.values = rec.values;
        }
        await api.post(
          `/api/services/route53/hosted-zones/${encodeURIComponent(zoneId)}/records`,
          payload
        );
        deleted += 1;
      }
      addFlash({
        type: 'success',
        content: `Deleted ${deleted} DNS record${deleted === 1 ? '' : 's'}.`,
      });
      setDeleteRecordOpen(false);
      setSelectedRecords([]);
      await loadDetail(zoneId);
    } catch (e: unknown) {
      if (e instanceof ApiError && e.denied) {
        setDeleteRecordOpen(false);
        setDenied(e.denied);
      } else {
        addFlash({
          type: 'error',
          header: 'Delete record failed',
          content: getErrorMessage(e, 'Unknown error'),
        });
      }
      if (deleted > 0) await loadDetail(zoneId);
    } finally {
      setDeletingRecords(false);
    }
  };

  const recordKey = (r: Route53RecordSet) =>
    `${r.name}|${r.type}|${r.isAlias ? 'ALIAS' : 'STD'}`;

  if (zoneId) {
    const hz = detail?.hostedZone;
    const nameServers = detail?.delegationSet?.NameServers || [];

    return (
      <ContentLayout
        header={
          <Header
            variant="h1"
            description={`Global • Hosted zone ID: ${zoneId} • Regional context: ${region}`}
            actions={
              <SpaceBetween direction="horizontal" size="xs">
                <Button onClick={() => navigate('/route53/hosted-zones')}>Hosted zones</Button>
                <Button onClick={() => loadDetail(zoneId)} loading={loadingDetail}>
                  Refresh
                </Button>
                <Button
                  disabled={!hz}
                  onClick={() => hz && openDeleteZones([hz])}
                >
                  Delete zone
                </Button>
                <Button variant="primary" disabled={!hz} onClick={openCreateRecord}>
                  Create record
                </Button>
              </SpaceBetween>
            }
          >
            <span className="sim-service-heading">
              <ServiceIcon serviceId="route53" size={26} />
              <span>{hz?.name || zoneId}</span>
              {hz && (
                <Badge color={hz.privateZone ? 'blue' : 'green'}>
                  {hz.privateZone ? 'Private' : 'Public'}
                </Badge>
              )}
              <Badge color="grey">Global</Badge>
            </span>
          </Header>
        }
      >
        <SpaceBetween size="l">
          <Alert type="info" header="Local DNS metadata only">
            Route 53 hosted zones and resource record sets are stored locally via Moto with live
            IAM evaluation and CloudTrail auditing. There is no live DNS server listening on port{' '}
            <code>:53</code>.
          </Alert>

          {denied && <AccessDeniedAlert denied={denied} />}

          {hz && (
            <Container header={<Header variant="h2">Hosted zone details</Header>}>
              <KeyValuePairs
                columns={3}
                items={[
                  { label: 'Domain name', value: hz.name },
                  { label: 'Hosted zone ID', value: <code>{hz.id}</code> },
                  { label: 'Type', value: hz.privateZone ? 'Private hosted zone' : 'Public hosted zone' },
                  { label: 'Record count', value: String(detail?.recordSets.length ?? hz.recordSetCount) },
                  { label: 'Comment', value: hz.comment || '—' },
                  { label: 'ARN', value: <code>{hz.arn}</code> },
                  ...(nameServers.length > 0
                    ? [{ label: 'Name servers', value: nameServers.join(', ') }]
                    : []),
                  ...(detail?.vpcs && detail.vpcs.length > 0
                    ? [
                        {
                          label: 'Associated VPCs',
                          value: detail.vpcs
                            .map((v) => `${v.VPCId || ''}${v.VPCRegion ? ` (${v.VPCRegion})` : ''}`)
                            .join(', '),
                        },
                      ]
                    : []),
                ]}
              />
            </Container>
          )}

          <Table
            loading={loadingDetail}
            loadingText="Loading DNS records..."
            selectionType="multi"
            selectedItems={selectedRecords}
            onSelectionChange={({ detail: d }) => setSelectedRecords(d.selectedItems)}
            trackBy={recordKey}
            items={filteredRecords}
            empty={
              <Box textAlign="center" padding="l">
                <SpaceBetween size="s">
                  <b>No matching records</b>
                  <Button onClick={openCreateRecord} disabled={!hz}>
                    Create record
                  </Button>
                </SpaceBetween>
              </Box>
            }
            header={
              <Header
                variant="h2"
                counter={`(${filteredRecords.length})`}
                actions={
                  <SpaceBetween direction="horizontal" size="xs">
                    <Button
                      disabled={selectedRecords.length !== 1}
                      onClick={() => openEditRecord(selectedRecords[0])}
                    >
                      Edit record
                    </Button>
                    <Button
                      disabled={selectedRecords.length === 0}
                      onClick={() => setDeleteRecordOpen(true)}
                    >
                      Delete ({selectedRecords.length})
                    </Button>
                    <Button variant="primary" disabled={!hz} onClick={openCreateRecord}>
                      Create record
                    </Button>
                  </SpaceBetween>
                }
              >
                Records
              </Header>
            }
            filter={
              <TextFilter
                filteringText={recordFilter}
                onChange={({ detail: d }) => setRecordFilter(d.filteringText)}
                filteringPlaceholder="Filter records by property or value"
              />
            }
            columnDefinitions={[
              {
                id: 'name',
                header: 'Record name',
                cell: (r) => <code>{r.name}</code>,
                sortingField: 'name',
              },
              {
                id: 'type',
                header: 'Type',
                cell: (r) => <Badge color="grey">{r.isAlias ? `${r.type} (ALIAS)` : r.type}</Badge>,
                sortingField: 'type',
              },
              {
                id: 'routing',
                header: 'Routing / Alias',
                cell: (r) => (r.isAlias ? 'Alias (Simple)' : 'Simple'),
              },
              {
                id: 'value',
                header: 'Value / Route traffic to',
                cell: (r) =>
                  r.isAlias && r.aliasTarget ? (
                    <Box>
                      <code>{r.aliasTarget.dnsName}</code>{' '}
                      <Box variant="small" color="text-body-secondary">
                        Zone: {r.aliasTarget.hostedZoneId}
                        {r.aliasTarget.evaluateTargetHealth ? ' • Eval health' : ''}
                      </Box>
                    </Box>
                  ) : (
                    <div style={{ whiteSpace: 'pre-wrap', fontFamily: 'monospace', fontSize: 12 }}>
                      {r.values.join('\n') || '—'}
                    </div>
                  ),
              },
              {
                id: 'ttl',
                header: 'TTL (seconds)',
                cell: (r) => (r.isAlias ? '—' : r.ttl ?? '—'),
              },
            ]}
          />
        </SpaceBetween>

        {/* Create / UPSERT Record Modal */}
        <Modal
          visible={recordModalOpen}
          onDismiss={() => setRecordModalOpen(false)}
          header="Create / Upsert DNS record"
          footer={
            <Box float="right">
              <SpaceBetween direction="horizontal" size="xs">
                <Button onClick={() => setRecordModalOpen(false)}>Cancel</Button>
                <Button variant="primary" loading={submittingRecord} onClick={handleUpsertRecord}>
                  Save record
                </Button>
              </SpaceBetween>
            </Box>
          }
        >
          <SpaceBetween size="m">
            <FormField label="Record name" description="FQDN (trailing dot is normalized automatically).">
              <Input
                value={recName}
                onChange={({ detail: d }) => setRecName(d.value)}
                placeholder={`app.${hz?.name || 'example.local.'}`}
              />
            </FormField>
            <FormField label="Record type">
              <Select
                selectedOption={
                  RECORD_TYPE_OPTIONS.find((o) => o.value === recType) || RECORD_TYPE_OPTIONS[0]
                }
                onChange={({ detail: d }) => {
                  if (d.selectedOption.value) setRecType(d.selectedOption.value);
                }}
                options={RECORD_TYPE_OPTIONS}
              />
            </FormField>
            {isAliasType(recType) ? (
              <>
                <FormField label="Alias target hosted zone ID">
                  <Input
                    value={recAliasZoneId}
                    onChange={({ detail: d }) => setRecAliasZoneId(d.value)}
                    placeholder="Z1234567890"
                  />
                </FormField>
                <FormField label="Alias target DNS name">
                  <Input
                    value={recAliasDns}
                    onChange={({ detail: d }) => setRecAliasDns(d.value)}
                    placeholder="target.example.local."
                  />
                </FormField>
                <Checkbox
                  checked={recAliasHealth}
                  onChange={({ detail: d }) => setRecAliasHealth(d.checked)}
                >
                  Evaluate target health (metadata)
                </Checkbox>
              </>
            ) : (
              <>
                <FormField label="TTL (seconds)" description="0 or greater (integer).">
                  <Input
                    type="number"
                    value={recTtl}
                    onChange={({ detail: d }) => setRecTtl(d.value)}
                  />
                </FormField>
                <FormField label="Value(s)" description="One value per line.">
                  <Textarea
                    value={recValues}
                    onChange={({ detail: d }) => setRecValues(d.value)}
                    rows={4}
                    placeholder={
                      recType === 'A'
                        ? '10.0.0.10'
                        : recType === 'AAAA'
                        ? '2001:db8::1'
                        : recType === 'TXT'
                        ? 'v=spf1 -all'
                        : recType === 'MX'
                        ? '10 mail.example.local.'
                        : 'target.example.local.'
                    }
                  />
                </FormField>
              </>
            )}
            <FormField label="Change comment (optional)">
              <Input
                value={recComment}
                onChange={({ detail: d }) => setRecComment(d.value)}
                placeholder="Updated via simulator console"
              />
            </FormField>
          </SpaceBetween>
        </Modal>

        {/* Delete Records Modal */}
        <Modal
          visible={deleteRecordOpen}
          onDismiss={() => setDeleteRecordOpen(false)}
          header="Delete DNS records"
          footer={
            <Box float="right">
              <SpaceBetween direction="horizontal" size="xs">
                <Button onClick={() => setDeleteRecordOpen(false)}>Cancel</Button>
                <Button
                  variant="primary"
                  loading={deletingRecords}
                  onClick={handleDeleteRecords}
                >
                  Delete
                </Button>
              </SpaceBetween>
            </Box>
          }
        >
          <SpaceBetween size="s">
            <Box>
              Delete the following <strong>{selectedRecords.length}</strong> record(s) from{' '}
              <code>{hz?.name || zoneId}</code>?
            </Box>
            {selectedRecords.map((r) => (
              <Box key={recordKey(r)}>
                <code>
                  {r.name} {r.type}
                </code>
              </Box>
            ))}
          </SpaceBetween>
        </Modal>

        {/* Delete Hosted Zone Modal */}
        <Modal
          visible={deleteZoneOpen}
          onDismiss={() => setDeleteZoneOpen(false)}
          header="Delete hosted zone"
          footer={
            <Box float="right">
              <SpaceBetween direction="horizontal" size="xs">
                <Button onClick={() => setDeleteZoneOpen(false)}>Cancel</Button>
                <Button variant="primary" loading={deletingZones} onClick={handleDeleteZones}>
                  Delete hosted zone
                </Button>
              </SpaceBetween>
            </Box>
          }
        >
          <Box>
            Delete hosted zone{' '}
            <strong>{zonesToDelete.map((z) => z.name).join(', ')}</strong>? Non-empty zones with
            custom records may be rejected by Route 53.
          </Box>
        </Modal>
      </ContentLayout>
    );
  }

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description="Global DNS hosted zone management • Local metadata only (no live DNS server on :53)"
          counter={`(${zones.length})`}
          actions={
            <SpaceBetween direction="horizontal" size="xs">
              <Button onClick={loadZones} loading={loadingZones}>
                Refresh
              </Button>
              <Button
                wrapText={false}
                disabled={selectedZones.length === 0}
                onClick={() => openDeleteZones(selectedZones)}
              >
                Delete ({selectedZones.length})
              </Button>
              <Button
                variant="primary"
                wrapText={false}
                onClick={() => navigate('/route53/hosted-zones/create')}
              >
                Create hosted zone
              </Button>
            </SpaceBetween>
          }
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="route53" size={26} />
            <span>Hosted zones</span>
            <Badge color="grey">Global</Badge>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="l">
        <Alert type="info" header="Local DNS metadata only">
          Route 53 operates globally (backed by <code>us-east-1</code> in Moto) and enforces live
          IAM permissions with CloudTrail auditing. Records are simulated metadata only — no DNS
          server listens on port <code>:53</code>.
        </Alert>

        {denied && <AccessDeniedAlert denied={denied} />}

        <Table
          loading={loadingZones}
          loadingText="Loading hosted zones..."
          selectionType="multi"
          selectedItems={selectedZones}
          onSelectionChange={({ detail: d }) => setSelectedZones(d.selectedItems)}
          trackBy="id"
          items={filteredZones}
          empty={
            <Box textAlign="center" padding="l">
              <SpaceBetween size="s">
                <b>No hosted zones</b>
                <Box color="text-body-secondary">Create a public or private hosted zone.</Box>
                <Button
                  variant="primary"
                  wrapText={false}
                  onClick={() => navigate('/route53/hosted-zones/create')}
                >
                  Create hosted zone
                </Button>
              </SpaceBetween>
            </Box>
          }
          filter={
            <TextFilter
              filteringText={zoneFilter}
              onChange={({ detail: d }) => setZoneFilter(d.filteringText)}
              filteringPlaceholder="Find hosted zones by name, ID, or comment"
            />
          }
          columnDefinitions={[
            {
              id: 'name',
              header: 'Hosted zone name',
              cell: (z) => (
                <Link
                  onFollow={(e) => {
                    e.preventDefault();
                    navigate(`/route53/hosted-zones/${encodeURIComponent(z.id)}`);
                  }}
                >
                  {z.name}
                </Link>
              ),
              sortingField: 'name',
            },
            {
              id: 'type',
              header: 'Type',
              cell: (z) => (
                <StatusIndicator type={z.privateZone ? 'info' : 'success'}>
                  {z.privateZone ? 'Private' : 'Public'}
                </StatusIndicator>
              ),
            },
            {
              id: 'recordCount',
              header: 'Record count',
              cell: (z) => z.recordSetCount,
              sortingField: 'recordSetCount',
            },
            {
              id: 'comment',
              header: 'Comment',
              cell: (z) => z.comment || '—',
            },
            {
              id: 'id',
              header: 'Hosted zone ID',
              cell: (z) => <code>{z.id}</code>,
            },
          ]}
        />
      </SpaceBetween>

      {/* Delete Hosted Zones Modal */}
      <Modal
        visible={deleteZoneOpen}
        onDismiss={() => setDeleteZoneOpen(false)}
        header="Delete hosted zones"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button onClick={() => setDeleteZoneOpen(false)}>Cancel</Button>
              <Button variant="primary" loading={deletingZones} onClick={handleDeleteZones}>
                Delete
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="s">
          <Box>
            Delete <strong>{zonesToDelete.length}</strong> hosted zone(s)?
          </Box>
          {zonesToDelete.map((z) => (
            <Box key={z.id}>
              <code>
                {z.name} ({z.id})
              </code>
            </Box>
          ))}
        </SpaceBetween>
      </Modal>
    </ContentLayout>
  );
}
