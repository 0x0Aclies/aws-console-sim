import { useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import ColumnLayout from '@cloudscape-design/components/column-layout';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import KeyValuePairs from '@cloudscape-design/components/key-value-pairs';
import Select from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type { AccessDeniedDetail, SubnetItem, VpcItem } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';
import {
  doCidrsOverlap,
  getErrorMessage,
  isSubnetInsideVpc,
  parseIpv4Cidr,
  suggestNextSubnetCidr,
  type ParsedIpv4Cidr,
} from './vpcCreateHelpers';

interface AzItem {
  zoneName: string;
  zoneId: string;
  state: string;
}

interface AzResponse {
  region: string;
  availabilityZones: AzItem[];
}

interface CreateSubnetResponse {
  subnetId: string;
}

interface SubnetDraft {
  id: string;
  name: string;
  availabilityZone: string;
  cidrBlock: string;
  createdSubnetId?: string;
  error?: string;
}

export default function VpcCreateSubnetPage() {
  const navigate = useNavigate();
  const { region, activePrincipal, addFlash, bumpRefresh } = useConsole();

  const [vpcs, setVpcs] = useState<VpcItem[]>([]);
  const [subnets, setSubnets] = useState<SubnetItem[]>([]);
  const [azs, setAzs] = useState<AzItem[]>([]);
  const [loadingInit, setLoadingInit] = useState(false);

  const [selectedVpcId, setSelectedVpcId] = useState('');
  const [cards, setCards] = useState<SubnetDraft[]>([
    { id: 'subnet-1', name: '', availabilityZone: '', cidrBlock: '' },
  ]);

  const [saving, setSaving] = useState(false);
  const [attemptedSubmit, setAttemptedSubmit] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [loadWarning, setLoadWarning] = useState<string | null>(null);

  const genRef = useRef(0);
  const nextCardIdRef = useRef(2);

  useEffect(() => {
    const gen = ++genRef.current;
    setLoadingInit(true);
    setDenied(null);
    setSubmitError(null);
    setLoadWarning(null);
    setVpcs([]);
    setSubnets([]);
    setAzs([]);
    setSelectedVpcId('');
    setAttemptedSubmit(false);
    setCards([{ id: 'subnet-1', name: '', availabilityZone: '', cidrBlock: '' }]);

    Promise.allSettled([
      api.get<{ vpcs: VpcItem[] }>('/api/services/vpc/vpcs'),
      api.get<AzResponse>('/api/services/vpc/availability-zones'),
      api.get<{ subnets: SubnetItem[] }>('/api/services/vpc/subnets'),
    ])
      .then(([vpcRes, azRes, subRes]) => {
        if (gen !== genRef.current) return;

        let firstDenied: AccessDeniedDetail | null = null;
        const warnings: string[] = [];
        const recordFailure = (reason: unknown, label: string) => {
          if (reason instanceof ApiError && (reason.status === 403 || reason.denied)) {
            if (reason.denied) firstDenied = firstDenied || reason.denied;
            else warnings.push(`${label}: ${reason.message || 'Access denied.'}`);
          } else {
            warnings.push(`${label}: ${getErrorMessage(reason)}`);
          }
        };

        const loadedVpcs = vpcRes.status === 'fulfilled' ? vpcRes.value.vpcs || [] : [];
        if (vpcRes.status === 'fulfilled') {
          setVpcs(loadedVpcs);
        } else {
          recordFailure(vpcRes.reason, 'VPCs');
        }

        const loadedAzs =
          azRes.status === 'fulfilled' && Array.isArray(azRes.value.availabilityZones)
            ? azRes.value.availabilityZones
            : [];
        if (azRes.status === 'fulfilled') {
          setAzs(loadedAzs);
        } else {
          recordFailure(azRes.reason, 'Availability Zones');
        }

        const loadedSubnets = subRes.status === 'fulfilled' ? subRes.value.subnets || [] : [];
        if (subRes.status === 'fulfilled') {
          setSubnets(loadedSubnets);
        } else {
          recordFailure(subRes.reason, 'Existing subnets');
        }

        if (loadedVpcs.length > 0) {
          const initialVpc = loadedVpcs[0];
          setSelectedVpcId(initialVpc.vpcId);
          const taken = loadedSubnets
            .filter((s) => s.vpcId === initialVpc.vpcId)
            .map((s) => s.cidrBlock);
          const suggested = suggestNextSubnetCidr(initialVpc.cidrBlock, taken);
          setCards([
            {
              id: 'subnet-1',
              name: '',
              availabilityZone: loadedAzs[0]?.zoneName || '',
              cidrBlock: suggested,
            },
          ]);
        }

        if (firstDenied) setDenied(firstDenied);
        if (warnings.length > 0) setLoadWarning(warnings.join(' | '));
      })
      .finally(() => {
        if (gen === genRef.current) setLoadingInit(false);
      });
  }, [region, activePrincipal.arn]);

  const selectedVpc = useMemo(
    () => vpcs.find((v) => v.vpcId === selectedVpcId) || null,
    [vpcs, selectedVpcId]
  );

  const vpcParsed = useMemo(
    () => (selectedVpc ? parseIpv4Cidr(selectedVpc.cidrBlock, 16, 28) : null),
    [selectedVpc]
  );

  const existingVpcSubnets = useMemo(
    () => subnets.filter((s) => s.vpcId === selectedVpcId),
    [subnets, selectedVpcId]
  );

  const hasCreatedAny = cards.some((c) => Boolean(c.createdSubnetId));

  const cardValidation = useMemo(() => {
    const errors: Record<string, string> = {};
    const warnings: Record<string, string> = {};
    const parsedById = new Map<string, ParsedIpv4Cidr>();

    for (const card of cards) {
      if (card.createdSubnetId) continue;
      const trimmed = card.cidrBlock.trim();
      if (!trimmed && !attemptedSubmit) continue;

      const parsed = parseIpv4Cidr(trimmed, 16, 28);
      if (!parsed.ok) {
        errors[card.id] = parsed.error;
        continue;
      }

      if (vpcParsed && vpcParsed.ok && !isSubnetInsideVpc(parsed, vpcParsed)) {
        errors[card.id] = `CIDR block ${parsed.networkStr} must be within VPC CIDR block ${vpcParsed.networkStr}.`;
        continue;
      }

      if (parsed.hasHostBits) {
        warnings[card.id] = `Host bits are set; normalized CIDR is ${parsed.networkStr}.`;
      }

      const conflictingExisting = existingVpcSubnets.find((sub) => {
        const subParsed = parseIpv4Cidr(sub.cidrBlock, 0, 32);
        return subParsed.ok && doCidrsOverlap(parsed, subParsed);
      });
      if (conflictingExisting) {
        errors[card.id] = `Overlaps with existing subnet ${conflictingExisting.subnetId} (${conflictingExisting.cidrBlock}).`;
        continue;
      }

      parsedById.set(card.id, parsed);
    }

    // Check overlaps between draft cards on the same page
    for (let i = 0; i < cards.length; i += 1) {
      const a = cards[i];
      if (a.createdSubnetId || errors[a.id]) continue;
      const aParsed = parsedById.get(a.id);
      if (!aParsed) continue;
      for (let j = i + 1; j < cards.length; j += 1) {
        const b = cards[j];
        if (b.createdSubnetId || errors[b.id]) continue;
        const bParsed = parsedById.get(b.id);
        if (!bParsed) continue;
        if (doCidrsOverlap(aParsed, bParsed)) {
          errors[b.id] = `Overlaps with Subnet ${i + 1} (${aParsed.networkStr}).`;
        }
      }
    }

    return { errors, warnings, hasErrors: Object.keys(errors).length > 0 };
  }, [cards, vpcParsed, existingVpcSubnets, attemptedSubmit]);

  const handleVpcChange = (vpcId: string) => {
    setSelectedVpcId(vpcId);
    setSubmitError(null);
    const vpc = vpcs.find((v) => v.vpcId === vpcId);
    if (!vpc) return;
    const taken = subnets.filter((s) => s.vpcId === vpcId).map((s) => s.cidrBlock);
    setCards((prev) => {
      const used = [...taken];
      return prev.map((card, idx) => {
        if (card.createdSubnetId) return card;
        const suggested = suggestNextSubnetCidr(vpc.cidrBlock, used);
        if (suggested) used.push(suggested);
        return {
          ...card,
          cidrBlock: idx === 0 && !card.cidrBlock.trim() ? suggested : suggested || card.cidrBlock,
          error: undefined,
        };
      });
    });
  };

  const addSubnetCard = () => {
    const taken = [
      ...existingVpcSubnets.map((s) => s.cidrBlock),
      ...cards.map((c) => c.cidrBlock.trim()).filter(Boolean),
    ];
    const suggested = selectedVpc ? suggestNextSubnetCidr(selectedVpc.cidrBlock, taken) : '';
    const nextIdx = cards.length;
    const nextAz = azs.length > 0 ? azs[nextIdx % azs.length].zoneName : '';
    setCards((prev) => [
      ...prev,
      {
        id: `subnet-${nextCardIdRef.current++}`,
        name: '',
        availabilityZone: nextAz,
        cidrBlock: suggested,
      },
    ]);
  };

  const updateCard = (id: string, patch: Partial<SubnetDraft>) => {
    setCards((prev) =>
      prev.map((c) => (c.id === id ? { ...c, ...patch, error: undefined } : c))
    );
  };

  const removeCard = (id: string) => {
    setCards((prev) => (prev.length > 1 ? prev.filter((c) => c.id !== id) : prev));
  };

  const handleSubmit = async () => {
    setAttemptedSubmit(true);
    setDenied(null);
    setSubmitError(null);

    if (!selectedVpcId) {
      setSubmitError('Select a VPC before creating subnets.');
      return;
    }

    const pendingCards = cards.filter((c) => !c.createdSubnetId);
    if (pendingCards.length === 0) {
      bumpRefresh();
      navigate('/vpc/subnets');
      return;
    }

    // Re-validate all pending cards explicitly
    const localErrors: string[] = [];
    for (let i = 0; i < cards.length; i += 1) {
      const card = cards[i];
      if (card.createdSubnetId) continue;
      const parsed = parseIpv4Cidr(card.cidrBlock, 16, 28);
      if (!parsed.ok) {
        localErrors.push(`Subnet ${i + 1}: ${parsed.error}`);
      } else if (vpcParsed && vpcParsed.ok && !isSubnetInsideVpc(parsed, vpcParsed)) {
        localErrors.push(
          `Subnet ${i + 1}: ${parsed.networkStr} is outside VPC CIDR ${vpcParsed.networkStr}.`
        );
      }
    }
    if (localErrors.length > 0 || cardValidation.hasErrors) {
      setSubmitError(
        localErrors[0] || 'Fix the highlighted subnet CIDR validation errors before submitting.'
      );
      return;
    }

    const reqGen = genRef.current;
    setSaving(true);
    const createdIds: string[] = [];

    try {
      for (let i = 0; i < cards.length; i += 1) {
        const card = cards[i];
        if (card.createdSubnetId) continue;

        const payload: {
          vpcId: string;
          name: string;
          cidrBlock: string;
          availabilityZone?: string;
        } = {
          vpcId: selectedVpcId,
          name: card.name.trim(),
          cidrBlock: card.cidrBlock.trim(),
        };
        if (card.availabilityZone) {
          payload.availabilityZone = card.availabilityZone;
        }

        try {
          const res = await api.post<CreateSubnetResponse>('/api/services/vpc/subnets', payload);
          if (reqGen !== genRef.current) return;
          createdIds.push(res.subnetId);
          setCards((prev) =>
            prev.map((c) =>
              c.id === card.id ? { ...c, createdSubnetId: res.subnetId, error: undefined } : c
            )
          );
        } catch (e: unknown) {
          if (reqGen !== genRef.current) return;
          const msg = getErrorMessage(e) || 'Failed to create subnet.';
          setCards((prev) =>
            prev.map((c) => (c.id === card.id ? { ...c, error: msg } : c))
          );
          if (createdIds.length > 0) {
            bumpRefresh();
          }
          if (e instanceof ApiError && (e.status === 403 || e.denied)) {
            if (e.denied) setDenied(e.denied);
            else {
              setSubmitError(
                `Subnet ${i + 1} failed (${msg}).${
                  createdIds.length > 0
                    ? ` ${createdIds.length} earlier subnet(s) were already created: ${createdIds.join(', ')}.`
                    : ''
                }`
              );
            }
          } else {
            setSubmitError(
              `Subnet ${i + 1} failed: ${msg}.${
                createdIds.length > 0
                  ? ` ${createdIds.length} earlier subnet(s) were created (${createdIds.join(
                      ', '
                    )}). Remaining inputs are preserved so you can fix and retry.`
                  : ' Your inputs have been preserved.'
              }`
            );
          }
          return;
        }
      }

      if (reqGen !== genRef.current) return;
      bumpRefresh();
      const totalCreated = cards.filter((c) => c.createdSubnetId).length + createdIds.length;
      addFlash({
        type: 'success',
        header: totalCreated === 1 ? 'Subnet created' : `${totalCreated} subnets created`,
        content: `Created ${createdIds.join(', ')} in ${selectedVpcId}.`,
      });
      navigate('/vpc/subnets');
    } finally {
      if (reqGen === genRef.current) setSaving(false);
    }
  };

  const pendingCount = cards.filter((c) => !c.createdSubnetId).length;

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Create one or more subnets within an existing VPC.`}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="vpc" size={28} />
            <span>Create subnet</span>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="l">
        {denied && <AccessDeniedAlert denied={denied} />}
        {loadWarning && (
          <Alert type="warning" header="Partial data loaded">
            {loadWarning}
          </Alert>
        )}
        {submitError && (
          <Alert
            type="error"
            header="Unable to create subnet(s)"
            dismissible
            onDismiss={() => setSubmitError(null)}
          >
            {submitError}
          </Alert>
        )}

        <Container header={<Header variant="h2">VPC</Header>}>
          <SpaceBetween size="m">
            <FormField
              label="VPC ID"
              description="Create subnets in this VPC."
            >
              <Select
                statusType={loadingInit ? 'loading' : 'finished'}
                loadingText="Loading VPCs..."
                disabled={hasCreatedAny}
                selectedOption={
                  selectedVpc
                    ? {
                        label: `${selectedVpc.name || selectedVpc.vpcId} (${selectedVpc.vpcId})`,
                        value: selectedVpc.vpcId,
                        description: selectedVpc.cidrBlock,
                      }
                    : null
                }
                onChange={({ detail }) =>
                  handleVpcChange(detail.selectedOption.value || '')
                }
                options={vpcs.map((v) => ({
                  label: `${v.name || v.vpcId} (${v.vpcId})`,
                  value: v.vpcId,
                  description: `${v.cidrBlock}${v.isDefault ? ' • Default VPC' : ''}`,
                }))}
                placeholder="Select a VPC"
                empty="No VPCs available in this region."
              />
            </FormField>

            {selectedVpc && (
              <div
                style={{
                  border: '1px solid var(--sim-border-color)',
                  background: 'var(--sim-surface-subtle)',
                  borderRadius: 8,
                  padding: '12px 16px',
                }}
              >
                <KeyValuePairs
                  columns={3}
                  items={[
                    { label: 'VPC ID', value: <code>{selectedVpc.vpcId}</code> },
                    { label: 'IPv4 CIDR block', value: <code>{selectedVpc.cidrBlock}</code> },
                    {
                      label: 'Existing subnets',
                      value: `${existingVpcSubnets.length} subnet(s)`,
                    },
                  ]}
                />
              </div>
            )}
          </SpaceBetween>
        </Container>

        <Container
          header={
            <Header
              variant="h2"
              counter={`(${cards.length})`}
              description="Specify a name, Availability Zone, and non-overlapping IPv4 CIDR block for each subnet."
            >
              Subnet settings
            </Header>
          }
        >
          <SpaceBetween size="m">
            {cards.map((card, index) => {
              const parsed = card.cidrBlock.trim()
                ? parseIpv4Cidr(card.cidrBlock, 16, 28)
                : null;
              const ipSummary =
                parsed && parsed.ok
                  ? `${parsed.totalIps.toLocaleString()} total IPs (${Math.max(
                      0,
                      parsed.totalIps - 5
                    ).toLocaleString()} usable in AWS)`
                  : undefined;

              return (
                <div
                  key={card.id}
                  style={{
                    border: '1px solid var(--sim-border-color)',
                    background: 'var(--sim-surface-subtle)',
                    borderRadius: 8,
                    padding: 16,
                  }}
                >
                  <SpaceBetween size="m">
                    <div
                      style={{
                        display: 'flex',
                        justifyContent: 'space-between',
                        alignItems: 'center',
                        gap: 12,
                        flexWrap: 'wrap',
                      }}
                    >
                      <SpaceBetween direction="horizontal" size="xs" alignItems="center">
                        <Box variant="h3">
                          Subnet {index + 1} of {cards.length}
                        </Box>
                        {card.createdSubnetId && (
                          <Badge color="green">
                            Created: {card.createdSubnetId}
                          </Badge>
                        )}
                      </SpaceBetween>
                      {cards.length > 1 && !card.createdSubnetId && (
                        <Button onClick={() => removeCard(card.id)} disabled={saving}>
                          Remove
                        </Button>
                      )}
                    </div>

                    {card.createdSubnetId && (
                      <StatusIndicator type="success">
                        Created subnet <code>{card.createdSubnetId}</code>
                      </StatusIndicator>
                    )}

                    {card.error && (
                      <Alert type="error" header={`Subnet ${index + 1} creation failed`}>
                        {card.error}
                      </Alert>
                    )}

                    <ColumnLayout columns={2}>
                      <FormField
                        label={
                          <span>
                            Subnet name - <em>optional</em>
                          </span>
                        }
                        description="Creates a tag with a key of 'Name' and the specified value."
                      >
                        <Input
                          value={card.name}
                          disabled={Boolean(card.createdSubnetId) || saving}
                          onChange={({ detail }) => updateCard(card.id, { name: detail.value })}
                          placeholder={`my-subnet-0${index + 1}`}
                        />
                      </FormField>

                      <FormField
                        label="Availability Zone"
                        description="Choose the zone in which your subnet will reside, or let AWS choose one."
                      >
                        <Select
                          statusType={loadingInit ? 'loading' : 'finished'}
                          loadingText="Loading Availability Zones..."
                          disabled={Boolean(card.createdSubnetId) || saving}
                          selectedOption={
                            card.availabilityZone
                              ? {
                                  label: card.availabilityZone,
                                  value: card.availabilityZone,
                                  description: azs.find(
                                    (a) => a.zoneName === card.availabilityZone
                                  )?.zoneId,
                                }
                              : { label: 'No preference', value: '' }
                          }
                          onChange={({ detail }) =>
                            updateCard(card.id, {
                              availabilityZone: detail.selectedOption.value || '',
                            })
                          }
                          options={[
                            { label: 'No preference', value: '' },
                            ...azs.map((a) => ({
                              label: a.zoneName,
                              value: a.zoneName,
                              description: a.zoneId ? `${a.zoneId} • ${a.state}` : a.state,
                            })),
                          ]}
                          placeholder="Select Availability Zone"
                        />
                      </FormField>

                      <FormField label="IPv4 VPC CIDR block">
                        <Input
                          value={selectedVpc?.cidrBlock || ''}
                          readOnly
                          placeholder="Select a VPC above"
                        />
                      </FormField>

                      <FormField
                        label="IPv4 subnet CIDR block"
                        description={
                          ipSummary ||
                          'Must be between /16 and /28 and fall inside the selected VPC CIDR block.'
                        }
                        errorText={cardValidation.errors[card.id]}
                        warningText={cardValidation.warnings[card.id]}
                      >
                        <Input
                          value={card.cidrBlock}
                          disabled={Boolean(card.createdSubnetId) || saving}
                          onChange={({ detail }) =>
                            updateCard(card.id, { cidrBlock: detail.value })
                          }
                          placeholder="10.0.1.0/24"
                        />
                      </FormField>
                    </ColumnLayout>
                  </SpaceBetween>
                </div>
              );
            })}

            <div>
              <Button onClick={addSubnetCard} disabled={saving}>
                Add new subnet
              </Button>
            </div>
          </SpaceBetween>
        </Container>

        <div className="sim-vpc-action-bar">
          <Button
            variant="link"
            disabled={saving}
            onClick={() => navigate('/vpc/subnets')}
          >
            {hasCreatedAny && pendingCount > 0 ? 'Finish & view subnets' : 'Cancel'}
          </Button>
          <Button
            variant="primary"
            wrapText={false}
            loading={saving}
            disabled={loadingInit || !selectedVpcId}
            onClick={handleSubmit}
          >
            {hasCreatedAny && pendingCount > 0
              ? `Retry remaining (${pendingCount})`
              : cards.length > 1
              ? `Create ${cards.length} subnets`
              : 'Create subnet'}
          </Button>
        </div>
      </SpaceBetween>
    </ContentLayout>
  );
}
