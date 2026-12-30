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
import Select from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type { AccessDeniedDetail, VpcItem } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';
import {
  SG_RULE_PRESETS,
  formatProtocolLabel,
  getErrorMessage,
  parseIpv4Cidr,
  parsePortRange,
} from './vpcCreateHelpers';

interface SgRuleDraft {
  id: string;
  presetId: string;
  protocol: string;
  portRange: string;
  cidrIp: string;
  description: string;
  isDefaultOutbound?: boolean;
  applied?: boolean;
  error?: string;
}

interface CreateSgResponse {
  groupId: string;
}

function createDefaultOutboundRule(id: string): SgRuleDraft {
  return {
    id,
    presetId: 'all-traffic',
    protocol: '-1',
    portRange: 'All',
    cidrIp: '0.0.0.0/0',
    description: '',
    isDefaultOutbound: true,
  };
}

function createEmptyInboundRule(id: string): SgRuleDraft {
  return {
    id,
    presetId: 'https',
    protocol: 'tcp',
    portRange: '443',
    cidrIp: '0.0.0.0/0',
    description: '',
  };
}

function isExactDefaultAllowAll(rule: SgRuleDraft): boolean {
  return (
    rule.protocol === '-1' &&
    rule.cidrIp.trim() === '0.0.0.0/0'
  );
}

export default function VpcCreateSecurityGroupPage() {
  const navigate = useNavigate();
  const { region, activePrincipal, addFlash, bumpRefresh } = useConsole();

  const [vpcs, setVpcs] = useState<VpcItem[]>([]);
  const [loadingInit, setLoadingInit] = useState(false);

  const [groupName, setGroupName] = useState('');
  const [description, setDescription] = useState('');
  const [vpcId, setVpcId] = useState('');
  const [inboundRules, setInboundRules] = useState<SgRuleDraft[]>([]);
  const [outboundRules, setOutboundRules] = useState<SgRuleDraft[]>([
    createDefaultOutboundRule('out-1'),
  ]);

  const [createdGroupId, setCreatedGroupId] = useState<string | null>(null);
  const [defaultEgressRevoked, setDefaultEgressRevoked] = useState(false);

  const [saving, setSaving] = useState(false);
  const [attemptedSubmit, setAttemptedSubmit] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [submitError, setSubmitError] = useState<string | null>(null);

  const genRef = useRef(0);
  const nextRuleIdRef = useRef(2);

  useEffect(() => {
    const gen = ++genRef.current;
    setLoadingInit(true);
    setDenied(null);
    setSubmitError(null);
    setVpcs([]);
    setVpcId('');
    setCreatedGroupId(null);
    setDefaultEgressRevoked(false);
    setAttemptedSubmit(false);

    api
      .get<{ vpcs: VpcItem[] }>('/api/services/vpc/vpcs')
      .then((res) => {
        if (gen !== genRef.current) return;
        const list = res.vpcs || [];
        setVpcs(list);
        if (list.length > 0) setVpcId(list[0].vpcId);
      })
      .catch((e: unknown) => {
        if (gen !== genRef.current) return;
        if (e instanceof ApiError && (e.status === 403 || e.denied)) {
          if (e.denied) setDenied(e.denied);
          else setSubmitError(e.message || 'Access denied while loading VPCs.');
        } else {
          setSubmitError(getErrorMessage(e) || 'Failed to load VPCs.');
        }
      })
      .finally(() => {
        if (gen === genRef.current) setLoadingInit(false);
      });
  }, [region, activePrincipal.arn]);

  const selectedVpc = useMemo(
    () => vpcs.find((v) => v.vpcId === vpcId) || null,
    [vpcs, vpcId]
  );

  const basicErrors = useMemo(() => {
    const trimmedName = groupName.trim();
    const trimmedDesc = description.trim();
    let nameError: string | undefined;
    let descError: string | undefined;
    let vpcError: string | undefined;

    if (attemptedSubmit || trimmedName) {
      if (!trimmedName) nameError = 'Security group name is required.';
      else if (trimmedName.toLowerCase() === 'default')
        nameError = 'Name cannot be "default" (reserved by AWS).';
      else if (trimmedName.startsWith('sg-'))
        nameError = 'Security group name cannot start with "sg-".';
    }
    if (attemptedSubmit && !trimmedDesc) {
      descError = 'Description is required.';
    }
    if (attemptedSubmit && !vpcId) {
      vpcError = 'Select a VPC.';
    }
    return { nameError, descError, vpcError };
  }, [groupName, description, vpcId, attemptedSubmit]);

  const validateRule = (rule: SgRuleDraft): { portErr?: string; cidrErr?: string } => {
    const portParsed = parsePortRange(rule.portRange, rule.protocol);
    const cidrParsed = parseIpv4Cidr(rule.cidrIp, 0, 32);
    return {
      portErr: portParsed.ok ? undefined : portParsed.error,
      cidrErr: cidrParsed.ok ? undefined : cidrParsed.error,
    };
  };

  const addInboundRule = () => {
    setInboundRules((prev) => [
      ...prev,
      createEmptyInboundRule(`in-${nextRuleIdRef.current++}`),
    ]);
  };

  const addOutboundRule = () => {
    setOutboundRules((prev) => [
      ...prev,
      {
        id: `out-${nextRuleIdRef.current++}`,
        presetId: 'https',
        protocol: 'tcp',
        portRange: '443',
        cidrIp: '0.0.0.0/0',
        description: '',
      },
    ]);
  };

  const updateRuleList = (
    direction: 'ingress' | 'egress',
    id: string,
    patch: Partial<SgRuleDraft>
  ) => {
    const updater = (prev: SgRuleDraft[]) =>
      prev.map((r) => (r.id === id ? { ...r, ...patch, error: undefined } : r));
    if (direction === 'ingress') setInboundRules(updater);
    else setOutboundRules(updater);
  };

  const removeRule = (direction: 'ingress' | 'egress', id: string) => {
    if (direction === 'ingress') {
      setInboundRules((prev) => prev.filter((r) => r.id !== id));
    } else {
      setOutboundRules((prev) => prev.filter((r) => r.id !== id));
    }
  };

  const handlePresetChange = (
    direction: 'ingress' | 'egress',
    ruleId: string,
    presetId: string
  ) => {
    const preset = SG_RULE_PRESETS.find((p) => p.id === presetId);
    if (!preset) return;
    updateRuleList(direction, ruleId, {
      presetId: preset.id,
      protocol: preset.protocol,
      portRange: preset.portRange,
      isDefaultOutbound: false,
    });
  };

  const handleSubmit = async () => {
    setAttemptedSubmit(true);
    setDenied(null);
    setSubmitError(null);

    if (!createdGroupId) {
      const trimmedName = groupName.trim();
      const trimmedDesc = description.trim();
      if (!trimmedName || trimmedName.toLowerCase() === 'default' || trimmedName.startsWith('sg-')) {
        setSubmitError('Enter a valid security group name.');
        return;
      }
      if (!trimmedDesc) {
        setSubmitError('Enter a description for the security group.');
        return;
      }
      if (!vpcId) {
        setSubmitError('Select a VPC.');
        return;
      }
    }

    // Validate all unapplied rules
    for (let i = 0; i < inboundRules.length; i += 1) {
      const rule = inboundRules[i];
      if (rule.applied) continue;
      const { portErr, cidrErr } = validateRule(rule);
      if (portErr || cidrErr) {
        setSubmitError(`Inbound rule ${i + 1}: ${portErr || cidrErr}`);
        return;
      }
    }
    for (let i = 0; i < outboundRules.length; i += 1) {
      const rule = outboundRules[i];
      if (rule.applied) continue;
      const { portErr, cidrErr } = validateRule(rule);
      if (portErr || cidrErr) {
        setSubmitError(`Outbound rule ${i + 1}: ${portErr || cidrErr}`);
        return;
      }
    }

    const reqGen = genRef.current;
    setSaving(true);

    try {
      let sgId = createdGroupId;
      if (!sgId) {
        const res = await api.post<CreateSgResponse>('/api/services/vpc/security-groups', {
          groupName: groupName.trim(),
          description: description.trim(),
          vpcId,
        });
        if (reqGen !== genRef.current) return;
        sgId = res.groupId;
        setCreatedGroupId(sgId);
      }

      // Check whether AWS/Moto default allow-all outbound rule should stay
      const keepDefaultEgress = outboundRules.some((r) => isExactDefaultAllowAll(r));

      if (!keepDefaultEgress && !defaultEgressRevoked) {
        try {
          await api.delete(
            `/api/services/vpc/security-groups/${encodeURIComponent(
              sgId
            )}/egress?protocol=-1&fromPort=-1&toPort=-1&cidrIp=${encodeURIComponent('0.0.0.0/0')}`
          );
          if (reqGen !== genRef.current) return;
          setDefaultEgressRevoked(true);
        } catch (e: unknown) {
          if (reqGen !== genRef.current) return;
          // If backend says rule wasn't found, proceed cleanly; otherwise report error
          const msg = getErrorMessage(e);
          if (e instanceof ApiError && (e.status === 403 || e.denied)) {
            bumpRefresh();
            if (e.denied) setDenied(e.denied);
            else setSubmitError(`Security group ${sgId} was created, but removing the default outbound rule was denied: ${msg}`);
            return;
          }
          if (!msg.toLowerCase().includes('not found')) {
            bumpRefresh();
            setSubmitError(
              `Security group ${sgId} was created, but failed to remove the default Allow-all outbound rule: ${msg}`
            );
            return;
          }
          setDefaultEgressRevoked(true);
        }
      }

      // Apply inbound rules
      for (let i = 0; i < inboundRules.length; i += 1) {
        const rule = inboundRules[i];
        if (rule.applied) continue;
        const portParsed = parsePortRange(rule.portRange, rule.protocol);
        const cidrParsed = parseIpv4Cidr(rule.cidrIp, 0, 32);
        if (!portParsed.ok || !cidrParsed.ok) continue;

        try {
          await api.post(
            `/api/services/vpc/security-groups/${encodeURIComponent(sgId)}/ingress`,
            {
              protocol: rule.protocol,
              fromPort: portParsed.fromPort,
              toPort: portParsed.toPort,
              cidrIp: cidrParsed.networkStr,
              description: rule.description.trim(),
            }
          );
          if (reqGen !== genRef.current) return;
          setInboundRules((prev) =>
            prev.map((r) => (r.id === rule.id ? { ...r, applied: true, error: undefined } : r))
          );
        } catch (e: unknown) {
          if (reqGen !== genRef.current) return;
          const msg = getErrorMessage(e) || 'Failed to add inbound rule.';
          setInboundRules((prev) =>
            prev.map((r) => (r.id === rule.id ? { ...r, error: msg } : r))
          );
          bumpRefresh();
          if (e instanceof ApiError && (e.status === 403 || e.denied)) {
            if (e.denied) setDenied(e.denied);
            else setSubmitError(`Security group ${sgId} created, but inbound rule ${i + 1} was denied: ${msg}`);
          } else {
            setSubmitError(
              `Security group ${sgId} was created, but inbound rule ${i + 1} failed: ${msg}. Fix the rule and click Retry remaining rules.`
            );
          }
          return;
        }
      }

      // Apply outbound rules (skipping the first default allow-all rule if kept intact by EC2)
      let skippedDefaultEgress = false;
      for (let i = 0; i < outboundRules.length; i += 1) {
        const rule = outboundRules[i];
        if (rule.applied) continue;
        if (keepDefaultEgress && !skippedDefaultEgress && isExactDefaultAllowAll(rule)) {
          skippedDefaultEgress = true;
          setOutboundRules((prev) =>
            prev.map((r) => (r.id === rule.id ? { ...r, applied: true, error: undefined } : r))
          );
          continue;
        }
        const portParsed = parsePortRange(rule.portRange, rule.protocol);
        const cidrParsed = parseIpv4Cidr(rule.cidrIp, 0, 32);
        if (!portParsed.ok || !cidrParsed.ok) continue;

        try {
          await api.post(
            `/api/services/vpc/security-groups/${encodeURIComponent(sgId)}/egress`,
            {
              protocol: rule.protocol,
              fromPort: portParsed.fromPort,
              toPort: portParsed.toPort,
              cidrIp: cidrParsed.networkStr,
              description: rule.description.trim(),
            }
          );
          if (reqGen !== genRef.current) return;
          setOutboundRules((prev) =>
            prev.map((r) => (r.id === rule.id ? { ...r, applied: true, error: undefined } : r))
          );
        } catch (e: unknown) {
          if (reqGen !== genRef.current) return;
          const msg = getErrorMessage(e) || 'Failed to add outbound rule.';
          setOutboundRules((prev) =>
            prev.map((r) => (r.id === rule.id ? { ...r, error: msg } : r))
          );
          bumpRefresh();
          if (e instanceof ApiError && (e.status === 403 || e.denied)) {
            if (e.denied) setDenied(e.denied);
            else setSubmitError(`Security group ${sgId} created, but outbound rule ${i + 1} was denied: ${msg}`);
          } else {
            setSubmitError(
              `Security group ${sgId} was created, but outbound rule ${i + 1} failed: ${msg}. Fix the rule and click Retry remaining rules.`
            );
          }
          return;
        }
      }

      if (reqGen !== genRef.current) return;
      bumpRefresh();
      addFlash({
        type: 'success',
        header: 'Security group created',
        content: `Created security group ${sgId} (${groupName.trim()}) in ${vpcId}.`,
      });
      navigate('/vpc/security-groups');
    } catch (e: unknown) {
      if (reqGen !== genRef.current) return;
      if (e instanceof ApiError && (e.status === 403 || e.denied)) {
        if (e.denied) setDenied(e.denied);
        else setSubmitError(e.message || 'Access denied.');
      } else {
        setSubmitError(getErrorMessage(e) || 'Failed to create security group.');
      }
    } finally {
      if (reqGen === genRef.current) setSaving(false);
    }
  };

  const renderRuleSection = (
    direction: 'ingress' | 'egress',
    rules: SgRuleDraft[],
    onAdd: () => void
  ) => {
    const isInbound = direction === 'ingress';
    return (
      <Container
        header={
          <Header
            variant="h2"
            counter={`(${rules.length})`}
            description={
              isInbound
                ? 'Control the incoming traffic that is allowed to reach associated resources.'
                : 'Control the outgoing traffic that is allowed to leave associated resources. Default matches AWS (All traffic to 0.0.0.0/0).'
            }
          >
            {isInbound ? 'Inbound rules' : 'Outbound rules'}
          </Header>
        }
      >
        <SpaceBetween size="m">
          {rules.length === 0 ? (
            <Box variant="small" color="text-body-secondary">
              {isInbound
                ? 'No inbound rules configured. By default, all inbound traffic is blocked.'
                : 'No outbound rules configured. The default Allow-all outbound rule will be removed on creation.'}
            </Box>
          ) : (
            <SpaceBetween size="s">
              {rules.map((rule, idx) => {
                const preset =
                  SG_RULE_PRESETS.find((p) => p.id === rule.presetId) ||
                  SG_RULE_PRESETS[0];
                const { portErr, cidrErr } = attemptedSubmit
                  ? validateRule(rule)
                  : { portErr: undefined, cidrErr: undefined };
                const rowLocked = Boolean(rule.applied) || saving;

                return (
                  <div
                    key={rule.id}
                    style={{
                      border: '1px solid var(--sim-border-color)',
                      background: 'var(--sim-surface-subtle)',
                      borderRadius: 8,
                      padding: 12,
                    }}
                  >
                    <SpaceBetween size="xs">
                      <div
                        style={{
                          display: 'flex',
                          justifyContent: 'space-between',
                          alignItems: 'center',
                          gap: 8,
                        }}
                      >
                        <SpaceBetween direction="horizontal" size="xs" alignItems="center">
                          <Box variant="strong">
                            {isInbound ? 'Inbound' : 'Outbound'} rule {idx + 1}
                          </Box>
                          {rule.isDefaultOutbound && isExactDefaultAllowAll(rule) && (
                            <Badge color="blue">AWS default</Badge>
                          )}
                          {rule.applied && <Badge color="green">Applied</Badge>}
                        </SpaceBetween>
                        {!rule.applied && (
                          <Button
                            disabled={saving}
                            onClick={() => removeRule(direction, rule.id)}
                          >
                            Delete
                          </Button>
                        )}
                      </div>

                      {rule.error && (
                        <Alert type="error">{rule.error}</Alert>
                      )}

                      <div
                        style={{
                          display: 'grid',
                          gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))',
                          gap: 12,
                          alignItems: 'start',
                        }}
                      >
                        <FormField label="Type">
                          <Select
                            disabled={rowLocked}
                            selectedOption={{ label: preset.label, value: preset.id }}
                            onChange={({ detail }) =>
                              handlePresetChange(
                                direction,
                                rule.id,
                                detail.selectedOption.value || 'custom-tcp'
                              )
                            }
                            options={SG_RULE_PRESETS.map((p) => ({
                              label: p.label,
                              value: p.id,
                            }))}
                          />
                        </FormField>

                        <FormField label="Protocol">
                          <Input
                            value={formatProtocolLabel(rule.protocol)}
                            readOnly
                          />
                        </FormField>

                        <FormField
                          label="Port range"
                          errorText={portErr}
                        >
                          <Input
                            value={rule.portRange}
                            disabled={rowLocked || !preset.portEditable}
                            onChange={({ detail }) =>
                              updateRuleList(direction, rule.id, {
                                portRange: detail.value,
                                isDefaultOutbound: false,
                              })
                            }
                            placeholder={
                              rule.protocol === '-1' ? 'All' : 'e.g. 443 or 8000-8080'
                            }
                          />
                        </FormField>

                        <FormField
                          label={isInbound ? 'Source (IPv4 CIDR)' : 'Destination (IPv4 CIDR)'}
                          errorText={cidrErr}
                        >
                          <Input
                            value={rule.cidrIp}
                            disabled={rowLocked}
                            onChange={({ detail }) =>
                              updateRuleList(direction, rule.id, {
                                cidrIp: detail.value,
                                isDefaultOutbound: false,
                              })
                            }
                            placeholder="0.0.0.0/0"
                          />
                        </FormField>

                        <FormField
                          label={
                            <span>
                              Description - <em>optional</em>
                            </span>
                          }
                        >
                          <Input
                            value={rule.description}
                            disabled={rowLocked}
                            onChange={({ detail }) =>
                              updateRuleList(direction, rule.id, {
                                description: detail.value,
                              })
                            }
                            placeholder="Rule description"
                          />
                        </FormField>
                      </div>
                    </SpaceBetween>
                  </div>
                );
              })}
            </SpaceBetween>
          )}

          <div>
            <Button onClick={onAdd} disabled={saving}>
              Add rule
            </Button>
          </div>
          <Box variant="small" color="text-body-secondary">
            Note: The local simulator rule endpoints accept IPv4 CIDR blocks only (security group ID
            source referencing is not supported by the current backend API).
          </Box>
        </SpaceBetween>
      </Container>
    );
  };

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — A security group acts as a virtual firewall for your instances to control inbound and outbound traffic.`}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="vpc" size={28} />
            <span>Create security group</span>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="l">
        {denied && <AccessDeniedAlert denied={denied} />}
        {createdGroupId && (
          <Alert type="info" header="Security group created">
            Security group <code>{createdGroupId}</code> already exists. Retrying will only apply
            the remaining unapplied rules.
          </Alert>
        )}
        {submitError && (
          <Alert
            type="error"
            header="Unable to finish creating security group"
            dismissible
            onDismiss={() => setSubmitError(null)}
          >
            {submitError}
          </Alert>
        )}

        <Container header={<Header variant="h2">Basic details</Header>}>
          <SpaceBetween size="m">
            <ColumnLayout columns={2}>
              <FormField
                label="Security group name"
                description="Name cannot be edited after creation."
                errorText={basicErrors.nameError}
              >
                <Input
                  value={groupName}
                  disabled={Boolean(createdGroupId) || saving}
                  onChange={({ detail }) => setGroupName(detail.value)}
                  placeholder="app-tier-sg"
                />
              </FormField>

              <FormField
                label="VPC"
                description="VPC in which to create this security group."
                errorText={basicErrors.vpcError}
              >
                <Select
                  statusType={loadingInit ? 'loading' : 'finished'}
                  loadingText="Loading VPCs..."
                  disabled={Boolean(createdGroupId) || saving}
                  selectedOption={
                    selectedVpc
                      ? {
                          label: `${selectedVpc.name || selectedVpc.vpcId} (${selectedVpc.vpcId})`,
                          value: selectedVpc.vpcId,
                          description: selectedVpc.cidrBlock,
                        }
                      : null
                  }
                  onChange={({ detail }) => setVpcId(detail.selectedOption.value || '')}
                  options={vpcs.map((v) => ({
                    label: `${v.name || v.vpcId} (${v.vpcId})`,
                    value: v.vpcId,
                    description: v.cidrBlock,
                  }))}
                  placeholder="Select a VPC"
                  empty="No VPCs available in this region."
                />
              </FormField>
            </ColumnLayout>

            <FormField
              label="Description"
              description="Required. Cannot be edited after creation."
              errorText={basicErrors.descError}
            >
              <Input
                value={description}
                disabled={Boolean(createdGroupId) || saving}
                onChange={({ detail }) => setDescription(detail.value)}
                placeholder="Allows HTTPS access to application instances"
              />
            </FormField>
          </SpaceBetween>
        </Container>

        {renderRuleSection('ingress', inboundRules, addInboundRule)}
        {renderRuleSection('egress', outboundRules, addOutboundRule)}

        <div className="sim-vpc-action-bar">
          <Button
            variant="link"
            disabled={saving}
            onClick={() => navigate('/vpc/security-groups')}
          >
            {createdGroupId ? 'View security groups' : 'Cancel'}
          </Button>
          <Button
            variant="primary"
            wrapText={false}
            loading={saving}
            disabled={loadingInit}
            onClick={handleSubmit}
          >
            {createdGroupId ? 'Retry remaining rules' : 'Create security group'}
          </Button>
        </div>
      </SpaceBetween>
    </ContentLayout>
  );
}
