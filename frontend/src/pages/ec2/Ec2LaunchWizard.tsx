import React, { useEffect, useMemo, useState } from 'react';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import Select from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type { AccessDeniedDetail, SecurityGroupItem, SubnetItem } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';

interface OsCardDef {
  id: string;
  label: string;
  matchPrefix: string | null;
  color: string;
  available: boolean;
}

const OS_CARDS: OsCardDef[] = [
  { id: 'amazon-linux', label: 'Amazon Linux', matchPrefix: 'amazon linux', color: '#ff9900', available: true },
  { id: 'ubuntu', label: 'Ubuntu', matchPrefix: 'ubuntu', color: '#e95420', available: true },
  { id: 'macos', label: 'macOS', matchPrefix: null, color: '#999999', available: false },
  { id: 'windows', label: 'Windows', matchPrefix: null, color: '#00a4ef', available: false },
  { id: 'redhat', label: 'Red Hat', matchPrefix: null, color: '#ee0000', available: false },
  { id: 'debian', label: 'Debian', matchPrefix: null, color: '#d70a53', available: false },
];

function OsBadgeIcon({ id, color }: { id: string; color: string }) {
  return (
    <svg width="28" height="28" viewBox="0 0 28 28" aria-hidden="true">
      <rect x="0" y="0" width="28" height="28" rx="6" fill={color} fillOpacity="0.18" stroke={color} strokeWidth="1.2" />
      <text
        x="14"
        y="18"
        textAnchor="middle"
        fontSize="10.5"
        fontWeight="700"
        fill={color}
        fontFamily="ui-sans-serif, system-ui, sans-serif"
      >
        {id === 'amazon-linux'
          ? 'AL'
          : id === 'ubuntu'
          ? 'UB'
          : id === 'macos'
          ? 'Mac'
          : id === 'windows'
          ? 'Win'
          : id === 'redhat'
          ? 'RH'
          : 'DB'}
      </text>
    </svg>
  );
}

export default function Ec2LaunchWizard() {
  const navigate = useNavigate();
  const { region, addFlash, bumpRefresh } = useConsole();

  const [name, setName] = useState('app-server-01');
  const [amis, setAmis] = useState<{ imageId: string; name: string; description?: string }[]>([]);
  const [types, setTypes] = useState<string[]>([]);
  const [subnets, setSubnets] = useState<SubnetItem[]>([]);
  const [sgs, setSgs] = useState<SecurityGroupItem[]>([]);

  const [selectedOs, setSelectedOs] = useState('amazon-linux');
  const [imageId, setImageId] = useState('ami-0c55b159cbfafe1f0');
  const [instanceType, setInstanceType] = useState('t3.micro');
  const [instanceCount, setInstanceCount] = useState('1');
  const [subnetId, setSubnetId] = useState('');
  const [sgId, setSgId] = useState('');
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    setDenied(null);
    Promise.all([
      api.get<{ amis: { imageId: string; name: string; description?: string }[]; instanceTypes: string[] }>(
        '/api/services/ec2/catalog'
      ),
      api.get<{ subnets: SubnetItem[] }>('/api/services/vpc/subnets'),
      api.get<{ securityGroups: SecurityGroupItem[] }>('/api/services/vpc/security-groups'),
    ])
      .then(([cat, sub, sg]) => {
        setAmis(cat.amis);
        setTypes(cat.instanceTypes);
        setSubnets(sub.subnets);
        setSgs(sg.securityGroups);
        if (cat.amis[0]) setImageId(cat.amis[0].imageId);
        setSubnetId(sub.subnets[0]?.subnetId || '');
        setSgId(sg.securityGroups[0]?.groupId || '');
      })
      .catch((e: any) => {
        if (e instanceof ApiError && e.denied) setDenied(e.denied);
        else addFlash({ type: 'error', content: e?.message || 'Failed to load EC2 launch options.' });
      });
  }, [region]);

  const handleSelectOs = (card: OsCardDef) => {
    if (!card.available || !card.matchPrefix) return;
    setSelectedOs(card.id);
    const matched = amis.find((a) => a.name.toLowerCase().includes(card.matchPrefix!));
    if (matched) setImageId(matched.imageId);
  };

  const activeAmi = useMemo(() => amis.find((a) => a.imageId === imageId), [amis, imageId]);
  const activeSg = useMemo(() => sgs.find((g) => g.groupId === sgId), [sgs, sgId]);
  const activeSubnet = useMemo(() => subnets.find((s) => s.subnetId === subnetId), [subnets, subnetId]);
  const safeCount = Math.max(1, Math.min(5, Number(instanceCount) || 1));

  const handleLaunch = async () => {
    setDenied(null);
    setSubmitting(true);
    try {
      const res = await api.post<{ instanceIds: string[] }>('/api/services/ec2/instances', {
        name: name.trim() || 'app-server-01',
        imageId,
        instanceType,
        count: safeCount,
        subnetId: subnetId || undefined,
        securityGroupIds: sgId ? [sgId] : [],
      });
      addFlash({
        type: 'success',
        header: 'Instance Launched',
        content: `Launched ${res.instanceIds.join(', ')} in ${region}.`,
      });
      bumpRefresh();
      navigate('/ec2/instances');
    } catch (e: any) {
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else addFlash({ type: 'error', content: e.message });
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Amazon EC2 allows you to create virtual machines (instances) in the local state simulator.`}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="ec2" size={28} />
            <span>Launch an instance</span>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="m">
        {denied && <AccessDeniedAlert denied={denied} />}

        <div className="sim-ec2-launch-grid">
          {/* Left Column: Launch Configuration Cards */}
          <SpaceBetween size="l">
            <Container header={<Header variant="h2">Name and tags</Header>}>
              <FormField label="Name" description="Applied as the Name tag on launched instances.">
                <Input
                  value={name}
                  onChange={({ detail }) => setName(detail.value)}
                  placeholder="e.g. My Web Server"
                />
              </FormField>
            </Container>

            <Container
              header={
                <Header
                  variant="h2"
                  description="Choose a Quick Start OS image. Curated simulator AMIs are marked Available."
                >
                  Application and OS Images (Amazon Machine Image)
                </Header>
              }
            >
              <SpaceBetween size="m">
                <Box fontWeight="bold" fontSize="body-s" color="text-body-secondary">
                  Quick Start
                </Box>
                <div className="sim-os-card-grid" role="radiogroup" aria-label="Quick Start operating system">
                  {OS_CARDS.map((card) => (
                    <button
                      key={card.id}
                      type="button"
                      role="radio"
                      aria-checked={selectedOs === card.id}
                      disabled={!card.available}
                      className={`sim-os-card ${selectedOs === card.id ? 'is-selected' : ''}`}
                      onClick={() => handleSelectOs(card)}
                    >
                      <OsBadgeIcon id={card.id} color={card.color} />
                      <span className="sim-os-card-label">{card.label}</span>
                      <span className={`sim-os-card-badge ${card.available ? 'is-live' : ''}`}>
                        {card.available ? 'Available' : 'Preview'}
                      </span>
                    </button>
                  ))}
                </div>

                <FormField label="Amazon Machine Image (AMI)">
                  <Select
                    selectedOption={
                      activeAmi
                        ? { label: activeAmi.name, value: activeAmi.imageId }
                        : { label: imageId, value: imageId }
                    }
                    onChange={({ detail }) => {
                      const nextId = detail.selectedOption.value || imageId;
                      setImageId(nextId);
                      const chosen = amis.find((a) => a.imageId === nextId);
                      if (chosen) {
                        if (chosen.name.toLowerCase().includes('ubuntu')) setSelectedOs('ubuntu');
                        else setSelectedOs('amazon-linux');
                      }
                    }}
                    options={amis.map((a) => ({
                      label: a.name,
                      value: a.imageId,
                      description: a.description || a.imageId,
                    }))}
                  />
                </FormField>
              </SpaceBetween>
            </Container>

            <Container header={<Header variant="h2">Instance type</Header>}>
              <FormField label="Instance type">
                <Select
                  selectedOption={{ label: instanceType, value: instanceType }}
                  onChange={({ detail }) => setInstanceType(detail.selectedOption.value || 't3.micro')}
                  options={types.map((t) => ({ label: t, value: t }))}
                />
              </FormField>
            </Container>

            <Container header={<Header variant="h2">Network settings</Header>}>
              <SpaceBetween size="m">
                <FormField label="Subnet">
                  <Select
                    selectedOption={
                      activeSubnet
                        ? { label: `${activeSubnet.name || activeSubnet.subnetId} (${activeSubnet.cidrBlock})`, value: activeSubnet.subnetId }
                        : { label: 'Default', value: '' }
                    }
                    onChange={({ detail }) => setSubnetId(detail.selectedOption.value || '')}
                    options={[
                      { label: 'Default', value: '' },
                      ...subnets.map((s) => ({
                        label: `${s.name || s.subnetId} (${s.cidrBlock})`,
                        value: s.subnetId,
                      })),
                    ]}
                  />
                </FormField>
                <FormField label="Firewall (security groups)">
                  <Select
                    selectedOption={
                      activeSg
                        ? { label: `${activeSg.groupName} (${activeSg.groupId})`, value: activeSg.groupId }
                        : { label: 'Default', value: '' }
                    }
                    onChange={({ detail }) => setSgId(detail.selectedOption.value || '')}
                    options={[
                      { label: 'Default', value: '' },
                      ...sgs.map((g) => ({
                        label: `${g.groupName} (${g.groupId})`,
                        value: g.groupId,
                      })),
                    ]}
                  />
                </FormField>
              </SpaceBetween>
            </Container>
          </SpaceBetween>

          {/* Right Column: Sticky Summary Panel */}
          <div className="sim-ec2-summary-sticky">
            <Container header={<Header variant="h2">Summary</Header>}>
              <SpaceBetween size="s">
                <FormField label="Number of instances" description="1 to 5 instances">
                  <Input
                    type="number"
                    value={instanceCount}
                    onChange={({ detail }) => setInstanceCount(detail.value)}
                  />
                </FormField>

                <div className="sim-summary-row">
                  <span className="sim-summary-label">Software Image (AMI)</span>
                  <span className="sim-summary-value">{activeAmi?.name || imageId}</span>
                </div>

                <div className="sim-summary-row">
                  <span className="sim-summary-label">Virtual server type (instance type)</span>
                  <span className="sim-summary-value">{instanceType}</span>
                </div>

                <div className="sim-summary-row">
                  <span className="sim-summary-label">Firewall (security group)</span>
                  <span className="sim-summary-value">
                    {activeSg ? `${activeSg.groupName} (${activeSg.groupId})` : 'Default'}
                  </span>
                </div>

                <div className="sim-summary-row">
                  <span className="sim-summary-label">Subnet</span>
                  <span className="sim-summary-value">
                    {activeSubnet ? `${activeSubnet.name || activeSubnet.subnetId}` : 'Default'}
                  </span>
                </div>

                <Box padding={{ top: 'xs' }}>
                  <SpaceBetween direction="horizontal" size="xs">
                    <Button variant="normal" onClick={() => navigate('/ec2/instances')}>
                      Cancel
                    </Button>
                    <Button variant="primary" loading={submitting} onClick={handleLaunch}>
                      Launch instance
                    </Button>
                  </SpaceBetween>
                </Box>
              </SpaceBetween>
            </Container>
          </div>
        </div>
      </SpaceBetween>
    </ContentLayout>
  );
}
