import { useEffect, useRef, useState } from 'react';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import ColumnLayout from '@cloudscape-design/components/column-layout';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Icon from '@cloudscape-design/components/icon';
import Input from '@cloudscape-design/components/input';
import KeyValuePairs from '@cloudscape-design/components/key-value-pairs';
import Modal from '@cloudscape-design/components/modal';
import Multiselect, { MultiselectProps } from '@cloudscape-design/components/multiselect';
import RadioGroup from '@cloudscape-design/components/radio-group';
import Select from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table from '@cloudscape-design/components/table';
import Tabs from '@cloudscape-design/components/tabs';
import TextFilter from '@cloudscape-design/components/text-filter';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type {
  AccessDeniedDetail,
  ElbListenerItem,
  ElbLoadBalancerItem,
  ElbTargetGroupItem,
  SecurityGroupItem,
  SubnetItem,
} from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';

type LbType = 'application' | 'network' | 'gateway';

function getErrorMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

function AlbDiagramSvg() {
  return (
    <svg width="220" height="92" viewBox="0 0 220 92" fill="none" aria-hidden="true">
      <rect x="8" y="31" width="44" height="30" rx="5" stroke="currentColor" strokeWidth="1.4" strokeOpacity="0.65" />
      <text x="30" y="50" textAnchor="middle" fontSize="9.5" fill="currentColor" fontFamily="ui-sans-serif, system-ui">HTTP/S</text>
      <path d="M52 46H82" stroke="#ff9900" strokeWidth="1.8" />
      <polygon points="82,42 89,46 82,50" fill="#ff9900" />
      <rect x="90" y="21" width="42" height="50" rx="7" fill="#ff9900" fillOpacity="0.16" stroke="#ff9900" strokeWidth="1.8" />
      <text x="111" y="44" textAnchor="middle" fontSize="10" fontWeight="700" fill="#ff9900" fontFamily="ui-sans-serif, system-ui">ALB</text>
      <text x="111" y="57" textAnchor="middle" fontSize="8" fill="currentColor" fillOpacity="0.8" fontFamily="ui-sans-serif, system-ui">L7</text>
      <path d="M132 36L158 22" stroke="#ff9900" strokeWidth="1.5" />
      <path d="M132 56L158 70" stroke="#ff9900" strokeWidth="1.5" />
      <rect x="159" y="8" width="53" height="28" rx="4" stroke="currentColor" strokeWidth="1.3" strokeOpacity="0.65" />
      <text x="185.5" y="25" textAnchor="middle" fontSize="9" fill="currentColor" fontFamily="ui-sans-serif, system-ui">/api</text>
      <rect x="159" y="56" width="53" height="28" rx="4" stroke="currentColor" strokeWidth="1.3" strokeOpacity="0.65" />
      <text x="185.5" y="73" textAnchor="middle" fontSize="9" fill="currentColor" fontFamily="ui-sans-serif, system-ui">/web</text>
    </svg>
  );
}

function NlbDiagramSvg() {
  return (
    <svg width="220" height="92" viewBox="0 0 220 92" fill="none" aria-hidden="true">
      <rect x="8" y="31" width="44" height="30" rx="5" stroke="currentColor" strokeWidth="1.4" strokeOpacity="0.65" />
      <text x="30" y="50" textAnchor="middle" fontSize="9.5" fill="currentColor" fontFamily="ui-sans-serif, system-ui">TCP/UDP</text>
      <path d="M52 46H82" stroke="#ff9900" strokeWidth="2.2" />
      <polygon points="82,42 89,46 82,50" fill="#ff9900" />
      <rect x="90" y="21" width="42" height="50" rx="7" fill="#ff9900" fillOpacity="0.16" stroke="#ff9900" strokeWidth="1.8" />
      <text x="111" y="44" textAnchor="middle" fontSize="10" fontWeight="700" fill="#ff9900" fontFamily="ui-sans-serif, system-ui">NLB</text>
      <text x="111" y="57" textAnchor="middle" fontSize="8" fill="currentColor" fillOpacity="0.8" fontFamily="ui-sans-serif, system-ui">L4</text>
      <path d="M132 46H158" stroke="#ff9900" strokeWidth="1.6" />
      <path d="M132 32L158 18" stroke="#ff9900" strokeWidth="1.4" />
      <path d="M132 60L158 74" stroke="#ff9900" strokeWidth="1.4" />
      <rect x="159" y="8" width="53" height="20" rx="4" stroke="currentColor" strokeWidth="1.3" strokeOpacity="0.65" />
      <text x="185.5" y="21" textAnchor="middle" fontSize="8.5" fill="currentColor" fontFamily="ui-sans-serif, system-ui">IP target</text>
      <rect x="159" y="36" width="53" height="20" rx="4" stroke="currentColor" strokeWidth="1.3" strokeOpacity="0.65" />
      <text x="185.5" y="49" textAnchor="middle" fontSize="8.5" fill="currentColor" fontFamily="ui-sans-serif, system-ui">EC2</text>
      <rect x="159" y="64" width="53" height="20" rx="4" stroke="currentColor" strokeWidth="1.3" strokeOpacity="0.65" />
      <text x="185.5" y="77" textAnchor="middle" fontSize="8.5" fill="currentColor" fontFamily="ui-sans-serif, system-ui">ALB</text>
    </svg>
  );
}

function GwlbDiagramSvg() {
  return (
    <svg width="220" height="92" viewBox="0 0 220 92" fill="none" aria-hidden="true">
      <rect x="8" y="31" width="44" height="30" rx="5" stroke="currentColor" strokeWidth="1.4" strokeOpacity="0.65" />
      <text x="30" y="50" textAnchor="middle" fontSize="9" fill="currentColor" fontFamily="ui-sans-serif, system-ui">IP traffic</text>
      <path d="M52 46H82" stroke="#ff9900" strokeWidth="1.8" strokeDasharray="3 2" />
      <polygon points="82,42 89,46 82,50" fill="#ff9900" />
      <rect x="90" y="21" width="42" height="50" rx="7" fill="#ff9900" fillOpacity="0.16" stroke="#ff9900" strokeWidth="1.8" />
      <text x="111" y="44" textAnchor="middle" fontSize="9.5" fontWeight="700" fill="#ff9900" fontFamily="ui-sans-serif, system-ui">GWLB</text>
      <text x="111" y="57" textAnchor="middle" fontSize="8" fill="currentColor" fillOpacity="0.8" fontFamily="ui-sans-serif, system-ui">L3</text>
      <path d="M132 36H158" stroke="#ff9900" strokeWidth="1.6" />
      <path d="M158 56H132" stroke="#ff9900" strokeWidth="1.6" />
      <rect x="159" y="24" width="53" height="44" rx="5" stroke="currentColor" strokeWidth="1.4" strokeOpacity="0.7" />
      <text x="185.5" y="44" textAnchor="middle" fontSize="8.5" fill="currentColor" fontFamily="ui-sans-serif, system-ui">GENEVE</text>
      <text x="185.5" y="56" textAnchor="middle" fontSize="8" fill="currentColor" fillOpacity="0.75" fontFamily="ui-sans-serif, system-ui">appliance</text>
    </svg>
  );
}

const LB_TYPES: {
  type: LbType;
  title: string;
  subtitle: string;
  diagram: JSX.Element;
  bullets: string[];
}[] = [
  {
    type: 'application',
    title: 'Application Load Balancer',
    subtitle: 'HTTP / HTTPS (Layer 7)',
    diagram: <AlbDiagramSvg />,
    bullets: [
      'Best for web applications, microservices, and containers',
      'Routes requests based on content (path, host, headers)',
      'Supports security groups and HTTP/HTTPS listeners',
    ],
  },
  {
    type: 'network',
    title: 'Network Load Balancer',
    subtitle: 'TCP / UDP / TLS (Layer 4)',
    diagram: <NlbDiagramSvg />,
    bullets: [
      'Best for ultra-low latency and volatile traffic',
      'Static IP address support per Availability Zone',
      'Routes directly to instances, IPs, or ALBs',
    ],
  },
  {
    type: 'gateway',
    title: 'Gateway Load Balancer',
    subtitle: 'GENEVE (Layer 3)',
    diagram: <GwlbDiagramSvg />,
    bullets: [
      'Deploy, scale, and manage virtual security appliances',
      'Operates as a transparent bump-in-the-wire gateway',
      'Routes IP packets over GENEVE on port 6081',
    ],
  },
];

const LISTENER_PROTOCOLS = [
  { label: 'HTTP', value: 'HTTP' },
  { label: 'HTTPS', value: 'HTTPS' },
  { label: 'TCP', value: 'TCP' },
  { label: 'TLS', value: 'TLS' },
  { label: 'UDP', value: 'UDP' },
  { label: 'GENEVE', value: 'GENEVE' },
];

export default function Ec2LoadBalancersPage({ mode }: { mode: 'list' | 'create' }) {
  const navigate = useNavigate();
  const { region, activePrincipal, addFlash, refreshNonce } = useConsole();

  // List state
  const [lbs, setLbs] = useState<ElbLoadBalancerItem[]>([]);
  const [selected, setSelected] = useState<ElbLoadBalancerItem[]>([]);
  const [filter, setFilter] = useState('');
  const [loading, setLoading] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [detailTab, setDetailTab] = useState('details');

  // Listeners state
  const [listeners, setListeners] = useState<ElbListenerItem[]>([]);
  const [listenersLoading, setListenersLoading] = useState(false);
  const [targetGroups, setTargetGroups] = useState<ElbTargetGroupItem[]>([]);
  const [listenerModalOpen, setListenerModalOpen] = useState(false);
  const [lsProtocol, setLsProtocol] = useState('HTTP');
  const [lsPort, setLsPort] = useState('80');
  const [lsTargetGroupArn, setLsTargetGroupArn] = useState('');
  const [creatingListener, setCreatingListener] = useState(false);
  const [deleteListenerTarget, setDeleteListenerTarget] = useState<ElbListenerItem | null>(null);
  const [deletingListener, setDeletingListener] = useState(false);

  // Auxiliary fetch loading state
  const [auxLoading, setAuxLoading] = useState(false);

  // Delete LB modal
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [deleting, setDeleting] = useState(false);

  // Create LB view state
  const [createType, setCreateType] = useState<LbType | null>(null);
  const [lbName, setLbName] = useState('');
  const [lbScheme, setLbScheme] = useState<'internet-facing' | 'internal'>('internet-facing');
  const [subnets, setSubnets] = useState<SubnetItem[]>([]);
  const [selectedSubnets, setSelectedSubnets] = useState<readonly MultiselectProps.Option[]>([]);
  const [sgs, setSgs] = useState<SecurityGroupItem[]>([]);
  const [selectedSgs, setSelectedSgs] = useState<readonly MultiselectProps.Option[]>([]);
  const [creatingLb, setCreatingLb] = useState(false);

  const reqRef = useRef(0);
  const lsReqRef = useRef(0);
  const auxReqRef = useRef(0);

  const closeCreateForm = () => {
    auxReqRef.current++;
    setCreateType(null);
    setAuxLoading(false);
    setSubnets([]);
    setSgs([]);
    setSelectedSubnets([]);
    setSelectedSgs([]);
  };

  const closeListenerModal = () => {
    auxReqRef.current++;
    setListenerModalOpen(false);
    setAuxLoading(false);
    setTargetGroups([]);
    setLsTargetGroupArn('');
  };

  useEffect(() => {
    auxReqRef.current++;
    setDenied(null);
    setDeleteOpen(false);
    setListenerModalOpen(false);
    setDeleteListenerTarget(null);
    setAuxLoading(false);
    setSubnets([]);
    setSgs([]);
    setTargetGroups([]);
    setLsTargetGroupArn('');
    setSelected([]);
    setListeners([]);
    if (mode === 'create') {
      setCreateType(null);
    }
  }, [mode, region, activePrincipal.arn]);

  const loadList = async () => {
    const reqId = ++reqRef.current;
    setLoading(true);
    setDenied(null);
    try {
      const res = await api.get<{ loadBalancers: ElbLoadBalancerItem[] }>(
        '/api/services/elbv2/load-balancers'
      );
      if (reqId !== reqRef.current) return;
      const list = res.loadBalancers || [];
      setLbs(list);
      setSelected((prev) =>
        prev
          .map((item) => list.find((l) => l.loadBalancerArn === item.loadBalancerArn))
          .filter((l): l is ElbLoadBalancerItem => Boolean(l))
      );
    } catch (e: unknown) {
      if (reqId !== reqRef.current) return;
      setLbs([]);
      setSelected([]);
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else
        addFlash({
          type: 'error',
          header: 'Failed to load load balancers',
          content: getErrorMessage(e),
        });
    } finally {
      if (reqId === reqRef.current) setLoading(false);
    }
  };

  useEffect(() => {
    if (mode === 'list') {
      loadList();
    }
  }, [mode, region, activePrincipal.arn, refreshNonce]);

  const active = selected[0] || null;

  const loadListeners = async (lbArn: string) => {
    const reqId = ++lsReqRef.current;
    setListenersLoading(true);
    try {
      const res = await api.get<{ listeners: ElbListenerItem[] }>(
        `/api/services/elbv2/load-balancers/listeners?loadBalancerArn=${encodeURIComponent(lbArn)}`
      );
      if (reqId !== lsReqRef.current) return;
      setListeners(res.listeners || []);
    } catch (e: unknown) {
      if (reqId !== lsReqRef.current) return;
      setListeners([]);
      if (e instanceof ApiError && e.denied) setDenied(e.denied);
      else
        addFlash({
          type: 'error',
          header: 'Failed to load listeners',
          content: getErrorMessage(e),
        });
    } finally {
      if (reqId === lsReqRef.current) setListenersLoading(false);
    }
  };

  useEffect(() => {
    if (mode === 'list' && active) {
      loadListeners(active.loadBalancerArn);
    } else {
      setListeners([]);
    }
  }, [mode, active?.loadBalancerArn, region, activePrincipal.arn]);

  const openCreateForm = async (type: LbType) => {
    const reqId = ++auxReqRef.current;
    setDenied(null);
    setCreateType(type);
    setLbName('');
    setLbScheme(type === 'gateway' ? 'internal' : 'internet-facing');
    setSubnets([]);
    setSgs([]);
    setSelectedSubnets([]);
    setSelectedSgs([]);
    setAuxLoading(true);
    const [subRes, sgRes] = await Promise.allSettled([
      api.get<{ subnets: SubnetItem[] }>('/api/services/vpc/subnets'),
      api.get<{ securityGroups: SecurityGroupItem[] }>('/api/services/vpc/security-groups'),
    ]);
    if (reqId !== auxReqRef.current) return;

    const deniedResult = [subRes, sgRes].find(
      (r): r is PromiseRejectedResult =>
        r.status === 'rejected' &&
        r.reason instanceof ApiError &&
        (r.reason.status === 403 || Boolean(r.reason.denied))
    );
    if (deniedResult) {
      closeCreateForm();
      const apiErr = deniedResult.reason as ApiError;
      if (apiErr.denied) setDenied(apiErr.denied);
      else
        addFlash({
          type: 'error',
          header: 'Access denied loading load balancer options',
          content: apiErr.message,
        });
      return;
    }

    if (subRes.status === 'fulfilled') setSubnets(subRes.value.subnets || []);
    else {
      setSubnets([]);
      addFlash({
        type: 'error',
        header: 'Failed to load subnets',
        content: getErrorMessage(subRes.reason),
      });
    }
    if (sgRes.status === 'fulfilled') setSgs(sgRes.value.securityGroups || []);
    else {
      setSgs([]);
      addFlash({
        type: 'error',
        header: 'Failed to load security groups',
        content: getErrorMessage(sgRes.reason),
      });
    }
    setAuxLoading(false);
  };

  const handleCreateLb = async () => {
    if (!createType) return;
    if (!lbName.trim()) {
      addFlash({ type: 'error', header: 'Validation error', content: 'Load balancer name is required.' });
      return;
    }
    const subnetIds = selectedSubnets.map((o) => o.value).filter((v): v is string => Boolean(v));
    if (subnetIds.length === 0) {
      addFlash({ type: 'error', header: 'Validation error', content: 'Select at least one subnet.' });
      return;
    }
    setCreatingLb(true);
    setDenied(null);
    try {
      const created = await api.post<ElbLoadBalancerItem>('/api/services/elbv2/load-balancers', {
        name: lbName.trim(),
        type: createType,
        scheme: lbScheme,
        subnets: subnetIds,
        securityGroups:
          createType === 'application'
            ? selectedSgs.map((o) => o.value).filter((v): v is string => Boolean(v))
            : [],
      });
      addFlash({
        type: 'success',
        header: 'Load balancer created',
        content: (
          <span>
            Created <code>{created.name}</code> ({created.dnsName}).
          </span>
        ),
      });
      navigate('/ec2/load-balancers');
    } catch (e: unknown) {
      if (e instanceof ApiError && (e.status === 403 || e.denied)) {
        closeCreateForm();
        if (e.denied) setDenied(e.denied);
      } else {
        addFlash({
          type: 'error',
          header: 'Create load balancer failed',
          content: getErrorMessage(e),
        });
      }
    } finally {
      setCreatingLb(false);
    }
  };

  const handleDeleteLb = async () => {
    if (!active) return;
    setDeleting(true);
    setDenied(null);
    try {
      await api.delete(
        `/api/services/elbv2/load-balancers?loadBalancerArn=${encodeURIComponent(active.loadBalancerArn)}`
      );
      setDeleteOpen(false);
      addFlash({
        type: 'success',
        header: 'Load balancer deleted',
        content: (
          <span>
            Deleted <code>{active.name}</code>.
          </span>
        ),
      });
      setSelected([]);
      await loadList();
    } catch (e: unknown) {
      if (e instanceof ApiError && (e.status === 403 || e.denied)) {
        setDeleteOpen(false);
        if (e.denied) setDenied(e.denied);
      } else {
        addFlash({
          type: 'error',
          header: 'Delete load balancer failed',
          content: getErrorMessage(e),
        });
      }
    } finally {
      setDeleting(false);
    }
  };

  const openCreateListenerModal = async () => {
    if (!active) return;
    const reqId = ++auxReqRef.current;
    setDenied(null);
    const defaultProto =
      active.type === 'application' ? 'HTTP' : active.type === 'network' ? 'TCP' : 'GENEVE';
    setLsProtocol(defaultProto);
    setLsPort(defaultProto === 'GENEVE' ? '6081' : '80');
    setTargetGroups([]);
    setLsTargetGroupArn('');
    setAuxLoading(true);
    setListenerModalOpen(true);
    try {
      const res = await api.get<{ targetGroups: ElbTargetGroupItem[] }>(
        '/api/services/elbv2/target-groups'
      );
      if (reqId !== auxReqRef.current) return;
      const list = res.targetGroups || [];
      setTargetGroups(list);
      setLsTargetGroupArn(list[0]?.targetGroupArn || '');
    } catch (e: unknown) {
      if (reqId !== auxReqRef.current) return;
      setTargetGroups([]);
      setLsTargetGroupArn('');
      if (e instanceof ApiError && (e.status === 403 || e.denied)) {
        closeListenerModal();
        if (e.denied) setDenied(e.denied);
      } else {
        addFlash({
          type: 'error',
          header: 'Failed to load target groups',
          content: getErrorMessage(e),
        });
      }
    } finally {
      if (reqId === auxReqRef.current) setAuxLoading(false);
    }
  };

  const handleCreateListener = async () => {
    if (!active) return;
    const portNum = Number(lsPort);
    if (!lsPort.trim() || !Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      addFlash({ type: 'error', header: 'Validation error', content: 'Port must be 1–65535.' });
      return;
    }
    if (!lsTargetGroupArn) {
      addFlash({ type: 'error', header: 'Validation error', content: 'Select a target group.' });
      return;
    }
    setCreatingListener(true);
    setDenied(null);
    try {
      await api.post('/api/services/elbv2/load-balancers/listeners', {
        loadBalancerArn: active.loadBalancerArn,
        protocol: lsProtocol,
        port: portNum,
        targetGroupArn: lsTargetGroupArn,
      });
      closeListenerModal();
      addFlash({
        type: 'success',
        header: 'Listener created',
        content: `Added ${lsProtocol}:${portNum} listener on ${active.name}.`,
      });
      await loadListeners(active.loadBalancerArn);
    } catch (e: unknown) {
      if (e instanceof ApiError && (e.status === 403 || e.denied)) {
        closeListenerModal();
        if (e.denied) setDenied(e.denied);
      } else {
        addFlash({
          type: 'error',
          header: 'Create listener failed',
          content: getErrorMessage(e),
        });
      }
    } finally {
      setCreatingListener(false);
    }
  };

  const handleDeleteListener = async () => {
    if (!active || !deleteListenerTarget) return;
    setDeletingListener(true);
    setDenied(null);
    try {
      await api.delete(
        `/api/services/elbv2/load-balancers/listeners?listenerArn=${encodeURIComponent(deleteListenerTarget.listenerArn)}`
      );
      const removed = deleteListenerTarget;
      setDeleteListenerTarget(null);
      addFlash({
        type: 'success',
        header: 'Listener deleted',
        content: `Deleted ${removed.protocol}:${removed.port} listener from ${active.name}.`,
      });
      await loadListeners(active.loadBalancerArn);
    } catch (e: unknown) {
      if (e instanceof ApiError && (e.status === 403 || e.denied)) {
        setDeleteListenerTarget(null);
        if (e.denied) setDenied(e.denied);
      } else {
        addFlash({
          type: 'error',
          header: 'Delete listener failed',
          content: getErrorMessage(e),
        });
      }
    } finally {
      setDeletingListener(false);
    }
  };

  const copyText = async (label: string, text: string) => {
    try {
      if (!navigator.clipboard?.writeText) throw new Error('Clipboard unavailable');
      await navigator.clipboard.writeText(text);
      addFlash({ type: 'info', content: `Copied ${label}: ${text}` });
    } catch {
      addFlash({ type: 'info', content: `${label}: ${text}` });
    }
  };

  if (mode === 'create') {
    const subnetOptions: MultiselectProps.Option[] = subnets.map((s) => ({
      label: `${s.name ? `${s.name} (` : ''}${s.subnetId}${s.name ? ')' : ''}`,
      value: s.subnetId,
      description: `${s.availabilityZone} • ${s.cidrBlock} • ${s.vpcId}`,
    }));
    const sgOptions: MultiselectProps.Option[] = sgs.map((sg) => ({
      label: `${sg.groupName} (${sg.groupId})`,
      value: sg.groupId,
      description: sg.vpcId,
    }));

    return (
      <ContentLayout
        header={
          <Header
            variant="h1"
            description="Choose the load balancer type that best matches your traffic layer and routing requirements."
            actions={
              <Button onClick={() => navigate('/ec2/load-balancers')}>
                Back to load balancers
              </Button>
            }
          >
            <span className="sim-service-heading">
              <ServiceIcon serviceId="ec2" size={28} />
              <span>Compare and select load balancer type</span>
            </span>
          </Header>
        }
      >
        <SpaceBetween size="l">
          {denied && <AccessDeniedAlert denied={denied} />}

          <div className="sim-lb-compare-grid">
            {LB_TYPES.map((card) => (
              <div
                key={card.type}
                className={`sim-lb-compare-card${createType === card.type ? ' selected' : ''}`}
              >
                <SpaceBetween size="s">
                  <div>
                    <Box variant="h3" fontWeight="bold">
                      {card.title}
                    </Box>
                    <Box variant="small" color="text-body-secondary">
                      {card.subtitle}
                    </Box>
                  </div>
                  <div className="sim-lb-diagram">{card.diagram}</div>
                  <ul className="sim-lb-feature-list">
                    {card.bullets.map((b) => (
                      <li key={b}>{b}</li>
                    ))}
                  </ul>
                </SpaceBetween>
                <Box margin={{ top: 'xs' }}>
                  <Button
                    variant="primary"
                    fullWidth
                    onClick={() => openCreateForm(card.type)}
                  >
                    Create
                  </Button>
                </Box>
              </div>
            ))}
          </div>

          {createType && (
            <Container
              header={
                <Header
                  variant="h2"
                  description={`Region: ${region} — Configure your new ${LB_TYPES.find((t) => t.type === createType)?.title}.`}
                >
                  Create {LB_TYPES.find((t) => t.type === createType)?.title}
                </Header>
              }
              footer={
                <Box float="right">
                  <SpaceBetween direction="horizontal" size="xs">
                    <Button onClick={closeCreateForm}>Cancel</Button>
                    <Button
                      variant="primary"
                      loading={creatingLb}
                      disabled={auxLoading || subnets.length === 0}
                      onClick={handleCreateLb}
                    >
                      Create load balancer
                    </Button>
                  </SpaceBetween>
                </Box>
              }
            >
              <SpaceBetween size="m">
                <FormField label="Load balancer name" constraintText="Max 32 characters (alphanumeric and hyphens).">
                  <Input
                    value={lbName}
                    onChange={({ detail }) => setLbName(detail.value)}
                    placeholder={`my-${createType === 'application' ? 'alb' : createType === 'network' ? 'nlb' : 'gwlb'}-01`}
                  />
                </FormField>
                <FormField label="Scheme">
                  <RadioGroup
                    value={lbScheme}
                    onChange={({ detail }) =>
                      setLbScheme(detail.value as 'internet-facing' | 'internal')
                    }
                    items={[
                      {
                        value: 'internet-facing',
                        label: 'Internet-facing',
                        description: 'Routes requests from clients over the internet to targets.',
                      },
                      {
                        value: 'internal',
                        label: 'Internal',
                        description: 'Routes requests from clients with private IP access inside the VPC.',
                      },
                    ]}
                  />
                </FormField>
                <FormField
                  label="Subnets"
                  description="Select one or more subnets across Availability Zones."
                >
                  <Multiselect
                    selectedOptions={selectedSubnets}
                    onChange={({ detail }) => setSelectedSubnets(detail.selectedOptions)}
                    options={subnetOptions}
                    placeholder="Select VPC subnets"
                    empty="No subnets found in this region."
                  />
                </FormField>
                {createType === 'application' && (
                  <FormField
                    label="Security groups (optional)"
                    description="Controls inbound/outbound traffic for Application Load Balancers."
                  >
                    <Multiselect
                      selectedOptions={selectedSgs}
                      onChange={({ detail }) => setSelectedSgs(detail.selectedOptions)}
                      options={sgOptions}
                      placeholder="Select security groups"
                      empty="No security groups found in this region."
                    />
                  </FormField>
                )}
              </SpaceBetween>
            </Container>
          )}
        </SpaceBetween>
      </ContentLayout>
    );
  }

  const filtered = lbs.filter((lb) => {
    const q = filter.trim().toLowerCase();
    if (!q) return true;
    return (
      lb.name.toLowerCase().includes(q) ||
      lb.dnsName.toLowerCase().includes(q) ||
      lb.type.toLowerCase().includes(q) ||
      lb.vpcId.toLowerCase().includes(q)
    );
  });

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description={`Region: ${region} — Distribute incoming application traffic across targets using ALB, NLB, or GWLB.`}
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="ec2" size={28} />
            <span>Load balancers</span>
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
          trackBy="loadBalancerArn"
          loading={loading}
          loadingText="Loading load balancers..."
          header={
            <Header
              variant="h2"
              counter={
                selected.length > 0 ? `(${selected.length}/${lbs.length})` : `(${lbs.length})`
              }
              actions={
                <SpaceBetween direction="horizontal" size="xs">
                  <Button iconName="refresh" ariaLabel="Refresh load balancers" onClick={loadList} />
                  <Button disabled={!active} onClick={() => setDeleteOpen(true)}>
                    Delete
                  </Button>
                  <Button
                    variant="primary"
                    onClick={() => navigate('/ec2/load-balancers/create')}
                  >
                    Create load balancer
                  </Button>
                </SpaceBetween>
              }
            >
              Load balancers
            </Header>
          }
          filter={
            <TextFilter
              filteringText={filter}
              onChange={({ detail }) => setFilter(detail.filteringText)}
              filteringPlaceholder="Filter load balancers by name, DNS, type, or VPC"
            />
          }
          items={filtered}
          columnDefinitions={[
            { id: 'name', header: 'Name', cell: (lb) => lb.name },
            { id: 'type', header: 'Type', cell: (lb) => lb.type },
            { id: 'scheme', header: 'Scheme', cell: (lb) => lb.scheme },
            {
              id: 'dns',
              header: 'DNS name',
              cell: (lb) => (
                <span className="sim-arn-copy-cell">
                  <code className="sim-arn-ellipsis" title={lb.dnsName}>
                    {lb.dnsName}
                  </code>
                  <button
                    type="button"
                    className="sim-copy-icon-btn"
                    aria-label={`Copy DNS name for ${lb.name}`}
                    onClick={(e) => {
                      e.stopPropagation();
                      copyText('DNS name', lb.dnsName);
                    }}
                  >
                    <Icon name="copy" size="small" />
                  </button>
                </span>
              ),
            },
            {
              id: 'state',
              header: 'State',
              cell: (lb) => (
                <StatusIndicator type={lb.state === 'active' ? 'success' : 'in-progress'}>
                  {lb.state}
                </StatusIndicator>
              ),
            },
            { id: 'vpc', header: 'VPC ID', cell: (lb) => <code>{lb.vpcId || '-'}</code> },
          ]}
          empty={
            <div className="sim-empty-centered">
              <strong>No load balancers</strong>
              <Box color="text-body-secondary">
                Create an Application, Network, or Gateway Load Balancer in {region}.
              </Box>
              <Button
                variant="primary"
                onClick={() => navigate('/ec2/load-balancers/create')}
              >
                Create load balancer
              </Button>
            </div>
          }
        />

        {active && (
          <Container
            header={
              <Header
                variant="h2"
                description={`${active.type} • ${active.scheme}`}
                actions={
                  <SpaceBetween direction="horizontal" size="xs">
                    <Button onClick={() => copyText('DNS name', active.dnsName)}>
                      Copy DNS
                    </Button>
                    <Button onClick={() => copyText('ARN', active.loadBalancerArn)}>
                      Copy ARN
                    </Button>
                  </SpaceBetween>
                }
              >
                {active.name}
              </Header>
            }
          >
            <Tabs
              activeTabId={detailTab}
              onChange={({ detail }) => setDetailTab(detail.activeTabId)}
              tabs={[
                {
                  id: 'details',
                  label: 'Details',
                  content: (
                    <ColumnLayout columns={3} variant="text-grid">
                      <KeyValuePairs
                        items={[
                          { label: 'DNS name', value: <code>{active.dnsName}</code> },
                          { label: 'Type', value: active.type },
                          { label: 'Scheme', value: active.scheme },
                        ]}
                      />
                      <KeyValuePairs
                        items={[
                          {
                            label: 'State',
                            value: (
                              <StatusIndicator type={active.state === 'active' ? 'success' : 'in-progress'}>
                                {active.state}
                              </StatusIndicator>
                            ),
                          },
                          { label: 'VPC ID', value: <code>{active.vpcId || '-'}</code> },
                          { label: 'IP address type', value: active.ipAddressType || 'ipv4' },
                        ]}
                      />
                      <KeyValuePairs
                        items={[
                          {
                            label: 'Availability Zones',
                            value:
                              active.availabilityZones?.length > 0
                                ? active.availabilityZones
                                    .map((az) => `${az.zoneName} (${az.subnetId})`)
                                    .join(', ')
                                : '-',
                          },
                          {
                            label: 'Security groups',
                            value:
                              active.securityGroups?.length > 0
                                ? active.securityGroups.join(', ')
                                : '-',
                          },
                          { label: 'Created time', value: active.createdTime || '-' },
                        ]}
                      />
                    </ColumnLayout>
                  ),
                },
                {
                  id: 'listeners',
                  label: `Listeners (${listeners.length})`,
                  content: (
                    <Table
                      loading={listenersLoading}
                      loadingText="Loading listeners..."
                      header={
                        <Header
                          variant="h3"
                          actions={
                            <SpaceBetween direction="horizontal" size="xs">
                              <Button
                                iconName="refresh"
                                ariaLabel="Refresh listeners"
                                onClick={() => loadListeners(active.loadBalancerArn)}
                              />
                              <Button variant="primary" onClick={openCreateListenerModal}>
                                Create listener
                              </Button>
                            </SpaceBetween>
                          }
                        >
                          Listeners
                        </Header>
                      }
                      items={listeners}
                      columnDefinitions={[
                        { id: 'proto', header: 'Protocol', cell: (ls) => ls.protocol },
                        { id: 'port', header: 'Port', cell: (ls) => ls.port },
                        {
                          id: 'action',
                          header: 'Default action',
                          cell: (ls) => {
                            const act = ls.defaultActions?.[0];
                            if (!act) return '-';
                            return (
                              <span>
                                {act.type} →{' '}
                                <code style={{ fontSize: 12 }}>
                                  {act.targetGroupArn.split('/')[1] || act.targetGroupArn}
                                </code>
                              </span>
                            );
                          },
                        },
                        {
                          id: 'arn',
                          header: 'Listener ARN',
                          cell: (ls) => (
                            <span className="sim-arn-copy-cell">
                              <code className="sim-arn-ellipsis" title={ls.listenerArn}>
                                {ls.listenerArn}
                              </code>
                            </span>
                          ),
                        },
                        {
                          id: 'actions',
                          header: 'Actions',
                          width: 110,
                          cell: (ls) => (
                            <Button
                              variant="inline-link"
                              onClick={() => setDeleteListenerTarget(ls)}
                            >
                              Delete
                            </Button>
                          ),
                        },
                      ]}
                      empty="No listeners configured. Create a listener to forward traffic to a target group."
                    />
                  ),
                },
              ]}
            />
          </Container>
        )}
      </SpaceBetween>

      <Modal
        visible={listenerModalOpen}
        onDismiss={closeListenerModal}
        header={`Create listener on ${active?.name || ''}`}
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button onClick={closeListenerModal}>Cancel</Button>
              <Button
                variant="primary"
                loading={creatingListener}
                disabled={auxLoading || targetGroups.length === 0}
                onClick={handleCreateListener}
              >
                Add listener
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="m">
          <ColumnLayout columns={2}>
            <FormField label="Protocol">
              <Select
                selectedOption={
                  LISTENER_PROTOCOLS.find((o) => o.value === lsProtocol) || LISTENER_PROTOCOLS[0]
                }
                onChange={({ detail }) => setLsProtocol(detail.selectedOption.value || 'HTTP')}
                options={LISTENER_PROTOCOLS}
              />
            </FormField>
            <FormField label="Port">
              <Input
                type="number"
                value={lsPort}
                onChange={({ detail }) => setLsPort(detail.value)}
              />
            </FormField>
          </ColumnLayout>
          <FormField
            label="Default action — Forward to target group"
            description="Create a target group first if the list is empty."
          >
            <Select
              selectedOption={
                targetGroups
                  .map((tg) => ({
                    label: `${tg.name} (${tg.protocol}:${tg.port})`,
                    value: tg.targetGroupArn,
                    description: tg.vpcId,
                  }))
                  .find((o) => o.value === lsTargetGroupArn) || null
              }
              onChange={({ detail }) => setLsTargetGroupArn(detail.selectedOption.value || '')}
              options={targetGroups.map((tg) => ({
                label: `${tg.name} (${tg.protocol}:${tg.port})`,
                value: tg.targetGroupArn,
                description: tg.vpcId,
              }))}
              placeholder="Select a target group"
              empty="No target groups found in this region."
            />
          </FormField>
        </SpaceBetween>
      </Modal>

      <Modal
        visible={Boolean(deleteListenerTarget)}
        onDismiss={() => setDeleteListenerTarget(null)}
        header="Delete listener"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button onClick={() => setDeleteListenerTarget(null)}>Cancel</Button>
              <Button
                variant="primary"
                loading={deletingListener}
                onClick={handleDeleteListener}
              >
                Delete
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <Box>
          Delete listener{' '}
          <strong>
            {deleteListenerTarget?.protocol}:{deleteListenerTarget?.port}
          </strong>{' '}
          from <strong>{active?.name}</strong>?
        </Box>
      </Modal>

      <Modal
        visible={deleteOpen}
        onDismiss={() => setDeleteOpen(false)}
        header="Delete load balancer"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button onClick={() => setDeleteOpen(false)}>Cancel</Button>
              <Button variant="primary" loading={deleting} onClick={handleDeleteLb}>
                Delete
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <Box>
          Delete load balancer <strong>{active?.name}</strong> in <code>{region}</code>?
        </Box>
      </Modal>
    </ContentLayout>
  );
}
