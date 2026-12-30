import React, { Suspense, useEffect, useMemo, useRef, useState } from 'react';
import AppLayout from '@cloudscape-design/components/app-layout';
import ButtonDropdown from '@cloudscape-design/components/button-dropdown';
import Flashbar from '@cloudscape-design/components/flashbar';
import Modal from '@cloudscape-design/components/modal';
import SideNavigation, { SideNavigationProps } from '@cloudscape-design/components/side-navigation';
import SplitPanel from '@cloudscape-design/components/split-panel';
import Tabs from '@cloudscape-design/components/tabs';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Icon from '@cloudscape-design/components/icon';
import Spinner from '@cloudscape-design/components/spinner';
import SpaceBetween from '@cloudscape-design/components/space-between';
import { Mode } from '@cloudscape-design/global-styles';
import { useLocation, useNavigate } from 'react-router-dom';
import { api } from '../api/client';
import { REGIONS, SERVICE_CATALOG } from '../constants/services';
import { formatAccountId, useConsole } from '../state/ConsoleContext';
import LabChecklistPanel from './LabChecklistPanel';
import PolicyTracePanel from './PolicyTracePanel';
import ServiceIcon, { AWS_BRAND_MARK_DATA_URI, ServicesGridIcon } from './ServiceIcon';
import ServicesMenu from './ServicesMenu';
import SwitchRoleModal from './SwitchRoleModal';
import UnifiedSearch from './UnifiedSearch';

const CloudShellPanel = React.lazy(() => import('./CloudShellPanel'));

const BREADCRUMB_LABELS: Record<string, string> = {
  iam: 'IAM',
  users: 'IAM users',
  groups: 'IAM user groups',
  roles: 'Roles',
  policies: 'Policies',
  'identity-providers': 'Identity providers',
  'instance-profiles': 'Instance profiles',
  'mfa-devices': 'MFA devices',
  'credential-report': 'Credential report',
  'account-settings': 'Account settings',
  simulator: 'Policy Simulator',
  s3: 'Amazon S3',
  buckets: 'Buckets',
  'access-points': 'Access Points',
  'multi-region-access-points': 'Multi-Region Access Points',
  'storage-lens': 'Storage Lens',
  settings: 'Account and organization settings',
  vpc: 'VPC',
  dashboard: 'Dashboard',
  vpcs: 'Your VPCs',
  subnets: 'Subnets',
  'route-tables': 'Route tables',
  'internet-gateways': 'Internet gateways',
  'egress-only-igws': 'Egress-only internet gateways',
  'dhcp-options': 'DHCP option sets',
  'prefix-lists': 'Managed prefix lists',
  'nat-gateways': 'NAT gateways',
  peering: 'Peering connections',
  endpoints: 'Endpoints',
  'endpoint-services': 'Endpoint services',
  'customer-gateways': 'Customer gateways',
  'vpn-gateways': 'Virtual private gateways',
  'vpn-connections': 'Site-to-Site VPN connections',
  'transit-gateways': 'Transit gateways',
  'flow-logs': 'Flow logs',
  'security-groups': 'Security groups',
  'network-acls': 'Network ACLs',
  ec2: 'EC2',
  instances: 'Instances',
  'instance-types': 'Instance types',
  'launch-templates': 'Launch templates',
  launch: 'Launch instance',
  amis: 'AMIs',
  volumes: 'Volumes',
  'elastic-ips': 'Elastic IPs',
  'placement-groups': 'Placement groups',
  'key-pairs': 'Key pairs',
  'network-interfaces': 'Network interfaces',
  'load-balancers': 'Load balancers',
  'target-groups': 'Target groups',
  'auto-scaling-groups': 'Auto Scaling groups',
  kms: 'KMS',
  keys: 'Customer managed keys',
  cloudtrail: 'CloudTrail',
  trails: 'Trails',
  lambda: 'Lambda',
  functions: 'Functions',
  layers: 'Layers',
  'event-source-mappings': 'Event source mappings',
  dynamodb: 'DynamoDB',
  tables: 'Tables',
  items: 'Explore items',
  partiql: 'PartiQL editor',
  backups: 'Backups',
  apigateway: 'API Gateway',
  apis: 'APIs',
  sqs: 'Amazon SQS',
  queues: 'Queues',
  sns: 'Amazon SNS',
  topics: 'Topics',
  subscriptions: 'Subscriptions',
  mobile: 'Mobile',
  'push-notifications': 'Push notifications',
  eventbridge: 'Amazon EventBridge',
  rules: 'Rules',
  cloudwatch: 'CloudWatch',
  overview: 'Overview',
  dashboards: 'Dashboards',
  logs: 'Log groups',
  insights: 'Logs Insights',
  alarms: 'Alarms',
  metrics: 'Metrics',
  secretsmanager: 'Secrets Manager',
  create: 'Create',
  ssm: 'Systems Manager',
  parameters: 'Parameter Store',
  cloudformation: 'CloudFormation',
  stacks: 'Stacks',
  stacksets: 'StackSets',
  exports: 'Exports',
  route53: 'Route 53',
  'hosted-zones': 'Hosted zones',
  zones: 'Hosted zones',
  rds: 'Aurora and RDS',
  databases: 'Databases',
  'subnet-groups': 'Subnet groups',
  'parameter-groups': 'Parameter groups',
  proxies: 'Proxies',
  events: 'Events & subscriptions',
  ecr: 'ECR',
  repositories: 'Repositories',
  ecs: 'ECS',
  clusters: 'Clusters',
  'task-definitions': 'Task definitions',
  cognito: 'Amazon Cognito',
  'user-pools': 'User pools',
  billing: 'Billing and Cost Management',
  home: 'Home',
  bills: 'Bills',
  credits: 'Credits',
  payments: 'Payments',
  'cost-explorer': 'Cost Explorer',
  'anomaly-detection': 'Cost Anomaly Detection',
  'data-exports': 'Data Exports',
  budgets: 'Budgets',
  'cost-allocation-tags': 'Cost Allocation Tags',
  'cost-categories': 'Cost Categories',
  'cost-optimization-hub': 'Cost Optimization Hub',
  'savings-plans': 'Savings Plans',
  reservations: 'Reservations',
  'pricing-calculator': 'Pricing Calculator',
  preferences: 'Billing Preferences',
  scenarios: 'Practice Labs',
  snapshots: 'Snapshots & Reset',
  services: 'Services',
};

function safeDecodeURIComponent(value: string): string | null {
  try {
    const decoded = decodeURIComponent(value);
    if (decoded === '.' || decoded === '..' || decoded.includes('..') || decoded.includes('\\')) {
      return null;
    }
    return decoded;
  } catch {
    return null;
  }
}

function resolveServiceMeta(pathname: string): {
  id: string;
  label: string;
  category?: string;
  href: string;
  global: boolean;
} | null {
  if (pathname.startsWith('/iam/simulator')) {
    return {
      id: 'iam-simulator',
      label: 'Policy Simulator',
      category: 'Security, Identity, & Compliance',
      href: '/iam/simulator',
      global: true,
    };
  }
  if (pathname.startsWith('/iam')) {
    return {
      id: 'iam',
      label: 'IAM',
      category: 'Security, Identity, & Compliance',
      href: '/iam',
      global: true,
    };
  }
  if (pathname.startsWith('/s3')) {
    return { id: 's3', label: 'Amazon S3', category: 'Storage', href: '/s3/buckets', global: true };
  }
  if (pathname.startsWith('/vpc')) {
    return {
      id: 'vpc',
      label: 'VPC',
      category: 'Networking & Content Delivery',
      href: '/vpc/dashboard',
      global: false,
    };
  }
  if (pathname.startsWith('/ec2')) {
    return { id: 'ec2', label: 'EC2', category: 'Compute', href: '/ec2/dashboard', global: false };
  }
  if (pathname.startsWith('/kms')) {
    return {
      id: 'kms',
      label: 'KMS',
      category: 'Security, Identity, & Compliance',
      href: '/kms',
      global: false,
    };
  }
  if (pathname.startsWith('/cloudtrail')) {
    return {
      id: 'cloudtrail',
      label: 'CloudTrail',
      category: 'Management & Governance',
      href: '/cloudtrail',
      global: false,
    };
  }
  if (pathname.startsWith('/lambda')) {
    return { id: 'lambda', label: 'Lambda', category: 'Compute', href: '/lambda/functions', global: false };
  }
  if (pathname.startsWith('/dynamodb')) {
    return { id: 'dynamodb', label: 'DynamoDB', category: 'Database', href: '/dynamodb/dashboard', global: false };
  }
  if (pathname.startsWith('/apigateway')) {
    return {
      id: 'api-gateway',
      label: 'API Gateway',
      category: 'Networking & Content Delivery',
      href: '/apigateway/apis',
      global: false,
    };
  }
  if (pathname.startsWith('/sqs')) {
    return {
      id: 'sqs',
      label: 'Amazon SQS',
      category: 'Application Integration',
      href: '/sqs/queues',
      global: false,
    };
  }
  if (pathname.startsWith('/sns')) {
    return {
      id: 'sns',
      label: 'Amazon SNS',
      category: 'Application Integration',
      href: '/sns/dashboard',
      global: false,
    };
  }
  if (pathname.startsWith('/eventbridge')) {
    return {
      id: 'eventbridge',
      label: 'Amazon EventBridge',
      category: 'Application Integration',
      href: '/eventbridge',
      global: false,
    };
  }
  if (pathname.startsWith('/cloudwatch')) {
    return {
      id: 'cloudwatch',
      label: 'CloudWatch',
      category: 'Management & Governance',
      href: '/cloudwatch',
      global: false,
    };
  }
  if (pathname.startsWith('/secretsmanager')) {
    return {
      id: 'secrets-manager',
      label: 'Secrets Manager',
      category: 'Security, Identity, & Compliance',
      href: '/secretsmanager',
      global: false,
    };
  }
  if (pathname.startsWith('/ssm')) {
    return {
      id: 'ssm',
      label: 'Systems Manager',
      category: 'Management & Governance',
      href: '/ssm/parameters',
      global: false,
    };
  }
  if (pathname.startsWith('/cloudformation')) {
    return {
      id: 'cloudformation',
      label: 'CloudFormation',
      category: 'Management & Governance',
      href: '/cloudformation/stacks',
      global: false,
    };
  }
  if (pathname.startsWith('/route53')) {
    return {
      id: 'route53',
      label: 'Route 53',
      category: 'Networking & Content Delivery',
      href: '/route53/hosted-zones',
      global: true,
    };
  }
  if (pathname.startsWith('/rds')) {
    return {
      id: 'rds',
      label: 'Aurora and RDS',
      category: 'Database',
      href: '/rds/dashboard',
      global: false,
    };
  }
  if (pathname.startsWith('/ecr')) {
    return {
      id: 'ecr',
      label: 'ECR',
      category: 'Containers',
      href: '/ecr/repositories',
      global: false,
    };
  }
  if (pathname.startsWith('/ecs')) {
    return {
      id: 'ecs',
      label: 'ECS',
      category: 'Containers',
      href: '/ecs/clusters',
      global: false,
    };
  }
  if (pathname.startsWith('/cognito')) {
    return {
      id: 'cognito',
      label: 'Amazon Cognito',
      category: 'Security, Identity, & Compliance',
      href: '/cognito/user-pools',
      global: false,
    };
  }
  if (pathname.startsWith('/billing')) {
    return {
      id: 'billing',
      label: 'Billing and Cost Management',
      category: 'AWS Cost Management',
      href: '/billing',
      global: true,
    };
  }
  if (pathname.startsWith('/scenarios')) {
    return {
      id: 'scenarios',
      label: 'Practice Labs',
      category: 'Management & Governance',
      href: '/scenarios',
      global: true,
    };
  }
  if (pathname.startsWith('/snapshots')) {
    return {
      id: 'snapshots',
      label: 'Snapshots & Reset',
      category: 'Management & Governance',
      href: '/snapshots',
      global: true,
    };
  }
  if (pathname.startsWith('/services/')) {
    const svcId = pathname.split('/')[2];
    const found = SERVICE_CATALOG.find((s) => s.id === svcId);
    if (found) {
      return {
        id: found.id,
        label: found.name,
        category: found.category,
        href: found.href,
        global: Boolean(found.global),
      };
    }
  }
  return null;
}

function TerminalPromptIcon({ size = 16 }: { size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 16 16"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.6"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d="M3 4.5L6.8 8L3 11.5" />
      <path d="M8.5 11.5H13" />
    </svg>
  );
}

function SidebarToggleIcon({ size = 16 }: { size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 16 16"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.5"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <rect x="2" y="2.5" width="12" height="11" rx="1.8" />
      <line x1="6" y1="2.5" x2="6" y2="13.5" />
    </svg>
  );
}

function BellTraceIcon({ size = 16 }: { size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 16 16"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.5"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d="M8 2.2a3.8 3.8 0 0 0-3.8 3.8c0 2.8-1.2 4.1-1.6 4.7a.5.5 0 0 0 .4.8h10a.5.5 0 0 0 .4-.8c-.4-.6-1.6-1.9-1.6-4.7A3.8 3.8 0 0 0 8 2.2z" />
      <path d="M6.4 12.8a1.8 1.8 0 0 0 3.2 0" />
    </svg>
  );
}

function ThemeToggleIcon({ isDark, size = 16 }: { isDark: boolean; size?: number }) {
  if (isDark) {
    return (
      <svg
        width={size}
        height={size}
        viewBox="0 0 16 16"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeLinejoin="round"
        aria-hidden="true"
      >
        <circle cx="8" cy="8" r="3" />
        <path d="M8 1.5v1.6M8 12.9v1.6M1.5 8h1.6M12.9 8h1.6M3.4 3.4l1.1 1.1M11.5 11.5l1.1 1.1M12.6 3.4l-1.1 1.1M4.5 11.5l-1.1 1.1" />
      </svg>
    );
  }
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 16 16"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.5"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d="M13.2 9.9A5.5 5.5 0 0 1 6.1 2.8a5.6 5.6 0 1 0 7.1 7.1z" />
    </svg>
  );
}

export default function ConsoleShell({ children }: { children: React.ReactNode }) {
  const navigate = useNavigate();
  const location = useLocation();
  const {
    mode,
    toggleMode,
    region,
    setRegion,
    accountId,
    activePrincipal,
    resetPrincipalToRoot,
    recordServiceVisit,
    servicesMenuOpen,
    setServicesMenuOpen,
    switchModalOpen,
    setSwitchModalOpen,
    cliModalOpen,
    setCliModalOpen,
    flashItems,
    addFlash,
    splitPanelOpen,
    setSplitPanelOpen,
    splitPanelTab,
    setSplitPanelTab,
    activeScenario,
    refreshActiveScenario,
    bumpRefresh,
    cliSnippet,
  } = useConsole();

  const [navOpen, setNavOpen] = useState(true);
  const [iamNavFilter, setIamNavFilter] = useState('');
  const topNavRef = useRef<HTMLDivElement | null>(null);
  const [headerHeight, setHeaderHeight] = useState(80);

  useEffect(() => {
    const el = topNavRef.current;
    if (!el) return;
    const measure = () => setHeaderHeight(Math.round(el.getBoundingClientRect().height));
    measure();
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    window.addEventListener('resize', measure);
    return () => {
      ro.disconnect();
      window.removeEventListener('resize', measure);
    };
  }, []);

  const serviceMeta = useMemo(() => resolveServiceMeta(location.pathname), [location.pathname]);

  useEffect(() => {
    if (serviceMeta) {
      recordServiceVisit(serviceMeta.id);
    }
    setServicesMenuOpen(false);
  }, [location.pathname, serviceMeta, recordServiceVisit, setServicesMenuOpen]);

  const isIamRoute = location.pathname.startsWith('/iam');
  const isGlobalRoute = useMemo(() => {
    const p = location.pathname;
    return (
      p.startsWith('/iam') ||
      p.startsWith('/s3') ||
      p.startsWith('/route53') ||
      p.startsWith('/billing')
    );
  }, [location.pathname]);

  const formattedAccountId = useMemo(() => formatAccountId(accountId), [accountId]);

  const sideNavItems: SideNavigationProps.Item[] = useMemo(() => {
    const p = location.pathname;
    if (p.startsWith('/iam')) {
      const q = iamNavFilter.trim().toLowerCase();
      const match = (text: string) => !q || text.toLowerCase().includes(q);
      const items: SideNavigationProps.Item[] = [];
      if (match('Dashboard') || match('IAM Dashboard')) {
        items.push({ type: 'link', text: 'Dashboard', href: '/iam' });
      }
      const accessItems: SideNavigationProps.Link[] = (
        [
          { type: 'link' as const, text: 'IAM user groups', href: '/iam/groups' },
          { type: 'link' as const, text: 'Users', href: '/iam/users' },
          { type: 'link' as const, text: 'Roles', href: '/iam/roles' },
          { type: 'link' as const, text: 'Policies', href: '/iam/policies' },
          { type: 'link' as const, text: 'Identity providers', href: '/iam/identity-providers' },
          { type: 'link' as const, text: 'Instance profiles', href: '/iam/instance-profiles' },
          { type: 'link' as const, text: 'MFA devices', href: '/iam/mfa-devices' },
        ] satisfies SideNavigationProps.Link[]
      ).filter((item) => match(item.text));
      if (accessItems.length > 0) {
        if (items.length > 0) items.push({ type: 'divider' });
        items.push({
          type: 'section',
          text: 'Access management',
          items: accessItems,
        });
      }
      const reportItems: SideNavigationProps.Link[] = (
        [
          { type: 'link' as const, text: 'Credential report', href: '/iam/credential-report' },
        ] satisfies SideNavigationProps.Link[]
      ).filter((item) => match(item.text));
      if (reportItems.length > 0) {
        items.push({
          type: 'section',
          text: 'Access reports',
          items: reportItems,
        });
      }
      const settingsItems: SideNavigationProps.Link[] = (
        [
          { type: 'link' as const, text: 'Account settings', href: '/iam/account-settings' },
        ] satisfies SideNavigationProps.Link[]
      ).filter((item) => match(item.text));
      if (settingsItems.length > 0) {
        items.push({
          type: 'section',
          text: 'Account settings',
          items: settingsItems,
        });
      }
      const toolItems: SideNavigationProps.Link[] = (
        [{ type: 'link' as const, text: 'Policy simulator', href: '/iam/simulator' }] satisfies SideNavigationProps.Link[]
      ).filter((item) => match(item.text));
      if (toolItems.length > 0) {
        items.push({
          type: 'section',
          text: 'Tools',
          items: toolItems,
        });
      }
      return items;
    }
    if (p.startsWith('/s3')) {
      return [
        {
          type: 'section',
          text: 'Buckets',
          items: [{ type: 'link', text: 'General purpose buckets', href: '/s3/buckets' }],
        },
        {
          type: 'section',
          text: 'Access management and security',
          items: [
            { type: 'link', text: 'Access Points', href: '/s3/access-points' },
            {
              type: 'link',
              text: 'Multi-Region Access Points',
              href: '/s3/multi-region-access-points',
            },
            {
              type: 'link',
              text: 'Block Public Access settings for this account',
              href: '/s3/settings',
            },
          ],
        },
        {
          type: 'section',
          text: 'Storage management and insights',
          items: [{ type: 'link', text: 'Storage Lens', href: '/s3/storage-lens' }],
        },
        { type: 'divider' },
        {
          type: 'section',
          text: 'Related services',
          items: [
            { type: 'link', text: 'CloudTrail', href: '/cloudtrail' },
            { type: 'link', text: 'IAM', href: '/iam' },
          ],
        },
      ];
    }
    if (p.startsWith('/vpc')) {
      return [
        { type: 'link', text: 'VPC dashboard', href: '/vpc/dashboard' },
        { type: 'divider' },
        {
          type: 'section',
          text: 'Virtual private cloud',
          items: [
            { type: 'link', text: 'Your VPCs', href: '/vpc/vpcs' },
            { type: 'link', text: 'Subnets', href: '/vpc/subnets' },
            { type: 'link', text: 'Route tables', href: '/vpc/route-tables' },
            { type: 'link', text: 'Internet gateways', href: '/vpc/internet-gateways' },
            { type: 'link', text: 'Egress-only internet gateways', href: '/vpc/egress-only-igws' },
            { type: 'link', text: 'DHCP option sets', href: '/vpc/dhcp-options' },
            { type: 'link', text: 'Elastic IPs', href: '/ec2/elastic-ips' },
            { type: 'link', text: 'Managed prefix lists', href: '/vpc/prefix-lists' },
            { type: 'link', text: 'NAT gateways', href: '/vpc/nat-gateways' },
            { type: 'link', text: 'Peering connections', href: '/vpc/peering' },
          ],
        },
        {
          type: 'section',
          text: 'Security',
          items: [
            { type: 'link', text: 'Network ACLs', href: '/vpc/network-acls' },
            { type: 'link', text: 'Security groups', href: '/vpc/security-groups' },
          ],
        },
        {
          type: 'section',
          text: 'PrivateLink and Lattice',
          items: [
            { type: 'link', text: 'Endpoints', href: '/vpc/endpoints' },
            { type: 'link', text: 'Endpoint services', href: '/vpc/endpoint-services' },
          ],
        },
        {
          type: 'section',
          text: 'Virtual private network (VPN)',
          items: [
            { type: 'link', text: 'Customer gateways', href: '/vpc/customer-gateways' },
            { type: 'link', text: 'Virtual private gateways', href: '/vpc/vpn-gateways' },
            { type: 'link', text: 'Site-to-Site VPN connections', href: '/vpc/vpn-connections' },
          ],
        },
        {
          type: 'section',
          text: 'Transit gateways',
          items: [{ type: 'link', text: 'Transit gateways', href: '/vpc/transit-gateways' }],
        },
        {
          type: 'section',
          text: 'Observability',
          items: [{ type: 'link', text: 'Flow logs', href: '/vpc/flow-logs' }],
        },
      ];
    }
    if (p.startsWith('/ec2')) {
      return [
        { type: 'link', text: 'Dashboard', href: '/ec2/dashboard' },
        { type: 'divider' },
        {
          type: 'section',
          text: 'Instances',
          items: [
            { type: 'link', text: 'Instances', href: '/ec2/instances' },
            { type: 'link', text: 'Instance types', href: '/ec2/instance-types' },
            { type: 'link', text: 'Launch templates', href: '/ec2/launch-templates' },
            { type: 'link', text: 'Launch instance', href: '/ec2/launch' },
          ],
        },
        {
          type: 'section',
          text: 'Images',
          items: [{ type: 'link', text: 'AMIs', href: '/ec2/amis' }],
        },
        {
          type: 'section',
          text: 'Elastic Block Store',
          items: [
            { type: 'link', text: 'Volumes', href: '/ec2/volumes' },
            { type: 'link', text: 'Snapshots', href: '/ec2/snapshots' },
          ],
        },
        {
          type: 'section',
          text: 'Network & Security',
          items: [
            { type: 'link', text: 'Security groups', href: '/vpc/security-groups' },
            { type: 'link', text: 'Elastic IPs', href: '/ec2/elastic-ips' },
            { type: 'link', text: 'Placement groups', href: '/ec2/placement-groups' },
            { type: 'link', text: 'Key pairs', href: '/ec2/key-pairs' },
            { type: 'link', text: 'Network interfaces', href: '/ec2/network-interfaces' },
          ],
        },
        {
          type: 'section',
          text: 'Load Balancing',
          items: [
            { type: 'link', text: 'Load balancers', href: '/ec2/load-balancers' },
            { type: 'link', text: 'Target groups', href: '/ec2/target-groups' },
          ],
        },
        {
          type: 'section',
          text: 'Auto Scaling',
          items: [
            { type: 'link', text: 'Auto Scaling groups', href: '/ec2/auto-scaling-groups' },
          ],
        },
      ];
    }
    if (p.startsWith('/kms')) {
      return [
        {
          type: 'section',
          text: 'Keys',
          items: [{ type: 'link', text: 'Customer managed keys', href: '/kms' }],
        },
        {
          type: 'section',
          text: 'Tools',
          items: [{ type: 'link', text: 'Policy simulator', href: '/iam/simulator' }],
        },
      ];
    }
    if (p.startsWith('/cloudtrail')) {
      return [
        {
          type: 'section',
          text: 'CloudTrail',
          items: [
            { type: 'link', text: 'Event history', href: '/cloudtrail' },
            { type: 'link', text: 'Trails', href: '/cloudtrail/trails' },
          ],
        },
      ];
    }
    if (p.startsWith('/lambda')) {
      return [
        { type: 'link', text: 'Dashboard', href: '/lambda/dashboard' },
        { type: 'link', text: 'Functions', href: '/lambda/functions' },
        { type: 'divider' },
        {
          type: 'section',
          text: 'Additional resources',
          items: [
            { type: 'link', text: 'Layers', href: '/lambda/layers' },
            { type: 'link', text: 'Event source mappings', href: '/lambda/event-source-mappings' },
          ],
        },
      ];
    }
    if (p.startsWith('/dynamodb')) {
      return [
        { type: 'link', text: 'Dashboard', href: '/dynamodb/dashboard' },
        { type: 'link', text: 'Tables', href: '/dynamodb/tables' },
        { type: 'link', text: 'Explore items', href: '/dynamodb/items' },
        { type: 'link', text: 'PartiQL editor', href: '/dynamodb/partiql' },
        { type: 'link', text: 'Backups', href: '/dynamodb/backups' },
      ];
    }
    if (p.startsWith('/apigateway')) {
      return [
        {
          type: 'section',
          text: 'API Gateway',
          items: [{ type: 'link', text: 'APIs', href: '/apigateway/apis' }],
        },
      ];
    }
    if (p.startsWith('/sqs')) {
      return [
        {
          type: 'section',
          text: 'Simple Queue Service',
          items: [{ type: 'link', text: 'Queues', href: '/sqs/queues' }],
        },
      ];
    }
    if (p.startsWith('/sns')) {
      return [
        { type: 'link', text: 'Dashboard', href: '/sns/dashboard' },
        { type: 'link', text: 'Topics', href: '/sns/topics' },
        { type: 'link', text: 'Subscriptions', href: '/sns/subscriptions' },
        {
          type: 'section',
          text: 'Mobile',
          items: [
            { type: 'link', text: 'Push notifications', href: '/sns/mobile/push-notifications' },
          ],
        },
      ];
    }
    if (p.startsWith('/eventbridge')) {
      return [
        {
          type: 'section',
          text: 'Buses',
          items: [
            { type: 'link', text: 'Event buses', href: '/eventbridge' },
            { type: 'link', text: 'Rules', href: '/eventbridge/rules' },
          ],
        },
      ];
    }
    if (p.startsWith('/cloudwatch')) {
      return [
        { type: 'link', text: 'Overview', href: '/cloudwatch' },
        { type: 'link', text: 'Dashboards', href: '/cloudwatch/dashboards' },
        { type: 'link', text: 'Alarms', href: '/cloudwatch/alarms' },
        { type: 'link', text: 'Metrics', href: '/cloudwatch/metrics' },
        {
          type: 'section',
          text: 'Logs',
          items: [
            { type: 'link', text: 'Log groups', href: '/cloudwatch/logs' },
            { type: 'link', text: 'Logs Insights', href: '/cloudwatch/logs/insights' },
          ],
        },
      ];
    }
    if (p.startsWith('/secretsmanager')) {
      return [
        {
          type: 'section',
          text: 'Secrets Manager',
          items: [
            { type: 'link', text: 'Secrets', href: '/secretsmanager' },
            { type: 'link', text: 'Store a new secret', href: '/secretsmanager/create' },
          ],
        },
      ];
    }
    if (p.startsWith('/ssm')) {
      return [
        {
          type: 'section',
          text: 'Application Management',
          items: [{ type: 'link', text: 'Parameter Store', href: '/ssm/parameters' }],
        },
      ];
    }
    if (p.startsWith('/cloudformation')) {
      return [
        {
          type: 'section',
          text: 'CloudFormation',
          items: [
            { type: 'link', text: 'Stacks', href: '/cloudformation/stacks' },
            { type: 'link', text: 'StackSets', href: '/cloudformation/stacksets' },
            { type: 'link', text: 'Exports', href: '/cloudformation/exports' },
          ],
        },
      ];
    }
    if (p.startsWith('/route53')) {
      return [
        {
          type: 'section',
          text: 'DNS management',
          items: [{ type: 'link', text: 'Hosted zones', href: '/route53/hosted-zones' }],
        },
      ];
    }
    if (p.startsWith('/rds')) {
      return [
        { type: 'link', text: 'Dashboard', href: '/rds/dashboard' },
        { type: 'link', text: 'Databases', href: '/rds/databases' },
        { type: 'link', text: 'Snapshots', href: '/rds/snapshots' },
        { type: 'link', text: 'Proxies', href: '/rds/proxies' },
        { type: 'divider' },
        { type: 'link', text: 'Subnet groups', href: '/rds/subnet-groups' },
        { type: 'link', text: 'Parameter groups', href: '/rds/parameter-groups' },
        { type: 'link', text: 'Events & subscriptions', href: '/rds/events' },
      ];
    }
    if (p.startsWith('/ecr')) {
      return [
        {
          type: 'section',
          text: 'Amazon ECR',
          items: [{ type: 'link', text: 'Repositories', href: '/ecr/repositories' }],
        },
      ];
    }
    if (p.startsWith('/ecs')) {
      return [
        {
          type: 'section',
          text: 'Amazon ECS',
          items: [
            { type: 'link', text: 'Clusters', href: '/ecs/clusters' },
            { type: 'link', text: 'Task definitions', href: '/ecs/task-definitions' },
          ],
        },
      ];
    }
    if (p.startsWith('/cognito')) {
      return [
        {
          type: 'section',
          text: 'Amazon Cognito',
          items: [{ type: 'link', text: 'User pools', href: '/cognito/user-pools' }],
        },
      ];
    }
    if (p.startsWith('/billing')) {
      return [
        { type: 'link', text: 'Home', href: '/billing' },
        { type: 'link', text: 'Dashboards', href: '/billing/dashboards' },
        {
          type: 'section',
          text: 'Billing and Payments',
          items: [
            { type: 'link', text: 'Bills', href: '/billing/bills' },
            { type: 'link', text: 'Credits', href: '/billing/credits' },
            { type: 'link', text: 'Payments', href: '/billing/payments' },
          ],
        },
        {
          type: 'section',
          text: 'Cost and Usage Analysis',
          items: [
            { type: 'link', text: 'Cost Explorer', href: '/billing/cost-explorer' },
            {
              type: 'link',
              text: 'Cost Anomaly Detection',
              href: '/billing/anomaly-detection',
            },
            { type: 'link', text: 'Data Exports', href: '/billing/data-exports' },
          ],
        },
        {
          type: 'section',
          text: 'Cost Organization',
          items: [
            { type: 'link', text: 'Budgets', href: '/billing/budgets' },
            {
              type: 'link',
              text: 'Cost Allocation Tags',
              href: '/billing/cost-allocation-tags',
            },
            { type: 'link', text: 'Cost Categories', href: '/billing/cost-categories' },
          ],
        },
        {
          type: 'section',
          text: 'Savings and Commitments',
          items: [
            {
              type: 'link',
              text: 'Cost Optimization Hub',
              href: '/billing/cost-optimization-hub',
            },
            { type: 'link', text: 'Savings Plans', href: '/billing/savings-plans' },
            { type: 'link', text: 'Reservations', href: '/billing/reservations' },
            { type: 'link', text: 'Pricing Calculator', href: '/billing/pricing-calculator' },
          ],
        },
        {
          type: 'section',
          text: 'Preferences and Settings',
          items: [{ type: 'link', text: 'Billing Preferences', href: '/billing/preferences' }],
        },
      ];
    }
    return [
      { type: 'link', text: 'Console Home', href: '/' },
      { type: 'divider' },
      {
        type: 'section',
        text: 'Core & Security Services',
        items: [
          { type: 'link', text: 'IAM', href: '/iam' },
          { type: 'link', text: 'IAM Policy Simulator', href: '/iam/simulator' },
          { type: 'link', text: 'S3', href: '/s3/buckets' },
          { type: 'link', text: 'VPC', href: '/vpc/vpcs' },
          { type: 'link', text: 'EC2', href: '/ec2/instances' },
          { type: 'link', text: 'KMS', href: '/kms' },
          { type: 'link', text: 'CloudTrail', href: '/cloudtrail' },
        ],
      },
      {
        type: 'section',
        text: 'Serverless & Messaging',
        items: [
          { type: 'link', text: 'Lambda', href: '/lambda/functions' },
          { type: 'link', text: 'DynamoDB', href: '/dynamodb/dashboard' },
          { type: 'link', text: 'API Gateway', href: '/apigateway/apis' },
          { type: 'link', text: 'SQS', href: '/sqs/queues' },
          { type: 'link', text: 'SNS', href: '/sns/dashboard' },
          { type: 'link', text: 'EventBridge', href: '/eventbridge' },
        ],
      },
      {
        type: 'section',
        text: 'Observability, Config & IaC',
        items: [
          { type: 'link', text: 'CloudWatch', href: '/cloudwatch' },
          { type: 'link', text: 'Secrets Manager', href: '/secretsmanager' },
          { type: 'link', text: 'Parameter Store', href: '/ssm/parameters' },
          { type: 'link', text: 'CloudFormation', href: '/cloudformation/stacks' },
        ],
      },
      {
        type: 'section',
        text: 'Networking, Databases & Containers',
        items: [
          { type: 'link', text: 'Route 53', href: '/route53/hosted-zones' },
          { type: 'link', text: 'RDS', href: '/rds/databases' },
          { type: 'link', text: 'ECR', href: '/ecr/repositories' },
          { type: 'link', text: 'ECS', href: '/ecs/clusters' },
          { type: 'link', text: 'Amazon Cognito', href: '/cognito/user-pools' },
          { type: 'link', text: 'Billing and Cost Management', href: '/billing' },
        ],
      },
      {
        type: 'section',
        text: 'Simulator Tools',
        items: [
          { type: 'link', text: 'Practice Labs', href: '/scenarios' },
          { type: 'link', text: 'Snapshots & Reset', href: '/snapshots' },
        ],
      },
    ];
  }, [location.pathname, iamNavFilter]);

  const breadcrumbs = useMemo(() => {
    const parts = location.pathname.split('/').filter(Boolean);
    if (parts.length === 0) {
      return [{ text: 'Console Home', href: '/' }];
    }
    // Collapse nested ECR repository paths (e.g. /ecr/repositories/team/app)
    if (parts[0] === 'ecr' && parts[1] === 'repositories' && parts.length > 2) {
      const decodedSegments = parts.slice(2).map((p) => safeDecodeURIComponent(p));
      const repoName = decodedSegments.every((s): s is string => Boolean(s))
        ? decodedSegments.join('/')
        : 'Invalid repository path';
      return [
        { text: 'ECR', href: '/ecr/repositories' },
        { text: 'Repositories', href: '/ecr/repositories' },
        { text: repoName, href: location.pathname },
      ];
    }
    const items: { text: string; href: string }[] = [];
    let acc = '';
    parts.forEach((part, idx) => {
      acc += `/${part}`;
      const decoded = safeDecodeURIComponent(part) ?? part;
      let label = BREADCRUMB_LABELS[decoded] || decoded;
      if (idx === 1 && (parts[0] === 'rds' || parts[0] === 'ec2') && decoded === 'snapshots') {
        label = 'Snapshots';
      }
      if (idx === 2 && decoded === 'create') {
        if (parts[0] === 'iam' && parts[1] === 'users') label = 'Create user';
        else if (parts[0] === 'iam' && parts[1] === 'groups') label = 'Create user group';
        else if (parts[0] === 'iam' && parts[1] === 'roles') label = 'Create role';
        else if (parts[0] === 'iam' && parts[1] === 'policies') label = 'Create policy';
        else if (parts[0] === 's3' && parts[1] === 'buckets') label = 'Create bucket';
        else if (parts[0] === 's3' && parts[1] === 'access-points') label = 'Create access point';
        else if (parts[0] === 's3' && parts[1] === 'multi-region-access-points')
          label = 'Create Multi-Region Access Point';
        else if (parts[0] === 's3' && parts[1] === 'storage-lens')
          label = 'Create Storage Lens dashboard';
        else if (parts[0] === 'kms' && parts[1] === 'keys') label = 'Create key';
        else if (parts[0] === 'lambda' && parts[1] === 'functions') label = 'Create function';
        else if (parts[0] === 'lambda' && parts[1] === 'layers') label = 'Create layer';
        else if (parts[0] === 'lambda' && parts[1] === 'event-source-mappings')
          label = 'Create event source mapping';
        else if (parts[0] === 'ec2' && parts[1] === 'load-balancers')
          label = 'Compare and select load balancer type';
        else if (parts[0] === 'ec2' && parts[1] === 'volumes') label = 'Create volume';
        else if (parts[0] === 'ec2' && parts[1] === 'snapshots') label = 'Create snapshot';
        else if (parts[0] === 'ec2' && parts[1] === 'key-pairs') label = 'Create key pair';
        else if (parts[0] === 'ec2' && parts[1] === 'network-interfaces')
          label = 'Create network interface';
        else if (parts[0] === 'ec2' && parts[1] === 'launch-templates')
          label = 'Create launch template';
        else if (parts[0] === 'ec2' && parts[1] === 'target-groups') label = 'Create target group';
        else if (parts[0] === 'ec2' && parts[1] === 'auto-scaling-groups')
          label = 'Create Auto Scaling group';
        else if (parts[0] === 'vpc' && parts[1] === 'vpcs') label = 'Create VPC';
        else if (parts[0] === 'vpc' && parts[1] === 'subnets') label = 'Create subnet';
        else if (parts[0] === 'vpc' && parts[1] === 'route-tables') label = 'Create route table';
        else if (parts[0] === 'vpc' && parts[1] === 'nat-gateways') label = 'Create NAT gateway';
        else if (parts[0] === 'vpc' && parts[1] === 'security-groups')
          label = 'Create security group';
        else if (parts[0] === 'vpc' && parts[1] === 'network-acls') label = 'Create network ACL';
        else if (parts[0] === 'vpc' && parts[1] === 'endpoints') label = 'Create endpoint';
        else if (parts[0] === 'vpc' && parts[1] === 'transit-gateways')
          label = 'Create transit gateway';
        else if (parts[0] === 'vpc' && parts[1] === 'peering') label = 'Create peering connection';
        else if (parts[0] === 'vpc' && parts[1] === 'flow-logs') label = 'Create flow log';
        else if (parts[0] === 'vpc' && parts[1] === 'vpn-connections')
          label = 'Create VPN connection';
        else if (parts[0] === 'cloudwatch' && parts[1] === 'alarms') label = 'Create alarm';
        else if (parts[0] === 'cloudwatch' && parts[1] === 'logs') label = 'Create log group';
        else if (parts[0] === 'cloudtrail' && parts[1] === 'trails') label = 'Create trail';
        else if (parts[0] === 'sqs' && parts[1] === 'queues') label = 'Create queue';
        else if (parts[0] === 'sns' && parts[1] === 'topics') label = 'Create topic';
        else if (parts[0] === 'dynamodb' && parts[1] === 'tables') label = 'Create table';
        else if (parts[0] === 'rds' && parts[1] === 'databases') label = 'Create database';
        else if (parts[0] === 'rds' && parts[1] === 'snapshots') label = 'Take DB snapshot';
        else if (parts[0] === 'rds' && parts[1] === 'subnet-groups')
          label = 'Create DB subnet group';
        else if (parts[0] === 'rds' && parts[1] === 'parameter-groups')
          label = 'Create parameter group';
        else if (parts[0] === 'rds' && parts[1] === 'proxies') label = 'Create proxy';
        else if (parts[0] === 'route53' && parts[1] === 'hosted-zones')
          label = 'Create hosted zone';
        else if (parts[0] === 'apigateway' && parts[1] === 'apis') label = 'Create REST API';
        else if (parts[0] === 'eventbridge' && parts[1] === 'rules') label = 'Create rule';
        else if (parts[0] === 'cloudformation' && parts[1] === 'stacksets')
          label = 'Create StackSet';
        else if (parts[0] === 'cognito' && parts[1] === 'user-pools') label = 'Create user pool';
        else if (parts[0] === 'ecr' && parts[1] === 'repositories') label = 'Create repository';
        else if (parts[0] === 'ecs' && parts[1] === 'clusters') label = 'Create cluster';
        else if (parts[0] === 'ssm' && parts[1] === 'parameters') label = 'Create parameter';
        else if (parts[0] === 'billing' && parts[1] === 'budgets') label = 'Create budget';
      }
      if (idx === 1 && parts[0] === 'services') {
        const svc = SERVICE_CATALOG.find((s) => s.id === decoded);
        if (svc) label = svc.name;
      }
      items.push({ text: label, href: parts[0] === 'kms' && decoded === 'keys' ? '/kms' : acc });
    });
    if (parts.length === 1) {
      if (parts[0] === 'iam') items.push({ text: 'Dashboard', href: '/iam' });
      else if (parts[0] === 'ec2') items.push({ text: 'Dashboard', href: '/ec2/dashboard' });
      else if (parts[0] === 'vpc') items.push({ text: 'Dashboard', href: '/vpc/dashboard' });
      else if (parts[0] === 'kms') items.push({ text: 'Customer managed keys', href: '/kms' });
      else if (parts[0] === 'cloudtrail') items.push({ text: 'Event history', href: '/cloudtrail' });
      else if (parts[0] === 'eventbridge') items.push({ text: 'Event buses', href: '/eventbridge' });
      else if (parts[0] === 'cloudwatch') items.push({ text: 'Overview', href: '/cloudwatch' });
      else if (parts[0] === 'secretsmanager') items.push({ text: 'Secrets', href: '/secretsmanager' });
      else if (parts[0] === 'rds') items.push({ text: 'Dashboard', href: '/rds/dashboard' });
      else if (parts[0] === 'sns') items.push({ text: 'Dashboard', href: '/sns/dashboard' });
      else if (parts[0] === 'dynamodb') items.push({ text: 'Dashboard', href: '/dynamodb/dashboard' });
      else if (parts[0] === 'billing') items.push({ text: 'Home', href: '/billing' });
    }
    return items;
  }, [location.pathname]);

  const handleResetEnv = async () => {
    try {
      await api.post('/api/reset', { seed: true, keepSnapshots: true });
      resetPrincipalToRoot();
      await refreshActiveScenario();
      bumpRefresh();
      addFlash({
        type: 'success',
        header: 'Environment Reset',
        content: 'Moto state and SQLite audit tables reset cleanly to the baseline seed.',
      });
    } catch (e: any) {
      addFlash({ type: 'error', header: 'Reset failed', content: e.message });
    }
  };

  const regionObj = REGIONS.find((r) => r.code === region);
  const regionCode = regionObj?.code || region;
  const regionFriendlyName = regionObj?.name || regionCode;
  const regionDisplayLabel = isGlobalRoute ? 'Global' : regionFriendlyName;
  const regionDescription = isGlobalRoute
    ? `Global service (regional context: ${regionCode})`
    : `Active region: ${regionCode}`;

  const toggleSplitTab = (tab: 'cloudshell' | 'trace' | 'lab') => {
    setServicesMenuOpen(false);
    if (splitPanelOpen && splitPanelTab === tab) {
      setSplitPanelOpen(false);
    } else {
      setSplitPanelTab(tab);
      setSplitPanelOpen(true);
    }
  };

  return (
    <div className="sim-shell-root">
      <div id="sim-top-nav" ref={topNavRef} className="sim-chrome-header">
        {/* Row 1: Compact Single Global Top Bar (~44px, #0f0f0f) */}
        <header className="sim-topbar" aria-label="Global console navigation">
          <div className="sim-topbar-left">
            <a
              href="/"
              className="sim-brand-link"
              onClick={(e) => {
                e.preventDefault();
                setServicesMenuOpen(false);
                navigate('/');
              }}
            >
              <img
                src={AWS_BRAND_MARK_DATA_URI}
                alt="AWS Console Local Simulator"
                className="sim-brand-logo"
              />
              <span className="sim-brand-title">AWS Console</span>
              <span className="sim-sim-tag">SIM</span>
            </a>

            <button
              type="button"
              className={`sim-services-icon-btn ${servicesMenuOpen ? 'is-open' : ''}`}
              aria-expanded={servicesMenuOpen}
              aria-haspopup="dialog"
              aria-label="Services"
              title="All services"
              onClick={() => setServicesMenuOpen(!servicesMenuOpen)}
            >
              <ServicesGridIcon size={16} />
              <span className="sim-services-btn-label">Services</span>
            </button>

            <UnifiedSearch />
          </div>

          <div className="sim-topbar-right">
            <button
              type="button"
              className={`sim-topbar-icon-btn ${
                splitPanelOpen && splitPanelTab === 'cloudshell' ? 'is-active' : ''
              }`}
              aria-label="Toggle CloudShell"
              title="CloudShell"
              onClick={() => toggleSplitTab('cloudshell')}
            >
              <TerminalPromptIcon size={16} />
            </button>

            <button
              type="button"
              className={`sim-topbar-icon-btn ${
                splitPanelOpen && splitPanelTab === 'trace' ? 'is-active' : ''
              }`}
              aria-label="Toggle IAM Decision Trace"
              title="IAM Decision Trace"
              onClick={() => toggleSplitTab('trace')}
            >
              <BellTraceIcon size={16} />
            </button>

            <button
              type="button"
              className="sim-topbar-icon-btn"
              aria-label="Toggle dark or light mode"
              title={mode === Mode.Dark ? 'Switch to Light mode' : 'Switch to Dark mode'}
              onClick={toggleMode}
            >
              <ThemeToggleIcon isDark={mode === Mode.Dark} size={16} />
            </button>

            <div className="sim-topbar-divider" aria-hidden="true" />

            <div className="sim-region-dropdown-wrap" title={regionDescription}>
              <ButtonDropdown
                variant="normal"
                expandToViewport
                ariaLabel="Region selector"
                onItemClick={({ detail }) => {
                  setRegion(detail.id);
                  addFlash({
                    type: 'info',
                    header: 'Region Changed',
                    content: `Active region switched to ${detail.id}. Global services (IAM, S3 namespace, Route 53) stay shared.`,
                  });
                }}
                items={REGIONS.map((r) => ({
                  id: r.code,
                  text: `${r.name} (${r.code})`,
                  disabled: r.code === region,
                }))}
              >
                <span className="sim-region-label">
                  <span>{regionDisplayLabel}</span>
                  <span className="sim-caret" aria-hidden="true">▾</span>
                </span>
              </ButtonDropdown>
            </div>

            <div className="sim-account-dropdown-wrap">
              <ButtonDropdown
                variant="normal"
                expandToViewport
                ariaLabel="Account menu"
                onItemClick={({ detail }) => {
                  setServicesMenuOpen(false);
                  if (detail.id === 'switch-role') setSwitchModalOpen(true);
                  else if (detail.id === 'theme') toggleMode();
                  else if (detail.id === 'cli') setCliModalOpen(true);
                  else if (detail.id === 'reset') handleResetEnv();
                  else if (detail.id === 'snapshots') navigate('/snapshots');
                }}
                items={[
                  {
                    id: 'acct-info',
                    text: `${activePrincipal.name} (${formattedAccountId})`,
                    disabled: true,
                  },
                  { id: 'switch-role', text: 'Switch Role / Identity...' },
                  { id: 'cli', text: 'AWS CLI Environment Snippet' },
                  {
                    id: 'theme',
                    text: mode === Mode.Dark ? 'Switch to Light Mode' : 'Switch to Dark Mode',
                  },
                  { id: 'snapshots', text: 'Snapshots & Import/Export' },
                  { id: 'reset', text: 'Reset Environment to Baseline' },
                ]}
              >
                <span className="sim-account-pill">
                  <span className="sim-account-pill-top">
                    Account ID: {formattedAccountId} ▾
                  </span>
                  <span className="sim-account-pill-bottom">{activePrincipal.name}</span>
                </span>
              </ButtonDropdown>
            </div>
          </div>
        </header>

        {/* Row 2: Slim Breadcrumb & Drawer Toggle Bar (~36px, #121212) */}
        <div className="sim-subbar">
          <div className="sim-subbar-left">
            <button
              type="button"
              className="sim-blue-drawer-toggle"
              aria-label={navOpen ? 'Collapse navigation drawer' : 'Expand navigation drawer'}
              aria-expanded={navOpen}
              title={navOpen ? 'Hide side navigation' : 'Show side navigation'}
              onClick={() => setNavOpen((open) => !open)}
            >
              <SidebarToggleIcon size={15} />
            </button>
            <nav className="sim-subbar-breadcrumbs" aria-label="Breadcrumbs">
              <ol className="sim-breadcrumb-list">
                {breadcrumbs.map((bc, idx) => {
                  const isLast = idx === breadcrumbs.length - 1;
                  return (
                    <li key={`${bc.href}-${idx}`} className="sim-breadcrumb-item">
                      {idx > 0 && (
                        <span className="sim-breadcrumb-sep" aria-hidden="true">
                          /
                        </span>
                      )}
                      {isLast ? (
                        <span className="sim-breadcrumb-current" aria-current="page">
                          {bc.text}
                        </span>
                      ) : (
                        <button
                          type="button"
                          className="sim-breadcrumb-link"
                          onClick={() => navigate(bc.href)}
                        >
                          {bc.text}
                        </button>
                      )}
                    </li>
                  );
                })}
              </ol>
            </nav>
          </div>

          <div className="sim-subbar-right">
            {activeScenario.scenario && (
              <button
                type="button"
                className="sim-active-lab-chip"
                onClick={() => toggleSplitTab('lab')}
              >
                <span className="sim-active-lab-dot" aria-hidden="true" />
                <span>Active Lab: {activeScenario.scenario.title}</span>
              </button>
            )}
            <button
              type="button"
              className="sim-subbar-info-btn"
              aria-label="Open sandbox and lab info"
              title="Lab checklist & sandbox info"
              onClick={() => toggleSplitTab(activeScenario.scenario ? 'lab' : 'trace')}
            >
              <Icon name="status-info" size="small" />
            </button>
          </div>
        </div>
      </div>

      <ServicesMenu
        visible={servicesMenuOpen}
        topOffset={headerHeight}
        onClose={() => setServicesMenuOpen(false)}
      />

      <div className="sim-app-layout-wrap">
        <AppLayout
          headerSelector="#sim-top-nav"
          footerSelector="#sim-bottom-footer"
          navigationOpen={navOpen}
          navigationWidth={236}
          onNavigationChange={({ detail }) => setNavOpen(detail.open)}
          navigation={
            <div className="sim-sidenav-wrap">
              {serviceMeta ? (
                <button
                  type="button"
                  className="sim-sidenav-service-header"
                  onClick={() => navigate(serviceMeta.href)}
                >
                  <ServiceIcon
                    serviceId={serviceMeta.id}
                    category={serviceMeta.category}
                    size={22}
                  />
                  <span className="sim-sidenav-service-meta">
                    <span className="sim-sidenav-service-name">{serviceMeta.label}</span>
                    <span className="sim-sidenav-service-scope">
                      {serviceMeta.global ? 'Global' : regionCode}
                    </span>
                  </span>
                </button>
              ) : (
                <button
                  type="button"
                  className="sim-sidenav-service-header"
                  onClick={() => navigate('/')}
                >
                  <span className="sim-sidenav-home-dot" aria-hidden="true">
                    <ServicesGridIcon size={13} />
                  </span>
                  <span className="sim-sidenav-service-meta">
                    <span className="sim-sidenav-service-name">Console Home</span>
                    <span className="sim-sidenav-service-scope">{regionCode}</span>
                  </span>
                </button>
              )}

              {isIamRoute && (
                <div className="sim-sidenav-search-wrap">
                  <Icon name="search" size="small" />
                  <input
                    type="text"
                    className="sim-sidenav-search"
                    value={iamNavFilter}
                    onChange={(e) => setIamNavFilter(e.target.value)}
                    placeholder="Search IAM"
                    aria-label="Search IAM navigation"
                  />
                </div>
              )}

              {isIamRoute && iamNavFilter.trim() && sideNavItems.length === 0 ? (
                <Box
                  padding={{ horizontal: 'm', vertical: 's' }}
                  fontSize="body-s"
                  color="text-body-secondary"
                >
                  No matching IAM pages
                </Box>
              ) : (
                <SideNavigation
                  activeHref={
                    location.pathname === '/vpc'
                      ? '/vpc/dashboard'
                      : location.pathname === '/ec2'
                      ? '/ec2/dashboard'
                      : location.pathname === '/rds'
                      ? '/rds/dashboard'
                      : location.pathname === '/sns'
                      ? '/sns/dashboard'
                      : location.pathname === '/dynamodb'
                      ? '/dynamodb/dashboard'
                      : location.pathname === '/billing/home'
                      ? '/billing'
                      : location.pathname.startsWith('/billing/budgets/')
                      ? '/billing/budgets'
                      : location.pathname.startsWith('/dynamodb/tables/')
                      ? '/dynamodb/tables'
                      : location.pathname.startsWith('/sns/topics/')
                      ? '/sns/topics'
                      : location.pathname === '/sns/subscriptions'
                      ? '/sns/subscriptions'
                      : location.pathname === '/sns/mobile/push-notifications'
                      ? '/sns/mobile/push-notifications'
                      : location.pathname.startsWith('/sqs/queues/')
                      ? '/sqs/queues'
                      : location.pathname === '/rds/databases/create'
                      ? '/rds/databases'
                      : location.pathname === '/rds/snapshots/create'
                      ? '/rds/snapshots'
                      : location.pathname === '/rds/subnet-groups/create'
                      ? '/rds/subnet-groups'
                      : location.pathname === '/rds/parameter-groups/create'
                      ? '/rds/parameter-groups'
                      : location.pathname === '/rds/proxies/create'
                      ? '/rds/proxies'
                      : location.pathname === '/ec2/load-balancers/create'
                      ? '/ec2/load-balancers'
                      : location.pathname === '/ec2/volumes/create'
                      ? '/ec2/volumes'
                      : location.pathname === '/ec2/launch-templates/create'
                      ? '/ec2/launch-templates'
                      : location.pathname === '/ec2/target-groups/create'
                      ? '/ec2/target-groups'
                      : location.pathname === '/vpc/vpcs/create'
                      ? '/vpc/vpcs'
                      : location.pathname === '/vpc/subnets/create'
                      ? '/vpc/subnets'
                      : location.pathname === '/vpc/route-tables/create'
                      ? '/vpc/route-tables'
                      : location.pathname === '/vpc/nat-gateways/create'
                      ? '/vpc/nat-gateways'
                      : location.pathname === '/vpc/security-groups/create'
                      ? '/vpc/security-groups'
                      : location.pathname === '/vpc/network-acls/create'
                      ? '/vpc/network-acls'
                      : location.pathname === '/cloudwatch/alarms/create'
                      ? '/cloudwatch/alarms'
                      : location.pathname === '/cloudwatch/logs/create'
                      ? '/cloudwatch/logs'
                      : location.pathname.startsWith('/s3/buckets/')
                      ? '/s3/buckets'
                      : location.pathname.startsWith('/iam/users/')
                      ? '/iam/users'
                      : location.pathname.startsWith('/iam/groups/')
                      ? '/iam/groups'
                      : location.pathname.startsWith('/iam/roles/')
                      ? '/iam/roles'
                      : location.pathname.startsWith('/iam/policies/')
                      ? '/iam/policies'
                      : location.pathname.startsWith('/lambda/functions/')
                      ? '/lambda/functions'
                      : location.pathname.startsWith('/cloudformation/stacks/')
                      ? '/cloudformation/stacks'
                      : location.pathname === '/cloudwatch/overview'
                      ? '/cloudwatch'
                      : location.pathname.endsWith('/create') &&
                        location.pathname.split('/').length === 4
                      ? location.pathname.replace(/\/create$/, '')
                      : location.pathname
                  }
                  onFollow={(e) => {
                    if (!e.detail.external) {
                      e.preventDefault();
                      navigate(e.detail.href);
                    }
                  }}
                  items={sideNavItems}
                />
              )}
            </div>
          }
          notifications={<Flashbar items={flashItems} />}
          toolsHide
          splitPanelOpen={splitPanelOpen}
          onSplitPanelToggle={({ detail }) => setSplitPanelOpen(detail.open)}
          splitPanelPreferences={{ position: 'bottom' }}
          splitPanel={
            <SplitPanel
              header="Simulator Workbench"
              closeBehavior="hide"
              i18nStrings={{
                preferencesTitle: 'Split panel preferences',
                preferencesPositionLabel: 'Panel position',
                preferencesPositionDescription: 'Choose panel position',
                preferencesPositionSide: 'Side',
                preferencesPositionBottom: 'Bottom',
                preferencesConfirm: 'Confirm',
                preferencesCancel: 'Cancel',
                closeButtonAriaLabel: 'Close panel',
                openButtonAriaLabel: 'Open panel',
                resizeHandleAriaLabel: 'Resize split panel',
              }}
            >
              <Tabs
                activeTabId={splitPanelTab}
                onChange={({ detail }) => setSplitPanelTab(detail.activeTabId as any)}
                tabs={[
                  {
                    id: 'cloudshell',
                    label: 'CloudShell',
                    content:
                      splitPanelOpen && splitPanelTab === 'cloudshell' ? (
                        <Suspense
                          fallback={
                            <Box padding="l" textAlign="center">
                              <Spinner /> Loading CloudShell...
                            </Box>
                          }
                        >
                          <CloudShellPanel />
                        </Suspense>
                      ) : null,
                  },
                  {
                    id: 'trace',
                    label: 'IAM Decision Trace',
                    content: <PolicyTracePanel />,
                  },
                  {
                    id: 'lab',
                    label: activeScenario.scenario
                      ? `Lab: ${activeScenario.scenario.title}`
                      : 'Active Lab Checklist',
                    content: <LabChecklistPanel />,
                  },
                ]}
              />
            </SplitPanel>
          }
          content={children}
        />
      </div>

      {/* Persistent Bottom Utility Footer (~28px, #0f0f0f) */}
      <footer id="sim-bottom-footer" className="sim-bottom-footer">
        <div className="sim-footer-left">
          <button
            type="button"
            className={`sim-footer-btn ${
              splitPanelOpen && splitPanelTab === 'cloudshell' ? 'is-active' : ''
            }`}
            onClick={() => toggleSplitTab('cloudshell')}
          >
            <TerminalPromptIcon size={12} />
            <span>CloudShell</span>
          </button>
          <span className="sim-footer-sep" aria-hidden="true">|</span>
          <button
            type="button"
            className={`sim-footer-btn ${
              splitPanelOpen && splitPanelTab === 'trace' ? 'is-active' : ''
            }`}
            onClick={() => toggleSplitTab('trace')}
          >
            <span>IAM Trace</span>
          </button>
          <span className="sim-footer-sep" aria-hidden="true">|</span>
          <button
            type="button"
            className={`sim-footer-btn ${location.pathname.startsWith('/scenarios') ? 'is-active' : ''}`}
            onClick={() => navigate('/scenarios')}
          >
            <span>Practice Labs</span>
          </button>
          <span className="sim-footer-sep" aria-hidden="true">|</span>
          <button
            type="button"
            className={`sim-footer-btn ${location.pathname.startsWith('/snapshots') ? 'is-active' : ''}`}
            onClick={() => navigate('/snapshots')}
          >
            <span>Snapshots &amp; Reset</span>
          </button>
        </div>
        <div className="sim-footer-right">
          Local Synthetic Sandbox • Account {formattedAccountId} • No Host ~/.aws
        </div>
      </footer>

      <SwitchRoleModal visible={switchModalOpen} onDismiss={() => setSwitchModalOpen(false)} />

      <Modal
        visible={cliModalOpen}
        onDismiss={() => setCliModalOpen(false)}
        header="Connect External aws CLI / boto3"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button
                onClick={async () => {
                  try {
                    if (!navigator.clipboard?.writeText) {
                      throw new Error('Clipboard API is unavailable in this browser context.');
                    }
                    await navigator.clipboard.writeText(cliSnippet);
                    addFlash({ type: 'info', content: 'Copied CLI environment variables.' });
                  } catch (e: any) {
                    addFlash({
                      type: 'error',
                      header: 'Copy failed',
                      content:
                        e?.message ||
                        'Could not copy snippet to clipboard. Please copy it manually.',
                    });
                  }
                }}
              >
                Copy Snippet
              </Button>
              <Button variant="primary" onClick={() => setCliModalOpen(false)}>
                Close
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="s">
          <Box>
            Paste these synthetic environment variables into any local terminal to interact with the{' '}
            <strong>exact same state</strong>, IAM evaluator, and CloudTrail log as this UI:
          </Box>
          <pre className="sim-code-block">{cliSnippet}</pre>
          <Box variant="small" color="text-body-secondary">
            Example: <code>aws s3 ls</code> &nbsp;|&nbsp; <code>aws sts get-caller-identity</code>{' '}
            &nbsp;|&nbsp; <code>aws iam list-users</code>
          </Box>
        </SpaceBetween>
      </Modal>
    </div>
  );
}
