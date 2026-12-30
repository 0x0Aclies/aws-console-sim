import { useEffect, useMemo, useRef, useState } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Checkbox from '@cloudscape-design/components/checkbox';
import ColumnLayout from '@cloudscape-design/components/column-layout';
import Container from '@cloudscape-design/components/container';
import ContentLayout from '@cloudscape-design/components/content-layout';
import FormField from '@cloudscape-design/components/form-field';
import Header from '@cloudscape-design/components/header';
import Input from '@cloudscape-design/components/input';
import Link from '@cloudscape-design/components/link';
import Modal from '@cloudscape-design/components/modal';
import Popover from '@cloudscape-design/components/popover';
import RadioGroup from '@cloudscape-design/components/radio-group';
import Select from '@cloudscape-design/components/select';
import SpaceBetween from '@cloudscape-design/components/space-between';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import { useNavigate } from 'react-router-dom';
import { ApiError, api } from '../../api/client';
import type { AccessDeniedDetail } from '../../api/types';
import AccessDeniedAlert from '../../components/AccessDeniedAlert';
import ServiceIcon from '../../components/ServiceIcon';
import { useConsole } from '../../state/ConsoleContext';

type CreateMode = 'vpc-only' | 'vpc-and-more';
type Ipv4Mode = 'manual' | 'ipam';
type Ipv6Mode = 'none' | 'amazon' | 'ipam' | 'byoip';
type TenancyMode = 'default' | 'dedicated';
type EncryptionMode = 'none' | 'monitor' | 'enforce';
type NatMode = 'none' | 'single' | 'per-az';
type EndpointMode = 'none' | 's3';

interface TagRow {
  id: string;
  key: string;
  value: string;
}

interface AzItem {
  zoneName: string;
  zoneId: string;
  state: string;
}

interface AzResponse {
  region: string;
  availabilityZones: AzItem[];
}

interface CreateVpcOnlyResponse {
  vpcId: string;
  cidrBlock: string;
  ipv6CidrBlock?: string | null;
  instanceTenancy?: string;
  name?: string;
  tags?: { Key: string; Value: string }[];
}

interface WizardStep {
  label: string;
  resourceId: string;
  status: string;
}

interface WizardSubnetResult {
  subnetId: string;
  name?: string;
  cidrBlock: string;
  availabilityZone: string;
  isPublic?: boolean;
}

interface WizardRouteTableResult {
  routeTableId: string;
  name?: string;
  isPublic?: boolean;
}

interface WizardNatResult {
  natGatewayId: string;
  subnetId?: string;
  availabilityZone?: string;
}

interface CreateVpcWizardResponse {
  vpcId: string;
  cidrBlock: string;
  ipv6CidrBlock?: string | null;
  subnets?: WizardSubnetResult[];
  internetGatewayId?: string | null;
  routeTables?: WizardRouteTableResult[];
  natGateways?: WizardNatResult[];
  vpcEndpointId?: string | null;
  steps?: WizardStep[];
}

interface ParsedCidr {
  ok: true;
  networkInt: number;
  prefix: number;
  networkStr: string;
  hasHostBits: boolean;
  totalIps: number;
}

interface ParsedCidrError {
  ok: false;
  error: string;
}

interface PlannedSubnet {
  id: string;
  label: string;
  az: string;
  azIndex: number;
  cidr: string;
  isPublic: boolean;
}

interface PlannedRouteTable {
  id: string;
  label: string;
  kind: 'public' | 'private';
  routes: string[];
  subnetIds: string[];
  connectionIds: string[];
}

interface PlannedConnection {
  id: string;
  label: string;
  kind: 'igw' | 'nat' | 'vpce';
  detail: string;
}

const MAX_TAGS = 50;
const CIDR_REGEX = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/;

function intToIpv4(num: number): string {
  return [
    (num >>> 24) & 255,
    (num >>> 16) & 255,
    (num >>> 8) & 255,
    num & 255,
  ].join('.');
}

function parseIpv4Cidr(raw: string): ParsedCidr | ParsedCidrError {
  const trimmed = raw.trim();
  if (!trimmed) {
    return { ok: false, error: 'IPv4 CIDR block is required.' };
  }
  const match = CIDR_REGEX.exec(trimmed);
  if (!match) {
    return { ok: false, error: 'Enter a valid IPv4 CIDR block (for example, 10.0.0.0/16).' };
  }
  const octets = [Number(match[1]), Number(match[2]), Number(match[3]), Number(match[4])];
  if (octets.some((o) => o < 0 || o > 255)) {
    return { ok: false, error: 'Each IPv4 octet must be between 0 and 255.' };
  }
  const prefix = Number(match[5]);
  if (prefix < 16 || prefix > 28) {
    return { ok: false, error: 'CIDR block size must be between /16 and /28.' };
  }
  const ipInt =
    (((octets[0] << 24) >>> 0) +
      ((octets[1] << 16) >>> 0) +
      ((octets[2] << 8) >>> 0) +
      octets[3]) >>>
    0;
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  const networkInt = (ipInt & mask) >>> 0;
  const totalIps = Math.pow(2, 32 - prefix);
  return {
    ok: true,
    networkInt,
    prefix,
    networkStr: `${intToIpv4(networkInt)}/${prefix}`,
    hasHostBits: networkInt !== ipInt,
    totalIps,
  };
}

function getErrorMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

function formatTagCliSpec(resourceType: string, tags: { Key: string; Value: string }[]): string {
  if (tags.length === 0) return '';
  const body = tags
    .map((t) => `{Key=${t.Key},Value=${t.Value}}`)
    .join(',');
  return ` --tag-specifications 'ResourceType=${resourceType},Tags=[${body}]'`;
}

function computeWizardPlan(params: {
  parsedCidr: ParsedCidr | null;
  prefixLabel: string;
  azNames: string[];
  numAzs: number;
  publicSubnetCount: number;
  privateSubnetCount: number;
  natGateways: NatMode;
  vpcEndpoints: EndpointMode;
}): {
  subnets: PlannedSubnet[];
  routeTables: PlannedRouteTable[];
  connections: PlannedConnection[];
  fits: boolean;
  subnetPrefix: number | null;
} {
  const {
    parsedCidr,
    prefixLabel,
    azNames,
    numAzs,
    publicSubnetCount,
    privateSubnetCount,
    natGateways,
    vpcEndpoints,
  } = params;

  const activePrefix = prefixLabel.trim() || 'project';
  const totalSubnets = publicSubnetCount + privateSubnetCount;
  const effectiveAzs = azNames.slice(0, numAzs);

  const subnets: PlannedSubnet[] = [];
  const routeTables: PlannedRouteTable[] = [];
  const connections: PlannedConnection[] = [];

  if (totalSubnets === 0) {
    return { subnets, routeTables, connections, fits: true, subnetPrefix: null };
  }

  let fits = true;
  let subnetPrefix: number | null = null;
  let blockSize = 0;

  if (parsedCidr) {
    const canUseAwsGap =
      parsedCidr.prefix + 4 <= 28 &&
      publicSubnetCount <= 8 &&
      privateSubnetCount <= 8;
    if (canUseAwsGap) {
      subnetPrefix = parsedCidr.prefix + 4;
      blockSize = Math.pow(2, 32 - subnetPrefix);
    } else {
      const neededBits = Math.ceil(Math.log2(Math.max(2, totalSubnets)));
      const candidatePrefix = parsedCidr.prefix + neededBits;
      if (candidatePrefix > 28) {
        fits = false;
      } else {
        subnetPrefix = candidatePrefix;
        blockSize = Math.pow(2, 32 - subnetPrefix);
      }
    }
  }

  const useAwsGap =
    parsedCidr !== null &&
    subnetPrefix !== null &&
    subnetPrefix === parsedCidr.prefix + 4 &&
    publicSubnetCount <= 8 &&
    privateSubnetCount <= 8;

  for (let i = 0; i < publicSubnetCount; i += 1) {
    const azIndex = i % effectiveAzs.length;
    const az = effectiveAzs[azIndex];
    let cidrLabel = 'Pending CIDR';
    if (parsedCidr && subnetPrefix !== null && fits) {
      const subnetStart = (parsedCidr.networkInt + i * blockSize) >>> 0;
      cidrLabel = `${intToIpv4(subnetStart)}/${subnetPrefix}`;
    } else if (!fits) {
      cidrLabel = 'CIDR too small';
    }
    subnets.push({
      id: `pub-${i + 1}`,
      label: `${activePrefix}-subnet-public${i + 1}-${az}`,
      az,
      azIndex,
      cidr: cidrLabel,
      isPublic: true,
    });
  }

  for (let i = 0; i < privateSubnetCount; i += 1) {
    const azIndex = i % effectiveAzs.length;
    const az = effectiveAzs[azIndex];
    let cidrLabel = 'Pending CIDR';
    if (parsedCidr && subnetPrefix !== null && fits) {
      const slot = useAwsGap ? 8 + i : publicSubnetCount + i;
      const subnetStart = (parsedCidr.networkInt + slot * blockSize) >>> 0;
      cidrLabel = `${intToIpv4(subnetStart)}/${subnetPrefix}`;
    } else if (!fits) {
      cidrLabel = 'CIDR too small';
    }
    subnets.push({
      id: `priv-${i + 1}`,
      label: `${activePrefix}-subnet-private${i + 1}-${az}`,
      az,
      azIndex,
      cidr: cidrLabel,
      isPublic: false,
    });
  }

  const publicSubnets = subnets.filter((s) => s.isPublic);
  const privateSubnets = subnets.filter((s) => !s.isPublic);

  const igwId = 'igw';
  if (publicSubnets.length > 0) {
    connections.push({
      id: igwId,
      label: `${activePrefix}-igw`,
      kind: 'igw',
      detail: 'Internet gateway',
    });
    routeTables.push({
      id: 'rtb-public',
      label: `${activePrefix}-rtb-public`,
      kind: 'public',
      routes: [`0.0.0.0/0 → ${activePrefix}-igw`],
      subnetIds: publicSubnets.map((s) => s.id),
      connectionIds: [igwId],
    });
  }

  const effectiveNatMode: NatMode = publicSubnets.length === 0 ? 'none' : natGateways;
  const natByAz = new Map<number, PlannedConnection>();

  if (effectiveNatMode === 'single' && publicSubnets.length > 0) {
    const targetSub = publicSubnets[0];
    const natConn: PlannedConnection = {
      id: 'nat-1',
      label: `${activePrefix}-nat-public1-${targetSub.az}`,
      kind: 'nat',
      detail: `NAT gateway in ${targetSub.az}`,
    };
    connections.push(natConn);
    natByAz.set(0, natConn);
  } else if (effectiveNatMode === 'per-az' && publicSubnets.length > 0) {
    const seenAz = new Set<number>();
    publicSubnets.forEach((sub, idx) => {
      if (seenAz.has(sub.azIndex)) return;
      seenAz.add(sub.azIndex);
      const natConn: PlannedConnection = {
        id: `nat-${sub.azIndex + 1}`,
        label: `${activePrefix}-nat-public${idx + 1}-${sub.az}`,
        kind: 'nat',
        detail: `NAT gateway in ${sub.az}`,
      };
      connections.push(natConn);
      natByAz.set(sub.azIndex, natConn);
    });
  }

  let s3Conn: PlannedConnection | null = null;
  if (vpcEndpoints === 's3') {
    s3Conn = {
      id: 'vpce-s3',
      label: `${activePrefix}-vpce-s3`,
      kind: 'vpce',
      detail: 'S3 Gateway endpoint',
    };
    connections.push(s3Conn);
  }

  privateSubnets.forEach((sub, idx) => {
    const routes: string[] = [];
    const connectionIds: string[] = [];
    if (effectiveNatMode === 'single') {
      const nat = natByAz.get(0);
      if (nat) {
        routes.push(`0.0.0.0/0 → ${nat.label}`);
        connectionIds.push(nat.id);
      }
    } else if (effectiveNatMode === 'per-az') {
      const nat = natByAz.get(sub.azIndex) || Array.from(natByAz.values())[0];
      if (nat) {
        routes.push(`0.0.0.0/0 → ${nat.label}`);
        connectionIds.push(nat.id);
      }
    }
    if (s3Conn) {
      routes.push(`pl-s3 → ${s3Conn.label}`);
      connectionIds.push(s3Conn.id);
    }
    if (routes.length === 0) {
      routes.push('local only');
    }
    routeTables.push({
      id: `rtb-private-${idx + 1}`,
      label: `${activePrefix}-rtb-private${idx + 1}-${sub.az}`,
      kind: 'private',
      routes,
      subnetIds: [sub.id],
      connectionIds,
    });
  });

  return { subnets, routeTables, connections, fits, subnetPrefix };
}

export default function VpcCreatePage() {
  const navigate = useNavigate();
  const { region, endpointUrl, activePrincipal, addFlash, bumpRefresh } = useConsole();

  const [mode, setMode] = useState<CreateMode>('vpc-only');

  // Shared VPC settings
  const [nameTag, setNameTag] = useState('');
  const [ipv4Mode, setIpv4Mode] = useState<Ipv4Mode>('manual');
  const [cidrBlock, setCidrBlock] = useState('10.0.0.0/16');
  const [ipv6Mode, setIpv6Mode] = useState<Ipv6Mode>('none');
  const [tenancy, setTenancy] = useState<TenancyMode>('default');
  const [encryptionMode, setEncryptionMode] = useState<EncryptionMode>('none');
  const [tags, setTags] = useState<TagRow[]>([]);

  // VPC and more settings
  const [autoGenerateNames, setAutoGenerateNames] = useState(true);
  const [namePrefix, setNamePrefix] = useState('project');
  const [numAzs, setNumAzs] = useState<1 | 2 | 3>(2);
  const [publicSubnetCount, setPublicSubnetCount] = useState<0 | 1 | 2 | 3>(2);
  const [privateSubnetCount, setPrivateSubnetCount] = useState<0 | 1 | 2 | 3>(2);
  const [natGateways, setNatGateways] = useState<NatMode>('none');
  const [vpcEndpoints, setVpcEndpoints] = useState<EndpointMode>('s3');
  const [enableDnsHostnames, setEnableDnsHostnames] = useState(true);
  const [enableDnsSupport, setEnableDnsSupport] = useState(true);

  // AZ state
  const [azs, setAzs] = useState<AzItem[]>([]);
  const [azLoading, setAzLoading] = useState(false);
  const [azError, setAzError] = useState<string | null>(null);

  // Submission & UI state
  const [saving, setSaving] = useState(false);
  const [denied, setDenied] = useState<AccessDeniedDetail | null>(null);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [previewCodeOpen, setPreviewCodeOpen] = useState(false);
  const [wizardResult, setWizardResult] = useState<CreateVpcWizardResponse | null>(null);
  const [attemptedSubmit, setAttemptedSubmit] = useState(false);

  const genRef = useRef(0);
  const tagIdRef = useRef(1);

  useEffect(() => {
    const gen = ++genRef.current;
    setDenied(null);
    setSubmitError(null);
    setAzError(null);
    setAzLoading(true);
    setAzs([]);

    api
      .get<AzResponse>('/api/services/vpc/availability-zones')
      .then((res) => {
        if (gen !== genRef.current) return;
        setAzs(Array.isArray(res.availabilityZones) ? res.availabilityZones : []);
      })
      .catch((e: unknown) => {
        if (gen !== genRef.current) return;
        if (e instanceof ApiError && (e.status === 403 || e.denied)) {
          if (e.denied) setDenied(e.denied);
          else setAzError(e.message || 'Access denied while loading Availability Zones.');
        } else {
          setAzError(getErrorMessage(e) || 'Failed to load Availability Zones.');
        }
      })
      .finally(() => {
        if (gen === genRef.current) setAzLoading(false);
      });
  }, [region, activePrincipal.arn]);

  // Keep public subnet count clamped cleanly when numAzs shrinks
  useEffect(() => {
    if (publicSubnetCount > numAzs) {
      setPublicSubnetCount(numAzs);
    }
  }, [numAzs, publicSubnetCount]);

  // Force NAT gateways to none when there are no public subnets
  useEffect(() => {
    if (publicSubnetCount === 0 && natGateways !== 'none') {
      setNatGateways('none');
    }
  }, [publicSubnetCount, natGateways]);

  const parsedCidrResult = useMemo(() => parseIpv4Cidr(cidrBlock), [cidrBlock]);
  const parsedCidr = parsedCidrResult.ok ? parsedCidrResult : null;

  const tagValidation = useMemo(() => {
    const errors: Record<string, string> = {};
    const seen = new Set<string>();
    let hasError = false;
    for (const row of tags) {
      const k = row.key.trim();
      if (!k) {
        if (attemptedSubmit || row.value.trim()) {
          errors[row.id] = 'Tag key is required.';
          hasError = true;
        }
        continue;
      }
      if (k.length > 128) {
        errors[row.id] = 'Tag key must be 128 characters or fewer.';
        hasError = true;
      } else if (seen.has(k)) {
        errors[row.id] = `Duplicate tag key "${k}".`;
        hasError = true;
      } else if (row.value.length > 256) {
        errors[row.id] = 'Tag value must be 256 characters or fewer.';
        hasError = true;
      }
      seen.add(k);
    }
    return { errors, hasError };
  }, [tags, attemptedSubmit]);

  const activeAzNames = useMemo(() => {
    if (azs.length >= 3) return azs.slice(0, 3).map((a) => a.zoneName);
    const loaded = azs.map((a) => a.zoneName);
    const fallbackSuffixes = ['a', 'b', 'c'];
    const result = [...loaded];
    for (const s of fallbackSuffixes) {
      if (result.length >= 3) break;
      const candidate = `${region}${s}`;
      if (!result.includes(candidate)) result.push(candidate);
    }
    return result;
  }, [azs, region]);

  const wizardPlan = useMemo(
    () =>
      computeWizardPlan({
        parsedCidr,
        prefixLabel: autoGenerateNames ? namePrefix : nameTag || 'vpc',
        azNames: activeAzNames,
        numAzs,
        publicSubnetCount,
        privateSubnetCount,
        natGateways,
        vpcEndpoints,
      }),
    [
      parsedCidr,
      autoGenerateNames,
      namePrefix,
      nameTag,
      activeAzNames,
      numAzs,
      publicSubnetCount,
      privateSubnetCount,
      natGateways,
      vpcEndpoints,
    ]
  );

  const normalizedTags = useMemo(() => {
    const list: { Key: string; Value: string }[] = [];
    for (const row of tags) {
      const k = row.key.trim();
      if (k) {
        list.push({ Key: k, Value: row.value });
      }
    }
    return list;
  }, [tags]);

  const previewCliCode = useMemo(() => {
    const baseCidr = parsedCidr ? parsedCidr.networkStr : cidrBlock.trim() || '10.0.0.0/16';
    const ipv6Flag = ipv6Mode === 'amazon' ? ' \\\n  --amazon-provided-ipv6-cidr-block' : '';
    const tenancyFlag = tenancy === 'dedicated' ? ' \\\n  --instance-tenancy dedicated' : '';
    const effectiveTags = [...normalizedTags];
    if (mode === 'vpc-only' && nameTag.trim() && !effectiveTags.some((t) => t.Key === 'Name')) {
      effectiveTags.unshift({ Key: 'Name', Value: nameTag.trim() });
    } else if (
      mode === 'vpc-and-more' &&
      autoGenerateNames &&
      namePrefix.trim() &&
      !effectiveTags.some((t) => t.Key === 'Name')
    ) {
      effectiveTags.unshift({ Key: 'Name', Value: `${namePrefix.trim()}-vpc` });
    }
    const tagFlag = formatTagCliSpec('vpc', effectiveTags);

    const headerComment = `# Local Simulator endpoint: ${endpointUrl} | Region: ${region}\n`;
    if (mode === 'vpc-only') {
      return (
        headerComment +
        `aws ec2 create-vpc \\\n` +
        `  --cidr-block ${baseCidr}${tenancyFlag}${ipv6Flag}${tagFlag ? ` \\\n ${tagFlag}` : ''} \\\n` +
        `  --region ${region} \\\n` +
        `  --endpoint-url ${endpointUrl}`
      );
    }

    const lines: string[] = [
      headerComment.trimEnd(),
      `VPC_ID=$(aws ec2 create-vpc \\\n  --cidr-block ${baseCidr}${tenancyFlag}${ipv6Flag}${tagFlag ? ` \\\n ${tagFlag}` : ''} \\\n  --region ${region} --endpoint-url ${endpointUrl} \\\n  --query 'Vpc.VpcId' --output text)`,
      `aws ec2 modify-vpc-attribute --vpc-id "$VPC_ID" --enable-dns-support '{"Value":${enableDnsSupport}}' --region ${region} --endpoint-url ${endpointUrl}`,
      `aws ec2 modify-vpc-attribute --vpc-id "$VPC_ID" --enable-dns-hostnames '{"Value":${enableDnsHostnames}}' --region ${region} --endpoint-url ${endpointUrl}`,
    ];

    if (publicSubnetCount > 0) {
      lines.push(
        `IGW_ID=$(aws ec2 create-internet-gateway --region ${region} --endpoint-url ${endpointUrl} --query 'InternetGateway.InternetGatewayId' --output text)`,
        `aws ec2 attach-internet-gateway --internet-gateway-id "$IGW_ID" --vpc-id "$VPC_ID" --region ${region} --endpoint-url ${endpointUrl}`
      );
    }

    for (const sub of wizardPlan.subnets) {
      lines.push(
        `aws ec2 create-subnet --vpc-id "$VPC_ID" --cidr-block ${sub.cidr} --availability-zone ${sub.az}` +
          ` --tag-specifications 'ResourceType=subnet,Tags=[{Key=Name,Value=${sub.label}}]'` +
          ` --region ${region} --endpoint-url ${endpointUrl}`
      );
    }

    if (natGateways !== 'none' && publicSubnetCount > 0) {
      lines.push(
        `# ${natGateways === 'single' ? '1 NAT gateway in the first public AZ' : '1 NAT gateway per AZ with a public subnet'}`
      );
      lines.push(
        `EIP_ALLOC=$(aws ec2 allocate-address --domain vpc --region ${region} --endpoint-url ${endpointUrl} --query 'AllocationId' --output text)`,
        `aws ec2 create-nat-gateway --subnet-id "$PUBLIC_SUBNET_ID" --allocation-id "$EIP_ALLOC" --region ${region} --endpoint-url ${endpointUrl}`
      );
    }

    if (vpcEndpoints === 's3') {
      lines.push(
        `aws ec2 create-vpc-endpoint --vpc-id "$VPC_ID" --vpc-endpoint-type Gateway --service-name com.amazonaws.${region}.s3 --route-table-ids "$PRIVATE_RTB_IDS" --region ${region} --endpoint-url ${endpointUrl}`
      );
    }

    return lines.join('\n\n');
  }, [
    parsedCidr,
    cidrBlock,
    ipv6Mode,
    tenancy,
    normalizedTags,
    mode,
    nameTag,
    autoGenerateNames,
    namePrefix,
    endpointUrl,
    region,
    enableDnsSupport,
    enableDnsHostnames,
    publicSubnetCount,
    wizardPlan.subnets,
    natGateways,
    vpcEndpoints,
  ]);

  const addTagRow = () => {
    if (tags.length >= MAX_TAGS) return;
    const nextId = `tag-${tagIdRef.current++}`;
    setTags((prev) => [...prev, { id: nextId, key: '', value: '' }]);
  };

  const updateTagRow = (id: string, field: 'key' | 'value', val: string) => {
    setTags((prev) => prev.map((row) => (row.id === id ? { ...row, [field]: val } : row)));
  };

  const removeTagRow = (id: string) => {
    setTags((prev) => prev.filter((row) => row.id !== id));
  };

  const handleCreate = async () => {
    setAttemptedSubmit(true);
    setDenied(null);
    setSubmitError(null);

    if (!parsedCidrResult.ok) {
      setSubmitError(parsedCidrResult.error);
      return;
    }
    if (mode === 'vpc-and-more' && !wizardPlan.fits) {
      setSubmitError(
        `The VPC CIDR block ${parsedCidrResult.networkStr} is too small for ${
          publicSubnetCount + privateSubnetCount
        } subnets (minimum subnet size is /28). Use a larger CIDR block or fewer subnets.`
      );
      return;
    }
    if (mode === 'vpc-and-more' && autoGenerateNames && !namePrefix.trim()) {
      setSubmitError('Enter a name tag prefix or disable auto-generation.');
      return;
    }
    if (tagValidation.hasError) {
      setSubmitError('Fix tag validation errors before creating the VPC.');
      return;
    }
    // Also catch any blank key rows when user explicitly clicked Add new tag
    if (tags.some((row) => !row.key.trim())) {
      setSubmitError('Each tag must have a non-empty key, or remove unused tag rows.');
      return;
    }

    const reqGen = genRef.current;
    setSaving(true);
    try {
      if (mode === 'vpc-only') {
        const created = await api.post<CreateVpcOnlyResponse>('/api/services/vpc/vpcs', {
          name: nameTag.trim(),
          cidrBlock: cidrBlock.trim(),
          instanceTenancy: tenancy,
          amazonProvidedIpv6CidrBlock: ipv6Mode === 'amazon',
          enableDnsSupport,
          enableDnsHostnames,
          tags: normalizedTags,
        });
        if (reqGen !== genRef.current) return;
        bumpRefresh();
        addFlash({
          type: 'success',
          header: 'VPC created',
          content: `Created VPC ${created.vpcId} (${created.cidrBlock})${
            created.ipv6CidrBlock ? ` with IPv6 ${created.ipv6CidrBlock}` : ''
          }.`,
        });
        navigate('/vpc/vpcs');
      } else {
        const created = await api.post<CreateVpcWizardResponse>('/api/services/vpc/vpcs/wizard', {
          namePrefix: namePrefix.trim() || 'project',
          autoGenerateNames,
          cidrBlock: cidrBlock.trim(),
          amazonProvidedIpv6CidrBlock: ipv6Mode === 'amazon',
          instanceTenancy: tenancy,
          numAzs,
          publicSubnetCount,
          privateSubnetCount,
          natGateways: publicSubnetCount === 0 ? 'none' : natGateways,
          vpcEndpoints,
          enableDnsHostnames,
          enableDnsSupport,
          tags: normalizedTags,
        });
        if (reqGen !== genRef.current) return;
        bumpRefresh();
        setWizardResult(created);
        addFlash({
          type: 'success',
          header: 'VPC workflow complete',
          content: `Created VPC ${created.vpcId} and ${created.subnets?.length || 0} subnet(s) in ${region}.`,
        });
      }
    } catch (e: unknown) {
      if (reqGen !== genRef.current) return;
      if (e instanceof ApiError && (e.status === 403 || e.denied)) {
        if (e.denied) setDenied(e.denied);
        else setSubmitError(e.message || 'Access denied.');
      } else {
        setSubmitError(getErrorMessage(e) || 'Failed to create VPC.');
      }
    } finally {
      if (reqGen === genRef.current) setSaving(false);
    }
  };

  const resetForAnother = () => {
    setWizardResult(null);
    setAttemptedSubmit(false);
    setDenied(null);
    setSubmitError(null);
  };

  const handleCopyCli = async () => {
    try {
      if (!navigator.clipboard?.writeText) {
        throw new Error('Clipboard API is unavailable in this browser context.');
      }
      await navigator.clipboard.writeText(previewCliCode);
      addFlash({ type: 'info', content: 'Copied AWS CLI command(s) to clipboard.' });
    } catch (e: unknown) {
      addFlash({
        type: 'error',
        header: 'Copy failed',
        content: getErrorMessage(e) || 'Could not copy CLI snippet to clipboard.',
      });
    }
  };

  const renderTagsContainer = () => (
    <Container
      header={
        <Header
          variant="h2"
          description="A tag is a label that you assign to an AWS resource. Each tag consists of a key and an optional value."
        >
          Tags - <em>optional</em>
        </Header>
      }
    >
      <SpaceBetween size="m">
        {tags.length > 0 && (
          <SpaceBetween size="s">
            <div className="sim-vpc-tag-header">
              <span>Key</span>
              <span>Value - <em>optional</em></span>
              <span aria-hidden="true" />
            </div>
            {tags.map((row) => (
              <div key={row.id} className="sim-vpc-tag-row">
                <FormField errorText={tagValidation.errors[row.id]}>
                  <Input
                    value={row.key}
                    onChange={({ detail }) => updateTagRow(row.id, 'key', detail.value)}
                    placeholder="e.g. Environment"
                    ariaLabel="Tag key"
                  />
                </FormField>
                <FormField>
                  <Input
                    value={row.value}
                    onChange={({ detail }) => updateTagRow(row.id, 'value', detail.value)}
                    placeholder="e.g. Development"
                    ariaLabel="Tag value"
                  />
                </FormField>
                <Button onClick={() => removeTagRow(row.id)}>Remove</Button>
              </div>
            ))}
          </SpaceBetween>
        )}
        <SpaceBetween size="xs">
          <div>
            <Button disabled={tags.length >= MAX_TAGS} onClick={addTagRow}>
              Add new tag
            </Button>
          </div>
          <Box variant="small" color="text-body-secondary">
            You can add {MAX_TAGS - tags.length} more {MAX_TAGS - tags.length === 1 ? 'tag' : 'tags'}.
          </Box>
        </SpaceBetween>
      </SpaceBetween>
    </Container>
  );

  const renderNumberTilePicker = (
    values: (0 | 1 | 2 | 3)[],
    selected: number,
    onSelect: (val: 0 | 1 | 2 | 3) => void,
    disabledValues: number[] = []
  ) => (
    <div className="sim-vpc-num-picker" role="group">
      {values.map((val) => {
        const isDisabled = disabledValues.includes(val);
        const isSelected = selected === val;
        return (
          <button
            key={val}
            type="button"
            disabled={isDisabled}
            aria-pressed={isSelected}
            className={`sim-vpc-num-tile ${isSelected ? 'is-selected' : ''}`}
            onClick={() => onSelect(val)}
          >
            {val}
          </button>
        );
      })}
    </div>
  );

  const renderPreviewMap = () => {
    const activeAzs = activeAzNames.slice(0, numAzs);
    const displayVpcName = autoGenerateNames
      ? `${namePrefix.trim() || 'project'}-vpc`
      : nameTag.trim() || 'vpc';
    const hasPublic = publicSubnetCount > 0;
    const hasPrivate = privateSubnetCount > 0;
    const vpcCidrDisplay = parsedCidr ? parsedCidr.networkStr : 'Invalid CIDR';

    return (
      <div className="sim-vpc-preview-panel">
        <Container
          header={
            <Header
              variant="h2"
              description="Live resource map updated as you change settings."
              actions={
                <Badge color={wizardPlan.fits && parsedCidr ? 'green' : 'red'}>
                  {wizardPlan.fits && parsedCidr ? 'Live preview' : 'Check CIDR'}
                </Badge>
              }
            >
              Preview
            </Header>
          }
        >
          <SpaceBetween size="m">
            <div className="sim-vpc-preview-meta">
              <div className="sim-vpc-preview-meta-item">
                <span className="sim-vpc-preview-meta-label">VPC</span>
                <span className="sim-vpc-preview-meta-value">
                  <strong>{displayVpcName}</strong> ({vpcCidrDisplay})
                </span>
              </div>
              {ipv6Mode === 'amazon' && (
                <div className="sim-vpc-preview-meta-item">
                  <span className="sim-vpc-preview-meta-label">IPv6</span>
                  <span className="sim-vpc-preview-meta-value">Amazon-provided /56</span>
                </div>
              )}
              <div className="sim-vpc-preview-meta-item">
                <span className="sim-vpc-preview-meta-label">DNS</span>
                <span className="sim-vpc-preview-meta-value">
                  {enableDnsHostnames ? 'Hostnames on' : 'Hostnames off'} ·{' '}
                  {enableDnsSupport ? 'Resolution on' : 'Resolution off'}
                </span>
              </div>
            </div>

            {!wizardPlan.fits && (
              <Alert type="warning" header="CIDR block too small">
                {vpcCidrDisplay} cannot be partitioned into {publicSubnetCount + privateSubnetCount}{' '}
                subnets of at least /28.
              </Alert>
            )}

            <div className="sim-vpc-preview-map">
              {/* Header band */}
              <div className="sim-vpc-map-vpc-header">
                <span className="sim-vpc-map-badge">VPC</span>
                <span className="sim-vpc-map-vpc-title">{displayVpcName}</span>
                <code className="sim-vpc-map-vpc-cidr">{vpcCidrDisplay}</code>
              </div>

              <div className="sim-vpc-map-body">
                {/* Column 1: Subnets grouped by AZ */}
                <div className="sim-vpc-map-section">
                  <div className="sim-vpc-map-col-title">
                    Subnets ({wizardPlan.subnets.length})
                  </div>
                  <div
                    className="sim-vpc-az-grid"
                    style={{ gridTemplateColumns: `repeat(${numAzs}, minmax(0, 1fr))` }}
                  >
                    {activeAzs.map((azName, azIdx) => {
                      const azPublic = wizardPlan.subnets.filter(
                        (s) => s.isPublic && s.azIndex === azIdx
                      );
                      const azPrivate = wizardPlan.subnets.filter(
                        (s) => !s.isPublic && s.azIndex === azIdx
                      );
                      return (
                        <div key={azName} className="sim-vpc-az-col">
                          <div className="sim-vpc-az-label">{azName}</div>
                          {azPublic.map((sub) => (
                            <div
                              key={sub.id}
                              className="sim-vpc-subnet-node is-public"
                              title={sub.label}
                            >
                              <span className="sim-vpc-subnet-kind">Public subnet</span>
                              <span className="sim-vpc-subnet-name">{sub.label}</span>
                              <code className="sim-vpc-subnet-cidr">{sub.cidr}</code>
                            </div>
                          ))}
                          {azPrivate.map((sub) => (
                            <div
                              key={sub.id}
                              className="sim-vpc-subnet-node is-private"
                              title={sub.label}
                            >
                              <span className="sim-vpc-subnet-kind">Private subnet</span>
                              <span className="sim-vpc-subnet-name">{sub.label}</span>
                              <code className="sim-vpc-subnet-cidr">{sub.cidr}</code>
                            </div>
                          ))}
                          {azPublic.length === 0 && azPrivate.length === 0 && (
                            <div className="sim-vpc-subnet-empty">No subnets</div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                </div>

                {/* Column 2: Route tables */}
                <div className="sim-vpc-map-section">
                  <div className="sim-vpc-map-col-title">
                    Route tables ({wizardPlan.routeTables.length})
                  </div>
                  <div className="sim-vpc-map-stack">
                    {wizardPlan.routeTables.length === 0 ? (
                      <div className="sim-vpc-subnet-empty">Main route table only</div>
                    ) : (
                      wizardPlan.routeTables.map((rtb) => (
                        <div
                          key={rtb.id}
                          className={`sim-vpc-rtb-node ${
                            rtb.kind === 'public' ? 'is-public' : 'is-private'
                          }`}
                        >
                          <div className="sim-vpc-node-title">{rtb.label}</div>
                          <div className="sim-vpc-node-sub">
                            {rtb.subnetIds.length}{' '}
                            {rtb.subnetIds.length === 1 ? 'subnet' : 'subnets'}
                          </div>
                          {rtb.routes.map((route) => (
                            <code key={route} className="sim-vpc-node-route">
                              {route}
                            </code>
                          ))}
                        </div>
                      ))
                    )}
                  </div>
                </div>

                {/* Column 3: Network connections */}
                <div className="sim-vpc-map-section">
                  <div className="sim-vpc-map-col-title">
                    Network connections ({wizardPlan.connections.length})
                  </div>
                  <div className="sim-vpc-map-stack">
                    {wizardPlan.connections.length === 0 ? (
                      <div className="sim-vpc-subnet-empty">Isolated VPC (local only)</div>
                    ) : (
                      wizardPlan.connections.map((conn) => (
                        <div key={conn.id} className={`sim-vpc-conn-node is-${conn.kind}`}>
                          <span className="sim-vpc-conn-tag">{conn.kind.toUpperCase()}</span>
                          <span className="sim-vpc-node-title">{conn.label}</span>
                          <span className="sim-vpc-node-sub">{conn.detail}</span>
                        </div>
                      ))
                    )}
                  </div>
                </div>
              </div>
            </div>

            <div className="sim-vpc-map-legend">
              {hasPublic && (
                <span className="sim-vpc-legend-item">
                  <span className="sim-vpc-legend-dot is-public" /> Public subnet
                </span>
              )}
              {hasPrivate && (
                <span className="sim-vpc-legend-item">
                  <span className="sim-vpc-legend-dot is-private" /> Private subnet
                </span>
              )}
              <span className="sim-vpc-legend-item">
                <span className="sim-vpc-legend-dot is-rtb" /> Route table
              </span>
              <span className="sim-vpc-legend-item">
                <span className="sim-vpc-legend-dot is-conn" /> Network connection
              </span>
            </div>
          </SpaceBetween>
        </Container>
      </div>
    );
  };

  if (wizardResult) {
    const steps: WizardStep[] =
      wizardResult.steps && wizardResult.steps.length > 0
        ? wizardResult.steps
        : [
            { label: 'Created VPC', resourceId: wizardResult.vpcId, status: 'success' },
            ...(wizardResult.internetGatewayId
              ? [
                  {
                    label: 'Created internet gateway',
                    resourceId: wizardResult.internetGatewayId,
                    status: 'success',
                  },
                ]
              : []),
            ...(wizardResult.subnets || []).map((s) => ({
              label: `Created ${s.isPublic ? 'public' : 'private'} subnet (${s.cidrBlock})`,
              resourceId: s.subnetId,
              status: 'success',
            })),
            ...(wizardResult.routeTables || []).map((r) => ({
              label: `Configured route table${r.name ? ` (${r.name})` : ''}`,
              resourceId: r.routeTableId,
              status: 'success',
            })),
            ...(wizardResult.natGateways || []).map((n) => ({
              label: `Created NAT gateway${n.availabilityZone ? ` (${n.availabilityZone})` : ''}`,
              resourceId: n.natGatewayId,
              status: 'success',
            })),
            ...(wizardResult.vpcEndpointId
              ? [
                  {
                    label: 'Created S3 Gateway VPC endpoint',
                    resourceId: wizardResult.vpcEndpointId,
                    status: 'success',
                  },
                ]
              : []),
          ];

    return (
      <ContentLayout
        header={
          <Header
            variant="h1"
            description={`Region: ${region} — All requested VPC resources have been provisioned.`}
          >
            <span className="sim-service-heading">
              <ServiceIcon serviceId="vpc" size={28} />
              <span>Create VPC workflow</span>
            </span>
          </Header>
        }
      >
        <SpaceBetween size="l">
          <Alert type="success" header="You successfully created your VPC">
            VPC <code>{wizardResult.vpcId}</code> ({wizardResult.cidrBlock})
            {wizardResult.ipv6CidrBlock ? (
              <>
                {' '}
                with IPv6 block <code>{wizardResult.ipv6CidrBlock}</code>
              </>
            ) : null}{' '}
            is ready to use in <code>{region}</code>.
          </Alert>

          <Container
            header={
              <Header
                variant="h2"
                counter={`(${steps.length})`}
                description="Resources created during this workflow."
              >
                Workflow steps
              </Header>
            }
          >
            <div className="sim-vpc-workflow-list">
              {steps.map((step, idx) => (
                <div key={`${step.resourceId}-${idx}`} className="sim-vpc-workflow-item">
                  <StatusIndicator
                    type={step.status === 'failed' || step.status === 'error' ? 'error' : 'success'}
                  >
                    {step.label}
                  </StatusIndicator>
                  <code className="sim-vpc-workflow-id">{step.resourceId}</code>
                </div>
              ))}
            </div>
          </Container>

          <div className="sim-vpc-action-bar">
            <Button onClick={resetForAnother}>Create another VPC</Button>
            <Button variant="primary" wrapText={false} onClick={() => navigate('/vpc/vpcs')}>
              View VPC
            </Button>
          </div>
        </SpaceBetween>
      </ContentLayout>
    );
  }

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          description="A VPC is an isolated portion of the AWS Cloud populated by AWS objects, such as Amazon EC2 instances."
          info={
            <Popover
              dismissButton={false}
              position="right"
              size="medium"
              triggerType="custom"
              header="About VPC creation"
              content={
                <Box variant="small">
                  Choose <strong>VPC only</strong> to create a single VPC with custom CIDR, IPv6,
                  tenancy, and tags. Choose <strong>VPC and more</strong> to provision subnets,
                  route tables, an internet gateway, optional NAT gateways, and an S3 gateway
                  endpoint together with a live architecture preview.
                </Box>
              }
            >
              <Link variant="info">Info</Link>
            </Popover>
          }
        >
          <span className="sim-service-heading">
            <ServiceIcon serviceId="vpc" size={28} />
            <span>Create VPC</span>
          </span>
        </Header>
      }
    >
      <SpaceBetween size="l">
        {denied && <AccessDeniedAlert denied={denied} />}
        {submitError && (
          <Alert
            type="error"
            header="Unable to create VPC"
            dismissible
            onDismiss={() => setSubmitError(null)}
          >
            {submitError}
          </Alert>
        )}
        {azError && (
          <Alert type="warning" header="Availability Zones lookup issue">
            {azError}
          </Alert>
        )}

        <div
          className={mode === 'vpc-and-more' ? 'sim-vpc-create-grid' : undefined}
        >
          <SpaceBetween size="l">
            <Container header={<Header variant="h2">VPC settings</Header>}>
              <SpaceBetween size="l">
                <FormField
                  label="Resources to create"
                  description="Select whether to create only the VPC or also create subnets, gateways, and route tables."
                >
                  <div className="sim-vpc-mode-cards" role="radiogroup" aria-label="Resources to create">
                    <button
                      type="button"
                      role="radio"
                      aria-checked={mode === 'vpc-only'}
                      className={`sim-radio-card ${mode === 'vpc-only' ? 'is-selected' : ''}`}
                      onClick={() => setMode('vpc-only')}
                    >
                      <span className="sim-radio-dot" aria-hidden="true" />
                      <span className="sim-radio-card-body">
                        <span className="sim-radio-card-title">VPC only</span>
                        <span className="sim-radio-card-desc">
                          Create only a VPC resource with IPv4/IPv6 CIDR, tenancy, and tags.
                        </span>
                      </span>
                    </button>
                    <button
                      type="button"
                      role="radio"
                      aria-checked={mode === 'vpc-and-more'}
                      className={`sim-radio-card ${mode === 'vpc-and-more' ? 'is-selected' : ''}`}
                      onClick={() => setMode('vpc-and-more')}
                    >
                      <span className="sim-radio-dot" aria-hidden="true" />
                      <span className="sim-radio-card-body">
                        <span className="sim-radio-card-title">VPC and more</span>
                        <span className="sim-radio-card-desc">
                          Create a VPC together with subnets, route tables, IGW, NAT gateways, and endpoints.
                        </span>
                      </span>
                    </button>
                  </div>
                </FormField>

                {mode === 'vpc-only' ? (
                  <>
                    <FormField
                      label={
                        <span>
                          Name tag - <em>optional</em>
                        </span>
                      }
                      description="Creates a tag with a key of 'Name' and a value that you specify."
                    >
                      <Input
                        value={nameTag}
                        onChange={({ detail }) => setNameTag(detail.value)}
                        placeholder="my-vpc-01"
                      />
                    </FormField>

                    <FormField label="IPv4 CIDR block">
                      <RadioGroup
                        value={ipv4Mode}
                        onChange={({ detail }) => setIpv4Mode(detail.value as Ipv4Mode)}
                        items={[
                          {
                            value: 'manual',
                            label: 'IPv4 CIDR manual input',
                          },
                          {
                            value: 'ipam',
                            label: 'IPAM-allocated IPv4 CIDR block',
                            description: 'IPAM pools are not simulated locally.',
                            disabled: true,
                          },
                        ]}
                      />
                    </FormField>

                    <FormField
                      label="IPv4 CIDR"
                      description="CIDR block size must be between /16 and /28."
                      errorText={!parsedCidrResult.ok ? parsedCidrResult.error : undefined}
                      warningText={
                        parsedCidrResult.ok && parsedCidrResult.hasHostBits
                          ? `Host bits are set; AWS will normalize this to ${parsedCidrResult.networkStr}.`
                          : undefined
                      }
                    >
                      <Input
                        value={cidrBlock}
                        onChange={({ detail }) => setCidrBlock(detail.value)}
                        placeholder="10.0.0.0/24"
                      />
                    </FormField>

                    <FormField label="IPv6 CIDR block">
                      <RadioGroup
                        value={ipv6Mode}
                        onChange={({ detail }) => setIpv6Mode(detail.value as Ipv6Mode)}
                        items={[
                          {
                            value: 'none',
                            label: 'No IPv6 CIDR block',
                          },
                          {
                            value: 'amazon',
                            label: 'Amazon-provided IPv6 CIDR block',
                            description: 'Requests a /56 IPv6 CIDR block assigned by AWS.',
                          },
                          {
                            value: 'ipam',
                            label: 'IPAM-allocated IPv6 CIDR block',
                            description: 'IPAM pools are not simulated locally.',
                            disabled: true,
                          },
                          {
                            value: 'byoip',
                            label: 'IPv6 CIDR owned by me',
                            description: 'BYOIP pools are not simulated locally.',
                            disabled: true,
                          },
                        ]}
                      />
                    </FormField>

                    <FormField
                      label="Tenancy"
                      description="Choose whether instances launched into this VPC run on shared or dedicated hardware."
                    >
                      <Select
                        selectedOption={{
                          label: tenancy === 'dedicated' ? 'Dedicated' : 'Default',
                          value: tenancy,
                        }}
                        onChange={({ detail }) =>
                          setTenancy((detail.selectedOption.value as TenancyMode) || 'default')
                        }
                        options={[
                          { label: 'Default', value: 'default', description: 'Shared tenancy hardware' },
                          { label: 'Dedicated', value: 'dedicated', description: 'Single-tenant dedicated hardware' },
                        ]}
                      />
                    </FormField>

                    <FormField
                      label="VPC encryption control ($)"
                      description="Control encryption-in-transit compliance across the VPC."
                    >
                      <div
                        className="sim-radio-card-grid-3"
                        role="radiogroup"
                        aria-label="VPC encryption control"
                      >
                        <button
                          type="button"
                          role="radio"
                          aria-checked={encryptionMode === 'none'}
                          className={`sim-radio-card ${encryptionMode === 'none' ? 'is-selected' : ''}`}
                          onClick={() => setEncryptionMode('none')}
                        >
                          <span className="sim-radio-dot" aria-hidden="true" />
                          <span className="sim-radio-card-body">
                            <span className="sim-radio-card-title">None</span>
                            <span className="sim-radio-card-desc">
                              Do not enforce VPC encryption control.
                            </span>
                          </span>
                        </button>
                        <button
                          type="button"
                          role="radio"
                          aria-checked={false}
                          disabled
                          className="sim-radio-card"
                        >
                          <span className="sim-radio-dot" aria-hidden="true" />
                          <span className="sim-radio-card-body">
                            <span className="sim-radio-card-title">Monitor mode</span>
                            <span className="sim-radio-card-desc">
                              Simulated mode unavailable locally.
                            </span>
                          </span>
                        </button>
                        <button
                          type="button"
                          role="radio"
                          aria-checked={false}
                          disabled
                          className="sim-radio-card"
                        >
                          <span className="sim-radio-dot" aria-hidden="true" />
                          <span className="sim-radio-card-body">
                            <span className="sim-radio-card-title">Enforce mode</span>
                            <span className="sim-radio-card-desc">
                              Simulated mode unavailable locally.
                            </span>
                          </span>
                        </button>
                      </div>
                    </FormField>
                  </>
                ) : (
                  <>
                    <FormField
                      label="Name tag auto-generation"
                      description="Automatically generate Name tags for the VPC, subnets, route tables, and gateways."
                    >
                      <SpaceBetween size="xs">
                        <Checkbox
                          checked={autoGenerateNames}
                          onChange={({ detail }) => setAutoGenerateNames(detail.checked)}
                        >
                          Auto-generate
                        </Checkbox>
                        <Input
                          value={namePrefix}
                          disabled={!autoGenerateNames}
                          onChange={({ detail }) => setNamePrefix(detail.value)}
                          placeholder="project"
                        />
                      </SpaceBetween>
                    </FormField>

                    <FormField
                      label="IPv4 CIDR block"
                      description="CIDR block size must be between /16 and /28."
                      errorText={!parsedCidrResult.ok ? parsedCidrResult.error : undefined}
                      warningText={
                        parsedCidrResult.ok && parsedCidrResult.hasHostBits
                          ? `Host bits are set; AWS will normalize this to ${parsedCidrResult.networkStr}.`
                          : undefined
                      }
                    >
                      <Input
                        value={cidrBlock}
                        onChange={({ detail }) => setCidrBlock(detail.value)}
                        placeholder="10.0.0.0/16"
                      />
                    </FormField>

                    <FormField label="IPv6 CIDR block">
                      <RadioGroup
                        value={ipv6Mode}
                        onChange={({ detail }) => setIpv6Mode(detail.value as Ipv6Mode)}
                        items={[
                          { value: 'none', label: 'No IPv6 CIDR block' },
                          {
                            value: 'amazon',
                            label: 'Amazon-provided IPv6 CIDR block',
                          },
                        ]}
                      />
                    </FormField>

                    <FormField label="Tenancy">
                      <Select
                        selectedOption={{
                          label: tenancy === 'dedicated' ? 'Dedicated' : 'Default',
                          value: tenancy,
                        }}
                        onChange={({ detail }) =>
                          setTenancy((detail.selectedOption.value as TenancyMode) || 'default')
                        }
                        options={[
                          { label: 'Default', value: 'default' },
                          { label: 'Dedicated', value: 'dedicated' },
                        ]}
                      />
                    </FormField>

                    <FormField
                      label="Number of Availability Zones (AZs)"
                      description={
                        azLoading
                          ? `Loading Availability Zones in ${region}...`
                          : `Active AZs: ${activeAzNames.slice(0, numAzs).join(', ')}`
                      }
                    >
                      {renderNumberTilePicker([1, 2, 3], numAzs, (val) => {
                        if (val === 1 || val === 2 || val === 3) setNumAzs(val);
                      })}
                    </FormField>

                    <ColumnLayout columns={2}>
                      <FormField
                        label="Number of public subnets"
                        description="Subnets routed to the internet gateway (up to AZ count)."
                      >
                        {renderNumberTilePicker(
                          [0, 1, 2, 3],
                          publicSubnetCount,
                          setPublicSubnetCount,
                          [1, 2, 3].filter((v) => v > numAzs)
                        )}
                      </FormField>

                      <FormField
                        label="Number of private subnets"
                        description="Isolated subnets with optional NAT and endpoint routing."
                      >
                        {renderNumberTilePicker(
                          [0, 1, 2, 3],
                          privateSubnetCount,
                          setPrivateSubnetCount
                        )}
                      </FormField>
                    </ColumnLayout>

                    <FormField
                      label="NAT gateways ($)"
                      description={
                        publicSubnetCount === 0
                          ? 'Unavailable when Number of public subnets is 0.'
                          : 'Enable outbound internet access from private subnets.'
                      }
                    >
                      <div
                        className="sim-radio-card-grid-3"
                        role="radiogroup"
                        aria-label="NAT gateways"
                      >
                        {(
                          [
                            { id: 'none', title: 'None', desc: 'No NAT gateway created.' },
                            {
                              id: 'single',
                              title: 'In 1 AZ',
                              desc: 'Single NAT gateway in the first public AZ.',
                            },
                            {
                              id: 'per-az',
                              title: 'Per AZ',
                              desc: 'High availability: 1 NAT gateway per public AZ.',
                            },
                          ] as const
                        ).map((opt) => {
                          const disabled = opt.id !== 'none' && publicSubnetCount === 0;
                          const selected = natGateways === opt.id;
                          return (
                            <button
                              key={opt.id}
                              type="button"
                              role="radio"
                              aria-checked={selected}
                              disabled={disabled}
                              className={`sim-radio-card ${selected ? 'is-selected' : ''}`}
                              onClick={() => setNatGateways(opt.id)}
                            >
                              <span className="sim-radio-dot" aria-hidden="true" />
                              <span className="sim-radio-card-body">
                                <span className="sim-radio-card-title">{opt.title}</span>
                                <span className="sim-radio-card-desc">{opt.desc}</span>
                              </span>
                            </button>
                          );
                        })}
                      </div>
                    </FormField>

                    <FormField
                      label="VPC endpoints"
                      description="Access Amazon S3 privately without traversing an internet gateway or NAT."
                    >
                      <div className="sim-radio-card-grid" role="radiogroup" aria-label="VPC endpoints">
                        <button
                          type="button"
                          role="radio"
                          aria-checked={vpcEndpoints === 'none'}
                          className={`sim-radio-card ${vpcEndpoints === 'none' ? 'is-selected' : ''}`}
                          onClick={() => setVpcEndpoints('none')}
                        >
                          <span className="sim-radio-dot" aria-hidden="true" />
                          <span className="sim-radio-card-body">
                            <span className="sim-radio-card-title">None</span>
                            <span className="sim-radio-card-desc">No VPC endpoint created.</span>
                          </span>
                        </button>
                        <button
                          type="button"
                          role="radio"
                          aria-checked={vpcEndpoints === 's3'}
                          className={`sim-radio-card ${vpcEndpoints === 's3' ? 'is-selected' : ''}`}
                          onClick={() => setVpcEndpoints('s3')}
                        >
                          <span className="sim-radio-dot" aria-hidden="true" />
                          <span className="sim-radio-card-body">
                            <span className="sim-radio-card-title">S3 Gateway</span>
                            <span className="sim-radio-card-desc">
                              Attach an S3 gateway endpoint to private route tables.
                            </span>
                          </span>
                        </button>
                      </div>
                    </FormField>

                    <FormField label="DNS options">
                      <SpaceBetween size="xs">
                        <Checkbox
                          checked={enableDnsHostnames}
                          onChange={({ detail }) => setEnableDnsHostnames(detail.checked)}
                        >
                          Enable DNS hostnames
                        </Checkbox>
                        <Checkbox
                          checked={enableDnsSupport}
                          onChange={({ detail }) => setEnableDnsSupport(detail.checked)}
                        >
                          Enable DNS resolution
                        </Checkbox>
                      </SpaceBetween>
                    </FormField>
                  </>
                )}
              </SpaceBetween>
            </Container>

            {renderTagsContainer()}
          </SpaceBetween>

          {mode === 'vpc-and-more' && renderPreviewMap()}
        </div>

        <div className="sim-vpc-action-bar">
          <Button variant="link" onClick={() => navigate('/vpc/vpcs')}>
            Cancel
          </Button>
          <Button onClick={() => setPreviewCodeOpen(true)}>Preview code</Button>
          <Button
            variant="primary"
            loading={saving}
            wrapText={false}
            onClick={handleCreate}
          >
            Create VPC
          </Button>
        </div>
      </SpaceBetween>

      <Modal
        visible={previewCodeOpen}
        onDismiss={() => setPreviewCodeOpen(false)}
        size="large"
        header="Preview AWS CLI code"
        footer={
          <Box float="right">
            <SpaceBetween direction="horizontal" size="xs">
              <Button onClick={handleCopyCli}>Copy code</Button>
              <Button variant="primary" onClick={() => setPreviewCodeOpen(false)}>
                Close
              </Button>
            </SpaceBetween>
          </Box>
        }
      >
        <SpaceBetween size="s">
          <Box variant="small" color="text-body-secondary">
            Generated AWS CLI equivalent for the local simulator endpoint (<code>{endpointUrl}</code>).
          </Box>
          <pre className="sim-code-block">{previewCliCode}</pre>
        </SpaceBetween>
      </Modal>
    </ContentLayout>
  );
}
