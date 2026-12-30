export interface ParsedIpv4Cidr {
  ok: true;
  networkInt: number;
  broadcastInt: number;
  prefix: number;
  networkStr: string;
  hasHostBits: boolean;
  totalIps: number;
}

export interface ParsedIpv4CidrError {
  ok: false;
  error: string;
}

const CIDR_REGEX = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/;

export function getErrorMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

export function intToIpv4(num: number): string {
  return [
    (num >>> 24) & 255,
    (num >>> 16) & 255,
    (num >>> 8) & 255,
    num & 255,
  ].join('.');
}

export function parseIpv4Cidr(
  raw: string,
  minPrefix = 0,
  maxPrefix = 32
): ParsedIpv4Cidr | ParsedIpv4CidrError {
  const trimmed = raw.trim();
  if (!trimmed) {
    return { ok: false, error: 'IPv4 CIDR block is required.' };
  }
  const match = CIDR_REGEX.exec(trimmed);
  if (!match) {
    return {
      ok: false,
      error: 'Enter a valid IPv4 CIDR block (for example, 10.0.1.0/24).',
    };
  }
  const octets = [
    Number(match[1]),
    Number(match[2]),
    Number(match[3]),
    Number(match[4]),
  ];
  if (octets.some((o) => Number.isNaN(o) || o < 0 || o > 255)) {
    return { ok: false, error: 'Each IPv4 octet must be between 0 and 255.' };
  }
  const prefix = Number(match[5]);
  if (Number.isNaN(prefix) || prefix < minPrefix || prefix > maxPrefix) {
    return {
      ok: false,
      error: `CIDR prefix length must be between /${minPrefix} and /${maxPrefix}.`,
    };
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
  const broadcastInt = (networkInt + totalIps - 1) >>> 0;
  return {
    ok: true,
    networkInt,
    broadcastInt,
    prefix,
    networkStr: `${intToIpv4(networkInt)}/${prefix}`,
    hasHostBits: networkInt !== ipInt,
    totalIps,
  };
}

export function isSubnetInsideVpc(
  subnet: ParsedIpv4Cidr,
  vpc: ParsedIpv4Cidr
): boolean {
  return (
    subnet.prefix >= vpc.prefix &&
    subnet.networkInt >= vpc.networkInt &&
    subnet.broadcastInt <= vpc.broadcastInt
  );
}

export function doCidrsOverlap(a: ParsedIpv4Cidr, b: ParsedIpv4Cidr): boolean {
  return a.networkInt <= b.broadcastInt && b.networkInt <= a.broadcastInt;
}

export function suggestNextSubnetCidr(
  vpcCidrStr: string,
  takenCidrs: string[]
): string {
  const vpc = parseIpv4Cidr(vpcCidrStr, 16, 28);
  if (!vpc.ok) return '';
  const takenParsed = takenCidrs
    .map((c) => parseIpv4Cidr(c, 0, 32))
    .filter((r): r is ParsedIpv4Cidr => r.ok);

  const candidatePrefix =
    vpc.prefix <= 20 ? 24 : Math.min(28, vpc.prefix + 2);
  const step = Math.pow(2, 32 - candidatePrefix);
  const maxSlots = Math.min(256, Math.floor(vpc.totalIps / step));

  for (let idx = 0; idx < maxSlots; idx += 1) {
    const start = (vpc.networkInt + idx * step) >>> 0;
    const end = (start + step - 1) >>> 0;
    if (end > vpc.broadcastInt) break;
    const candidate: ParsedIpv4Cidr = {
      ok: true,
      networkInt: start,
      broadcastInt: end,
      prefix: candidatePrefix,
      networkStr: `${intToIpv4(start)}/${candidatePrefix}`,
      hasHostBits: false,
      totalIps: step,
    };
    const overlaps = takenParsed.some((t) => doCidrsOverlap(candidate, t));
    if (!overlaps) {
      return candidate.networkStr;
    }
  }
  return '';
}

export interface SgRulePreset {
  id: string;
  label: string;
  protocol: string;
  portRange: string;
  portEditable: boolean;
}

export const SG_RULE_PRESETS: SgRulePreset[] = [
  { id: 'custom-tcp', label: 'Custom TCP', protocol: 'tcp', portRange: '', portEditable: true },
  { id: 'custom-udp', label: 'Custom UDP', protocol: 'udp', portRange: '', portEditable: true },
  { id: 'custom-icmp', label: 'Custom ICMP - IPv4', protocol: 'icmp', portRange: '-1', portEditable: true },
  { id: 'all-tcp', label: 'All TCP', protocol: 'tcp', portRange: '0-65535', portEditable: false },
  { id: 'all-udp', label: 'All UDP', protocol: 'udp', portRange: '0-65535', portEditable: false },
  { id: 'all-icmp', label: 'All ICMP - IPv4', protocol: 'icmp', portRange: 'All', portEditable: false },
  { id: 'all-traffic', label: 'All traffic', protocol: '-1', portRange: 'All', portEditable: false },
  { id: 'http', label: 'HTTP', protocol: 'tcp', portRange: '80', portEditable: false },
  { id: 'https', label: 'HTTPS', protocol: 'tcp', portRange: '443', portEditable: false },
  { id: 'ssh', label: 'SSH', protocol: 'tcp', portRange: '22', portEditable: false },
  { id: 'rdp', label: 'RDP', protocol: 'tcp', portRange: '3389', portEditable: false },
];

export function formatProtocolLabel(protocol: string): string {
  switch (protocol) {
    case '-1':
      return 'All';
    case 'tcp':
      return 'TCP';
    case 'udp':
      return 'UDP';
    case 'icmp':
      return 'ICMP';
    default:
      return protocol.toUpperCase();
  }
}

export function parsePortRange(
  raw: string,
  protocol: string
): { ok: true; fromPort: number; toPort: number } | { ok: false; error: string } {
  if (protocol === '-1') {
    return { ok: true, fromPort: -1, toPort: -1 };
  }
  const trimmed = raw.trim();
  if (protocol === 'icmp') {
    if (!trimmed || trimmed.toLowerCase() === 'all' || trimmed === '-1') {
      return { ok: true, fromPort: -1, toPort: -1 };
    }
    if (/^\d{1,3}$/.test(trimmed)) {
      const code = Number(trimmed);
      if (code >= 0 && code <= 255) {
        return { ok: true, fromPort: code, toPort: -1 };
      }
    }
    const icmpMatch = /^(-?\d{1,3})\s*-\s*(-?\d{1,3})$/.exec(trimmed);
    if (icmpMatch) {
      const from = Number(icmpMatch[1]);
      const to = Number(icmpMatch[2]);
      if (from >= -1 && from <= 255 && to >= -1 && to <= 255) {
        return { ok: true, fromPort: from, toPort: to };
      }
    }
    return { ok: false, error: 'ICMP type/code must be All, -1, or 0-255.' };
  }

  if (!trimmed) {
    return { ok: false, error: 'Port range is required (e.g. 443 or 8000-8080).' };
  }
  if (/^\d+$/.test(trimmed)) {
    const port = Number(trimmed);
    if (port < 0 || port > 65535) {
      return { ok: false, error: 'Port must be between 0 and 65535.' };
    }
    return { ok: true, fromPort: port, toPort: port };
  }
  const rangeMatch = /^(\d+)\s*-\s*(\d+)$/.exec(trimmed);
  if (rangeMatch) {
    const from = Number(rangeMatch[1]);
    const to = Number(rangeMatch[2]);
    if (from < 0 || from > 65535 || to < 0 || to > 65535) {
      return { ok: false, error: 'Ports must be between 0 and 65535.' };
    }
    if (from > to) {
      return { ok: false, error: 'Start port must be less than or equal to end port.' };
    }
    return { ok: true, fromPort: from, toPort: to };
  }
  return { ok: false, error: 'Enter a single port (443) or range (8000-8080).' };
}
