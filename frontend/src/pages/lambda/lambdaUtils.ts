import { ApiError } from '../../api/client';
import type {
  LambdaFunctionUrlCors,
  LambdaPolicyStatement,
  LambdaRuntimeCount,
} from '../../api/types';

export interface SelectChoice {
  label: string;
  value: string;
  description?: string;
}

export const LAMBDA_RUNTIMES: SelectChoice[] = [
  { label: 'Python 3.12', value: 'python3.12', description: 'Recommended Python runtime' },
  { label: 'Python 3.11', value: 'python3.11' },
  { label: 'Python 3.10', value: 'python3.10' },
  { label: 'Node.js 20.x', value: 'nodejs20.x', description: 'LTS Node.js runtime' },
  { label: 'Node.js 18.x', value: 'nodejs18.x' },
];

export const LAMBDA_ARCHITECTURES: Array<{ label: string; value: 'x86_64' | 'arm64'; description: string }> = [
  { label: 'x86_64', value: 'x86_64', description: 'Standard x86-64 processor architecture' },
  { label: 'arm64', value: 'arm64', description: 'AWS Graviton2 ARM64 architecture' },
];

export const DEFAULT_LAMBDA_HANDLER_BY_RUNTIME = (runtime: string): string =>
  runtime.toLowerCase().startsWith('nodejs')
    ? 'index.handler'
    : 'lambda_function.lambda_handler';

export const DEFAULT_LAMBDA_FILENAME_BY_RUNTIME = (runtime: string): string =>
  runtime.toLowerCase().startsWith('nodejs')
    ? 'index.mjs'
    : 'lambda_function.py';

export const FUNCTION_NAME_REGEX = /^[a-zA-Z0-9-_]{1,64}$/;
export const LAYER_NAME_REGEX = /^[a-zA-Z0-9-_]{1,140}$/;
export const ALIAS_NAME_REGEX = /^[a-zA-Z0-9-_]{1,128}$/;
export const STATEMENT_ID_REGEX = /^[a-zA-Z0-9-_]{1,100}$/;

export function getErrorMessage(e: unknown, fallback = 'Operation failed.'): string {
  if (e instanceof Error && e.message) return e.message;
  if (typeof e === 'string' && e) return e;
  return fallback;
}

export function isAccessDeniedError(e: unknown): e is ApiError {
  return e instanceof ApiError && (e.status === 403 || Boolean(e.denied));
}

export function safeDecodeURIComponent(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

export function isMappingEnabled(state: string): boolean {
  const s = (state || '').toLowerCase();
  return s === 'enabled' || s === 'enabling';
}

export function isValidEsmArn(arn: string, accountId: string): boolean {
  const cleanAccount = accountId.replace(/\D/g, '') || '123456789012';
  const escapedAccount = cleanAccount.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const re = new RegExp(`^arn:aws:(sqs|dynamodb|kinesis):[a-z0-9-]+:${escapedAccount}:.+$`);
  return re.test(arn);
}

export async function copyToClipboard(text: string): Promise<void> {
  if (!navigator.clipboard?.writeText) {
    throw new Error('Clipboard API is unavailable in this browser context.');
  }
  await navigator.clipboard.writeText(text);
}

export function formatCodeSize(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  const units = ['KB', 'MB', 'GB'];
  let val = bytes / 1024;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return `${val.toFixed(val >= 100 ? 0 : 1)} ${units[idx]}`;
}

export function formatTimestamp(value: string | null | undefined): string {
  if (!value) return '-';
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) return value;
  return parsed.toLocaleString();
}

export function normalizeRuntimes(
  runtimes: Record<string, number> | LambdaRuntimeCount[] | null | undefined
): LambdaRuntimeCount[] {
  if (!runtimes) return [];
  if (Array.isArray(runtimes)) {
    return runtimes
      .filter((item) => Boolean(item && typeof item.runtime === 'string'))
      .map((item) => ({ runtime: item.runtime, count: Number(item.count) || 0 }))
      .sort((a, b) => b.count - a.count || a.runtime.localeCompare(b.runtime));
  }
  return Object.entries(runtimes)
    .map(([runtime, count]) => ({ runtime, count: Number(count) || 0 }))
    .sort((a, b) => b.count - a.count || a.runtime.localeCompare(b.runtime));
}

export function extractPolicyPrincipal(stmt: LambdaPolicyStatement): string {
  const p = stmt.Principal;
  if (!p) return '-';
  if (typeof p === 'string') return p;
  const parts: string[] = [];
  for (const [k, v] of Object.entries(p)) {
    const vals = Array.isArray(v) ? v.join(', ') : v;
    parts.push(`${k}: ${vals}`);
  }
  return parts.join('; ') || '-';
}

export function extractPolicyAction(stmt: LambdaPolicyStatement): string {
  const a = stmt.Action;
  if (!a) return '-';
  return Array.isArray(a) ? a.join(', ') : a;
}

export function extractPolicySourceArn(stmt: LambdaPolicyStatement): string {
  const arnLike = stmt.Condition?.ArnLike;
  const sourceArn = arnLike?.['AWS:SourceArn'];
  if (!sourceArn) return '-';
  return Array.isArray(sourceArn) ? sourceArn.join(', ') : sourceArn;
}

export function extractCorsOrigins(cors: LambdaFunctionUrlCors | null | undefined): string[] {
  if (!cors) return [];
  if (Array.isArray(cors.AllowOrigins)) return cors.AllowOrigins;
  if (Array.isArray(cors.allowOrigins)) return cors.allowOrigins;
  return [];
}

export function extractCorsMethods(cors: LambdaFunctionUrlCors | null | undefined): string[] {
  if (!cors) return [];
  if (Array.isArray(cors.AllowMethods)) return cors.AllowMethods;
  if (Array.isArray(cors.allowMethods)) return cors.allowMethods;
  return [];
}

export function parseCsvOrNewlineList(raw: string): string[] {
  return Array.from(
    new Set(
      raw
        .split(/[\n,]+/)
        .map((s) => s.trim())
        .filter(Boolean)
    )
  );
}
