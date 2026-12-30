import { ApiError } from '../../api/client';

export const IAM_ALIAS_REGEX = /^[a-z0-9](?:[a-z0-9-]{1,61}[a-z0-9])?$/;
export const IAM_ENTITY_NAME_REGEX = /^[\w+=,.@-]{1,128}$/;
export const SAML_PROVIDER_NAME_REGEX = /^[a-zA-Z0-9._-]{1,128}$/;
export const IAM_MFA_NAME_REGEX = /^[a-zA-Z0-9+=,.@_-]{1,64}$/;
export const IAM_PATH_REGEX = /^\/(?:[\x21-\x7e]*\/)?$/;
export const OIDC_THUMBPRINT_REGEX = /^[a-fA-F0-9]{40}$/;

export function validateAccountAlias(alias: string): string | undefined {
  const trimmed = alias.trim();
  if (!trimmed) return 'Account alias is required.';
  if (trimmed.length < 3 || trimmed.length > 63) {
    return 'Account alias must be between 3 and 63 characters.';
  }
  if (!IAM_ALIAS_REGEX.test(trimmed)) {
    return 'Use only lowercase letters, digits, and hyphens; start and end with a letter or digit.';
  }
  if (trimmed.includes('--')) {
    return 'Account alias cannot contain consecutive hyphens.';
  }
  return undefined;
}

export function validateIamPath(path: string): string | undefined {
  const trimmed = path.trim();
  if (!trimmed) return undefined;
  if (trimmed.length > 512) return 'Path must be 512 characters or fewer.';
  if (
    !trimmed.startsWith('/') ||
    !trimmed.endsWith('/') ||
    trimmed.includes('//') ||
    trimmed.includes('..') ||
    trimmed.includes('\\') ||
    !IAM_PATH_REGEX.test(trimmed)
  ) {
    return 'Path must start and end with "/", contain only printable ASCII characters without spaces, and cannot contain "//", "..", or "\\".';
  }
  return undefined;
}

export function getErrorMessage(e: unknown, fallback = 'Operation failed.'): string {
  if (e instanceof Error && e.message) return e.message;
  if (typeof e === 'string' && e) return e;
  return fallback;
}

export function isAccessDeniedError(e: unknown): e is ApiError {
  return e instanceof ApiError && (e.status === 403 || Boolean(e.denied));
}

export async function copyToClipboard(text: string): Promise<void> {
  if (!navigator.clipboard?.writeText) {
    throw new Error('Clipboard API is unavailable in this browser context.');
  }
  await navigator.clipboard.writeText(text);
}

export function formatIamDate(iso: string | null | undefined): string {
  if (!iso || iso === 'N/A' || iso === 'no_information') return '-';
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString();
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
