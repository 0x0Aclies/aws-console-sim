import { ApiError } from '../../api/client';

export const BUCKET_NAME_REGEX = /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/;
export const AP_NAME_REGEX = /^[a-z0-9][a-z0-9-]{1,48}[a-z0-9]$/;
export const CONFIG_ID_REGEX = /^[a-zA-Z0-9._-]{1,64}$/;
export const VALID_CORS_METHODS = new Set(['GET', 'PUT', 'HEAD', 'POST', 'DELETE']);

export function validateRelativeObjectPath(
  value: string,
  label: string,
  required: boolean,
  maxLength = 256
): string | undefined {
  const trimmed = value.trim();
  if (!trimmed) return required ? `${label} is required.` : undefined;
  if (trimmed.length > maxLength) return `${label} must be ${maxLength} characters or fewer.`;
  if (trimmed.includes('\\') || trimmed.split('/').includes('..')) {
    return `${label} cannot contain "\\" or ".." path segments.`;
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

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let value = bytes / 1024;
  let unitIdx = 0;
  while (value >= 1024 && unitIdx < units.length - 1) {
    value /= 1024;
    unitIdx += 1;
  }
  return `${value.toFixed(value >= 100 ? 0 : 1)} ${units[unitIdx]}`;
}

export function buildDefaultAccessPointPolicy(
  accountId: string,
  region: string,
  accessPointName: string
): Record<string, unknown> {
  const cleanAccount = accountId.replace(/\D/g, '') || '123456789012';
  return {
    Version: '2012-10-17',
    Statement: [
      {
        Sid: 'AllowAccountAccess',
        Effect: 'Allow',
        Principal: { AWS: `arn:aws:iam::${cleanAccount}:root` },
        Action: ['s3:GetObject', 's3:PutObject', 's3:ListBucket'],
        Resource: [
          `arn:aws:s3:${region}:${cleanAccount}:accesspoint/${accessPointName}`,
          `arn:aws:s3:${region}:${cleanAccount}:accesspoint/${accessPointName}/object/*`,
        ],
      },
    ],
  };
}
