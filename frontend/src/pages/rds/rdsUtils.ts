import { ApiError } from '../../api/client';
import type { RdsTagItem } from '../../api/types';

export type TagsLoadStatus = 'idle' | 'loading' | 'loaded' | 'denied' | 'error';

export interface EditableTagRow {
  id: string;
  Key: string;
  Value: string;
}

export const MAX_RDS_TAGS = 50;

export const PARAMETER_GROUP_FAMILIES = [
  { label: 'postgres16', value: 'postgres16', description: 'PostgreSQL 16' },
  { label: 'postgres15', value: 'postgres15', description: 'PostgreSQL 15' },
  { label: 'postgres14', value: 'postgres14', description: 'PostgreSQL 14' },
  { label: 'mysql8.0', value: 'mysql8.0', description: 'MySQL 8.0' },
  { label: 'mysql8.4', value: 'mysql8.4', description: 'MySQL 8.4' },
  { label: 'mariadb10.11', value: 'mariadb10.11', description: 'MariaDB 10.11' },
  { label: 'mariadb10.6', value: 'mariadb10.6', description: 'MariaDB 10.6' },
  { label: 'aurora-postgresql16', value: 'aurora-postgresql16', description: 'Aurora PostgreSQL 16' },
  { label: 'aurora-postgresql15', value: 'aurora-postgresql15', description: 'Aurora PostgreSQL 15' },
  { label: 'aurora-mysql8.0', value: 'aurora-mysql8.0', description: 'Aurora MySQL 8.0' },
];

export const RDS_INSTANCE_CLASSES = [
  { label: 'db.t3.micro', value: 'db.t3.micro', description: 'Burstable • 1 GiB RAM' },
  { label: 'db.t3.small', value: 'db.t3.small', description: 'Burstable • 2 GiB RAM' },
  { label: 'db.t3.medium', value: 'db.t3.medium', description: 'Burstable • 4 GiB RAM' },
  { label: 'db.r6g.large', value: 'db.r6g.large', description: 'Memory-optimized • 16 GiB RAM' },
  { label: 'db.r6g.xlarge', value: 'db.r6g.xlarge', description: 'Memory-optimized • 32 GiB RAM' },
];

export function getErrorMessage(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message) return err.message;
  return fallback;
}

export function isForbidden(err: unknown): err is ApiError {
  return err instanceof ApiError && (err.status === 403 || Boolean(err.denied));
}

export function rdsStatusType(
  status: string
): 'success' | 'stopped' | 'in-progress' | 'warning' | 'error' {
  const s = (status || '').toLowerCase();
  if (s === 'available' || s === 'complete' || s === 'active' || s === 'enabled') return 'success';
  if (s === 'stopped' || s === 'inactive') return 'stopped';
  if (s.includes('fail') || s.includes('error') || s.includes('incompatible')) return 'error';
  if (
    s.includes('creating') ||
    s.includes('starting') ||
    s.includes('stopping') ||
    s.includes('rebooting') ||
    s.includes('deleting') ||
    s.includes('modifying') ||
    s.includes('backing-up') ||
    s.includes('copying')
  ) {
    return 'in-progress';
  }
  return 'warning';
}

export function fmtDate(iso: string | null | undefined): string {
  if (!iso) return '—';
  try {
    return new Date(iso).toLocaleString();
  } catch {
    return iso;
  }
}

export function fmtShortDate(iso: string | null | undefined): string {
  if (!iso) return '—';
  try {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    const mm = String(d.getMonth() + 1).padStart(2, '0');
    const dd = String(d.getDate()).padStart(2, '0');
    const hh = String(d.getHours()).padStart(2, '0');
    const min = String(d.getMinutes()).padStart(2, '0');
    return `${mm}/${dd} ${hh}:${min}`;
  } catch {
    return iso;
  }
}

export interface TagValidationResult {
  rowErrors: Record<string, { key?: string; value?: string }>;
  summaryErrors: string[];
  isValid: boolean;
}

export function validateTagRows(rows: EditableTagRow[]): TagValidationResult {
  const rowErrors: Record<string, { key?: string; value?: string }> = {};
  const summaryErrors: string[] = [];

  if (rows.length > MAX_RDS_TAGS) {
    summaryErrors.push(`Maximum of ${MAX_RDS_TAGS} tags allowed (currently ${rows.length}).`);
  }

  const keyCounts = new Map<string, number>();
  for (const r of rows) {
    const k = r.Key.trim();
    if (k) {
      keyCounts.set(k, (keyCounts.get(k) || 0) + 1);
    }
  }

  let hasBlank = false;
  let hasDup = false;
  let hasKeyLen = false;
  let hasValLen = false;

  for (const r of rows) {
    const entry: { key?: string; value?: string } = {};
    const k = r.Key.trim();
    if (!k) {
      entry.key = 'Tag key is required.';
      hasBlank = true;
    } else if (k.length > 128) {
      entry.key = 'Tag key must be 128 characters or fewer.';
      hasKeyLen = true;
    } else if ((keyCounts.get(k) || 0) > 1) {
      entry.key = `Duplicate tag key "${k}".`;
      hasDup = true;
    }
    if (r.Value.length > 256) {
      entry.value = 'Tag value must be 256 characters or fewer.';
      hasValLen = true;
    }
    if (entry.key || entry.value) {
      rowErrors[r.id] = entry;
    }
  }

  if (hasBlank) summaryErrors.push('Every tag must have a non-empty key.');
  if (hasDup) summaryErrors.push('Tag keys must be unique.');
  if (hasKeyLen) summaryErrors.push('Tag keys must be 128 characters or fewer.');
  if (hasValLen) summaryErrors.push('Tag values must be 256 characters or fewer.');

  return {
    rowErrors,
    summaryErrors,
    isValid: summaryErrors.length === 0,
  };
}

export function rowsToTags(rows: EditableTagRow[]): RdsTagItem[] {
  return rows.map((r) => ({ Key: r.Key.trim(), Value: r.Value }));
}
