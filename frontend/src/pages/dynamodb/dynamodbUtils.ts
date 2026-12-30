import type { DynamoTableItem } from '../../api/types';

export function getErrorMessage(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message) return err.message;
  return fallback;
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function keyOf(table: DynamoTableItem, role: 'HASH' | 'RANGE'): string {
  const entry = table.keySchema?.find((k) => k.KeyType === role);
  if (!entry) return '—';
  const attr = table.attributeDefinitions?.find((a) => a.AttributeName === entry.AttributeName);
  return attr ? `${entry.AttributeName} (${attr.AttributeType})` : entry.AttributeName;
}

export function keyNameOf(table: DynamoTableItem | null, role: 'HASH' | 'RANGE'): string {
  if (!table) return '';
  return table.keySchema?.find((k) => k.KeyType === role)?.AttributeName ?? '';
}

export function keyTypeOf(table: DynamoTableItem | null, attrName: string): string {
  if (!table || !attrName) return 'S';
  return table.attributeDefinitions?.find((a) => a.AttributeName === attrName)?.AttributeType ?? 'S';
}

export function formatBytes(bytes: number | undefined): string {
  if (bytes === undefined || !Number.isFinite(bytes) || bytes < 0) return '—';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
}

export function parseKeyValue(
  raw: string,
  attrType: string,
  label: string
): { ok: true; value: string | number } | { ok: false; error: string } {
  const trimmed = raw.trim();
  if (attrType === 'N') {
    const num = Number(trimmed);
    if (trimmed === '' || !Number.isFinite(num)) {
      return { ok: false, error: `${label} must be a valid number (type N).` };
    }
    return { ok: true, value: num };
  }
  return { ok: true, value: trimmed };
}

export function formatPolicyJson(raw: string | null | undefined): string {
  if (!raw || !raw.trim()) return '';
  try {
    return JSON.stringify(JSON.parse(raw), null, 2);
  } catch {
    return raw;
  }
}

export function buildSampleTablePolicy(tableArn: string): string {
  return JSON.stringify(
    {
      Version: '2012-10-17',
      Statement: [
        {
          Sid: 'AllowAccountReadWrite',
          Effect: 'Allow',
          Principal: {
            AWS: 'arn:aws:iam::123456789012:root',
          },
          Action: ['dynamodb:GetItem', 'dynamodb:PutItem', 'dynamodb:Query', 'dynamodb:Scan'],
          Resource: tableArn || 'arn:aws:dynamodb:us-east-1:123456789012:table/example-table',
        },
      ],
    },
    null,
    2
  );
}
