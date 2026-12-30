import type { SqsDeadLetterSource, SqsQueueItem, SqsTagItem } from '../../api/types';

export const MAX_SQS_TAGS = 50;
export const MAX_TAG_KEY_LEN = 128;
export const MAX_TAG_VALUE_LEN = 256;

export const MIN_VISIBILITY_TIMEOUT = 0;
export const MAX_VISIBILITY_TIMEOUT = 43200;
export const MIN_RETENTION_SECONDS = 60;
export const MAX_RETENTION_SECONDS = 1209600;
export const MIN_DELAY_SECONDS = 0;
export const MAX_DELAY_SECONDS = 900;
export const MIN_WAIT_TIME_SECONDS = 0;
export const MAX_WAIT_TIME_SECONDS = 20;
export const MIN_MAX_RECEIVE_COUNT = 1;
export const MAX_MAX_RECEIVE_COUNT = 1000;

export function getErrorMessage(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message) return err.message;
  return fallback;
}

export function parseStrictInteger(raw: string): number | null {
  const trimmed = raw.trim();
  if (!/^-?\d+$/.test(trimmed)) return null;
  const parsed = Number(trimmed);
  return Number.isSafeInteger(parsed) ? parsed : null;
}

export function formatDurationSeconds(seconds: number): string {
  if (seconds % 86400 === 0) {
    const days = seconds / 86400;
    return `${days} ${days === 1 ? 'day' : 'days'} (${seconds.toLocaleString()} seconds)`;
  }
  if (seconds % 3600 === 0) {
    const hours = seconds / 3600;
    return `${hours} ${hours === 1 ? 'hour' : 'hours'} (${seconds.toLocaleString()} seconds)`;
  }
  if (seconds % 60 === 0) {
    const mins = seconds / 60;
    return `${mins} ${mins === 1 ? 'minute' : 'minutes'} (${seconds.toLocaleString()} seconds)`;
  }
  return `${seconds.toLocaleString()} seconds`;
}

export function parseJsonObjectString(raw: string): { formatted?: string; error?: string } {
  const trimmed = raw.trim();
  if (!trimmed) {
    return { error: 'JSON document cannot be empty.' };
  }
  try {
    const parsed: unknown = JSON.parse(trimmed);
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
      return { error: 'Document must be a valid JSON object.' };
    }
    return { formatted: JSON.stringify(parsed) };
  } catch (e: unknown) {
    return { error: getErrorMessage(e, 'Invalid JSON syntax.') };
  }
}

export function prettyJson(raw: string | undefined | null): string {
  if (!raw || !raw.trim()) return '';
  try {
    const parsed: unknown = JSON.parse(raw);
    return JSON.stringify(parsed, null, 2);
  } catch {
    return raw;
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function normalizeTagItems(raw: unknown): SqsTagItem[] {
  const source = isRecord(raw) && 'tags' in raw ? raw.tags : raw;
  if (Array.isArray(source)) {
    const out: SqsTagItem[] = [];
    for (const entry of source) {
      if (isRecord(entry)) {
        const key = typeof entry.Key === 'string' ? entry.Key : typeof entry.key === 'string' ? entry.key : '';
        const value =
          typeof entry.Value === 'string' ? entry.Value : typeof entry.value === 'string' ? entry.value : '';
        if (key) {
          out.push({ Key: key, Value: value });
        }
      }
    }
    return out;
  }
  if (isRecord(source)) {
    return Object.entries(source)
      .filter(([, v]) => typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean')
      .map(([Key, v]) => ({ Key, Value: String(v) }));
  }
  return [];
}

export function validateTagItems(items: SqsTagItem[]): {
  valid: boolean;
  error?: string;
  normalized: SqsTagItem[];
} {
  if (items.length > MAX_SQS_TAGS) {
    return {
      valid: false,
      error: `Maximum of ${MAX_SQS_TAGS} tags allowed per queue.`,
      normalized: [],
    };
  }
  const seen = new Set<string>();
  const normalized: SqsTagItem[] = [];
  for (let i = 0; i < items.length; i += 1) {
    const k = items[i].Key.trim();
    const v = items[i].Value;
    if (!k) {
      return { valid: false, error: `Tag row ${i + 1}: key is required.`, normalized: [] };
    }
    if (k.length > MAX_TAG_KEY_LEN) {
      return {
        valid: false,
        error: `Tag "${k}": key must be ${MAX_TAG_KEY_LEN} characters or fewer.`,
        normalized: [],
      };
    }
    if (v.length > MAX_TAG_VALUE_LEN) {
      return {
        valid: false,
        error: `Tag "${k}": value must be ${MAX_TAG_VALUE_LEN} characters or fewer.`,
        normalized: [],
      };
    }
    if (seen.has(k)) {
      return { valid: false, error: `Duplicate tag key "${k}".`, normalized: [] };
    }
    seen.add(k);
    normalized.push({ Key: k, Value: v });
  }
  return { valid: true, normalized };
}

function queueNameFromUrl(url: string): string {
  const parts = url.replace(/\/+$/, '').split('/');
  return parts[parts.length - 1] || url;
}

export function normalizeDeadLetterSources(raw: unknown): SqsDeadLetterSource[] {
  let list: unknown[] = [];
  if (Array.isArray(raw)) {
    list = raw;
  } else if (isRecord(raw)) {
    if (Array.isArray(raw.sourceQueues)) list = raw.sourceQueues;
    else if (Array.isArray(raw.deadLetterSourceQueues)) list = raw.deadLetterSourceQueues;
    else if (Array.isArray(raw.queueUrls)) list = raw.queueUrls;
    else if (Array.isArray(raw.queues)) list = raw.queues;
    else if (Array.isArray(raw.sources)) list = raw.sources;
  }

  const out: SqsDeadLetterSource[] = [];
  for (const item of list) {
    if (typeof item === 'string') {
      out.push({
        queueName: queueNameFromUrl(item),
        queueUrl: item,
        queueArn: '',
      });
    } else if (isRecord(item)) {
      const queueUrl = typeof item.queueUrl === 'string' ? item.queueUrl : '';
      const queueName =
        typeof item.queueName === 'string' && item.queueName
          ? item.queueName
          : queueUrl
            ? queueNameFromUrl(queueUrl)
            : '';
      const queueArn = typeof item.queueArn === 'string' ? item.queueArn : '';
      if (queueName || queueUrl) {
        out.push({ queueName: queueName || queueUrl, queueUrl, queueArn });
      }
    }
  }
  return out;
}

export function extractRedrivePolicy(
  rp: SqsQueueItem['redrivePolicy']
): { deadLetterTargetArn: string; maxReceiveCount: number } | null {
  if (!rp) return null;
  let obj: unknown = rp;
  if (typeof rp === 'string') {
    try {
      obj = JSON.parse(rp);
    } catch {
      return null;
    }
  }
  if (!isRecord(obj)) return null;
  const arn = typeof obj.deadLetterTargetArn === 'string' ? obj.deadLetterTargetArn : '';
  if (!arn) return null;
  const countRaw = obj.maxReceiveCount;
  const maxReceiveCount =
    typeof countRaw === 'number' && Number.isFinite(countRaw)
      ? Math.max(1, Math.trunc(countRaw))
      : typeof countRaw === 'string' && /^\d+$/.test(countRaw)
        ? Math.max(1, Number(countRaw))
        : 5;
  return { deadLetterTargetArn: arn, maxReceiveCount };
}

export function buildDefaultQueuePolicy(
  region: string,
  accountId: string,
  queueName: string
): string {
  const safeName = queueName.trim() || 'my-queue';
  const doc = {
    Version: '2012-10-17',
    Id: `arn:aws:sqs:${region}:${accountId}:${safeName}/SQSDefaultPolicy`,
    Statement: [
      {
        Sid: 'AllowAccountSendReceive',
        Effect: 'Allow',
        Principal: {
          AWS: `arn:aws:iam::${accountId}:root`,
        },
        Action: ['sqs:SendMessage', 'sqs:ReceiveMessage', 'sqs:DeleteMessage'],
        Resource: `arn:aws:sqs:${region}:${accountId}:${safeName}`,
      },
    ],
  };
  return JSON.stringify(doc, null, 2);
}

export function formatCreatedTimestamp(ts: string | null | undefined): string {
  if (!ts) return '-';
  const n = Number(ts);
  if (!Number.isNaN(n) && n > 1000000) {
    return new Date(n * 1000).toISOString().replace('T', ' ').slice(0, 19) + 'Z';
  }
  return ts;
}
