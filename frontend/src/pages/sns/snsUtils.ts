import type {
  SnsPlatformApplicationItem,
  SnsSubscriptionItem,
  SnsTagItem,
} from '../../api/types';

export const MAX_SNS_TAGS = 50;
export const MAX_SNS_TAG_KEY_LEN = 128;
export const MAX_SNS_TAG_VALUE_LEN = 256;

export const SNS_PROTOCOLS = [
  { label: 'Amazon SQS', value: 'sqs' },
  { label: 'Email (simulated)', value: 'email' },
  { label: 'Email-JSON (simulated)', value: 'email-json' },
  { label: 'SMS (simulated)', value: 'sms' },
];

export const SNS_PUSH_PLATFORMS = [
  { label: 'Firebase Cloud Messaging (GCM / FCM)', value: 'GCM' },
  { label: 'Apple Push Notification service (APNS)', value: 'APNS' },
  { label: 'APNS Sandbox', value: 'APNS_SANDBOX' },
  { label: 'Amazon Device Messaging (ADM)', value: 'ADM' },
  { label: 'Baidu Cloud Push', value: 'BAIDU' },
  { label: 'Windows Push Notification Service (WNS)', value: 'WNS' },
];

export function getErrorMessage(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message) return err.message;
  return fallback;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function topicNameFromArn(arn: string): string {
  if (!arn) return '-';
  const idx = arn.lastIndexOf(':');
  return idx >= 0 && idx < arn.length - 1 ? arn.slice(idx + 1) : arn;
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

export function normalizeSnsTags(raw: unknown): SnsTagItem[] {
  const source = isRecord(raw) && 'tags' in raw ? raw.tags : raw;
  if (Array.isArray(source)) {
    const out: SnsTagItem[] = [];
    for (const entry of source) {
      if (isRecord(entry)) {
        const key =
          typeof entry.Key === 'string'
            ? entry.Key
            : typeof entry.key === 'string'
              ? entry.key
              : '';
        const value =
          typeof entry.Value === 'string'
            ? entry.Value
            : typeof entry.value === 'string'
              ? entry.value
              : '';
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

export function validateSnsTags(items: SnsTagItem[]): {
  valid: boolean;
  error?: string;
  normalized: SnsTagItem[];
} {
  if (items.length > MAX_SNS_TAGS) {
    return {
      valid: false,
      error: `Maximum of ${MAX_SNS_TAGS} tags allowed per topic.`,
      normalized: [],
    };
  }
  const seen = new Set<string>();
  const normalized: SnsTagItem[] = [];
  for (let i = 0; i < items.length; i += 1) {
    const k = items[i].Key.trim();
    const v = items[i].Value;
    if (!k) {
      return { valid: false, error: `Tag row ${i + 1}: key is required.`, normalized: [] };
    }
    if (k.length > MAX_SNS_TAG_KEY_LEN) {
      return {
        valid: false,
        error: `Tag "${k}": key must be ${MAX_SNS_TAG_KEY_LEN} characters or fewer.`,
        normalized: [],
      };
    }
    if (v.length > MAX_SNS_TAG_VALUE_LEN) {
      return {
        valid: false,
        error: `Tag "${k}": value must be ${MAX_SNS_TAG_VALUE_LEN} characters or fewer.`,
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

export function deriveSubscriptionStatus(sub: SnsSubscriptionItem): string {
  if (sub.status && sub.status.trim()) return sub.status;
  const arn = sub.subscriptionArn.trim();
  if (!arn || arn.toLowerCase() === 'pendingconfirmation') {
    return 'Pending confirmation';
  }
  if (arn.toLowerCase() === 'deleted') {
    return 'Deleted';
  }
  return 'Confirmed';
}

export function parsePlatformApp(item: SnsPlatformApplicationItem): {
  arn: string;
  name: string;
  platform: string;
  enabled: string;
} {
  const arn = item.platformApplicationArn || '';
  let name = item.name || '';
  let platform = item.platform || '';
  if (!name || !platform) {
    // Format: arn:aws:sns:region:account:app/PLATFORM/NAME
    const marker = ':app/';
    const idx = arn.indexOf(marker);
    if (idx >= 0) {
      const rest = arn.slice(idx + marker.length).split('/');
      if (!platform && rest[0]) platform = rest[0];
      if (!name && rest[1]) name = rest.slice(1).join('/');
    }
  }
  const enabled =
    typeof item.enabled === 'boolean'
      ? item.enabled
        ? 'Enabled'
        : 'Disabled'
      : item.attributes?.Enabled === 'false'
        ? 'Disabled'
        : 'Enabled';
  return {
    arn,
    name: name || arn,
    platform: platform || '-',
    enabled,
  };
}

export function buildDefaultTopicPolicy(
  region: string,
  accountId: string,
  topicName: string
): string {
  const safeName = topicName.trim() || 'my-topic';
  const doc = {
    Version: '2012-10-17',
    Id: '__default_policy_ID',
    Statement: [
      {
        Sid: '__default_statement_ID',
        Effect: 'Allow',
        Principal: {
          AWS: '*',
        },
        Action: [
          'SNS:GetTopicAttributes',
          'SNS:SetTopicAttributes',
          'SNS:AddPermission',
          'SNS:RemovePermission',
          'SNS:DeleteTopic',
          'SNS:Subscribe',
          'SNS:ListSubscriptionsByTopic',
          'SNS:Publish',
        ],
        Resource: `arn:aws:sns:${region}:${accountId}:${safeName}`,
        Condition: {
          StringEquals: {
            'AWS:SourceOwner': accountId,
          },
        },
      },
    ],
  };
  return JSON.stringify(doc, null, 2);
}

export function buildDefaultFilterPolicy(): string {
  return JSON.stringify(
    {
      eventType: ['order_created', 'order_updated'],
    },
    null,
    2
  );
}
