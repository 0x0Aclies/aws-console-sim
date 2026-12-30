import Alert from '@cloudscape-design/components/alert';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import Input from '@cloudscape-design/components/input';
import SpaceBetween from '@cloudscape-design/components/space-between';
import type { CwTagItem } from '../../api/types';

export const MAX_TAGS = 50;
export const MAX_TAG_KEY_LEN = 128;
export const MAX_TAG_VAL_LEN = 256;

export interface EditableTag extends CwTagItem {
  id: string;
}

let nextTagRowId = 1;

export function createTagRow(key = '', value = ''): EditableTag {
  return { id: `tag-row-${nextTagRowId++}`, Key: key, Value: value };
}

export function normalizeTags(tags: CwTagItem[]): CwTagItem[] {
  const map = new Map<string, string>();
  for (const t of tags) {
    const k = t.Key.trim();
    if (!k) continue;
    map.set(k, t.Value);
  }
  return Array.from(map.entries())
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([Key, Value]) => ({ Key, Value }));
}

export function validateEditableTags(tags: EditableTag[]): {
  errors: string[];
  blankKeyCount: number;
  duplicateKeys: string[];
} {
  const errors: string[] = [];
  if (tags.length > MAX_TAGS) {
    errors.push(`Maximum of ${MAX_TAGS} tags allowed (currently ${tags.length}).`);
  }
  let blankKeyCount = 0;
  let keyTooLong = false;
  let valTooLong = false;
  const seen = new Set<string>();
  const duplicates = new Set<string>();

  for (const t of tags) {
    const k = t.Key.trim();
    if (k.length === 0) {
      blankKeyCount += 1;
    } else {
      if (k.length > MAX_TAG_KEY_LEN) {
        keyTooLong = true;
      }
      if (seen.has(k)) {
        duplicates.add(k);
      } else {
        seen.add(k);
      }
    }
    if (t.Value.length > MAX_TAG_VAL_LEN) {
      valTooLong = true;
    }
  }

  const duplicateKeys = Array.from(duplicates);
  if (keyTooLong) {
    errors.push(`Tag keys must be ${MAX_TAG_KEY_LEN} characters or fewer.`);
  }
  if (valTooLong) {
    errors.push(`Tag values must be ${MAX_TAG_VAL_LEN} characters or fewer.`);
  }
  if (duplicateKeys.length > 0) {
    errors.push(`Duplicate tag key(s): ${duplicateKeys.join(', ')}.`);
  }
  return { errors, blankKeyCount, duplicateKeys };
}

export function TagEditorRows({
  tags,
  onChange,
  disabled,
}: {
  tags: EditableTag[];
  onChange: (next: EditableTag[]) => void;
  disabled?: boolean;
}) {
  const validation = validateEditableTags(tags);
  const dupSet = new Set(validation.duplicateKeys);

  return (
    <SpaceBetween size="xs">
      {validation.errors.length > 0 && (
        <Alert type="error">
          {validation.errors.map((err, i) => (
            <div key={i}>{err}</div>
          ))}
        </Alert>
      )}
      {validation.blankKeyCount > 0 && (
        <Alert type="warning">
          {validation.blankKeyCount} tag row(s) have a blank key and will be ignored when saving.
        </Alert>
      )}
      {tags.length === 0 ? (
        <Box variant="small" color="text-body-secondary">
          No tags configured. Click Add tag to attach key-value metadata.
        </Box>
      ) : (
        tags.map((tag) => {
          const trimmedKey = tag.Key.trim();
          const keyInvalid =
            trimmedKey.length > MAX_TAG_KEY_LEN ||
            (trimmedKey.length > 0 && dupSet.has(trimmedKey));
          return (
            <div
              key={tag.id}
              style={{
                display: 'grid',
                gridTemplateColumns: 'minmax(140px, 1fr) minmax(140px, 1fr) auto',
                gap: '8px',
                alignItems: 'center',
              }}
            >
              <Input
                value={tag.Key}
                disabled={disabled}
                invalid={keyInvalid}
                placeholder="Key (1–128 chars)"
                onChange={({ detail }) => {
                  const next = tags.map((t) =>
                    t.id === tag.id ? { ...t, Key: detail.value } : t
                  );
                  onChange(next);
                }}
              />
              <Input
                value={tag.Value}
                disabled={disabled}
                invalid={tag.Value.length > MAX_TAG_VAL_LEN}
                placeholder="Value (0–256 chars)"
                onChange={({ detail }) => {
                  const next = tags.map((t) =>
                    t.id === tag.id ? { ...t, Value: detail.value } : t
                  );
                  onChange(next);
                }}
              />
              <Button
                wrapText={false}
                disabled={disabled}
                onClick={() => onChange(tags.filter((t) => t.id !== tag.id))}
              >
                Remove
              </Button>
            </div>
          );
        })
      )}
      <Box>
        <SpaceBetween direction="horizontal" size="xs" alignItems="center">
          <Button
            wrapText={false}
            disabled={disabled || tags.length >= MAX_TAGS}
            onClick={() => onChange([...tags, createTagRow()])}
          >
            Add tag
          </Button>
          <Box variant="small" color="text-body-secondary">
            {tags.length} / {MAX_TAGS} tags
          </Box>
        </SpaceBetween>
      </Box>
    </SpaceBetween>
  );
}
