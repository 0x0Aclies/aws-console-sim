import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import FormField from '@cloudscape-design/components/form-field';
import Input from '@cloudscape-design/components/input';
import SpaceBetween from '@cloudscape-design/components/space-between';
import { MAX_RDS_TAGS, type EditableTagRow, type TagValidationResult } from './rdsUtils';

interface RdsTagEditorProps {
  rows: EditableTagRow[];
  onChange: (rows: EditableTagRow[]) => void;
  validation?: TagValidationResult;
  showValidation?: boolean;
  disabled?: boolean;
  nextId: () => string;
}

export default function RdsTagEditor({
  rows,
  onChange,
  validation,
  showValidation = false,
  disabled = false,
  nextId,
}: RdsTagEditorProps) {
  const handleAdd = () => {
    if (disabled || rows.length >= MAX_RDS_TAGS) return;
    onChange([...rows, { id: nextId(), Key: '', Value: '' }]);
  };

  const handleUpdate = (id: string, patch: Partial<Pick<EditableTagRow, 'Key' | 'Value'>>) => {
    onChange(rows.map((row) => (row.id === id ? { ...row, ...patch } : row)));
  };

  const handleRemove = (id: string) => {
    onChange(rows.filter((row) => row.id !== id));
  };

  return (
    <SpaceBetween size="s">
      {rows.length === 0 ? (
        <Box color="text-body-secondary" fontSize="body-s">
          No tags configured.
        </Box>
      ) : (
        <SpaceBetween size="xs">
          {rows.map((row) => {
            const err = showValidation ? validation?.rowErrors[row.id] : undefined;
            return (
              <div
                key={row.id}
                style={{
                  display: 'grid',
                  gridTemplateColumns: 'minmax(0, 1fr) minmax(0, 1fr) auto',
                  gap: '8px',
                  alignItems: 'start',
                }}
              >
                <FormField label="Key" errorText={err?.key}>
                  <Input
                    value={row.Key}
                    disabled={disabled}
                    placeholder="e.g. Environment"
                    onChange={({ detail }) => handleUpdate(row.id, { Key: detail.value })}
                  />
                </FormField>
                <FormField label="Value - optional" errorText={err?.value}>
                  <Input
                    value={row.Value}
                    disabled={disabled}
                    placeholder="e.g. dev"
                    onChange={({ detail }) => handleUpdate(row.id, { Value: detail.value })}
                  />
                </FormField>
                <div style={{ paddingTop: '24px' }}>
                  <Button
                    wrapText={false}
                    disabled={disabled}
                    onClick={() => handleRemove(row.id)}
                  >
                    Remove
                  </Button>
                </div>
              </div>
            );
          })}
        </SpaceBetween>
      )}
      <SpaceBetween direction="horizontal" size="s" alignItems="center">
        <Button
          wrapText={false}
          disabled={disabled || rows.length >= MAX_RDS_TAGS}
          onClick={handleAdd}
        >
          Add new tag
        </Button>
        <Box fontSize="body-s" color="text-body-secondary">
          You can add up to {MAX_RDS_TAGS - rows.length} more tag
          {MAX_RDS_TAGS - rows.length === 1 ? '' : 's'}.
        </Box>
      </SpaceBetween>
    </SpaceBetween>
  );
}
