import React, { Suspense, useMemo } from 'react';
import Alert from '@cloudscape-design/components/alert';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Spinner from '@cloudscape-design/components/spinner';
import { Mode } from '@cloudscape-design/global-styles';
import { useConsole } from '../state/ConsoleContext';

const LazyAceEditor = React.lazy(() => import('./AceEditorInner'));

interface JsonPolicyEditorProps {
  value: string;
  onChange: (val: string) => void;
  readOnly?: boolean;
  height?: string;
  label?: string;
  onValidityChange?: (valid: boolean) => void;
}

export default function JsonPolicyEditor({
  value,
  onChange,
  readOnly = false,
  height = '280px',
  label,
}: JsonPolicyEditorProps) {
  const { mode } = useConsole();

  const jsonError = useMemo(() => {
    if (!value.trim()) return 'Policy document cannot be empty.';
    try {
      const parsed = JSON.parse(value);
      if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
        return 'Policy document must be a JSON object.';
      }
      return null;
    } catch (e: any) {
      return e?.message || 'Invalid JSON syntax';
    }
  }, [value]);

  const handleFormat = () => {
    try {
      const formatted = JSON.stringify(JSON.parse(value), null, 2);
      onChange(formatted);
    } catch {
      // ignore invalid JSON
    }
  };

  return (
    <SpaceBetween size="xs">
      <Box>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <Box fontWeight="bold" fontSize="body-s">
            {label || 'JSON Policy Document'}
          </Box>
          {!readOnly && (
            <Button variant="inline-link" onClick={handleFormat} disabled={!!jsonError}>
              Format JSON
            </Button>
          )}
        </div>
      </Box>
      <Suspense
        fallback={
          <Box padding="l" textAlign="center">
            <Spinner /> Loading JSON editor...
          </Box>
        }
      >
        <LazyAceEditor
          value={value}
          onChange={onChange}
          readOnly={readOnly}
          dark={mode === Mode.Dark}
          height={height}
        />
      </Suspense>
      {jsonError && (
        <Alert type="error" header="JSON Validation Error">
          {jsonError}
        </Alert>
      )}
    </SpaceBetween>
  );
}
