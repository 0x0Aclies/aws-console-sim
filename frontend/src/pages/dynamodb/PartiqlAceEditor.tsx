import { useEffect, useRef } from 'react';
import ace from 'ace-builds';
import 'ace-builds/src-noconflict/mode-sql';
import 'ace-builds/src-noconflict/theme-github';
import 'ace-builds/src-noconflict/theme-tomorrow_night_eighties';

interface PartiqlAceEditorProps {
  value: string;
  onChange: (val: string) => void;
  readOnly?: boolean;
  dark?: boolean;
  height?: string;
}

export default function PartiqlAceEditor({
  value,
  onChange,
  readOnly = false,
  dark = false,
  height = '220px',
}: PartiqlAceEditorProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const editorRef = useRef<ace.Ace.Editor | null>(null);
  const suppressChangeRef = useRef(false);
  const onChangeRef = useRef(onChange);

  useEffect(() => {
    onChangeRef.current = onChange;
  }, [onChange]);

  useEffect(() => {
    if (!containerRef.current) return;
    const editor = ace.edit(containerRef.current, {
      mode: 'ace/mode/sql',
      theme: dark ? 'ace/theme/tomorrow_night_eighties' : 'ace/theme/github',
      readOnly,
      fontSize: 13,
      showPrintMargin: false,
      tabSize: 2,
      useSoftTabs: true,
      wrap: true,
      useWorker: false,
    });
    editor.setValue(value, -1);
    editor.session.on('change', () => {
      if (!suppressChangeRef.current) {
        onChangeRef.current(editor.getValue());
      }
    });
    editorRef.current = editor;
    return () => {
      editor.destroy();
      editorRef.current = null;
    };
    // Initial mount only; reactive updates handled in dedicated effects below.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    const editor = editorRef.current;
    if (!editor) return;
    editor.setTheme(dark ? 'ace/theme/tomorrow_night_eighties' : 'ace/theme/github');
  }, [dark]);

  useEffect(() => {
    const editor = editorRef.current;
    if (!editor) return;
    editor.setReadOnly(readOnly);
  }, [readOnly]);

  useEffect(() => {
    const editor = editorRef.current;
    if (!editor) return;
    if (editor.getValue() !== value) {
      suppressChangeRef.current = true;
      const pos = editor.getCursorPosition();
      editor.setValue(value, -1);
      editor.moveCursorToPosition(pos);
      suppressChangeRef.current = false;
    }
  }, [value]);

  return (
    <div
      ref={containerRef}
      style={{
        width: '100%',
        height,
        border: '1px solid var(--sim-border-color)',
        borderRadius: '4px',
      }}
    />
  );
}
