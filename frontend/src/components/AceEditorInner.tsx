import { useEffect, useRef } from 'react';
import ace from 'ace-builds';
import 'ace-builds/src-noconflict/mode-javascript';
import 'ace-builds/src-noconflict/mode-json';
import 'ace-builds/src-noconflict/mode-python';
import 'ace-builds/src-noconflict/mode-text';
import 'ace-builds/src-noconflict/mode-yaml';
import 'ace-builds/src-noconflict/theme-github';
import 'ace-builds/src-noconflict/theme-tomorrow_night_eighties';

// Web worker is disabled per-editor via useWorker: false option below

type EditorLanguage = 'json' | 'python' | 'javascript' | 'text' | 'yaml';

const ACE_MODE_MAP: Record<EditorLanguage, string> = {
  json: 'ace/mode/json',
  python: 'ace/mode/python',
  javascript: 'ace/mode/javascript',
  text: 'ace/mode/text',
  yaml: 'ace/mode/yaml',
};

interface AceEditorInnerProps {
  value: string;
  onChange: (val: string) => void;
  readOnly?: boolean;
  dark?: boolean;
  height?: string;
  language?: EditorLanguage;
}

export default function AceEditorInner({
  value,
  onChange,
  readOnly = false,
  dark = false,
  height = '280px',
  language = 'json',
}: AceEditorInnerProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const editorRef = useRef<ace.Ace.Editor | null>(null);
  const suppressChange = useRef(false);
  const onChangeRef = useRef(onChange);

  useEffect(() => {
    onChangeRef.current = onChange;
  }, [onChange]);

  useEffect(() => {
    if (!containerRef.current) return;
    const editor = ace.edit(containerRef.current, {
      mode: ACE_MODE_MAP[language],
      theme: dark ? 'ace/theme/tomorrow_night_eighties' : 'ace/theme/github',
      readOnly,
      fontSize: 13,
      showPrintMargin: false,
      tabSize: language === 'python' ? 4 : 2,
      useSoftTabs: true,
      wrap: true,
      useWorker: false,
    });
    editor.setValue(value, -1);
    editor.session.on('change', () => {
      if (!suppressChange.current) {
        onChangeRef.current(editor.getValue());
      }
    });
    editorRef.current = editor;

    let resizeObserver: ResizeObserver | null = null;
    if (typeof ResizeObserver !== 'undefined') {
      resizeObserver = new ResizeObserver(() => {
        editor.resize();
      });
      resizeObserver.observe(containerRef.current);
    }

    return () => {
      if (resizeObserver) {
        resizeObserver.disconnect();
        resizeObserver = null;
      }
      editor.destroy();
      editorRef.current = null;
    };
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
    editor.session.setMode(ACE_MODE_MAP[language]);
    editor.session.setTabSize(language === 'python' ? 4 : 2);
  }, [language]);

  useEffect(() => {
    const editor = editorRef.current;
    if (!editor) return;
    editor.setReadOnly(readOnly);
  }, [readOnly]);

  useEffect(() => {
    const editor = editorRef.current;
    if (!editor) return;
    if (editor.getValue() !== value) {
      suppressChange.current = true;
      const pos = editor.getCursorPosition();
      editor.setValue(value, -1);
      editor.moveCursorToPosition(pos);
      suppressChange.current = false;
    }
  }, [value]);

  return (
    <div
      ref={containerRef}
      style={{
        width: '100%',
        height,
        border: '1px solid #87959660',
        borderRadius: '4px',
      }}
    />
  );
}
