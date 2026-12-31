import { useEffect, useRef, useState } from 'react';
import { Terminal } from '@xterm/xterm';
import { FitAddon } from '@xterm/addon-fit';
import '@xterm/xterm/css/xterm.css';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import SpaceBetween from '@cloudscape-design/components/space-between';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import { useConsole } from '../state/ConsoleContext';

export default function CloudShellPanel() {
  const { region, activePrincipal } = useConsole();
  const termContainerRef = useRef<HTMLDivElement | null>(null);
  const wsRef = useRef<WebSocket | null>(null);
  const [connState, setConnState] = useState<'connecting' | 'connected' | 'disconnected'>('connecting');
  const [reconnectKey, setReconnectKey] = useState(0);

  useEffect(() => {
    const el = termContainerRef.current;
    if (!el) return;

    let disposed = false;
    let rafId: number | null = null;

    const term = new Terminal({
      cursorBlink: true,
      fontSize: 13,
      fontFamily: '"JetBrains Mono", "Fira Code", ui-monospace, monospace',
      theme: {
        background: '#0f0f0f',
        foreground: '#e8e8e8',
        cursor: '#ff9900',
      },
      rows: 12,
    });
    const fitAddon = new FitAddon();
    term.loadAddon(fitAddon);
    term.open(el);

    const safeFit = () => {
      if (disposed) return false;
      try {
        if (!el.isConnected || el.clientWidth === 0 || el.clientHeight === 0) return false;
        fitAddon.fit();
        return true;
      } catch {
        return false;
      }
    };

    const sendResize = (ws: WebSocket) => {
      if (disposed) return;
      try {
        if (ws.readyState === WebSocket.OPEN && typeof term.rows === 'number' && typeof term.cols === 'number') {
          ws.send(JSON.stringify({ type: 'resize', rows: term.rows, cols: term.cols }));
        }
      } catch {
        // ignore resize send after dispose/close
      }
    };

    rafId = window.requestAnimationFrame(() => {
      if (!disposed) safeFit();
    });

    const proto = window.location.protocol === 'https:' ? 'wss' : 'ws';
    const wsUrl = `${proto}://${window.location.host}/ws/cloudshell?region=${encodeURIComponent(
      region
    )}&principal=${encodeURIComponent(activePrincipal.arn)}`;

    setConnState('connecting');
    const ws = new WebSocket(wsUrl);
    wsRef.current = ws;

    ws.onopen = () => {
      if (disposed) return;
      setConnState('connected');
      if (safeFit()) {
        sendResize(ws);
      }
    };

    ws.onmessage = (event) => {
      if (disposed) return;
      try {
        term.write(typeof event.data === 'string' ? event.data : '');
      } catch {
        // ignore write after dispose
      }
    };

    ws.onerror = () => {
      if (!disposed) setConnState('disconnected');
    };

    ws.onclose = () => {
      if (!disposed) setConnState('disconnected');
    };

    const dataDispose = term.onData((data) => {
      if (disposed) return;
      try {
        if (ws.readyState === WebSocket.OPEN) {
          ws.send(data);
        }
      } catch {
        // ignore send after dispose
      }
    });

    const onResize = () => {
      if (disposed) return;
      if (rafId !== null) window.cancelAnimationFrame(rafId);
      rafId = window.requestAnimationFrame(() => {
        rafId = null;
        if (disposed) return;
        const prevRows = term.rows;
        const prevCols = term.cols;
        if (safeFit() && (term.rows !== prevRows || term.cols !== prevCols || prevRows === 0)) {
          sendResize(ws);
        }
      });
    };
    window.addEventListener('resize', onResize);
    const resizeObserver = new ResizeObserver(onResize);
    resizeObserver.observe(el);
    if (el.parentElement) {
      resizeObserver.observe(el.parentElement);
    }

    return () => {
      disposed = true;
      resizeObserver.disconnect();
      if (rafId !== null) {
        window.cancelAnimationFrame(rafId);
        rafId = null;
      }
      window.removeEventListener('resize', onResize);
      try {
        dataDispose.dispose();
      } catch {
        // ignore
      }
      try {
        ws.onopen = null;
        ws.onmessage = null;
        ws.onerror = null;
        ws.onclose = null;
        ws.close();
      } catch {
        // ignore
      }
      try {
        term.dispose();
      } catch {
        // ignore
      }
      wsRef.current = null;
    };
  }, [region, activePrincipal.arn, reconnectKey]);

  return (
    <div className="sim-cloudshell-root">
      <div className="sim-cloudshell-toolbar">
        <SpaceBetween direction="horizontal" size="s">
          <StatusIndicator
            type={connState === 'connected' ? 'success' : connState === 'connecting' ? 'loading' : 'warning'}
          >
            {connState === 'connected'
              ? 'Connected (Isolated Shell)'
              : connState === 'connecting'
              ? 'Connecting...'
              : 'Disconnected'}
          </StatusIndicator>
          <Box variant="small" color="text-body-secondary">
            Principal: <code>{activePrincipal.name}</code> | Region: <code>{region}</code>
          </Box>
        </SpaceBetween>
        <Button iconName="refresh" onClick={() => setReconnectKey((k) => k + 1)}>
          New Session
        </Button>
      </div>
      <div className="sim-xterm-frame">
        <div ref={termContainerRef} className="sim-xterm-container" data-testid="cloudshell-terminal" />
      </div>
    </div>
  );
}
