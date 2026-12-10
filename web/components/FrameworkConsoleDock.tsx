'use client';

import { useCallback, useEffect, useRef, useState } from 'react';
import { ChevronDown, ChevronUp, Terminal, Wifi, WifiOff } from 'lucide-react';

type ConsoleStatus = 'connecting' | 'connected' | 'offline';

interface FrameworkConsoleDockProps {
  workspace: string | null;
  engineConnected: boolean;
}

export function FrameworkConsoleDock({ workspace, engineConnected }: FrameworkConsoleDockProps) {
  const [open, setOpen] = useState(false);
  const [status, setStatus] = useState<ConsoleStatus>('connecting');
  const [lines, setLines] = useState<string[]>([]);
  const [taskStreamLabel, setTaskStreamLabel] = useState<string | null>(null);
  const [command, setCommand] = useState('');
  const socketRef = useRef<WebSocket | null>(null);
  const scrollRef = useRef<HTMLDivElement>(null);

  const appendLines = useCallback((value: string) => {
    const incoming = value.split(/\r?\n/).filter((line) => line.length > 0);
    if (incoming.length === 0) return;
    setLines((current) => [...current, ...incoming].slice(-500));
  }, []);

  useEffect(() => {
    if (!engineConnected || !workspace) {
      socketRef.current?.close();
      socketRef.current = null;
      return;
    }

    let disposed = false;
    let retryTimer: ReturnType<typeof setTimeout> | null = null;
    let socket: WebSocket | null = null;

    const connect = async () => {
      setStatus('connecting');
      try {
        const configResponse = await fetch('/api/console/config', { cache: 'no-store' });
        if (!configResponse.ok) throw new Error('Console endpoint unavailable.');
        const config = await configResponse.json() as { url?: string };
        if (!config.url) throw new Error('Console endpoint is not configured.');

        const endpoint = new URL(config.url);
        endpoint.hostname = window.location.hostname;
        endpoint.protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
        if (disposed) return;

        socket = new WebSocket(endpoint.toString());
        socketRef.current = socket;
        socket.onopen = () => {
          if (!disposed) {
            setStatus('connected');
            appendLines('[*] Connected to the authenticated Framework console.');
          }
        };
        socket.onmessage = (event) => {
          if (!disposed && typeof event.data === 'string') appendLines(event.data);
        };
        socket.onerror = () => {
          if (!disposed) setStatus('offline');
        };
        socket.onclose = () => {
          if (disposed) return;
          setStatus('offline');
          appendLines('[!] Framework console connection closed. Reconnecting…');
          retryTimer = setTimeout(() => void connect(), 4000);
        };
      } catch (error) {
        if (disposed) return;
        setStatus('offline');
        appendLines('[!] ' + (error instanceof Error ? error.message : 'Console connection failed.'));
        retryTimer = setTimeout(() => void connect(), 4000);
      }
    };

    void connect();
    return () => {
      disposed = true;
      if (retryTimer) clearTimeout(retryTimer);
      socket?.close();
      socketRef.current = null;
    };
  }, [workspace, engineConnected, appendLines]);

  useEffect(() => {
    scrollRef.current?.scrollTo({ top: scrollRef.current.scrollHeight, behavior: 'smooth' });
  }, [lines, open]);

  useEffect(() => {
    const handleTaskStream = (event: Event) => {
      const detail = (event as CustomEvent<{
        taskId?: string;
        selected?: boolean;
        data?: string;
        line?: string;
        jobs_l?: unknown;
      }>).detail;
      if (detail.taskId) setTaskStreamLabel(detail.taskId);
      if (detail.selected && detail.taskId) {
        appendLines('[*] Live Worker Stream attached to Task #' + detail.taskId);
      }
      if (detail.line) appendLines(detail.line);
      if (detail.data) appendLines(detail.data);
      if (detail.jobs_l) {
        appendLines('msf6 > jobs -l');
        appendLines(JSON.stringify(detail.jobs_l, null, 2));
      }
    };
    window.addEventListener('nexus-task-stream', handleTaskStream);
    return () => window.removeEventListener('nexus-task-stream', handleTaskStream);
  }, [appendLines]);

  const displayStatus: ConsoleStatus = !engineConnected || !workspace ? 'offline' : status;

  const sendCommand = () => {
    const value = command.trim();
    if (!value || socketRef.current?.readyState !== WebSocket.OPEN) return;
    socketRef.current.send(value);
    setCommand('');
  };

  return (
    <div className="fixed bottom-0 right-4 z-50 w-[min(900px,calc(100vw-2rem))]">
      {open && (
        <section className="h-64 rounded-t-md border border-dark-outline-variant bg-dark-surface-container-low shadow-2xl flex flex-col overflow-hidden">
          <header className="px-gutter-md py-2 border-b border-dark-outline-variant flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 min-w-0">
              <Terminal className="w-4 h-4 text-dark-primary" aria-hidden="true" />
              <span className="font-label text-label-md text-dark-on-surface">{taskStreamLabel ? `Live Worker Stream — Task #${taskStreamLabel}` : "Framework Console"}</span>
              <span className={`font-mono text-mono-sm ${displayStatus === 'connected' ? 'text-success' : 'text-warning'}`}>
                {displayStatus === 'connected' ? 'Connected' : displayStatus === 'connecting' ? 'Connecting…' : 'Unavailable'}
              </span>
              <span className="hidden sm:inline font-body text-body-xs text-dark-on-surface-variant">
                Read-only command policy
              </span>
            </div>
            <button
              type="button"
              onClick={() => setOpen(false)}
              aria-label="Collapse Framework console"
              className="p-1 text-dark-on-surface-variant hover:text-dark-on-surface cursor-pointer"
            >
              <ChevronDown className="w-4 h-4" aria-hidden="true" />
            </button>
          </header>
          <div ref={scrollRef} className="flex-1 overflow-y-auto bg-dark-surface-container-lowest p-gutter-sm font-mono text-mono-sm text-dark-on-surface whitespace-pre-wrap">
            {lines.length === 0 ? (
              <div className="text-dark-on-surface-variant">Waiting for Framework console output…</div>
            ) : lines.map((line, index) => (
              <div key={index} className={line.startsWith('[!]') ? 'text-warning' : line.startsWith('[+]') ? 'text-success' : ''}>{line}</div>
            ))}
          </div>
          <form
            onSubmit={(event) => {
              event.preventDefault();
              sendCommand();
            }}
            className="flex items-center gap-2 border-t border-dark-outline-variant p-2"
          >
            <span className="font-mono text-mono-sm text-dark-primary">msf6 &gt;</span>
            <input
              value={command}
              onChange={(event) => setCommand(event.target.value)}
              disabled={displayStatus !== 'connected'}
              placeholder="help · version · workspace -v · db_status · hosts · services · sessions · jobs"
              className="min-w-0 flex-1 bg-transparent font-mono text-mono-sm text-dark-on-surface outline-none placeholder:text-dark-on-surface-variant disabled:opacity-50"
            />
            <button
              type="submit"
              disabled={displayStatus !== 'connected' || !command.trim()}
              className="px-3 py-1 rounded bg-dark-primary-container text-dark-on-primary-container font-label text-label-sm disabled:opacity-40 cursor-pointer"
            >
              Send
            </button>
          </form>
          <div className="px-2 pb-1 font-body text-body-xs text-dark-on-surface-variant">
            Mutating and operational commands are blocked. Use the scoped approval workflow for operations.
          </div>
        </section>
      )}
      <button
        type="button"
        onClick={() => setOpen((value) => !value)}
        className="ml-auto flex items-center gap-2 px-3 py-2 rounded-t-md border border-b-0 border-dark-outline-variant bg-dark-surface-container text-dark-on-surface shadow-lg hover:border-dark-primary cursor-pointer"
        aria-expanded={open}
      >
        {displayStatus === 'connected' ? <Wifi className="w-3.5 h-3.5 text-success" aria-hidden="true" /> : <WifiOff className="w-3.5 h-3.5 text-warning" aria-hidden="true" />}
        <span className="font-label text-label-sm">{taskStreamLabel ? `Task #${taskStreamLabel} · Framework Console` : "Framework Console"}</span>
        {open ? <ChevronDown className="w-3.5 h-3.5" aria-hidden="true" /> : <ChevronUp className="w-3.5 h-3.5" aria-hidden="true" />}
      </button>
    </div>
  );
}
