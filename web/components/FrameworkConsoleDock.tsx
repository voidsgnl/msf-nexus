'use client';

import { useCallback, useEffect, useRef, useState } from 'react';
import { ChevronUp, Maximize2, Minimize2, Minus, Terminal, X } from 'lucide-react';
import { ConsolePanel } from './ui/primitives';

type ConsoleStatus = 'connecting' | 'connected' | 'offline';
type PanelMode = 'default' | 'open' | 'collapsed' | 'maximized';

interface FrameworkConsoleDockProps {
  workspace: string | null;
  engineConnected: boolean;
  pathname: string;
}

function getConsoleTitle(pathname: string, taskStreamLabel: string | null): string {
  if (pathname.startsWith('/tasks') && taskStreamLabel) {
    return `Live Worker Stream — Task #${taskStreamLabel}`;
  }
  if (pathname.startsWith('/modules')) return 'msfconsole (Module Terminal)';
  if (pathname.startsWith('/target-map')) return 'msfconsole (Topology & Module Console)';
  if (pathname.startsWith('/sessions')) return 'msfconsole (Session Console)';
  if (pathname.startsWith('/loot')) return 'msfconsole (Credentials & Loot DB Output)';
  if (pathname.startsWith('/recon')) return 'msfconsole (Recon & Scan Outputs)';
  if (pathname.startsWith('/tasks')) return 'Live Worker Stream';
  if (pathname.startsWith('/notifications')) return 'msfconsole (Framework Event Log)';
  if (pathname.startsWith('/listeners')) return 'msfconsole (Listeners & Payloads Event Log)';
  if (pathname.startsWith('/pivots')) return 'msfconsole (Pivots & Routing Log)';
  if (pathname.startsWith('/settings')) return 'msfconsole (System & RPC Connection Log)';
  if (pathname.startsWith('/copilot')) return 'msfconsole (AI Staged Command Output)';
  if (pathname.startsWith('/vulnerabilities')) return 'msfconsole (Vulnerability Audit Log)';
  return taskStreamLabel
    ? `msfconsole (Framework Console · Task #${taskStreamLabel})`
    : 'msfconsole (Framework Console)';
}

export function FrameworkConsoleDock({
  workspace,
  engineConnected,
  pathname,
}: FrameworkConsoleDockProps) {
  const [mode, setMode] = useState<PanelMode>('default');
  const [status, setStatus] = useState<ConsoleStatus>('connecting');
  const [lines, setLines] = useState<string[]>([]);
  const [taskStreamLabel, setTaskStreamLabel] = useState<string | null>(null);
  const [command, setCommand] = useState('');
  const socketRef = useRef<WebSocket | null>(null);
  const scrollRef = useRef<HTMLDivElement>(null);

  const effectiveMode: Exclude<PanelMode, 'default'> =
    mode === 'default' ? (pathname === '/' ? 'collapsed' : 'open') : mode;
  const collapsed = effectiveMode === 'collapsed';
  const maximized = effectiveMode === 'maximized';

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
        const config = (await configResponse.json()) as { url?: string };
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
    if (!collapsed) {
      scrollRef.current?.scrollTo({ top: scrollRef.current.scrollHeight, behavior: 'smooth' });
    }
  }, [lines, collapsed, maximized]);

  useEffect(() => {
    const handleTaskStream = (event: Event) => {
      const detail = (
        event as CustomEvent<{
          taskId?: string;
          selected?: boolean;
          data?: string;
          line?: string;
          jobs_l?: unknown;
        }>
      ).detail;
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

  const title = getConsoleTitle(pathname, taskStreamLabel);

  return (
    <div
      className={
        pathname.startsWith('/modules')
          ? 'shrink-0 px-3 pb-3'
          : 'shrink-0 px-gutter-lg pb-gutter-md'
      }
    >
      <ConsolePanel
        title={title}
        icon={<Terminal className="w-3.5 h-3.5" aria-hidden="true" />}
        collapsed={collapsed}
        bodyRef={scrollRef}
        className={collapsed ? undefined : maximized ? 'h-80' : 'h-44'}
        actions={
          <>
            <span
              className={`font-mono text-[11px] mr-1 ${
                displayStatus === 'connected' ? 'text-success' : 'text-warning'
              }`}
              title="Read-only command policy: mutating and operational commands are blocked"
            >
              {displayStatus === 'connected'
                ? 'Connected'
                : displayStatus === 'connecting'
                  ? 'Connecting…'
                  : 'Offline'}
            </span>
            {!collapsed && (
              <button
                type="button"
                onClick={() => setMode(maximized ? 'open' : 'maximized')}
                aria-label={maximized ? 'Restore console height' : 'Expand console height'}
                title={maximized ? 'Restore height' : 'Expand height'}
                className="p-1 rounded hover:bg-dark-surface-container-high hover:text-dark-on-surface cursor-pointer"
              >
                {maximized ? (
                  <Minimize2 className="w-3.5 h-3.5" aria-hidden="true" />
                ) : (
                  <Maximize2 className="w-3.5 h-3.5" aria-hidden="true" />
                )}
              </button>
            )}
            <button
              type="button"
              onClick={() => setMode(collapsed ? 'open' : 'collapsed')}
              aria-label={collapsed ? 'Expand Framework console' : 'Collapse Framework console'}
              title={collapsed ? 'Open console' : 'Minimize console'}
              className="p-1 rounded hover:bg-dark-surface-container-high hover:text-dark-on-surface cursor-pointer"
            >
              {collapsed ? (
                <ChevronUp className="w-3.5 h-3.5" aria-hidden="true" />
              ) : (
                <Minus className="w-3.5 h-3.5" aria-hidden="true" />
              )}
            </button>
            {!collapsed && (
              <button
                type="button"
                onClick={() => setMode('collapsed')}
                aria-label="Hide Framework console"
                title="Hide console"
                className="p-1 rounded hover:bg-dark-surface-container-high hover:text-dark-on-surface cursor-pointer"
              >
                <X className="w-3.5 h-3.5" aria-hidden="true" />
              </button>
            )}
          </>
        }
        footer={
          <form
            onSubmit={(event) => {
              event.preventDefault();
              sendCommand();
            }}
            className="flex items-center gap-2 border-t border-dark-outline-variant bg-dark-surface-container-lowest px-gutter-md py-1.5 shrink-0"
          >
            <span className="font-mono text-mono-sm text-dark-primary shrink-0">msf6 &gt;</span>
            <input
              value={command}
              onChange={(event) => setCommand(event.target.value)}
              disabled={displayStatus !== 'connected'}
              placeholder="help · version · workspace -v · db_status · hosts · services · sessions · jobs"
              className="min-w-0 flex-1 bg-transparent font-mono text-mono-sm text-dark-on-surface outline-none placeholder:text-dark-on-surface-variant disabled:opacity-50"
            />
            <span className="hidden xl:inline font-body text-[11px] text-dark-on-surface-variant shrink-0">
              Read-only policy
            </span>
            <button
              type="submit"
              disabled={displayStatus !== 'connected' || !command.trim()}
              className="px-2.5 py-0.5 rounded bg-dark-primary-container text-dark-on-primary-container font-label text-label-sm disabled:opacity-40 cursor-pointer shrink-0"
            >
              Send
            </button>
          </form>
        }
      >
        {lines.length === 0 ? (
          <div className="text-dark-on-surface-variant">
            {displayStatus === 'offline'
              ? 'Framework console offline. Connect msfrpcd and select a workspace to stream live msfconsole output.'
              : 'Waiting for Framework console output…'}
          </div>
        ) : (
          lines.map((line, index) => (
            <div
              key={index}
              className={
                line.startsWith('[!]')
                  ? 'text-warning'
                  : line.startsWith('[+]')
                    ? 'text-success'
                    : line.startsWith('[*]') || line.startsWith('msf6')
                      ? 'text-dark-primary'
                      : ''
              }
            >
              {line}
            </div>
          ))
        )}
      </ConsolePanel>
    </div>
  );
}
