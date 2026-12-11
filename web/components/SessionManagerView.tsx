'use client';

import React, { useEffect, useMemo, useRef, useState } from 'react';
import Link from 'next/link';
import {
  FileDown,
  FolderOpen,
  Info,
  ListChecks,
  Monitor,
  Network,
  RefreshCw,
  Route,
  Skull,
  Terminal,
} from 'lucide-react';
import { useNexus } from '@/lib/nexus-store';
import { ExportReportModal } from './ExportReportModal';
import { ConsolePanel, PageHeader, Panel, StatusPill, ToolButton } from './ui/primitives';

interface SessionLogLine {
  id: string;
  sessionId: string;
  kind: 'prompt' | 'info' | 'success' | 'muted' | 'warn';
  prefix?: string;
  text: string;
}

export function SessionManagerView() {
  const {
    workspace,
    sessions,
    selectedSessionId,
    setSelectedSessionId,
    closeSession,
    listeners,
    refreshFrameworkInventory,
  } = useNexus();

  const [filterText, setFilterText] = useState('');
  const [exportOpen, setExportOpen] = useState(false);
  const [logs, setLogs] = useState<SessionLogLine[]>([]);
  const [command, setCommand] = useState('');
  const [sendingCommand, setSendingCommand] = useState(false);
  const [inspectorTab, setInspectorTab] = useState<'info' | 'filesystem' | 'processes' | 'network'>('info');
  const [filesystemPath, setFilesystemPath] = useState('');

  const endRef = useRef<HTMLDivElement>(null);
  const commandInputRef = useRef<HTMLInputElement>(null);

  const appendLog = (
    entry: Omit<SessionLogLine, 'id' | 'sessionId'>,
    sessionId = selectedSessionId ?? sessions[0]?.id ?? '',
  ) => {
    setLogs((prev) => [...prev, { ...entry, sessionId, id: `${Date.now()}-${Math.random()}` }]);
  };

  const stopFrameworkSession = async (sessionId: string) => {
    if (!workspace) {
      appendLog({
        kind: 'warn',
        prefix: '[!]',
        text: 'Select a persisted workspace before stopping a Framework session.',
      });
      return;
    }
    try {
      let csrfToken = sessionStorage.getItem('nexus_csrf_token');
      if (!csrfToken) {
        const sessionResponse = await fetch('/api/auth/session', { cache: 'no-store' });
        if (!sessionResponse.ok) throw new Error('Could not validate the operator session.');
        const session = (await sessionResponse.json()) as { csrf_token?: string };
        csrfToken = session.csrf_token ?? null;
      }
      if (!csrfToken) throw new Error('The session CSRF token is unavailable.');

      const response = await fetch(
        `/api/sessions/${encodeURIComponent(workspace)}/${encodeURIComponent(sessionId)}/stop`,
        {
          method: 'POST',
          headers: { 'X-CSRF-Token': csrfToken },
          cache: 'no-store',
        },
      );
      if (!response.ok) {
        const payload = (await response.json()) as { error?: string };
        throw new Error(payload.error ?? 'Framework rejected the session stop request.');
      }
      closeSession(sessionId);
      appendLog({
        kind: 'warn',
        prefix: '[!]',
        text: `Framework session #${sessionId} stop request accepted.`,
      });
    } catch (error) {
      appendLog({
        kind: 'warn',
        prefix: '[!]',
        text: error instanceof Error ? error.message : 'Could not stop the Framework session.',
      });
    }
  };

  useEffect(() => {
    endRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [logs]);

  const activeSessions = useMemo(
    () => sessions.filter((s) => s.status !== 'Closed'),
    [sessions],
  );

  const meterpreterCount = useMemo(
    () =>
      activeSessions.filter(
        (s) => s.kind === 'Interactive' || /meterpreter/i.test(s.sessionType),
      ).length,
    [activeSessions],
  );
  const shellCount = Math.max(0, activeSessions.length - meterpreterCount);
  const activeListenersCount = useMemo(
    () => listeners.filter((l) => l.status === 'Listening').length,
    [listeners],
  );

  const filteredSessions = useMemo(() => {
    const q = filterText.trim().toLowerCase();
    if (!q) return sessions;
    return sessions.filter(
      (s) =>
        s.ip.toLowerCase().includes(q) ||
        s.hostname.toLowerCase().includes(q) ||
        s.platform.toLowerCase().includes(q) ||
        s.user.toLowerCase().includes(q),
    );
  }, [sessions, filterText]);

  const currentSession = sessions.find((s) => s.id === selectedSessionId) || sessions[0] || null;
  const isMeterpreter = Boolean(currentSession?.sessionType?.toLowerCase().includes('meterpreter'));
  const terminalName = isMeterpreter ? 'meterpreter' : 'shell';

  const submitSessionCommand = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const value = command.trim();
    if (!value || !currentSession || sendingCommand) return;
    setSendingCommand(true);
    appendLog(
      { kind: 'prompt', prefix: `${terminalName}/session #${currentSession.id} >`, text: value },
      currentSession.id,
    );
    setCommand('');
    try {
      let csrfToken = sessionStorage.getItem('nexus_csrf_token');
      if (!csrfToken) {
        const sessionResponse = await fetch('/api/auth/session', { cache: 'no-store' });
        if (!sessionResponse.ok) throw new Error('Could not validate the operator session.');
        const session = (await sessionResponse.json()) as { csrf_token?: string };
        csrfToken = session.csrf_token ?? null;
      }
      if (!csrfToken) throw new Error('The session CSRF token is unavailable.');
      const response = await fetch(`/api/engine/sessions/${encodeURIComponent(currentSession.id)}/write`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken },
        body: JSON.stringify({ data: value }),
        cache: 'no-store',
      });
      if (!response.ok) {
        const payload = (await response.json().catch(() => ({}))) as { error?: string };
        throw new Error(payload.error ?? 'Framework rejected the session input.');
      }
    } catch (error) {
      appendLog({
        kind: 'warn',
        prefix: '[!]',
        text: error instanceof Error ? error.message : 'Session input failed.',
      });
    } finally {
      setSendingCommand(false);
    }
  };

  useEffect(() => {
    if (!currentSession || currentSession.status === 'Closed') return;
    let active = true;
    const readOutput = async () => {
      try {
        const response = await fetch(`/api/engine/sessions/${encodeURIComponent(currentSession.id)}/read`, {
          cache: 'no-store',
        });
        if (!response.ok) return;
        const payload = (await response.json()) as { items?: { data?: string } };
        const output = payload.items?.data;
        if (active && typeof output === 'string' && output.length > 0) {
          appendLog({ kind: 'info', text: output.replace(/\\r/g, '') }, currentSession.id);
        }
      } catch {
        // A transient read failure should not interrupt the session UI.
      }
    };
    void readOutput();
    const interval = window.setInterval(readOutput, 1200);
    return () => {
      active = false;
      window.clearInterval(interval);
    };
    // Polling follows the selected Framework session.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [currentSession?.id, currentSession?.status]);

  const handleSelectSession = (id: string) => {
    setSelectedSessionId(id);
    const target = sessions.find((s) => s.id === id);
    if (target) {
      appendLog(
        {
          kind: 'info',
          prefix: '[*]',
          text: `Switched context to Session #${target.id} (${target.hostname || target.ip})`,
        },
        target.id,
      );
    }
  };

  const runInspectorCommand = async (value: string) => {
    if (!currentSession || sendingCommand) return;
    if (!currentSession.sessionType?.toLowerCase().includes('meterpreter')) {
      appendLog(
        { kind: 'warn', prefix: '[!]', text: 'These inspector actions require a Meterpreter session.' },
        currentSession.id,
      );
      return;
    }
    setSendingCommand(true);
    appendLog(
      { kind: 'prompt', prefix: `meterpreter/session #${currentSession.id} >`, text: value },
      currentSession.id,
    );
    try {
      let csrfToken = sessionStorage.getItem('nexus_csrf_token');
      if (!csrfToken) {
        const sessionResponse = await fetch('/api/auth/session', { cache: 'no-store' });
        if (!sessionResponse.ok) throw new Error('Could not validate the operator session.');
        const session = (await sessionResponse.json()) as { csrf_token?: string };
        csrfToken = session.csrf_token ?? null;
      }
      if (!csrfToken) throw new Error('The session CSRF token is unavailable.');
      const response = await fetch(`/api/engine/sessions/${encodeURIComponent(currentSession.id)}/write`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken },
        body: JSON.stringify({ data: value.endsWith('\n') ? value : `${value}\n` }),
        cache: 'no-store',
      });
      if (!response.ok) {
        const payload = (await response.json().catch(() => ({}))) as { error?: string };
        throw new Error(payload.error ?? 'Framework rejected the inspection command.');
      }
    } catch (error) {
      appendLog(
        {
          kind: 'warn',
          prefix: '[!]',
          text: error instanceof Error ? error.message : 'Inspection command failed.',
        },
        currentSession.id,
      );
    } finally {
      setSendingCommand(false);
    }
  };

  const refreshSessions = async () => {
    try {
      await refreshFrameworkInventory();
      appendLog({
        kind: 'info',
        prefix: '[*]',
        text: 'Framework session and job inventory refresh completed.',
      });
    } catch (error) {
      appendLog({
        kind: 'warn',
        prefix: '[!]',
        text: error instanceof Error ? error.message : 'Framework inventory refresh failed.',
      });
    }
  };

  const stopAllSessions = async () => {
    for (const session of activeSessions) {
      await stopFrameworkSession(session.id);
    }
  };

  const sessionLogs = currentSession
    ? logs.filter((line) => line.sessionId === currentSession.id)
    : [];

  return (
    <main className="flex-1 px-gutter-lg pt-gutter-md pb-gutter-md flex flex-col gap-gutter-md bg-dark-background min-w-0">
      <PageHeader
        title="Session Manager"
        subtitle="Manage Active Meterpreter & Shell Sessions, Pivoting Routes, and Post-Exploitation Tasks"
      />

      {/* Summary & Action Toolbar */}
      <section className="rounded-md bg-dark-surface-container-low border border-dark-outline-variant px-gutter-md py-2.5 flex flex-wrap items-center justify-between gap-gutter-sm">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 font-label text-label-md text-dark-on-surface-variant tabular-nums">
          <span>
            Active Sessions: <strong className="text-dark-on-surface">{activeSessions.length}</strong>
          </span>
          <span className="text-dark-outline-variant" aria-hidden="true">|</span>
          <span>
            Meterpreter: <strong className="text-dark-on-surface">{meterpreterCount}</strong>
          </span>
          <span className="text-dark-outline-variant" aria-hidden="true">|</span>
          <span>
            Shell: <strong className="text-dark-on-surface">{shellCount}</strong>
          </span>
          <span className="text-dark-outline-variant" aria-hidden="true">|</span>
          <span>
            Pivots Active:{' '}
            <strong className="text-dark-on-surface">
              {currentSession?.routeShort ? currentSession.routeShort : 'Not reported'}
            </strong>
          </span>
          <span className="text-dark-outline-variant" aria-hidden="true">|</span>
          <Link href="/listeners" className="hover:text-dark-primary transition-colors">
            Listeners: <strong className="text-success">{activeListenersCount} Active</strong>
          </Link>
        </div>

        <div className="flex flex-wrap items-center gap-gutter-xs">
          <Link
            href="/listeners"
            className="inline-flex items-center gap-1.5 rounded border border-dark-outline-variant bg-dark-surface-container px-gutter-md py-1.5 font-label text-label-md text-dark-on-surface hover:border-dark-primary transition-colors whitespace-nowrap"
          >
            Spawn Listener
          </Link>
          <ToolButton
            icon={<Route className="w-3.5 h-3.5" aria-hidden="true" />}
            onClick={() => setInspectorTab('network')}
            disabled={!currentSession}
          >
            Route Traffic / Pivot
          </ToolButton>
          <ToolButton
            variant="danger"
            icon={<Skull className="w-3.5 h-3.5 text-dark-error" aria-hidden="true" />}
            onClick={() => void stopAllSessions()}
            disabled={activeSessions.length === 0}
          >
            Kill All Sessions
          </ToolButton>
          <ToolButton
            icon={<RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />}
            onClick={() => void refreshSessions()}
          >
            Refresh Status
          </ToolButton>
          <ToolButton
            variant="primary"
            icon={<FileDown className="w-3.5 h-3.5" aria-hidden="true" />}
            onClick={() => setExportOpen(true)}
            disabled={sessions.length === 0}
          >
            Export Report
          </ToolButton>
        </div>
      </section>

      {/* Main Split: Table + Interactive Terminal (8 cols) | Inspector (4 cols) */}
      <div className="grid grid-cols-12 gap-gutter-md flex-1 min-h-0">
        <div className="col-span-12 xl:col-span-8 flex flex-col gap-gutter-md min-w-0">
          <Panel
            title="Active Sessions Table"
            headerRight={
              <input
                type="search"
                value={filterText}
                onChange={(e) => setFilterText(e.target.value)}
                placeholder="Filter IP, host, platform..."
                className="w-56 rounded bg-dark-surface-container-lowest border border-dark-outline-variant px-2.5 py-1 font-body text-body-sm text-dark-on-surface placeholder:text-dark-on-surface-variant focus:border-dark-primary outline-none"
              />
            }
            bodyClassName="px-0 pb-0"
          >
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="bg-dark-surface-container-high border-y border-dark-outline-variant font-label text-label-sm text-dark-on-surface-variant">
                    <th className="py-2 pl-gutter-md pr-2">ID</th>
                    <th className="py-2 px-2">Target IP</th>
                    <th className="py-2 px-2">Hostname</th>
                    <th className="py-2 px-2">Platform</th>
                    <th className="py-2 px-2">Session Type</th>
                    <th className="py-2 px-2">User / Context</th>
                    <th className="py-2 px-2">Route / Pivot</th>
                    <th className="py-2 px-2">Last Check-In</th>
                    <th className="py-2 pl-2 pr-gutter-md">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-dark-outline-variant/60 font-mono text-mono-sm">
                  {filteredSessions.length === 0 ? (
                    <tr>
                      <td colSpan={9} className="py-10 px-gutter-md text-center font-body text-body-sm text-dark-on-surface-variant">
                        {sessions.length === 0
                          ? 'No active sessions reported by the Framework. Live sessions will appear here when established.'
                          : 'No sessions match the current filter.'}
                      </td>
                    </tr>
                  ) : (
                    filteredSessions.map((s) => {
                      const selected = currentSession ? s.id === currentSession.id : false;
                      return (
                        <tr
                          key={s.id}
                          onClick={() => handleSelectSession(s.id)}
                          className={`cursor-pointer transition-colors ${
                            selected
                              ? 'bg-dark-secondary-container/35 shadow-[inset_3px_0_0_var(--nexus-accent-rail)]'
                              : 'hover:bg-dark-surface-container/70'
                          }`}
                        >
                          <td
                            className={`py-2 pl-gutter-md pr-2 tabular-nums ${
                              selected ? 'text-dark-primary font-semibold' : 'text-dark-on-surface-variant'
                            }`}
                          >
                            {s.id}
                          </td>
                          <td className="py-2 px-2 text-dark-on-surface tabular-nums whitespace-nowrap">{s.ip}</td>
                          <td className="py-2 px-2 text-dark-on-surface whitespace-nowrap">{s.hostname || '—'}</td>
                          <td className="py-2 px-2 text-dark-on-surface-variant whitespace-nowrap">{s.platform}</td>
                          <td className="py-2 px-2 text-dark-on-surface-variant whitespace-nowrap">
                            {s.sessionType}
                          </td>
                          <td className="py-2 px-2 text-dark-on-surface whitespace-nowrap">{s.user}</td>
                          <td className="py-2 px-2 text-dark-on-surface-variant whitespace-nowrap">
                            {s.routeShort || 'Direct'}
                          </td>
                          <td className="py-2 px-2 text-dark-on-surface-variant tabular-nums whitespace-nowrap">
                            {s.lastCheckIn}
                          </td>
                          <td className="py-2 pl-2 pr-gutter-md">
                            <div className="flex flex-col items-start gap-1">
                              <StatusPill
                                tone={
                                  s.status === 'Active'
                                    ? 'success'
                                    : s.status === 'Closed'
                                      ? 'critical'
                                      : 'warning'
                                }
                              >
                                {s.status}
                              </StatusPill>
                              <div className="flex flex-wrap gap-1">
                                <button
                                  type="button"
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    handleSelectSession(s.id);
                                    commandInputRef.current?.focus();
                                  }}
                                  className="px-1.5 py-0.5 rounded bg-dark-surface-container border border-dark-outline-variant font-label text-[10px] text-dark-on-surface hover:border-dark-primary cursor-pointer"
                                >
                                  Shell
                                </button>
                                <button
                                  type="button"
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    handleSelectSession(s.id);
                                    setInspectorTab('filesystem');
                                  }}
                                  className="px-1.5 py-0.5 rounded bg-dark-surface-container border border-dark-outline-variant font-label text-[10px] text-dark-on-surface hover:border-dark-primary cursor-pointer"
                                >
                                  File Mgr
                                </button>
                                <button
                                  type="button"
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    handleSelectSession(s.id);
                                    setInspectorTab('processes');
                                  }}
                                  className="px-1.5 py-0.5 rounded bg-dark-surface-container border border-dark-outline-variant font-label text-[10px] text-dark-on-surface hover:border-dark-primary cursor-pointer"
                                >
                                  Process Mgr
                                </button>
                                {s.status !== 'Closed' && (
                                  <button
                                    type="button"
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      void stopFrameworkSession(s.id);
                                    }}
                                    className="px-1.5 py-0.5 rounded bg-dark-error-container/50 border border-dark-error/40 font-label text-[10px] text-dark-error hover:brightness-110 cursor-pointer"
                                  >
                                    Kill
                                  </button>
                                )}
                              </div>
                            </div>
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
          </Panel>

          {/* Interactive Session Terminal */}
          <ConsolePanel
            title={
              currentSession
                ? `Interactive Session Terminal (Session #${currentSession.id} — ${currentSession.sessionType || currentSession.kind})`
                : 'Interactive Session Terminal'
            }
            icon={<Terminal className="w-3.5 h-3.5" aria-hidden="true" />}
            className="flex-1 min-h-[240px]"
            footer={
              <form
                onSubmit={submitSessionCommand}
                className="flex items-center gap-2 border-t border-dark-outline-variant bg-dark-surface-container-lowest px-gutter-md py-1.5 shrink-0"
              >
                <label htmlFor="session-command" className="sr-only">
                  Command for Framework session {currentSession?.id ?? 'none'}
                </label>
                <span className="font-mono text-mono-sm text-dark-primary shrink-0">
                  {terminalName} &gt;
                </span>
                <input
                  ref={commandInputRef}
                  id="session-command"
                  value={command}
                  onChange={(event) => setCommand(event.target.value)}
                  disabled={!currentSession || currentSession.status === 'Closed'}
                  placeholder={
                    currentSession
                      ? 'Enter a session command (sysinfo, getuid, pwd, ps, route)...'
                      : 'Select an active session to send commands'
                  }
                  autoComplete="off"
                  className="min-w-0 flex-1 bg-transparent font-mono text-mono-sm text-dark-on-surface outline-none placeholder:text-dark-on-surface-variant disabled:opacity-50"
                />
                <button
                  type="submit"
                  disabled={!currentSession || currentSession.status === 'Closed' || sendingCommand || !command.trim()}
                  className="rounded bg-dark-primary-container px-3 py-1 font-label text-label-sm text-dark-on-primary-container disabled:opacity-40 cursor-pointer disabled:cursor-not-allowed"
                >
                  {sendingCommand ? 'Sending…' : 'Send'}
                </button>
              </form>
            }
          >
            {!currentSession ? (
              <div className="text-dark-on-surface-variant">
                No active session selected. Session I/O streams here when a live session is active.
              </div>
            ) : sessionLogs.length === 0 ? (
              <div className="text-dark-on-surface-variant">
                Connected to Session #{currentSession.id} ({currentSession.ip} · {currentSession.user}). Waiting for session output…
              </div>
            ) : (
              <div className="space-y-0.5">
                {sessionLogs.map((line) => (
                  <div
                    key={line.id}
                    className={
                      line.kind === 'success'
                        ? 'text-success'
                        : line.kind === 'warn'
                          ? 'text-warning'
                          : line.kind === 'prompt'
                            ? 'text-dark-on-surface'
                            : 'text-dark-on-surface-variant'
                    }
                  >
                    {line.prefix && <span className="text-dark-primary mr-1">{line.prefix}</span>}
                    <span>{line.text}</span>
                  </div>
                ))}
                <div ref={endRef} />
              </div>
            )}
          </ConsolePanel>
        </div>

        {/* Right Session Inspector & Post-Exploitation Tools */}
        <Panel
          title="Session Inspector & Post-Exploitation Tools"
          className="col-span-12 xl:col-span-4"
          bodyClassName="flex flex-col gap-gutter-sm flex-1"
        >
          {!currentSession ? (
            <div className="flex-1 flex flex-col items-center justify-center text-center py-10 gap-2">
              <Monitor className="w-7 h-7 text-dark-on-surface-variant" aria-hidden="true" />
              <div className="font-headline text-title-sm text-dark-on-surface">No session selected</div>
              <p className="font-body text-body-sm text-dark-on-surface-variant max-w-xs">
                Inspectors, filesystem tools, process queries, and pivot routes become available when a live Framework session is active.
              </p>
            </div>
          ) : (
            <>
              <div className="rounded bg-dark-surface-container border border-dark-outline-variant p-gutter-sm flex flex-col gap-1">
                <div className="flex items-center gap-1.5 font-mono text-title-sm text-dark-primary">
                  <Monitor className="w-4 h-4 shrink-0" aria-hidden="true" />
                  <span className="truncate">
                    Session #{currentSession.id} — {currentSession.sessionType || currentSession.kind} ({currentSession.user})
                  </span>
                </div>
                <div className="font-body text-body-sm text-dark-on-surface-variant">OS: {currentSession.os}</div>
                <div className="font-mono text-mono-sm text-dark-on-surface-variant">
                  Process: {currentSession.process || 'Not reported by Framework'}
                </div>
                <div className="font-mono text-mono-sm text-dark-on-surface-variant">
                  Network: {currentSession.ip} ({currentSession.routeShort || 'Direct'})
                </div>
              </div>

              <div className="border-b border-dark-outline-variant flex items-center gap-1 overflow-x-auto">
                {([
                  ['info', 'Info'],
                  ['filesystem', 'File System'],
                  ['processes', 'Processes'],
                  ['network', 'Network / Pivots'],
                ] as const).map(([tab, label]) => (
                  <button
                    key={tab}
                    type="button"
                    onClick={() => setInspectorTab(tab)}
                    className={`px-2.5 py-2 font-label text-label-sm whitespace-nowrap border-b-2 cursor-pointer transition-colors ${
                      inspectorTab === tab
                        ? 'border-dark-primary text-dark-primary'
                        : 'border-transparent text-dark-on-surface-variant hover:text-dark-on-surface'
                    }`}
                  >
                    {label}
                  </button>
                ))}
              </div>

              <div className="flex-1 flex flex-col gap-2">
                {inspectorTab === 'info' && (
                  <>
                    <div className="font-label text-label-md text-dark-on-surface">
                      Quick Post-Exploitation Tools
                    </div>
                    <button
                      type="button"
                      disabled={sendingCommand}
                      onClick={() => void runInspectorCommand('sysinfo')}
                      className="w-full text-left rounded bg-dark-surface-container border border-dark-outline-variant px-3 py-2 font-label text-label-sm text-dark-on-surface hover:border-dark-primary transition-colors flex items-center gap-2 cursor-pointer disabled:opacity-50"
                    >
                      <Info className="w-4 h-4 text-dark-primary shrink-0" aria-hidden="true" />
                      <span>System Information · sysinfo</span>
                    </button>
                    <button
                      type="button"
                      disabled={sendingCommand}
                      onClick={() => void runInspectorCommand('getuid')}
                      className="w-full text-left rounded bg-dark-surface-container border border-dark-outline-variant px-3 py-2 font-label text-label-sm text-dark-on-surface hover:border-dark-primary transition-colors flex items-center gap-2 cursor-pointer disabled:opacity-50"
                    >
                      <Terminal className="w-4 h-4 text-dark-primary shrink-0" aria-hidden="true" />
                      <span>Current User / Context · getuid</span>
                    </button>
                    <button
                      type="button"
                      disabled={sendingCommand}
                      onClick={() => void runInspectorCommand('getpid')}
                      className="w-full text-left rounded bg-dark-surface-container border border-dark-outline-variant px-3 py-2 font-label text-label-sm text-dark-on-surface hover:border-dark-primary transition-colors flex items-center gap-2 cursor-pointer disabled:opacity-50"
                    >
                      <ListChecks className="w-4 h-4 text-dark-primary shrink-0" aria-hidden="true" />
                      <span>Current Process · getpid</span>
                    </button>
                  </>
                )}

                {inspectorTab === 'filesystem' && (
                  <>
                    <p className="font-body text-body-sm text-dark-on-surface-variant">
                      Browse the remote filesystem through the selected Meterpreter session.
                    </p>
                    <button
                      type="button"
                      disabled={sendingCommand}
                      onClick={() => void runInspectorCommand('pwd')}
                      className="w-full text-left rounded bg-dark-surface-container border border-dark-outline-variant px-3 py-2 font-label text-label-sm text-dark-on-surface hover:border-dark-primary transition-colors flex items-center gap-2 cursor-pointer disabled:opacity-50"
                    >
                      <FolderOpen className="w-4 h-4 text-dark-primary shrink-0" aria-hidden="true" />
                      <span>Show Current Directory · pwd</span>
                    </button>
                    <button
                      type="button"
                      disabled={sendingCommand}
                      onClick={() => void runInspectorCommand('ls')}
                      className="w-full text-left rounded bg-dark-surface-container border border-dark-outline-variant px-3 py-2 font-label text-label-sm text-dark-on-surface hover:border-dark-primary transition-colors flex items-center gap-2 cursor-pointer disabled:opacity-50"
                    >
                      <FolderOpen className="w-4 h-4 text-dark-primary shrink-0" aria-hidden="true" />
                      <span>List Directory · ls</span>
                    </button>
                    <label className="font-label text-label-sm text-dark-on-surface-variant mt-1" htmlFor="meterpreter-path">
                      Directory path
                    </label>
                    <input
                      id="meterpreter-path"
                      value={filesystemPath}
                      onChange={(event) => setFilesystemPath(event.target.value)}
                      placeholder="e.g. C:\Windows\System32"
                      className="w-full rounded bg-dark-surface-container-lowest border border-dark-outline-variant px-2.5 py-1.5 font-mono text-mono-sm text-dark-on-surface focus:border-dark-primary outline-none"
                    />
                    <ToolButton
                      variant="primary"
                      disabled={sendingCommand || !filesystemPath.trim()}
                      onClick={() =>
                        void runInspectorCommand(`ls "${filesystemPath.trim().replace(/["\n\r]/g, '')}"`)
                      }
                    >
                      List Selected Directory
                    </ToolButton>
                  </>
                )}

                {inspectorTab === 'processes' && (
                  <>
                    <p className="font-body text-body-sm text-dark-on-surface-variant">
                      Inspect processes reported by the remote Meterpreter agent.
                    </p>
                    <button
                      type="button"
                      disabled={sendingCommand}
                      onClick={() => void runInspectorCommand('ps')}
                      className="w-full text-left rounded bg-dark-surface-container border border-dark-outline-variant px-3 py-2 font-label text-label-sm text-dark-on-surface hover:border-dark-primary transition-colors flex items-center gap-2 cursor-pointer disabled:opacity-50"
                    >
                      <ListChecks className="w-4 h-4 text-dark-primary shrink-0" aria-hidden="true" />
                      <span>List Processes · ps</span>
                    </button>
                    <button
                      type="button"
                      disabled={sendingCommand}
                      onClick={() => void runInspectorCommand('getpid')}
                      className="w-full text-left rounded bg-dark-surface-container border border-dark-outline-variant px-3 py-2 font-label text-label-sm text-dark-on-surface hover:border-dark-primary transition-colors flex items-center gap-2 cursor-pointer disabled:opacity-50"
                    >
                      <Info className="w-4 h-4 text-dark-primary shrink-0" aria-hidden="true" />
                      <span>Current Process ID · getpid</span>
                    </button>
                  </>
                )}

                {inspectorTab === 'network' && (
                  <>
                    <p className="font-body text-body-sm text-dark-on-surface-variant">
                      Inspect interfaces and routes known to the remote Meterpreter session.
                    </p>
                    <button
                      type="button"
                      disabled={sendingCommand}
                      onClick={() => void runInspectorCommand('ipconfig')}
                      className="w-full text-left rounded bg-dark-surface-container border border-dark-outline-variant px-3 py-2 font-label text-label-sm text-dark-on-surface hover:border-dark-primary transition-colors flex items-center gap-2 cursor-pointer disabled:opacity-50"
                    >
                      <Network className="w-4 h-4 text-dark-primary shrink-0" aria-hidden="true" />
                      <span>Network Interfaces · ipconfig</span>
                    </button>
                    <button
                      type="button"
                      disabled={sendingCommand}
                      onClick={() => void runInspectorCommand('route')}
                      className="w-full text-left rounded bg-dark-surface-container border border-dark-outline-variant px-3 py-2 font-label text-label-sm text-dark-on-surface hover:border-dark-primary transition-colors flex items-center gap-2 cursor-pointer disabled:opacity-50"
                    >
                      <Route className="w-4 h-4 text-dark-primary shrink-0" aria-hidden="true" />
                      <span>Routing Table · route</span>
                    </button>
                  </>
                )}

                {!isMeterpreter && (
                  <p className="mt-2 rounded border border-warning/40 bg-warning-container/30 p-2 font-body text-body-sm text-dark-on-surface-variant">
                    Meterpreter inspection commands are unavailable for this shell session. Use the interactive terminal for commands supported by its shell.
                  </p>
                )}

                <div className="mt-auto rounded bg-dark-surface-container border border-dark-outline-variant p-2.5 space-y-1">
                  <div className="flex items-center gap-1.5 font-label text-label-sm text-dark-on-surface">
                    <Route className="w-3.5 h-3.5 text-dark-primary" aria-hidden="true" />
                    <span>Network Route / Pivot</span>
                  </div>
                  <div className="font-mono text-mono-sm text-success">
                    {currentSession.routeDetail || currentSession.routeShort || 'No pivot route reported by Framework.'}
                  </div>
                </div>
              </div>
            </>
          )}
        </Panel>
      </div>

      {exportOpen && (
        <ExportReportModal
          onClose={() => setExportOpen(false)}
          defaultOnlyActiveSessions={true}
          onExported={(fmt, name) =>
            appendLog({
              kind: 'success',
              prefix: '[+]',
              text: `Exported ${fmt.toUpperCase()} security operations & sessions report: ${name}`,
            })
          }
        />
      )}
    </main>
  );
}
