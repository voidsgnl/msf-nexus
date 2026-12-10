'use client';

import React, { useEffect, useMemo, useRef, useState } from 'react';
import Link from 'next/link';
import {
  FileDown,
  Monitor,
  Terminal,
} from 'lucide-react';
import { useNexus } from '@/lib/nexus-store';
import { ExportReportModal } from './ExportReportModal';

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
        const session = await sessionResponse.json() as { csrf_token?: string };
        csrfToken = session.csrf_token ?? null;
      }
      if (!csrfToken) throw new Error('The session CSRF token is unavailable.');

      const response = await fetch(
        `/api/sessions/${encodeURIComponent(workspace)}/${encodeURIComponent(sessionId)}/stop`,
        {
          method: 'POST',
          headers: { 'X-CSRF-Token': csrfToken },
          cache: 'no-store',
        }
      );
      if (!response.ok) {
        const payload = await response.json() as { error?: string };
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
    [sessions]
  );

  const filteredSessions = useMemo(() => {
    const q = filterText.trim().toLowerCase();
    if (!q) return sessions;
    return sessions.filter(
      (s) =>
        s.ip.toLowerCase().includes(q) ||
        s.hostname.toLowerCase().includes(q) ||
        s.platform.toLowerCase().includes(q) ||
        s.user.toLowerCase().includes(q)
    );
  }, [sessions, filterText]);

  const currentSession =
    sessions.find((s) => s.id === selectedSessionId) || sessions[0];
  const terminalName = currentSession?.sessionType?.toLowerCase().includes('meterpreter')
    ? 'meterpreter'
    : 'shell';

  const appendLog = (entry: Omit<SessionLogLine, 'id' | 'sessionId'>, sessionId = selectedSessionId ?? currentSession?.id ?? '') => {
    setLogs((prev) => [...prev, { ...entry, sessionId, id: `${Date.now()}-${Math.random()}` }]);
  };

  const submitSessionCommand = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const value = command.trim();
    if (!value || !currentSession || sendingCommand) return;
    setSendingCommand(true);
    appendLog({ kind: 'prompt', prefix: `${terminalName}/session #${currentSession.id} >`, text: value }, currentSession.id);
    setCommand('');
    try {
      let csrfToken = sessionStorage.getItem('nexus_csrf_token');
      if (!csrfToken) {
        const sessionResponse = await fetch('/api/auth/session', { cache: 'no-store' });
        if (!sessionResponse.ok) throw new Error('Could not validate the operator session.');
        const session = await sessionResponse.json() as { csrf_token?: string };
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
        const payload = await response.json().catch(() => ({})) as { error?: string };
        throw new Error(payload.error ?? 'Framework rejected the session input.');
      }
    } catch (error) {
      appendLog({ kind: 'warn', prefix: '[!]', text: error instanceof Error ? error.message : 'Session input failed.' });
    } finally {
      setSendingCommand(false);
    }
  };

  useEffect(() => {
    if (!currentSession || currentSession.status === 'Closed') return;
    let active = true;
    const readOutput = async () => {
      try {
        const response = await fetch(`/api/engine/sessions/${encodeURIComponent(currentSession.id)}/read`, { cache: 'no-store' });
        if (!response.ok) return;
        const payload = await response.json() as { items?: { data?: string } };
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
    // appendLog is stable in behavior; polling follows the selected Framework session.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [currentSession?.id, currentSession?.status]);

  const handleSelectSession = (id: string) => {
    setSelectedSessionId(id);
    const target = sessions.find((s) => s.id === id);
    if (target) {
      appendLog({
        kind: 'info',
        prefix: '[*]',
        text: `Switched context to Session #${target.id} (${target.hostname})`,
      });
    }
  };

  const runInspectorCommand = async (value: string) => {
    if (!currentSession || sendingCommand) return;
    if (!currentSession.sessionType?.toLowerCase().includes('meterpreter')) {
      appendLog({ kind: 'warn', prefix: '[!]', text: 'These inspector actions require a Meterpreter session.' }, currentSession.id);
      return;
    }
    setSendingCommand(true);
    appendLog({ kind: 'prompt', prefix: 'meterpreter/session #' + currentSession.id + ' >', text: value }, currentSession.id);
    try {
      let csrfToken = sessionStorage.getItem('nexus_csrf_token');
      if (!csrfToken) {
        const sessionResponse = await fetch('/api/auth/session', { cache: 'no-store' });
        if (!sessionResponse.ok) throw new Error('Could not validate the operator session.');
        const session = await sessionResponse.json() as { csrf_token?: string };
        csrfToken = session.csrf_token ?? null;
      }
      if (!csrfToken) throw new Error('The session CSRF token is unavailable.');
      const response = await fetch('/api/engine/sessions/' + encodeURIComponent(currentSession.id) + '/write', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken },
        body: JSON.stringify({ data: value.endsWith('\n') ? value : value + '\n' }),
        cache: 'no-store',
      });
      if (!response.ok) {
        const payload = await response.json().catch(() => ({})) as { error?: string };
        throw new Error(payload.error ?? 'Framework rejected the inspection command.');
      }
    } catch (error) {
      appendLog({ kind: 'warn', prefix: '[!]', text: error instanceof Error ? error.message : 'Inspection command failed.' }, currentSession.id);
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

  if (!currentSession) {
    return (
      <main className="flex-1 p-gutter-md flex flex-col gap-gutter-sm bg-dark-background min-w-0">
        <div>
          <h1 className="font-headline text-headline-lg text-dark-on-surface">Session Manager</h1>
          <p className="font-body text-body-sm text-dark-on-surface-variant">
            Manage authenticated sessions established by the connected Metasploit Framework.
          </p>
        </div>
        <section className="flex-1 min-h-64 rounded-md bg-dark-surface-container-low border border-dark-outline-variant flex flex-col items-center justify-center gap-2 p-8 text-center">
          <Terminal className="w-8 h-8 text-dark-on-surface-variant" aria-hidden="true" />
          <h2 className="font-headline text-title-md text-dark-on-surface">No active sessions</h2>
          <p className="max-w-lg font-body text-body-sm text-dark-on-surface-variant">
            Session details will appear here when the Framework reports active sessions. No example sessions are loaded.
          </p>
        </section>
      </main>
    );
  }

  return (
    <main className="flex-1 p-gutter-md flex flex-col gap-gutter-sm bg-dark-background min-w-0">
      <div>
        <h1 className="font-headline text-headline-lg text-dark-on-surface">Session Manager</h1>
        <p className="font-body text-body-sm text-dark-on-surface-variant">
          Manage active interactive &amp; shell sessions, pivoting routes, and inspection tasks.
        </p>
      </div>

      {/* Summary & Action Toolbar */}
      <div className="rounded-md bg-dark-surface-container-low border border-dark-outline-variant px-gutter-md py-gutter-sm flex flex-wrap items-center justify-between gap-gutter-sm">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 font-label text-label-md text-dark-on-surface-variant tabular-nums">
          <span>
            Active Sessions: <strong className="text-dark-on-surface">{activeSessions.length}</strong>
          </span>
          <span className="text-dark-outline-variant" aria-hidden="true">|</span>
          <span>
            Interactive:{' '}
            <strong className="text-dark-on-surface">
              {activeSessions.filter((s) => s.kind === 'Interactive').length}
            </strong>
          </span>
          <span className="text-dark-outline-variant" aria-hidden="true">|</span>
          <span>
            Shell:{' '}
            <strong className="text-dark-on-surface">
              {activeSessions.filter((s) => s.kind === 'Shell').length}
            </strong>
          </span>
          <span className="text-dark-outline-variant" aria-hidden="true">|</span>
          <span>
            Pivot Routes: <strong className="text-dark-on-surface">Not loaded</strong>
          </span>
          <span className="text-dark-outline-variant" aria-hidden="true">|</span>
          <Link
            href="/listeners"
            className="hover:text-dark-primary transition-colors"
          >
            Listeners:{' '}
            <strong className="text-success">
              {listeners.filter((l) => l.status === 'Listening').length} Active
            </strong>
          </Link>
        </div>

        <div className="flex flex-wrap items-center gap-gutter-xs">
          {activeSessions.length > 0 && (
            <button
              type="button"
              onClick={() => void stopAllSessions()}
              className="inline-flex items-center gap-1.5 px-gutter-sm py-1 rounded bg-dark-error-container/75 border border-dark-error/40 text-dark-on-error-container font-label text-label-sm hover:brightness-110 cursor-pointer whitespace-nowrap shrink-0"
            >
              <span>Stop All Sessions</span>
            </button>
          )}
          <button
            type="button"
            onClick={() => void refreshSessions()}
            className="inline-flex items-center gap-1.5 px-gutter-sm py-1 rounded bg-dark-surface-container border border-dark-outline-variant font-label text-label-sm text-dark-on-surface hover:border-dark-primary cursor-pointer whitespace-nowrap shrink-0"
          >
            <span>Refresh Status</span>
          </button>
          <button
            type="button"
            onClick={() => setExportOpen(true)}
            className="inline-flex items-center gap-1.5 px-gutter-sm py-1 rounded bg-dark-primary-container text-dark-on-primary-container font-label text-label-sm font-medium hover:brightness-110 transition-all cursor-pointer whitespace-nowrap shrink-0"
          >
            <FileDown className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Export Report</span>
          </button>
        </div>
      </div>

      {/* Main Split: Table + Terminal on left, Inspector on right */}
      <div className="grid grid-cols-12 gap-gutter-sm flex-1 min-h-0">
        <div className="col-span-12 xl:col-span-8 flex flex-col gap-gutter-sm min-w-0">
          {/* Active Sessions Table */}
          <section
            aria-label="Active Sessions Table"
            className="rounded-md bg-dark-surface-container-low border border-dark-outline-variant overflow-hidden"
          >
            <header className="px-gutter-md py-gutter-sm border-b border-dark-outline-variant flex items-center justify-between gap-2">
              <h2 className="font-headline text-title-sm text-dark-on-surface">Active Sessions Table</h2>
              <input
                type="search"
                value={filterText}
                onChange={(e) => setFilterText(e.target.value)}
                placeholder="Filter IP, host, platform..."
                className="w-56 rounded bg-dark-surface-container border border-dark-outline-variant px-2 py-1 font-body text-body-sm text-dark-on-surface focus-visible:ring-2 focus-visible:ring-dark-primary outline-none"
              />
            </header>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-dark-outline-variant font-label text-label-sm text-dark-on-surface-variant bg-dark-surface-container">
                    <th className="p-2">ID</th>
                    <th className="p-2">Target IP</th>
                    <th className="p-2">Hostname</th>
                    <th className="p-2">Platform</th>
                    <th className="p-2">Session Type</th>
                    <th className="p-2">User / Context</th>
                    <th className="p-2">Route / Pivot</th>
                    <th className="p-2">Last Check-In</th>
                    <th className="p-2">Status &amp; Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-dark-outline-variant/60 font-mono text-mono-sm">
                  {filteredSessions.map((s) => {
                    const selected = s.id === currentSession.id;
                    return (
                      <tr
                        key={s.id}
                        onClick={() => handleSelectSession(s.id)}
                        className={`cursor-pointer transition-colors ${
                          selected
                            ? 'bg-dark-secondary-container/35 shadow-[inset_3px_0_0_var(--nexus-accent-rail)]'
                            : 'hover:bg-dark-surface-container'
                        }`}
                      >
                        <td className={`p-2 tabular-nums ${selected ? 'text-dark-primary font-semibold' : 'text-dark-on-surface-variant'}`}>
                          {s.id}
                        </td>
                        <td className="p-2 text-dark-on-surface tabular-nums whitespace-nowrap">{s.ip}</td>
                        <td className="p-2 text-dark-on-surface whitespace-nowrap">{s.hostname}</td>
                        <td className="p-2 text-dark-on-surface-variant whitespace-nowrap">{s.platform}</td>
                        <td className="p-2 text-dark-on-surface-variant whitespace-nowrap">{s.sessionType}</td>
                        <td className="p-2 text-dark-on-surface whitespace-nowrap">{s.user}</td>
                        <td className="p-2 text-dark-on-surface-variant whitespace-nowrap">{s.routeShort}</td>
                        <td className="p-2 text-dark-on-surface-variant tabular-nums whitespace-nowrap">{s.lastCheckIn}</td>
                        <td className="p-2">
                          <div className="flex flex-col items-start gap-1">
                            <span
                              className={`px-1.5 py-0.5 rounded-sm font-label text-label-sm whitespace-nowrap ${
                                s.status === 'Active'
                                  ? 'bg-success-container text-on-success-container'
                                  : s.status === 'Closed'
                                  ? 'bg-dark-error-container text-dark-on-error-container'
                                  : 'bg-warning-container text-on-warning-container'
                              }`}
                            >
                              {s.status}
                            </span>
                            <div className="flex flex-wrap gap-1">
                              {s.status !== 'Closed' && (
                                <button
                                  type="button"
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    void stopFrameworkSession(s.id);
                                  }}
                                  className="px-1.5 py-0.5 rounded-sm bg-dark-error-container/50 border border-dark-error/40 font-label text-[10px] text-dark-error hover:brightness-110 cursor-pointer"
                                >
                                  Kill
                                </button>
                              )}
                            </div>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </section>

          {/* Interactive Session Terminal */}
          <section
            aria-label="Interactive Session Terminal"
            className="flex-1 min-h-[250px] rounded-md bg-dark-surface-container-low border border-dark-outline-variant flex flex-col overflow-hidden"
          >
            <header className="px-gutter-md py-gutter-xs border-b border-dark-outline-variant flex items-center justify-between">
              <span className="font-headline text-title-sm text-dark-on-surface">
                Interactive Session Terminal (Session #{currentSession.id} — {currentSession.sessionType || currentSession.kind})
              </span>
            </header>
            <div className="px-gutter-md py-1 bg-dark-surface-container border-b border-dark-outline-variant/60 flex items-center gap-1.5 font-mono text-mono-sm text-dark-on-surface-variant">
              <Terminal className="w-3.5 h-3.5 text-dark-primary" aria-hidden="true" />
              <span>
                Interactive Terminal - Session #{currentSession.id} [{currentSession.ip} - {currentSession.user}]
              </span>
            </div>
            <div className="flex-1 p-gutter-sm bg-dark-surface-container-lowest flex flex-col justify-between min-h-0">
              <div className="flex-1 overflow-y-auto font-mono text-mono-sm space-y-0.5 pr-1">
                {logs.filter((line) => line.sessionId === currentSession.id).map((line) => (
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
              <form onSubmit={submitSessionCommand} className="pt-2 border-t border-dark-outline-variant/60 flex items-center gap-2">
                <label htmlFor="session-command" className="sr-only">Command for Framework session {currentSession.id}</label>
                <span className="font-mono text-mono-sm text-dark-primary shrink-0">{terminalName} &gt;</span>
                <input
                  id="session-command"
                  value={command}
                  onChange={(event) => setCommand(event.target.value)}
                  placeholder="Enter a session command..."
                  autoComplete="off"
                  className="min-w-0 flex-1 rounded bg-dark-surface-container border border-dark-outline-variant px-2 py-1.5 font-mono text-mono-sm text-dark-on-surface focus-visible:ring-2 focus-visible:ring-dark-primary outline-none"
                />
                <button
                  type="submit"
                  disabled={sendingCommand || !command.trim()}
                  className="rounded bg-dark-primary-container px-3 py-1.5 font-label text-label-sm text-dark-on-primary-container disabled:opacity-50 disabled:cursor-not-allowed"
                >
                  {sendingCommand ? 'Sending…' : 'Send'}
                </button>
              </form>
            </div>
          </section>
        </div>

        {/* Right Session Inspector */}
        <aside className="col-span-12 xl:col-span-4 rounded-md bg-dark-surface-container-low border border-dark-outline-variant p-gutter-md flex flex-col gap-gutter-sm">
          <h2 className="font-headline text-title-sm text-dark-on-surface">
            Session Inspector &amp; Tools
          </h2>
          <div className="rounded bg-dark-surface-container border border-dark-outline-variant p-gutter-sm flex flex-col gap-1">
            <div className="flex items-center gap-1.5 font-mono text-title-sm text-dark-primary">
              <Monitor className="w-4 h-4 shrink-0" aria-hidden="true" />
              <span className="truncate">
                Session #{currentSession.id} — {currentSession.kind} ({currentSession.user})
              </span>
            </div>
            <div className="font-body text-body-sm text-dark-on-surface-variant">OS: {currentSession.os}</div>
            <div className="font-mono text-mono-sm text-dark-on-surface-variant">
              Process: {currentSession.process || 'Not reported by Framework'}
            </div>
            <div className="font-mono text-mono-sm text-dark-on-surface-variant">
              Network: {currentSession.ip} ({currentSession.routeShort || 'Not reported'})
            </div>
          </div>

          <div className="border-b border-dark-outline-variant flex items-center gap-1 overflow-x-auto">
            {([
              ['info', 'Info'],
              ['filesystem', 'File System'],
              ['processes', 'Processes'],
              ['network', 'Network / Pivots'],
            ] as const).map(([tab, label]) => (
              <button key={tab} type="button" onClick={() => setInspectorTab(tab)} className={'px-2 py-2 font-label text-label-sm whitespace-nowrap border-b-2 ' + (inspectorTab === tab ? 'border-dark-primary text-dark-primary' : 'border-transparent text-dark-on-surface-variant hover:text-dark-on-surface')}>
                {label}
              </button>
            ))}
          </div>
          <div className="flex-1 min-h-[220px] flex flex-col gap-2">
            {inspectorTab === 'info' && (
              <>
                <p className="font-body text-body-sm text-dark-on-surface-variant">Live Meterpreter queries. Results appear in the interactive terminal.</p>
                <button type="button" disabled={sendingCommand} onClick={() => void runInspectorCommand('sysinfo')} className="w-full text-left rounded bg-dark-surface-container border border-dark-outline-variant px-3 py-2 font-label text-label-sm text-dark-on-surface disabled:opacity-50">System Information · sysinfo</button>
                <button type="button" disabled={sendingCommand} onClick={() => void runInspectorCommand('getuid')} className="w-full text-left rounded bg-dark-surface-container border border-dark-outline-variant px-3 py-2 font-label text-label-sm text-dark-on-surface disabled:opacity-50">Current User · getuid</button>
                <button type="button" disabled={sendingCommand} onClick={() => void runInspectorCommand('getpid')} className="w-full text-left rounded bg-dark-surface-container border border-dark-outline-variant px-3 py-2 font-label text-label-sm text-dark-on-surface disabled:opacity-50">Current Process · getpid</button>
              </>
            )}
            {inspectorTab === 'filesystem' && (
              <>
                <p className="font-body text-body-sm text-dark-on-surface-variant">Browse the remote filesystem through the selected Meterpreter session.</p>
                <button type="button" disabled={sendingCommand} onClick={() => void runInspectorCommand('pwd')} className="w-full text-left rounded bg-dark-surface-container border border-dark-outline-variant px-3 py-2 font-label text-label-sm text-dark-on-surface disabled:opacity-50">Show Current Directory · pwd</button>
                <button type="button" disabled={sendingCommand} onClick={() => void runInspectorCommand('ls')} className="w-full text-left rounded bg-dark-surface-container border border-dark-outline-variant px-3 py-2 font-label text-label-sm text-dark-on-surface disabled:opacity-50">List Directory · ls</button>
                <label className="font-label text-label-sm text-dark-on-surface-variant" htmlFor="meterpreter-path">Directory path</label>
                <input id="meterpreter-path" value={filesystemPath} onChange={(event) => setFilesystemPath(event.target.value)} placeholder="e.g. C:\Windows\System32" className="w-full rounded bg-dark-surface-container border border-dark-outline-variant px-2 py-1.5 font-mono text-mono-sm text-dark-on-surface" />
                <button type="button" disabled={sendingCommand || !filesystemPath.trim()} onClick={() => void runInspectorCommand('ls "' + filesystemPath.trim().replace(/["\n\r]/g, '') + '"')} className="rounded bg-dark-primary-container px-3 py-2 font-label text-label-sm text-dark-on-primary-container disabled:opacity-50">List Selected Directory</button>
              </>
            )}
            {inspectorTab === 'processes' && (
              <>
                <p className="font-body text-body-sm text-dark-on-surface-variant">Inspect processes reported by the remote Meterpreter agent.</p>
                <button type="button" disabled={sendingCommand} onClick={() => void runInspectorCommand('ps')} className="w-full text-left rounded bg-dark-surface-container border border-dark-outline-variant px-3 py-2 font-label text-label-sm text-dark-on-surface disabled:opacity-50">List Processes · ps</button>
                <button type="button" disabled={sendingCommand} onClick={() => void runInspectorCommand('getpid')} className="w-full text-left rounded bg-dark-surface-container border border-dark-outline-variant px-3 py-2 font-label text-label-sm text-dark-on-surface disabled:opacity-50">Current Process ID · getpid</button>
              </>
            )}
            {inspectorTab === 'network' && (
              <>
                <p className="font-body text-body-sm text-dark-on-surface-variant">Inspect interfaces and routes known to the remote Meterpreter session.</p>
                <button type="button" disabled={sendingCommand} onClick={() => void runInspectorCommand('ipconfig')} className="w-full text-left rounded bg-dark-surface-container border border-dark-outline-variant px-3 py-2 font-label text-label-sm text-dark-on-surface disabled:opacity-50">Network Interfaces · ipconfig</button>
                <button type="button" disabled={sendingCommand} onClick={() => void runInspectorCommand('route')} className="w-full text-left rounded bg-dark-surface-container border border-dark-outline-variant px-3 py-2 font-label text-label-sm text-dark-on-surface disabled:opacity-50">Routing Table · route</button>
              </>
            )}
            {!currentSession.sessionType?.toLowerCase().includes('meterpreter') && (
              <p className="mt-2 rounded border border-warning/40 bg-warning-container/30 p-2 font-body text-body-sm text-dark-on-surface-variant">Meterpreter inspection commands are unavailable for this shell session. Use the interactive terminal for commands supported by its shell.</p>
            )}
            <p className="mt-auto pt-2 border-t border-dark-outline-variant font-body text-body-xs text-dark-on-surface-variant">Commands execute on the selected live session. Output is shown in that session&apos;s terminal; no mock results are generated.</p>
          </div>       </aside>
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
