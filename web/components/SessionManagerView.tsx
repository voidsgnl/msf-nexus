'use client';

import React, { useEffect, useMemo, useRef, useState } from 'react';
import Link from 'next/link';
import {
  Activity,
  FileDown,
  FolderOpen,
  KeyRound,
  Monitor,
  Network,
  Radio,
  RefreshCw,
  Route,
  ShieldCheck,
  Terminal,
  Wrench,
  XCircle,
} from 'lucide-react';
import { useNexus } from '@/lib/nexus-store';
import { ExportReportModal } from './ExportReportModal';

interface SessionLogLine {
  id: string;
  kind: 'prompt' | 'info' | 'success' | 'muted' | 'warn';
  prefix?: string;
  text: string;
}

type InspectorTab = 'info' | 'post' | 'files' | 'processes' | 'pivots';

export function SessionManagerView() {
  const {
    workspace,
    sessions,
    selectedSessionId,
    setSelectedSessionId,
    closeSession,
    closeAllSessions,
    restoreSessions,
    listeners,
    addListener,
    pushActivity,
  } = useNexus();

  const [filterText, setFilterText] = useState('');
  const [termInput, setTermInput] = useState('');
  const [inspectorTab, setInspectorTab] = useState<InspectorTab>('info');
  const [exportOpen, setExportOpen] = useState(false);
  const [logs, setLogs] = useState<SessionLogLine[]>([]);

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

  const appendLog = (entry: Omit<SessionLogLine, 'id'>) => {
    setLogs((prev) => [...prev, { ...entry, id: `${Date.now()}-${Math.random()}` }]);
  };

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

  const handleToolClick = (label: string, cmd: string) => {
    appendLog({ kind: 'prompt', prefix: 'session >', text: cmd });
    appendLog({
      kind: 'info',
      prefix: '[*]',
      text: `Demo action selected: "${label}" for sample Session #${currentSession.id}. No command was sent to a host.`,
    });
    pushActivity({
      tag: '[*]',
      tone: 'primary',
      text: `Selected demo action "${label}" for sample Session #${currentSession.id}; no engine connected.`,
    });
  };

  const handleTerminalSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const cmd = termInput.trim();
    if (!cmd) return;
    appendLog({ kind: 'prompt', prefix: 'session >', text: cmd });

    if (cmd === 'clear') {
      setLogs([]);
    } else if (cmd === 'help') {
      appendLog({
        kind: 'muted',
        text: 'Demo commands: sysinfo, getuid, ps, ifconfig, clear, help. Outputs use sample data; commands are not sent to a host.',
      });
    } else if (cmd === 'sysinfo') {
      appendLog({
        kind: 'muted',
        text: `[Sample data] Host: ${currentSession.hostname} | OS: ${currentSession.os}`,
      });
    } else if (cmd === 'getuid') {
      appendLog({
        kind: 'info',
        text: `[Sample data] User: ${currentSession.user}`,
      });
    } else if (cmd === 'ps') {
      appendLog({ kind: 'muted', text: `[Sample data] ${currentSession.process}` });
    } else if (cmd === 'ifconfig' || cmd === 'ipconfig') {
      appendLog({
        kind: 'muted',
        text: `[Sample data] eth0: ${currentSession.ip}/24 | Route: ${currentSession.routeShort}`,
      });
    } else {
      appendLog({
        kind: 'muted',
        text: 'Command not executed: this is a frontend demo and no Metasploit session is connected. Use help to see the sample commands supported here.',
      });
    }
    setTermInput('');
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
            Pivots Active: <strong className="text-dark-primary">2 Routes</strong>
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
          <button
            type="button"
            onClick={() => {
              const port = 6000 + listeners.length;
              addListener({
                name: `Session Relay :${port}`,
                payload: 'windows/x64/meterpreter/reverse_tcp',
                lhost: '10.0.4.5',
                lport: port,
                protocol: 'TCP',
                status: 'Listening',
              });
              appendLog({ kind: 'info', prefix: '[*]', text: `Sample listener record added for 10.0.4.5:${port} (TCP). No socket was opened.` });
            }}
            className="inline-flex items-center gap-1.5 px-gutter-sm py-1 rounded bg-dark-surface-container border border-dark-outline-variant font-label text-label-sm text-dark-on-surface hover:border-dark-primary cursor-pointer whitespace-nowrap shrink-0"
          >
            <Radio className="w-3.5 h-3.5 text-dark-primary" aria-hidden="true" />
            <span>Add Demo Listener</span>
          </button>
          <button
            type="button"
            onClick={() => {
              setInspectorTab('pivots');
              appendLog({
                kind: 'success',
                prefix: '[+]',
                text: `Opened the demo pivot panel for sample Session #${currentSession.id}. No route was created.`,
              });
            }}
            className="inline-flex items-center gap-1.5 px-gutter-sm py-1 rounded bg-dark-surface-container border border-dark-outline-variant font-label text-label-sm text-dark-on-surface hover:border-dark-primary cursor-pointer whitespace-nowrap shrink-0"
          >
            <Route className="w-3.5 h-3.5 text-dark-primary" aria-hidden="true" />
            <span>Route Traffic / Pivot</span>
          </button>
          {activeSessions.length > 0 ? (
            <button
              type="button"
              onClick={() => {
                closeAllSessions();
                appendLog({ kind: 'warn', prefix: '[!]', text: 'All sample session records marked closed locally. No remote sessions were contacted.' });
              }}
              className="inline-flex items-center gap-1.5 px-gutter-sm py-1 rounded bg-dark-error-container/75 border border-dark-error/40 text-dark-on-error-container font-label text-label-sm hover:brightness-110 cursor-pointer whitespace-nowrap shrink-0"
            >
              <XCircle className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Close All Sessions</span>
            </button>
          ) : (
            <button
              type="button"
              onClick={() => {
                restoreSessions();
                appendLog({ kind: 'info', prefix: '[*]', text: 'Restored sample session records for this demo. No live sessions were created.' });
              }}
              className="inline-flex items-center gap-1.5 px-gutter-sm py-1 rounded bg-dark-primary-container text-dark-on-primary-container font-label text-label-sm cursor-pointer whitespace-nowrap shrink-0"
            >
              <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Restore Demo Sessions</span>
            </button>
          )}
          <button
            type="button"
            onClick={() =>
              appendLog({
                kind: 'info',
                prefix: '[*]',
                text: `Refreshed the local sample status for ${activeSessions.length} session records. No remote heartbeat was requested.`,
              })
            }
            className="inline-flex items-center gap-1.5 px-gutter-sm py-1 rounded bg-dark-surface-container border border-dark-outline-variant font-label text-label-sm text-dark-on-surface hover:border-dark-primary cursor-pointer whitespace-nowrap shrink-0"
          >
            <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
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
                              {[
                                { label: 'Shell', tab: 'info' as InspectorTab },
                                { label: 'Files', tab: 'files' as InspectorTab },
                                { label: 'Procs', tab: 'processes' as InspectorTab },
                                { label: 'Pivot', tab: 'pivots' as InspectorTab },
                              ].map((act) => (
                                <button
                                  key={act.label}
                                  type="button"
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    handleSelectSession(s.id);
                                    setInspectorTab(act.tab);
                                  }}
                                  className="px-1.5 py-0.5 rounded-sm bg-dark-surface-container border border-dark-outline-variant font-label text-[10px] text-dark-on-surface-variant hover:text-dark-primary hover:border-dark-primary cursor-pointer"
                                >
                                  {act.label}
                                </button>
                              ))}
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
                Interactive Session Terminal (Session #{currentSession.id} — {currentSession.kind})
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
                {logs.map((line) => (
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
              <form
                onSubmit={handleTerminalSubmit}
                className="pt-1.5 flex items-center gap-1.5 border-t border-dark-outline-variant/60"
              >
                <span className="font-mono text-mono-sm text-dark-primary shrink-0">session &gt;</span>
                <input
                  type="text"
                  value={termInput}
                  onChange={(e) => setTermInput(e.target.value)}
                  placeholder="Type help, sysinfo, getuid, ps, or clear..."
                  className="flex-1 bg-transparent border-none p-0 font-mono text-mono-sm text-dark-on-surface placeholder:text-dark-on-surface-variant focus:ring-0 outline-none"
                />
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
              Process: {currentSession.process}
            </div>
            <div className="font-mono text-mono-sm text-dark-on-surface-variant">
              Network: {currentSession.ip} ({currentSession.routeShort})
            </div>
          </div>

          {/* 5 Inspector Tabs matching picture */}
          <div className="flex items-center gap-1 border-b border-dark-outline-variant overflow-x-auto">
            {(
              [
                { id: 'info', label: 'Info' },
                { id: 'post', label: 'Post Modules' },
                { id: 'files', label: 'File System' },
                { id: 'processes', label: 'Processes' },
                { id: 'pivots', label: 'Network/Pivots' },
              ] as const
            ).map((t) => (
              <button
                key={t.id}
                type="button"
                onClick={() => setInspectorTab(t.id)}
                className={`px-2 py-1.5 border-b-2 font-label text-label-sm whitespace-nowrap shrink-0 cursor-pointer transition-colors ${
                  inspectorTab === t.id
                    ? 'border-dark-primary text-dark-primary'
                    : 'border-transparent text-dark-on-surface-variant hover:text-dark-on-surface'
                }`}
              >
                {t.label}
              </button>
            ))}
          </div>

          {/* Tab Body */}
          {inspectorTab === 'info' && (
            <div className="flex flex-col gap-gutter-xs">
              <div className="font-label text-label-md text-dark-on-surface">Quick Inspection Tools</div>
              {[
                { label: 'Inspect Registry & SAM', cmd: 'reg enumkey -k HKLM\\SOFTWARE', icon: KeyRound },
                { label: 'Enumerate Tokens & Privileges', cmd: 'getprivs', icon: ShieldCheck },
                { label: 'Local Posture Suggester', cmd: 'run post/multi/recon/local_exploit_suggester', icon: Wrench },
                { label: 'Setup Pivot Route (autoroute)', cmd: 'run autoroute -p', icon: Route },
                { label: 'Process & Service Tree', cmd: 'ps', icon: Activity },
              ].map((tool) => {
                const Icon = tool.icon;
                return (
                  <button
                    key={tool.cmd}
                    type="button"
                    onClick={() => handleToolClick(tool.label, tool.cmd)}
                    className="w-full text-left px-gutter-sm py-2 rounded bg-dark-surface-container border border-dark-outline-variant hover:border-dark-primary font-body text-body-sm text-dark-on-surface cursor-pointer transition-colors flex items-center gap-2"
                  >
                    <Icon className="w-3.5 h-3.5 text-dark-primary shrink-0" aria-hidden="true" />
                    <span>{tool.label}</span>
                  </button>
                );
              })}
            </div>
          )}

          {inspectorTab === 'post' && (
            <div className="flex flex-col gap-gutter-xs">
              <div className="font-label text-label-md text-dark-on-surface">Available Post-Check Modules</div>
              {[
                { name: 'post/windows/gather/enum_shares', desc: 'Enumerate SMB shares & ACLs' },
                { name: 'post/multi/recon/local_exploit_suggester', desc: 'Check missing host patches' },
                { name: 'post/windows/gather/checkvm', desc: 'Detect hypervisor environment' },
              ].map((mod) => (
                <button
                  key={mod.name}
                  type="button"
                  onClick={() => handleToolClick(mod.name, `run ${mod.name}`)}
                  className="w-full text-left p-2 rounded bg-dark-surface-container border border-dark-outline-variant hover:border-dark-primary cursor-pointer"
                >
                  <div className="font-mono text-mono-sm text-dark-primary truncate">{mod.name}</div>
                  <div className="font-body text-body-sm text-dark-on-surface-variant">{mod.desc}</div>
                </button>
              ))}
            </div>
          )}

          {inspectorTab === 'files' && (
            <div className="flex flex-col gap-gutter-xs font-mono text-mono-sm">
              <div className="font-label text-label-md text-dark-on-surface flex items-center gap-1.5">
                <FolderOpen className="w-3.5 h-3.5 text-dark-primary" aria-hidden="true" />
                <span>Remote Path: {currentSession.osShort === 'Win' ? 'C:\\Users\\Administrator' : '/var/www/html'}</span>
              </div>
              {(currentSession.osShort === 'Win'
                ? ['Desktop/', 'Documents/', 'NTUSER.DAT', 'audit_notes.txt']
                : ['config/', 'logs/', '.env.bak', 'docker-compose.yml']
              ).map((entry) => (
                <button
                  key={entry}
                  type="button"
                  onClick={() => handleToolClick(`Inspect ${entry}`, `ls ${entry}`)}
                  className="w-full text-left px-2.5 py-1.5 rounded bg-dark-surface-container border border-dark-outline-variant hover:border-dark-primary text-dark-on-surface cursor-pointer"
                >
                  {entry}
                </button>
              ))}
            </div>
          )}

          {inspectorTab === 'processes' && (
            <div className="flex flex-col gap-gutter-xs font-mono text-mono-sm">
              <div className="font-label text-label-md text-dark-on-surface">Active Host Processes</div>
              {[
                { pid: '3824', name: currentSession.osShort === 'Win' ? 'svchost.exe' : 'sshd', arch: 'x64' },
                { pid: '612', name: currentSession.osShort === 'Win' ? 'lsass.exe' : 'postgres', arch: 'x64' },
                { pid: '1940', name: currentSession.osShort === 'Win' ? 'powershell.exe' : 'nginx', arch: 'x64' },
              ].map((p) => (
                <div
                  key={p.pid}
                  className="px-2.5 py-1.5 rounded bg-dark-surface-container border border-dark-outline-variant flex items-center justify-between tabular-nums"
                >
                  <span className="text-dark-on-surface">
                    <span className="text-dark-primary mr-2">{p.pid}</span>
                    {p.name}
                  </span>
                  <span className="text-dark-on-surface-variant">{p.arch}</span>
                </div>
              ))}
            </div>
          )}

          {inspectorTab === 'pivots' && (
            <div className="flex flex-col gap-gutter-xs">
              <div className="font-label text-label-md text-dark-on-surface">Active Pivot Routes</div>
              <div className="p-2.5 rounded bg-dark-surface-container border border-dark-outline-variant font-mono text-mono-sm space-y-1">
                <div className="text-success">192.168.50.0/24 -&gt; Session #1 (10.0.4.112)</div>
                <div className="text-dark-primary">172.16.10.0/24 -&gt; Session #2 (10.0.4.102)</div>
              </div>
              <button
                type="button"
                onClick={() => handleToolClick('Add Subnet Route', 'run autoroute -s 10.0.8.0/24')}
                className="w-full py-1.5 rounded bg-dark-surface-container-high border border-dark-outline-variant font-label text-label-sm text-dark-on-surface hover:border-dark-primary cursor-pointer"
              >
                + Register Subnet Route
              </button>
            </div>
          )}

          <div className="mt-auto rounded bg-dark-surface-container border border-dark-outline-variant p-gutter-sm">
            <div className="flex items-center gap-1.5 font-label text-label-md text-dark-on-surface">
              <Network className="w-3.5 h-3.5 text-dark-primary" aria-hidden="true" />
              <span>Network Route / Pivot</span>
            </div>
            <div className="font-mono text-mono-sm text-success mt-0.5">{currentSession.routeDetail}</div>
          </div>
        </aside>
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
