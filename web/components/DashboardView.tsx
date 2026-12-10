'use client';

import React, { useEffect, useState } from 'react';
import Link from 'next/link';
import {
  Activity,
  Bug,
  Database,
  FileDown,
  Lock,
  Network,
  RefreshCw,
  Server,
  Terminal,
} from 'lucide-react';
import { useNexus } from '@/lib/nexus-store';
import { ExportReportModal } from './ExportReportModal';

type EngineStatusPayload = {
  status: 'not_configured' | 'unsupported_protocol' | 'unauthenticated' | 'unavailable' | 'connected';
  version?: { version?: string } | null;
};

type OperatorSessionPayload = {
  authenticated: boolean;
  csrf_token?: string;
};

export function DashboardView() {
  const {
    hosts,
    workspace,
    workspaces,
    sessions,
    credentials,
    lootFiles,
    listeners,
    vulnerabilities,
    activityLog,
    lastSyncedLabel,
    syncNow,
  } = useNexus();

  const [exportOpen, setExportOpen] = useState(false);
  const [engineStatus, setEngineStatus] = useState<EngineStatusPayload | null>(null);
  const [csrfToken, setCsrfToken] = useState<string | null>(null);
  const [reconnecting, setReconnecting] = useState(false);
  const [engineMessage, setEngineMessage] = useState<string | null>(null);

  useEffect(() => {
    let active = true;

    const loadEngineStatus = async () => {
      try {
        const [statusResponse, sessionResponse] = await Promise.all([
          fetch('/api/engine/status', { cache: 'no-store' }),
          fetch('/api/auth/session', { cache: 'no-store' }),
        ]);

        if (!statusResponse.ok) throw new Error('Engine status request failed.');
        const statusPayload = (await statusResponse.json()) as EngineStatusPayload;
        if (active) setEngineStatus(statusPayload);

        if (sessionResponse.ok) {
          const sessionPayload = (await sessionResponse.json()) as OperatorSessionPayload;
          if (active && sessionPayload.authenticated && sessionPayload.csrf_token) {
            setCsrfToken(sessionPayload.csrf_token);
          }
        }
      } catch {
        if (active) setEngineStatus({ status: 'unavailable' });
      }
    };

    void loadEngineStatus();
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (!workspace) return;
    void syncNow();
    const timer = setInterval(() => void syncNow(), 10_000);
    return () => clearInterval(timer);
    // The active workspace is the only value that changes the inventory scope.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [workspace]);

  const engineStatusLabel = !engineStatus
    ? 'Checking…'
    : engineStatus.status === 'connected'
      ? `Connected${engineStatus.version?.version ? ` · ${engineStatus.version.version}` : ''}`
      : engineStatus.status === 'not_configured'
        ? 'Not configured'
        : engineStatus.status === 'unsupported_protocol'
          ? 'Unsupported protocol'
          : engineStatus.status === 'unauthenticated'
            ? 'Authentication required'
            : 'Unavailable';

  const engineStatusClass = engineStatus?.status === 'connected'
    ? 'text-success'
    : engineStatus?.status === 'not_configured'
      ? 'text-dark-on-surface-variant'
      : 'text-warning';

  const reconnectFramework = async () => {
    if (!csrfToken || reconnecting) return;
    setReconnecting(true);
    setEngineMessage(null);

    try {
      const response = await fetch('/api/engine/reconnect', {
        method: 'POST',
        headers: { 'x-csrf-token': csrfToken },
        cache: 'no-store',
      });
      const payload = (await response.json()) as EngineStatusPayload;
      if (!response.ok) throw new Error('Framework session recovery request failed.');
      setEngineStatus(payload);
      setEngineMessage(
        payload.status === 'connected'
          ? 'Framework connection restored and verified.'
          : 'Framework connection could not be restored.'
      );
    } catch {
      setEngineStatus({ status: 'unavailable' });
      setEngineMessage('Framework session recovery failed.');
    } finally {
      setReconnecting(false);
    }
  };

  const activeSessions = sessions.filter((session) => session.status !== 'Closed');
  const metrics = [
    { label: 'Discovered Hosts', value: hosts.length, href: '/target-map', icon: Server },
    { label: 'Active Sessions', value: activeSessions.length, href: '/sessions', icon: Terminal },
    { label: 'Security Findings', value: vulnerabilities.length, href: '/vulnerabilities', icon: Bug },
    { label: 'Credentials & Loot', value: credentials.length + lootFiles.length, href: '/loot', icon: Lock },
  ];

  return (
    <main className="flex-1 p-gutter-lg flex flex-col gap-gutter-md bg-dark-background min-w-0">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="font-headline text-headline-lg text-dark-on-surface">Dashboard</h1>
          <p className="font-body text-body-sm text-dark-on-surface-variant">
            Live operational records for the selected workspace.
          </p>
        </div>
        <div className="flex items-center gap-gutter-sm">
          <button
            type="button"
            onClick={syncNow}
            aria-label="Refresh dashboard data"
            className="inline-flex items-center gap-1.5 font-mono text-mono-sm text-dark-on-surface-variant hover:text-dark-primary transition-colors cursor-pointer whitespace-nowrap"
          >
            <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Refresh · {lastSyncedLabel}</span>
          </button>
          <button
            type="button"
            onClick={() => setExportOpen(true)}
            disabled={activeSessions.length === 0 && vulnerabilities.length === 0}
            className="inline-flex items-center gap-1.5 px-gutter-sm py-1.5 rounded bg-dark-primary-container text-dark-on-primary-container font-label text-label-sm font-medium hover:brightness-110 transition-all cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
          >
            <FileDown className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Export Report</span>
          </button>
        </div>
      </div>

      <section
        aria-label="Active workspace scope"
        className="rounded-md bg-dark-surface-container-low border border-dark-outline-variant px-gutter-md py-3 flex flex-wrap items-center justify-between gap-3"
      >
        <div className="flex items-center gap-2 min-w-0">
          <Network className="w-4 h-4 text-dark-primary shrink-0" aria-hidden="true" />
          <div className="min-w-0">
            <div className="font-label text-label-sm text-dark-on-surface-variant">Active Workspace · Primary Scope</div>
            <div className="font-body text-body-sm text-dark-on-surface truncate">
              {workspaces.find((item) => item.id === workspace)?.name ?? 'No workspace selected'}
            </div>
          </div>
        </div>
        <div className="font-mono text-mono-md text-dark-primary break-all">
          {workspaces.find((item) => item.id === workspace)?.cidr || 'No IP range configured'}
        </div>
      </section>

      <section aria-label="Workspace metrics" className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-gutter-md">
        {metrics.map((metric) => {
          const Icon = metric.icon;
          return (
            <Link
              key={metric.label}
              href={metric.href}
              className="rounded-md bg-dark-surface-container-low border border-dark-outline-variant p-gutter-md flex items-center justify-between gap-3 hover:border-dark-primary/60 transition-colors"
            >
              <div>
                <div className="font-label text-label-md text-dark-on-surface-variant">{metric.label}</div>
                <div className="font-headline text-[26px] leading-8 font-bold text-dark-on-surface tabular-nums">
                  {metric.value}
                </div>
              </div>
              <Icon className="w-5 h-5 text-dark-primary" aria-hidden="true" />
            </Link>
          );
        })}
      </section>

      <section className="grid grid-cols-1 xl:grid-cols-2 gap-gutter-md">
        <article className="rounded-md bg-dark-surface-container-low border border-dark-outline-variant p-gutter-md flex flex-col gap-gutter-sm min-w-0">
          <header className="flex items-center justify-between border-b border-dark-outline-variant pb-2">
            <div className="flex items-center gap-2">
              <Network className="w-4 h-4 text-dark-primary" aria-hidden="true" />
              <h2 className="font-headline text-title-sm text-dark-on-surface">Discovered Hosts</h2>
            </div>
            <Link href="/target-map" className="font-label text-label-sm text-dark-primary hover:underline">Open Target Map</Link>
          </header>
          {hosts.length === 0 ? (
            <p className="py-8 text-center font-body text-body-sm text-dark-on-surface-variant">
              No host records have been retrieved for this workspace.
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-body-sm">
                <thead className="text-dark-on-surface-variant border-b border-dark-outline-variant">
                  <tr><th className="py-2 pr-3">Address</th><th className="py-2 pr-3">Hostname</th><th className="py-2">Status</th></tr>
                </thead>
                <tbody className="divide-y divide-dark-outline-variant/60">
                  {hosts.slice(0, 8).map((host) => (
                    <tr key={host.ip}>
                      <td className="py-2 pr-3 font-mono text-mono-sm">{host.ip}</td>
                      <td className="py-2 pr-3 text-dark-on-surface-variant">{host.hostname}</td>
                      <td className="py-2 text-dark-on-surface-variant">{host.status}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </article>

        <article className="rounded-md bg-dark-surface-container-low border border-dark-outline-variant p-gutter-md flex flex-col gap-gutter-sm min-w-0">
          <header className="flex items-center justify-between border-b border-dark-outline-variant pb-2">
            <div className="flex items-center gap-2">
              <Terminal className="w-4 h-4 text-dark-primary" aria-hidden="true" />
              <h2 className="font-headline text-title-sm text-dark-on-surface">Active Sessions</h2>
            </div>
            <Link href="/sessions" className="font-label text-label-sm text-dark-primary hover:underline">Open Sessions</Link>
          </header>
          {activeSessions.length === 0 ? (
            <p className="py-8 text-center font-body text-body-sm text-dark-on-surface-variant">
              No active sessions have been reported by the Framework.
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-body-sm">
                <thead className="text-dark-on-surface-variant border-b border-dark-outline-variant">
                  <tr><th className="py-2 pr-3">ID</th><th className="py-2 pr-3">Host</th><th className="py-2">Type</th></tr>
                </thead>
                <tbody className="divide-y divide-dark-outline-variant/60">
                  {activeSessions.slice(0, 8).map((session) => (
                    <tr key={session.id}>
                      <td className="py-2 pr-3 font-mono text-mono-sm">{session.id}</td>
                      <td className="py-2 pr-3 text-dark-on-surface-variant">{session.ip}</td>
                      <td className="py-2 text-dark-on-surface-variant">{session.kind}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </article>
      </section>

      <section className="grid grid-cols-1 xl:grid-cols-2 gap-gutter-md">
        <article className="rounded-md bg-dark-surface-container-low border border-dark-outline-variant p-gutter-md flex flex-col gap-gutter-sm">
          <header className="flex items-center justify-between border-b border-dark-outline-variant pb-2">
            <div className="flex items-center gap-2">
              <Activity className="w-4 h-4 text-dark-primary" aria-hidden="true" />
              <h2 className="font-headline text-title-sm text-dark-on-surface">Workspace Activity</h2>
            </div>
            <Link href="/tasks" className="font-label text-label-sm text-dark-primary hover:underline">View Tasks</Link>
          </header>
          {activityLog.length === 0 ? (
            <p className="py-8 text-center font-body text-body-sm text-dark-on-surface-variant">
              No workspace activity has been recorded.
            </p>
          ) : (
            <div className="space-y-2">
              {activityLog.slice(0, 8).map((item) => (
                <div key={item.id} className="flex items-start justify-between gap-3 font-body text-body-sm">
                  <span className="min-w-0 text-dark-on-surface">
                    <span className={item.tone === 'success' ? 'text-success' : item.tone === 'warning' ? 'text-warning' : 'text-dark-primary'}>{item.tag}</span>{' '}
                    {item.text}
                  </span>
                  <span className="shrink-0 font-mono text-mono-sm text-dark-on-surface-variant">{item.time}</span>
                </div>
              ))}
            </div>
          )}
        </article>

        <article className="rounded-md bg-dark-surface-container-low border border-dark-outline-variant p-gutter-md flex flex-col gap-gutter-sm">
          <header className="flex items-center gap-2 border-b border-dark-outline-variant pb-2">
            <Database className="w-4 h-4 text-dark-primary" aria-hidden="true" />
            <h2 className="font-headline text-title-sm text-dark-on-surface">Framework Connection</h2>
          </header>
          <div className="flex items-center justify-between gap-3">
            <span className="font-label text-label-sm text-dark-on-surface-variant">MessagePack RPC</span>
            <span className={`font-mono text-mono-sm ${engineStatusClass}`} aria-live="polite">{engineStatusLabel}</span>
          </div>
          <div className="flex items-center justify-between gap-3">
            <span className="font-label text-label-sm text-dark-on-surface-variant">Listener records</span>
            <span className="font-mono text-mono-sm text-dark-on-surface">{listeners.length}</span>
          </div>
          {engineMessage && <p role="status" className="font-body text-body-sm text-dark-on-surface-variant">{engineMessage}</p>}
          <div className="flex justify-end">
            <button
              type="button"
              onClick={reconnectFramework}
              disabled={!csrfToken || reconnecting || engineStatus?.status === 'not_configured'}
              className="inline-flex items-center gap-1.5 rounded border border-dark-outline-variant px-2.5 py-1.5 font-label text-label-xs text-dark-on-surface hover:border-dark-primary hover:text-dark-primary disabled:cursor-not-allowed disabled:opacity-50 transition-colors"
            >
              <RefreshCw className={`h-3 w-3 ${reconnecting ? 'animate-spin' : ''}`} aria-hidden="true" />
              {reconnecting ? 'Reconnecting' : 'Reconnect'}
            </button>
          </div>
        </article>
      </section>

      {exportOpen && (
        <ExportReportModal
          onClose={() => setExportOpen(false)}
          defaultOnlyActiveSessions={true}
        />
      )}
    </main>
  );
}
