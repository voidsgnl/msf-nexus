'use client';

import React, { useState } from 'react';
import Link from 'next/link';
import {
  Bell,
  CheckCircle2,
  FileDown,
  FolderOpen,
  Moon,
  Shield,
  SlidersHorizontal,
  Sun,
  Terminal,
  UserCheck,
} from 'lucide-react';
import { useNexus } from '@/lib/nexus-store';
import { WorkspaceName } from '@/lib/nexus-data';
import { ExportReportModal } from './ExportReportModal';

const WORKSPACE_CARDS: { id: WorkspaceName; title: string; scope: string; desc: string }[] = [
  {
    id: 'internal_pentest_scope',
    title: 'internal_pentest_scope',
    scope: '10.0.4.0/24 · 192.168.50.0/24',
    desc: 'Primary internal corporate segment, Domain Controllers, and pivot subnets.',
  },
  {
    id: 'dmz_perimeter_audit',
    title: 'dmz_perimeter_audit',
    scope: '203.0.113.0/24',
    desc: 'External-facing HTTP/TLS ingress nodes, reverse proxies, and mail gateways.',
  },
  {
    id: 'cloud_staging_vpc',
    title: 'cloud_staging_vpc',
    scope: '172.16.0.0/16',
    desc: 'Staging VPC workloads, container nodes, and private database endpoints.',
  },
];

export function OperatorProfileView() {
  const {
    themeMode,
    setThemeMode,
    workspace,
    setWorkspace,
    safeMode,
    setSafeMode,
    sessions,
    hosts,
    vulnerabilities,
    listeners,
    pushActivity,
  } = useNexus();

  const [operatorAlias, setOperatorAlias] = useState('Operator (OP)');
  const [operatorRole, setOperatorRole] = useState('Lead Security Operator · Red Team Console');
  const [consoleDensity, setConsoleDensity] = useState<'compact' | 'comfortable'>('compact');
  const [savedNotice, setSavedNotice] = useState<string | null>(null);
  const [exportOpen, setExportOpen] = useState(false);

  const activeSessionCount = sessions.filter((s) => s.status !== 'Closed').length;

  return (
    <main className="flex-1 p-gutter-md flex flex-col gap-gutter-md bg-dark-background min-w-0">
      {/* Page Header */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="font-headline text-headline-lg text-dark-on-surface">
            Operator &amp; Workspace Preferences
          </h1>
          <p className="font-body text-body-sm text-dark-on-surface-variant">
            Manage active engagement workspaces, operator console defaults, and guardrail posture.
          </p>
        </div>
        <div className="flex items-center gap-gutter-xs">
          <button
            type="button"
            onClick={() => setExportOpen(true)}
            className="inline-flex items-center gap-1.5 px-gutter-sm py-1.5 rounded bg-dark-primary-container text-dark-on-primary-container font-label text-label-sm font-medium hover:brightness-110 cursor-pointer whitespace-nowrap shrink-0"
          >
            <FileDown className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Export Report</span>
          </button>
        </div>
      </div>

      {savedNotice && (
        <div className="rounded-md bg-success-container border border-success/40 px-gutter-md py-gutter-xs flex items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-on-success-container font-label text-label-md">
            <CheckCircle2 className="w-4 h-4 shrink-0" aria-hidden="true" />
            <span>{savedNotice}</span>
          </div>
          <button
            type="button"
            onClick={() => setSavedNotice(null)}
            className="font-label text-label-sm text-on-success-container hover:underline cursor-pointer"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Operator Identity Banner */}
      <section className="rounded-md bg-dark-surface-container-low border border-dark-outline-variant p-gutter-md flex flex-wrap items-center justify-between gap-gutter-md">
        <div className="flex items-center gap-gutter-md">
          <div className="w-12 h-12 rounded-full bg-dark-secondary-container border border-dark-primary/50 flex items-center justify-center text-dark-on-secondary-container font-headline text-title-md shrink-0">
            OP
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h2 className="font-headline text-title-md text-dark-on-surface">{operatorAlias}</h2>
              <span className="px-2 py-0.5 rounded-sm bg-success-container text-on-success-container font-label text-label-sm">
                Demo operator profile
              </span>
            </div>
            <div className="font-body text-body-sm text-dark-on-surface-variant">{operatorRole}</div>
            <div className="font-mono text-mono-sm text-dark-primary mt-0.5">
              Active Workspace: {workspace}
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-gutter-lg font-mono text-mono-sm tabular-nums">
          <div>
            <div className="font-label text-label-sm text-dark-on-surface-variant">Hosts</div>
            <div className="text-title-sm text-dark-on-surface">{hosts.length + 34}</div>
          </div>
          <div>
            <div className="font-label text-label-sm text-dark-on-surface-variant">Sessions</div>
            <div className="text-title-sm text-success">{activeSessionCount}</div>
          </div>
          <div>
            <div className="font-label text-label-sm text-dark-on-surface-variant">Findings</div>
            <div className="text-title-sm text-warning">{vulnerabilities.length} tracked</div>
          </div>
          <div>
            <div className="font-label text-label-sm text-dark-on-surface-variant">Listeners</div>
            <div className="text-title-sm text-dark-primary">{listeners.length}</div>
          </div>
        </div>
      </section>

      <div className="grid grid-cols-12 gap-gutter-md">
        {/* Workspace Switcher */}
        <section className="col-span-12 xl:col-span-7 rounded-md bg-dark-surface-container-low border border-dark-outline-variant p-gutter-md flex flex-col gap-gutter-sm">
          <header className="flex items-center justify-between border-b border-dark-outline-variant pb-gutter-xs">
            <div className="flex items-center gap-2">
              <FolderOpen className="w-4 h-4 text-dark-primary" aria-hidden="true" />
              <h2 className="font-headline text-title-sm text-dark-on-surface">
                Workspace Scope Switcher
              </h2>
            </div>
            <span className="font-mono text-mono-sm text-dark-on-surface-variant">
              Local demo preferences
            </span>
          </header>

          <div className="flex flex-col gap-gutter-xs">
            {WORKSPACE_CARDS.map((ws) => {
              const active = workspace === ws.id;
              return (
                <button
                  key={ws.id}
                  type="button"
                  onClick={() => {
                    setWorkspace(ws.id);
                    setSavedNotice(`Switched active workspace scope to ${ws.title}.`);
                    pushActivity({
                      tag: '[*]',
                      tone: 'primary',
                      text: `Switched active workspace to ${ws.title}`,
                    });
                  }}
                  className={`w-full text-left rounded p-gutter-sm border transition-colors cursor-pointer flex items-start justify-between gap-3 ${
                    active
                      ? 'bg-dark-secondary-container/45 border-dark-primary/50 shadow-[inset_3px_0_0_var(--nexus-accent-rail)]'
                      : 'bg-dark-surface-container border-dark-outline-variant hover:border-dark-primary/50'
                  }`}
                >
                  <div className="min-w-0">
                    <div className="font-mono text-mono-md text-dark-primary font-medium">
                      {ws.title}
                    </div>
                    <div className="font-body text-body-sm text-dark-on-surface-variant mt-0.5">
                      {ws.desc}
                    </div>
                    <div className="font-mono text-mono-sm text-dark-on-surface mt-1">
                      CIDR Scope: {ws.scope}
                    </div>
                  </div>
                  <span
                    className={`px-2 py-0.5 rounded-sm font-label text-label-sm shrink-0 ${
                      active
                        ? 'bg-success-container text-on-success-container'
                        : 'bg-dark-surface-container-high border border-dark-outline-variant text-dark-on-surface-variant'
                    }`}
                  >
                    {active ? 'Active' : 'Switch'}
                  </span>
                </button>
              );
            })}
          </div>
        </section>

        {/* Operator Preferences */}
        <section className="col-span-12 xl:col-span-5 rounded-md bg-dark-surface-container-low border border-dark-outline-variant p-gutter-md flex flex-col gap-gutter-sm">
          <header className="flex items-center gap-2 border-b border-dark-outline-variant pb-gutter-xs">
            <UserCheck className="w-4 h-4 text-dark-primary" aria-hidden="true" />
            <h2 className="font-headline text-title-sm text-dark-on-surface">
              Console &amp; Guardrail Preferences
            </h2>
          </header>

          <label className="flex flex-col gap-1">
            <span className="font-label text-label-md text-dark-on-surface">Operator Display Handle</span>
            <input
              type="text"
              value={operatorAlias}
              onChange={(e) => setOperatorAlias(e.target.value)}
              className="rounded bg-dark-surface-container border border-dark-outline-variant px-2.5 py-1.5 font-body text-body-sm text-dark-on-surface focus:border-dark-primary outline-none"
            />
          </label>

          <label className="flex flex-col gap-1">
            <span className="font-label text-label-md text-dark-on-surface">Assignment / Role</span>
            <input
              type="text"
              value={operatorRole}
              onChange={(e) => setOperatorRole(e.target.value)}
              className="rounded bg-dark-surface-container border border-dark-outline-variant px-2.5 py-1.5 font-body text-body-sm text-dark-on-surface focus:border-dark-primary outline-none"
            />
          </label>

          <div className="flex items-center justify-between gap-3 py-2 border-t border-dark-outline-variant">
            <div>
              <div className="flex items-center gap-1.5 font-label text-label-md text-dark-on-surface">
                <Shield className="w-4 h-4 text-success" aria-hidden="true" />
                <span>Safe Mode Guardrails</span>
              </div>
              <div className="font-body text-body-sm text-dark-on-surface-variant">
                Require explicit verification before destructive module execution.
              </div>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={safeMode}
              aria-label="Toggle Safe Mode Guardrails"
              onClick={() => {
                const next = !safeMode;
                setSafeMode(next);
                setSavedNotice(next ? 'Safe mode guardrails activated.' : 'Safe mode guardrails paused.');
              }}
              className={`relative inline-flex h-5 w-9 shrink-0 cursor-pointer rounded-full transition-colors items-center px-0.5 ${
                safeMode ? 'bg-dark-primary-container' : 'bg-dark-surface-container-highest'
              }`}
            >
              <span
                className={`inline-block h-4 w-4 rounded-full transition-transform ${
                  safeMode ? 'bg-dark-on-primary-container translate-x-4' : 'bg-dark-on-surface-variant translate-x-0'
                }`}
              />
            </button>
          </div>

          <div className="flex items-center justify-between gap-3 py-2 border-t border-dark-outline-variant">
            <div>
              <div className="flex items-center gap-1.5 font-label text-label-md text-dark-on-surface">
                {themeMode === 'dark' ? (
                  <Moon className="w-4 h-4 text-dark-primary" aria-hidden="true" />
                ) : (
                  <Sun className="w-4 h-4 text-warning" aria-hidden="true" />
                )}
                <span>Workbench Color Mode</span>
              </div>
              <div className="font-body text-body-sm text-dark-on-surface-variant">
                Switch between the current dark slate-blue theme and light mode.
              </div>
            </div>
            <div className="flex rounded bg-dark-surface-container border border-dark-outline-variant p-0.5 shrink-0">
              {(
                [
                  { id: 'dark', label: 'Current' },
                  { id: 'light', label: 'Light' },
                ] as const
              ).map((mode) => (
                <button
                  key={mode.id}
                  type="button"
                  aria-pressed={themeMode === mode.id}
                  onClick={() => {
                    setThemeMode(mode.id);
                    setSavedNotice(`Switched workbench appearance to ${mode.label} mode.`);
                  }}
                  className={`px-2.5 py-0.5 rounded-sm font-label text-label-sm cursor-pointer whitespace-nowrap ${
                    themeMode === mode.id
                      ? 'bg-dark-primary-container text-dark-on-primary-container'
                      : 'text-dark-on-surface-variant hover:text-dark-on-surface'
                  }`}
                >
                  {mode.label}
                </button>
              ))}
            </div>
          </div>

          <div className="flex items-center justify-between gap-3 py-2 border-t border-dark-outline-variant">
            <div>
              <div className="flex items-center gap-1.5 font-label text-label-md text-dark-on-surface">
                <Terminal className="w-4 h-4 text-dark-primary" aria-hidden="true" />
                <span>Terminal Output Density</span>
              </div>
              <div className="font-body text-body-sm text-dark-on-surface-variant">
                Adjust row spacing in embedded msfconsole panes.
              </div>
            </div>
            <div className="flex rounded bg-dark-surface-container border border-dark-outline-variant p-0.5">
              {(['compact', 'comfortable'] as const).map((mode) => (
                <button
                  key={mode}
                  type="button"
                  onClick={() => setConsoleDensity(mode)}
                  className={`px-2 py-0.5 rounded-sm font-label text-label-sm capitalize cursor-pointer ${
                    consoleDensity === mode
                      ? 'bg-dark-primary-container text-dark-on-primary-container'
                      : 'text-dark-on-surface-variant hover:text-dark-on-surface'
                  }`}
                >
                  {mode}
                </button>
              ))}
            </div>
          </div>

          <div className="pt-2 border-t border-dark-outline-variant flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Link
                href="/tasks/settings"
                className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded bg-dark-surface-container border border-dark-outline-variant font-label text-label-sm text-dark-on-surface hover:border-dark-primary whitespace-nowrap"
              >
                <SlidersHorizontal className="w-3.5 h-3.5 text-dark-primary" aria-hidden="true" />
                <span>Engine Settings</span>
              </Link>
              <Link
                href="/notifications"
                className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded bg-dark-surface-container border border-dark-outline-variant font-label text-label-sm text-dark-on-surface hover:border-dark-primary whitespace-nowrap"
              >
                <Bell className="w-3.5 h-3.5 text-dark-primary" aria-hidden="true" />
                <span>Alert Rules</span>
              </Link>
            </div>
            <button
              type="button"
              onClick={() => {
                setSavedNotice(`Saved operator profile preferences for ${operatorAlias}.`);
                pushActivity({
                  tag: '[+]',
                  tone: 'success',
                  text: `Saved operator console preferences (${consoleDensity} density)`,
                });
              }}
              className="px-3 py-1.5 rounded bg-dark-primary-container text-dark-on-primary-container font-label text-label-sm font-medium hover:brightness-110 cursor-pointer whitespace-nowrap"
            >
              Save Profile
            </button>
          </div>
        </section>
      </div>

      {exportOpen && (
        <ExportReportModal
          onClose={() => setExportOpen(false)}
          defaultOnlyActiveSessions={true}
        />
      )}
    </main>
  );
}
