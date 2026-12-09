'use client';

import React, { useMemo, useState } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import {
  CheckCircle2,
  LogOut,
  Moon,
  Plus,
  Search,
  ShieldCheck,
  Sun,
  X,
} from 'lucide-react';
import { motion } from 'motion/react';
import { useNexus } from '@/lib/nexus-store';

type WorkspaceStatus = 'active' | 'standby' | 'archived';
type StatusFilter = 'all' | WorkspaceStatus;

interface WorkspaceCardItem {
  name: string;
  cidr: string;
  status: WorkspaceStatus;
  description: string;
  hosts: number;
  sessions: number;
  findings: number;
  updatedLabel: string;
  isDefault?: boolean;
}

const INITIAL_WORKSPACES: WorkspaceCardItem[] = [
  {
    name: 'internal_pentest_scope',
    cidr: '10.0.4.0/24, 192.168.50.0/24',
    status: 'active',
    description:
      'Primary internal corporate assessment with active session telemetry and scheduled discovery.',
    hosts: 42,
    sessions: 4,
    findings: 18,
    updatedLabel: 'Sample record',
    isDefault: true,
  },
  {
    name: 'dmz_audit_q4',
    cidr: '172.16.12.0/24',
    status: 'active',
    description: 'Perimeter reverse-proxy, TLS gateway, and ingress service posture review.',
    hosts: 18,
    sessions: 1,
    findings: 7,
    updatedLabel: 'Sample record',
  },
  {
    name: 'cloud_posture_prod',
    cidr: '10.80.0.0/20',
    status: 'standby',
    description: 'VPC workload verification, container registry endpoints, and metadata checks.',
    hosts: 64,
    sessions: 0,
    findings: 11,
    updatedLabel: 'Sample record',
  },
  {
    name: 'branch_office_lan',
    cidr: '192.168.30.0/24',
    status: 'standby',
    description:
      'Regional office segment validation, printer VLAN isolation, and SMB signing checks.',
    hosts: 29,
    sessions: 0,
    findings: 5,
    updatedLabel: 'Sample record',
  },
  {
    name: 'staging_api_review',
    cidr: '10.12.8.0/24',
    status: 'standby',
    description: 'Pre-release microservice gateway and REST authentication surface diagnostics.',
    hosts: 12,
    sessions: 0,
    findings: 3,
    updatedLabel: 'Sample record',
  },
  {
    name: 'legacy_infra_baseline',
    cidr: '10.0.99.0/24',
    status: 'archived',
    description: 'Read-only Q3 baseline snapshot retained for remediation comparison.',
    hosts: 21,
    sessions: 0,
    findings: 9,
    updatedLabel: 'Sample archive record',
  },
];

function statusBadgeStyle(status: WorkspaceStatus): string {
  if (status === 'active') {
    return 'bg-success-container text-on-success-container';
  }
  if (status === 'standby') {
    return 'bg-dark-secondary-container text-dark-on-secondary-container';
  }
  return 'bg-dark-surface-container-high text-dark-on-surface-variant';
}

function statusLabel(status: WorkspaceStatus): string {
  if (status === 'active') return 'Active';
  if (status === 'standby') return 'Standby';
  return 'Archived';
}

export function WorkspaceSelectorView() {
  const router = useRouter();
  const { themeMode, setThemeMode, setWorkspace } = useNexus();

  const [workspaces, setWorkspaces] = useState<WorkspaceCardItem[]>(INITIAL_WORKSPACES);
  const [searchQuery, setSearchQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState<StatusFilter>('all');
  const [createOpen, setCreateOpen] = useState(false);
  const [newSlug, setNewSlug] = useState('');
  const [newCidr, setNewCidr] = useState('');
  const [statusBanner, setStatusBanner] = useState<string | null>(null);

  const filteredWorkspaces = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return workspaces.filter((ws) => {
      const matchesQuery =
        !q || ws.name.toLowerCase().includes(q) || ws.cidr.toLowerCase().includes(q);
      const matchesStatus = statusFilter === 'all' || ws.status === statusFilter;
      return matchesQuery && matchesStatus;
    });
  }, [workspaces, searchQuery, statusFilter]);

  const handleOpenWorkspace = (wsName: string) => {
    setWorkspace(wsName as import('@/lib/nexus-data').WorkspaceName);
    setStatusBanner(`Workspace context set to ${wsName}. Live workspace data will load when the RPC workspace integration is connected.`);
    window.setTimeout(() => {
      router.push('/');
    }, 400);
  };

  const handleCreateWorkspace = (e: React.FormEvent) => {
    e.preventDefault();
    const slug = newSlug.trim().replace(/\s+/g, '_') || 'new_audit_scope';
    const cidr = newCidr.trim() || '10.30.0.0/24';

    const created: WorkspaceCardItem = {
      name: slug,
      cidr,
      status: 'active',
      description:
        'Local demo workspace. It is not stored in a database and has no connected engine.',
      hosts: 0,
      sessions: 0,
      findings: 0,
      updatedLabel: 'Just created',
    };

    setWorkspaces((prev) => [created, ...prev]);
    setNewSlug('');
    setNewCidr('');
    setCreateOpen(false);
    setStatusBanner(`Workspace ${slug} added to the local workspace list. Backend persistence is not connected yet.`);
  };

  return (
    <div className="min-h-screen flex flex-col justify-between bg-dark-background text-dark-on-surface px-gutter-md py-gutter-lg">
      {/* Top Operator Bar */}
      <header className="w-full max-w-6xl mx-auto flex flex-wrap items-center justify-between gap-gutter-md pb-gutter-md border-b border-dark-outline-variant">
        <div className="flex items-center gap-gutter-sm">
          <div className="w-7 h-7 rounded bg-dark-primary-container text-dark-on-primary-container flex items-center justify-center shrink-0">
            <ShieldCheck className="w-4 h-4 stroke-[2.2]" aria-hidden="true" />
          </div>
          <div className="flex flex-col leading-none">
            <span className="font-headline text-title-md text-dark-on-surface tracking-wide uppercase">
              METASPLOIT NEXUS
            </span>
            <span className="font-mono text-mono-sm text-dark-on-surface-variant">
              MSF-UI v3.0
            </span>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-gutter-sm">
          <div className="inline-flex items-center gap-gutter-xs px-gutter-sm py-1 rounded-sm bg-success-container text-on-success-container font-label text-label-sm">
            <span className="inline-block w-2 h-2 rounded-full bg-warning" role="status" aria-label="Disconnected" />
            <span>Engine · Not connected</span>
          </div>

          <div className="flex items-center gap-gutter-xs px-gutter-sm py-1 rounded bg-dark-surface-container border border-dark-outline-variant">
            <span className="w-5 h-5 rounded-full bg-dark-secondary-container text-dark-on-secondary-container flex items-center justify-center font-label text-label-sm">
              OP
            </span>
            <span className="font-mono text-mono-sm text-dark-on-surface">
              operator@nexus.local
            </span>
          </div>

          <button
            type="button"
            aria-label={
              themeMode === 'dark'
                ? 'Current mode: Dark. Switch to Light mode'
                : 'Current mode: Light. Switch to Dark mode'
            }
            title={
              themeMode === 'dark'
                ? 'Dark mode — click to switch to Light mode'
                : 'Light mode — click to switch to Dark mode'
            }
            onClick={() => setThemeMode(themeMode === 'dark' ? 'light' : 'dark')}
            className="w-7 h-7 rounded bg-dark-surface-container border border-dark-outline-variant text-dark-primary hover:border-dark-primary hover:bg-dark-surface-container-high flex items-center justify-center transition-colors cursor-pointer shrink-0"
          >
            {themeMode === 'dark' ? (
              <Moon className="w-4 h-4" aria-hidden="true" />
            ) : (
              <Sun className="w-4 h-4" aria-hidden="true" />
            )}
          </button>

          <Link
            href="/login"
            className="inline-flex items-center gap-1 px-gutter-sm py-1 rounded bg-dark-surface-container border border-dark-outline-variant font-label text-label-sm text-dark-on-surface-variant hover:text-dark-on-surface hover:bg-dark-surface-container-high transition-colors"
          >
            <LogOut className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Sign Out</span>
          </Link>
        </div>
      </header>

      {/* Main Workspace Selection Content */}
      <main className="w-full max-w-6xl mx-auto flex-1 py-gutter-lg flex flex-col gap-gutter-md">
        <div className="flex flex-wrap items-end justify-between gap-gutter-md">
          <div className="flex flex-col gap-1">
            <h1 className="font-headline text-headline-lg text-dark-on-surface">
              Select Active Workspace
            </h1>
            <p className="font-body text-body-sm text-dark-on-surface-variant text-pretty">
              Choose a local demo workspace. Workspace switching is not yet connected to a backend.
            </p>
          </div>
          <button
            type="button"
            onClick={() => setCreateOpen((prev) => !prev)}
            className="inline-flex items-center gap-1.5 px-gutter-md py-2 rounded bg-dark-primary-container text-dark-on-primary-container font-label text-label-sm font-medium hover:brightness-110 cursor-pointer whitespace-nowrap shrink-0 transition-all"
          >
            <Plus className="w-4 h-4" aria-hidden="true" />
            <span>New Workspace</span>
          </button>
        </div>

        {/* Inline Create Workspace Panel */}
        {createOpen && (
          <motion.section
            initial={{ opacity: 0, y: -4 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.15, ease: 'easeOut' }}
            className="rounded-md bg-dark-surface-container-low border border-dark-outline-variant p-gutter-md flex flex-col gap-gutter-sm"
          >
            <div className="flex items-center justify-between">
              <h2 className="font-headline text-title-sm text-dark-on-surface">
                Create New Workspace
              </h2>
              <button
                type="button"
                onClick={() => setCreateOpen(false)}
                aria-label="Close new workspace form"
                className="text-dark-on-surface-variant hover:text-dark-on-surface cursor-pointer"
              >
                <X className="w-4 h-4" aria-hidden="true" />
              </button>
            </div>
            <form
              onSubmit={handleCreateWorkspace}
              className="grid grid-cols-1 md:grid-cols-3 gap-gutter-sm items-end"
            >
              <label className="flex flex-col gap-1">
                <span className="font-label text-label-sm text-dark-on-surface">
                  Workspace Slug
                </span>
                <input
                  type="text"
                  value={newSlug}
                  onChange={(e) => setNewSlug(e.target.value)}
                  placeholder="e.g. corp_edge_audit"
                  className="rounded bg-dark-surface-container border border-dark-outline-variant px-gutter-sm py-1.5 font-mono text-mono-sm text-dark-on-surface placeholder:text-dark-on-surface-variant focus:border-dark-primary focus-visible:ring-2 focus-visible:ring-dark-primary outline-none"
                />
              </label>
              <label className="flex flex-col gap-1">
                <span className="font-label text-label-sm text-dark-on-surface">
                  Primary Scope CIDR
                </span>
                <input
                  type="text"
                  value={newCidr}
                  onChange={(e) => setNewCidr(e.target.value)}
                  placeholder="e.g. 10.20.0.0/24"
                  className="rounded bg-dark-surface-container border border-dark-outline-variant px-gutter-sm py-1.5 font-mono text-mono-sm text-dark-on-surface placeholder:text-dark-on-surface-variant focus:border-dark-primary focus-visible:ring-2 focus-visible:ring-dark-primary outline-none"
                />
              </label>
              <button
                type="submit"
                className="px-gutter-md py-1.5 rounded bg-dark-primary-container text-dark-on-primary-container font-label text-label-sm font-medium hover:brightness-110 cursor-pointer"
              >
                Initialize Workspace
              </button>
            </form>
          </motion.section>
        )}

        {/* Filter & Search Bar */}
        <div className="rounded-md bg-dark-surface-container-low border border-dark-outline-variant px-gutter-md py-gutter-sm flex flex-wrap items-center justify-between gap-gutter-sm">
          <label className="relative flex items-center w-full sm:w-80">
            <span className="sr-only font-label text-label-md">
              Filter workspaces by name or CIDR
            </span>
            <Search
              className="w-4 h-4 text-dark-on-surface-variant absolute left-2.5 pointer-events-none"
              aria-hidden="true"
            />
            <input
              type="search"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Filter by workspace name or CIDR..."
              className="w-full rounded bg-dark-surface-container border border-dark-outline-variant pl-8 pr-gutter-sm py-1.5 font-body text-body-sm text-dark-on-surface placeholder:text-dark-on-surface-variant focus:border-dark-primary focus-visible:ring-2 focus-visible:ring-dark-primary outline-none"
            />
          </label>

          <div
            className="flex flex-wrap items-center gap-gutter-xs"
            role="group"
            aria-label="Filter workspaces by status"
          >
            {(
              [
                { id: 'all', label: `All (${workspaces.length})` },
                { id: 'active', label: 'Active' },
                { id: 'standby', label: 'Standby' },
                { id: 'archived', label: 'Archived' },
              ] as const
            ).map((btn) => {
              const selected = statusFilter === btn.id;
              return (
                <button
                  key={btn.id}
                  type="button"
                  aria-pressed={selected}
                  onClick={() => setStatusFilter(btn.id)}
                  className={`px-gutter-sm py-1 rounded font-label text-label-sm cursor-pointer transition-colors tabular-nums ${
                    selected
                      ? 'bg-dark-secondary-container text-dark-on-secondary-container'
                      : 'bg-dark-surface-container border border-dark-outline-variant text-dark-on-surface-variant hover:text-dark-on-surface'
                  }`}
                >
                  {btn.label}
                </button>
              );
            })}
          </div>
        </div>

        {/* Status Banner */}
        {statusBanner && (
          <div
            role="status"
            className="rounded-md bg-success-container border border-success/40 px-gutter-md py-gutter-xs flex items-center gap-gutter-xs text-on-success-container font-label text-label-md"
          >
            <CheckCircle2 className="w-4 h-4 shrink-0" aria-hidden="true" />
            <span>{statusBanner}</span>
          </div>
        )}

        {/* Available Workspaces Grid */}
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-gutter-md items-stretch">
          {filteredWorkspaces.map((ws) => (
            <article
              key={ws.name}
              className={`h-full rounded-md bg-dark-surface-container-low border p-gutter-md flex flex-col justify-between gap-gutter-sm ${
                ws.isDefault ? 'border-dark-primary/50' : 'border-dark-outline-variant'
              }`}
            >
              <div className="flex flex-col gap-gutter-xs">
                <div className="flex items-center justify-between gap-2">
                  <span
                    className={`font-mono text-title-sm ${
                      ws.isDefault ? 'text-dark-primary' : 'text-dark-on-surface'
                    }`}
                  >
                    {ws.name}
                  </span>
                  <span
                    className={`px-2 py-0.5 rounded-sm font-label text-label-sm shrink-0 ${statusBadgeStyle(
                      ws.status
                    )}`}
                  >
                    {statusLabel(ws.status)}
                  </span>
                </div>
                <div className="font-mono text-mono-sm text-dark-on-surface-variant">
                  Scope: {ws.cidr}
                </div>
                <p className="font-body text-body-sm text-dark-on-surface-variant">
                  {ws.description}
                </p>
              </div>

              <div className="flex flex-col gap-gutter-sm pt-gutter-xs border-t border-dark-outline-variant/60">
                <div className="grid grid-cols-3 gap-gutter-xs font-mono tabular-nums">
                  <div>
                    <div className="font-label text-label-sm text-dark-on-surface-variant">
                      Hosts
                    </div>
                    <div className="text-title-sm text-dark-on-surface">{ws.hosts}</div>
                  </div>
                  <div>
                    <div className="font-label text-label-sm text-dark-on-surface-variant">
                      Sessions
                    </div>
                    <div
                      className={`text-title-sm ${
                        ws.sessions >= 2
                          ? 'text-success'
                          : ws.sessions === 1
                          ? 'text-dark-on-surface'
                          : 'text-dark-on-surface-variant'
                      }`}
                    >
                      {ws.sessions}
                    </div>
                  </div>
                  <div>
                    <div className="font-label text-label-sm text-dark-on-surface-variant">
                      Findings
                    </div>
                    <div
                      className={`text-title-sm ${
                        ws.findings >= 7 ? 'text-warning' : 'text-dark-on-surface'
                      }`}
                    >
                      {ws.findings}
                    </div>
                  </div>
                </div>

                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-mono-sm text-dark-on-surface-variant">
                    {ws.updatedLabel}
                  </span>
                  <button
                    type="button"
                    onClick={() => handleOpenWorkspace(ws.name)}
                    className={`px-gutter-md py-1.5 rounded font-label text-label-sm cursor-pointer transition-colors ${
                      ws.isDefault
                        ? 'bg-dark-primary-container text-dark-on-primary-container font-medium hover:brightness-110'
                        : 'bg-dark-surface-container border border-dark-outline-variant text-dark-on-surface hover:bg-dark-surface-container-high'
                    }`}
                  >
                    Open Workspace
                  </button>
                </div>
              </div>
            </article>
          ))}

          {filteredWorkspaces.length === 0 && (
            <div className="col-span-full rounded-md bg-dark-surface-container-low border border-dark-outline-variant p-gutter-lg text-center font-body text-body-sm text-dark-on-surface-variant">
              No workspaces match the current search or status filter.{' '}
              <button
                type="button"
                onClick={() => {
                  setSearchQuery('');
                  setStatusFilter('all');
                }}
                className="text-dark-primary hover:underline cursor-pointer"
              >
                Reset filters
              </button>
            </div>
          )}
        </div>
      </main>

      {/* Minimal Footer */}
      <footer className="w-full max-w-6xl mx-auto pt-gutter-md border-t border-dark-outline-variant flex flex-wrap items-center justify-between gap-gutter-sm font-mono text-mono-sm text-dark-on-surface-variant">
        <span>Local demo workspace list · {workspaces.length} records</span>
        <span>Operator: operator@nexus.local</span>
      </footer>
    </div>
  );
}
