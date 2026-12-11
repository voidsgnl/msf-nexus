'use client';

import React, { useEffect, useMemo, useState } from 'react';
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
  Trash2,
  X,
} from 'lucide-react';
import { motion } from 'motion/react';
import { useNexus } from '@/lib/nexus-store';
import type { WorkspaceId, WorkspaceRecord, WorkspaceStatus } from '@/lib/nexus-data';

type StatusFilter = 'all' | WorkspaceStatus;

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
  const { themeMode, setThemeMode, setWorkspace, workspaces, addWorkspace } = useNexus();
  const [searchQuery, setSearchQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState<StatusFilter>('all');
  const [createOpen, setCreateOpen] = useState(false);
  const [newSlug, setNewSlug] = useState('');
  const [statusBanner, setStatusBanner] = useState<string | null>(null);
  const [engineStatus, setEngineStatus] = useState<'checking' | 'connected' | 'not_configured' | 'unauthenticated' | 'unsupported_protocol' | 'unavailable'>('checking');

  useEffect(() => {
    let active = true;
    const loadEngineStatus = async () => {
      try {
        const response = await fetch('/api/engine/status', { cache: 'no-store' });
        if (!response.ok) throw new Error('Engine status unavailable');
        const payload = await response.json() as { status?: string };
        if (!active) return;
        const status = payload.status;
        setEngineStatus(
          status === 'connected' || status === 'not_configured' ||
          status === 'unauthenticated' || status === 'unsupported_protocol'
            ? status
            : 'unavailable'
        );
      } catch {
        if (active) setEngineStatus('unavailable');
      }
    };
    void loadEngineStatus();
    const interval = window.setInterval(loadEngineStatus, 15000);
    return () => {
      active = false;
      window.clearInterval(interval);
    };
  }, []);

  const filteredWorkspaces = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return workspaces.filter((ws) => {
      const matchesQuery =
        !q || ws.name.toLowerCase().includes(q);
      const matchesStatus = statusFilter === 'all' || ws.status === statusFilter;
      return matchesQuery && matchesStatus;
    });
  }, [workspaces, searchQuery, statusFilter]);

  const handleOpenWorkspace = async (workspace: WorkspaceRecord) => {
    try {
      await setWorkspace(workspace.id);
      setStatusBanner(`Workspace ${workspace.name} selected in Metasploit Framework.`);
      window.setTimeout(() => {
        router.push('/');
      }, 400);
    } catch (error) {
      setStatusBanner(error instanceof Error ? error.message : 'Framework workspace selection failed.');
    }
  };

  const handleDeleteWorkspace = async (workspace: WorkspaceRecord) => {
    if (workspace.status === 'active' || workspace.slug === 'default') {
      setStatusBanner('Select another workspace before deleting this workspace. The Framework default workspace is protected.');
      return;
    }
    if (!window.confirm(`Delete workspace "${workspace.name}" from Metasploit Framework and the Nexus workspace registry? Framework data associated with it may be removed.`)) {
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
      const response = await fetch(`/api/workspaces/${encodeURIComponent(workspace.id)}`, {
        method: 'DELETE',
        headers: { 'X-CSRF-Token': csrfToken },
        cache: 'no-store',
      });
      const payload = await response.json().catch(() => ({})) as { error?: string };
      if (!response.ok) throw new Error(payload.error ?? 'Workspace deletion failed.');
      setStatusBanner(`Workspace ${workspace.name} deleted from Framework and Nexus.`);
      window.location.reload();
    } catch (error) {
      setStatusBanner(error instanceof Error ? error.message : 'Workspace deletion failed.');
    }
  };

  const handleCreateWorkspace = async (e: React.FormEvent) => {
    e.preventDefault();
    const slug = newSlug.trim().toLowerCase().replace(/[^a-z0-9_-]+/g, '_').replace(/^_+|_+$/g, '');
    if (!slug) {
      setStatusBanner('Enter a workspace name before creating it.');
      return;
    }
    if (workspaces.some((item) => item.slug.toLowerCase() === slug)) {
      setStatusBanner(`A workspace named ${slug} already exists.`);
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

      const response = await fetch('/api/workspaces', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-CSRF-Token': csrfToken,
        },
        cache: 'no-store',
        body: JSON.stringify({
          slug,
          description: `Metasploit Framework workspace: ${slug}.`,
        }),
      });
      const payload = await response.json() as {
        id?: string;
        slug?: string;
        display_name?: string;
        status?: WorkspaceRecord['status'];
        description?: string;
        error?: string;
      };
      if (!response.ok || !payload.id) {
        throw new Error(payload.error ?? 'The workspace could not be created.');
      }

      const created: WorkspaceRecord = {
        id: payload.id as `ws-${string}`,
        slug: payload.slug ?? slug,
        name: payload.display_name ?? payload.slug ?? slug,
        status: payload.status ?? 'active',
        description: payload.description ?? '',
        hosts: 0,
        sessions: 0,
        findings: 0,
        updatedLabel: 'Just created',
      };

      addWorkspace(created);
      await setWorkspace(created.id);
      setNewSlug('');
      setCreateOpen(false);
      setStatusBanner(`Workspace ${slug} created in Metasploit Framework and synchronized with Nexus.`);
    } catch (error) {
      setStatusBanner(error instanceof Error ? error.message : 'The workspace could not be created.');
    }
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
          <div className="inline-flex items-center gap-gutter-xs px-gutter-sm py-1 rounded-sm bg-dark-surface-container border border-dark-outline-variant font-label text-label-sm">
            <span
              className={`inline-block w-2 h-2 rounded-full ${engineStatus === 'connected' ? 'bg-success' : engineStatus === 'checking' ? 'bg-warning animate-pulse' : 'bg-warning'}`}
              role="status"
              aria-label={`Engine ${engineStatus.replace('_', ' ')}`}
            />
            <span>Engine · {engineStatus === 'connected' ? 'Connected' : engineStatus === 'checking' ? 'Checking…' : engineStatus === 'not_configured' ? 'Not configured' : engineStatus === 'unauthenticated' ? 'Authentication required' : engineStatus === 'unsupported_protocol' ? 'Unsupported protocol' : 'Unavailable'}</span>
          </div>

          <div className="flex items-center gap-gutter-xs px-gutter-sm py-1 rounded bg-dark-surface-container border border-dark-outline-variant">
            <span className="w-5 h-5 rounded-full bg-dark-secondary-container text-dark-on-secondary-container flex items-center justify-center font-label text-label-sm">
              OP
            </span>
            <span className="font-mono text-mono-sm text-dark-on-surface">
              Operator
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

          {process.env.NEXT_PUBLIC_NEXUS_REQUIRE_AUTH === 'true' && (
            <Link
              href="/login"
              className="inline-flex items-center gap-1 px-gutter-sm py-1 rounded bg-dark-surface-container border border-dark-outline-variant font-label text-label-sm text-dark-on-surface-variant hover:text-dark-on-surface hover:bg-dark-surface-container-high transition-colors"
            >
              <LogOut className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Sign Out</span>
            </Link>
          )}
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
              Create a workspace and synchronize its name with Metasploit Framework.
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
            <form onSubmit={handleCreateWorkspace} className="flex flex-col gap-3">
              <label className="flex flex-col gap-1.5">
                <span className="font-label text-label-sm text-dark-on-surface-variant">Workspace name</span>
                <input
                  autoFocus
                  value={newSlug}
                  onChange={(event) => setNewSlug(event.target.value)}
                  placeholder="e.g. internal-assessment"
                  maxLength={80}
                  className="w-full rounded bg-dark-surface-container border border-dark-outline-variant px-3 py-2 text-sm text-dark-on-surface outline-none focus:border-dark-primary"
                />
              </label>
              <div className="flex items-center justify-end gap-2">
                <button type="button" onClick={() => setCreateOpen(false)}
                  className="rounded border border-dark-outline-variant px-3 py-2 text-sm text-dark-on-surface-variant hover:text-dark-on-surface">
                  Cancel
                </button>
                <button type="submit" disabled={!newSlug.trim()}
                  className="rounded bg-dark-primary-container px-3 py-2 text-sm font-medium text-dark-on-primary-container disabled:opacity-40">
                  Create Framework Workspace
                </button>
              </div>
            </form>
          </motion.section>
        )}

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
                  <div className="flex items-center gap-1.5">
                    {ws.status !== 'active' && ws.slug !== 'default' && (
                      <button
                        type="button"
                        onClick={() => void handleDeleteWorkspace(ws)}
                        aria-label={`Delete workspace ${ws.name}`}
                        title="Delete workspace"
                        className="inline-flex items-center justify-center w-8 h-8 rounded bg-dark-surface-container border border-dark-outline-variant text-dark-error hover:border-dark-error cursor-pointer"
                      >
                        <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => void handleOpenWorkspace(ws)}
                      className={`px-gutter-md py-1.5 rounded font-label text-label-sm cursor-pointer transition-colors ${
                        ws.status === 'active'
                          ? 'bg-dark-primary-container text-dark-on-primary-container font-medium hover:brightness-110'
                          : 'bg-dark-surface-container border border-dark-outline-variant text-dark-on-surface hover:bg-dark-surface-container-high'
                      }`}
                    >
                      Open Workspace
                    </button>
                  </div>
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
        <span>Framework-synchronized workspace registry · {workspaces.length} records</span>
        <span>Operator: Operator</span>
      </footer>
    </div>
  );
}
