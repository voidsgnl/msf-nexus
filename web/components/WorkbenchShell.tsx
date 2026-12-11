'use client';

import React, { useEffect, useMemo, useRef, useState } from 'react';
import Link from 'next/link';
import { usePathname, useRouter } from 'next/navigation';
import { motion } from 'motion/react';
import {
  Bell,
  Blocks,
  Bug,
  ChevronDown,
  Cpu,
  Database,
  FolderOpen,
  KeyRound,
  LayoutDashboard,
  ListChecks,
  LogOut,
  MemoryStick,
  Moon,
  Network,
  Radar,
  Radio,
  Route,
  Search,
  Settings,
  ShieldCheck,
  SlidersHorizontal,
  Sparkles,
  Sun,
  Terminal,
  User,
  Users,
} from 'lucide-react';
import { useNexus } from '@/lib/nexus-store';
import { FrameworkConsoleDock } from './FrameworkConsoleDock';
import { Switch } from './ui/primitives';
const NAV_ITEMS = [
  { href: '/', label: 'Dashboard', icon: LayoutDashboard, match: (p: string) => p === '/' },
  { href: '/target-map', label: 'Target Map', icon: Network, match: (p: string) => p.startsWith('/target-map') },
  { href: '/modules', label: 'Module Browser', icon: Blocks, match: (p: string) => p.startsWith('/modules') },
  { href: '/sessions', label: 'Session Manager', icon: Terminal, match: (p: string) => p.startsWith('/sessions') },
  { href: '/loot', label: 'Credentials / Loot', icon: KeyRound, match: (p: string) => p.startsWith('/loot') },
  { href: '/recon', label: 'Scan & Recon', icon: Radar, match: (p: string) => p.startsWith('/recon') },
  { href: '/vulnerabilities', label: 'Findings', icon: Bug, match: (p: string) => p.startsWith('/vulnerabilities') },
  { href: '/listeners', label: 'Listeners', icon: Radio, match: (p: string) => p.startsWith('/listeners') },
  { href: '/pivots', label: 'Pivots', icon: Route, match: (p: string) => p.startsWith('/pivots') },
  { href: '/tasks', label: 'Tasks', icon: ListChecks, match: (p: string) => p.startsWith('/tasks') },
  { href: '/notifications', label: 'Alerts', icon: Bell, match: (p: string) => p.startsWith('/notifications') },
  { href: '/copilot', label: 'AI Copilot', icon: Sparkles, match: (p: string) => p.startsWith('/copilot') },
  { href: '/settings', label: 'Settings & RPC', icon: SlidersHorizontal, match: (p: string) => p === '/settings' },
];

export function WorkbenchShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname() || '/';
  const router = useRouter();
  const {
    themeMode,
    setThemeMode,
    workspace,
    setWorkspace,
    workspaces,
    safeMode,
    setSafeMode,
    hosts,
    modules,
    sessions,
    credentials,
    alerts,
    tasks,
    refreshFrameworkInventory,
    vulnerabilities,
    setSelectedHostIp,
    setSelectedModuleId,
    setSelectedSessionId,
    pushActivity,
  } = useNexus();

  const [wsOpen, setWsOpen] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [searchFocused, setSearchFocused] = useState(false);
  const [authActionError, setAuthActionError] = useState<string | null>(null);
  const [engineStatus, setEngineStatus] = useState<'checking' | 'connected' | 'not_configured' | 'unauthenticated' | 'unsupported_protocol' | 'unavailable'>('checking');
  const [databaseStatus, setDatabaseStatus] = useState<'checking' | 'connected' | 'disconnected' | 'unavailable'>('checking');
  const [databaseDriver, setDatabaseDriver] = useState<string | null>(null);
  const [processCpu, setProcessCpu] = useState<number | null>(null);
  const [processMemoryMb, setProcessMemoryMb] = useState<number | null>(null);
  const searchInputRef = useRef<HTMLInputElement>(null);

  const activeSessionCount = useMemo(
    () => sessions.filter((s) => s.status !== 'Closed').length,
    [sessions]
  );

  const handleLogout = async () => {
    setAuthActionError(null);
    try {
      let csrfToken = sessionStorage.getItem('nexus_csrf_token');
      if (!csrfToken) {
        const sessionResponse = await fetch('/api/auth/session', { cache: 'no-store' });
        if (!sessionResponse.ok) throw new Error('Could not validate the operator session.');
        const session = (await sessionResponse.json()) as { csrf_token?: string };
        csrfToken = session.csrf_token ?? null;
      }
      if (!csrfToken) throw new Error('The session CSRF token is unavailable.');

      const response = await fetch('/api/auth/logout', {
        method: 'POST',
        headers: { 'X-CSRF-Token': csrfToken },
        cache: 'no-store',
      });
      if (!response.ok) throw new Error('The backend could not revoke the operator session.');

      sessionStorage.removeItem('nexus_csrf_token');
      router.replace('/login');
    } catch (error) {
      setAuthActionError(
        error instanceof Error ? error.message : 'Unable to sign out. Check the authentication service.'
      );
    }
  };

  const unreadAlertsCount = useMemo(
    () => alerts.filter((a) => !a.read).length,
    [alerts]
  );

  const activeListenerCount = useMemo(
    () => tasks.filter((job) => /multi\/handler/i.test(job.name)).length,
    [tasks]
  );

  const totalOpenPorts = useMemo(
    () => hosts.reduce((total, host) => total + host.ports.length, 0),
    [hosts]
  );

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
    const onRpcChange = () => {
      void loadEngineStatus();
    };
    window.addEventListener('nexus-rpc-connection-changed', onRpcChange);
    const interval = window.setInterval(loadEngineStatus, 15000);
    return () => {
      active = false;
      window.removeEventListener('nexus-rpc-connection-changed', onRpcChange);
      window.clearInterval(interval);
    };
  }, []);

  useEffect(() => {
    let active = true;
    const loadDatabaseStatus = async () => {
      try {
        const response = await fetch('/api/workspaces', { cache: 'no-store' });
        if (!response.ok) throw new Error('Framework database status unavailable');
        const payload = await response.json() as {
          database_connected?: boolean;
          database_driver?: string | null;
        };
        if (!active) return;
        setDatabaseStatus(payload.database_connected ? 'connected' : 'disconnected');
        setDatabaseDriver(payload.database_driver ?? null);
      } catch {
        if (active) {
          setDatabaseStatus('unavailable');
          setDatabaseDriver(null);
        }
      }
    };

    void loadDatabaseStatus();
    const interval = window.setInterval(loadDatabaseStatus, 15000);
    return () => {
      active = false;
      window.clearInterval(interval);
    };
  }, []);

  useEffect(() => {
    let active = true;
    const loadProcessTelemetry = async () => {
      try {
        const response = await fetch('/api/health', { cache: 'no-store' });
        const payload = await response.json() as {
          process_cpu_percent?: number | null;
          process_memory_mb?: number | null;
        };
        if (!active) return;
        setProcessCpu(typeof payload.process_cpu_percent === 'number' ? payload.process_cpu_percent : null);
        setProcessMemoryMb(typeof payload.process_memory_mb === 'number' ? payload.process_memory_mb : null);
      } catch {
        if (active) {
          setProcessCpu(null);
          setProcessMemoryMb(null);
        }
      }
    };
    void loadProcessTelemetry();
    const interval = window.setInterval(loadProcessTelemetry, 15000);
    return () => {
      active = false;
      window.clearInterval(interval);
    };
  }, []);

  useEffect(() => {
    if (!workspace) return;
    void refreshFrameworkInventory();
    const refreshInterval = window.setInterval(() => {
      void refreshFrameworkInventory();
    }, 15000);
    return () => window.clearInterval(refreshInterval);
    // The inventory callback is recreated by the context provider; workspace is the stable refresh trigger.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [workspace]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        searchInputRef.current?.focus();
      } else if (e.key === 'Escape') {
        setSearchFocused(false);
        setWsOpen(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  const searchResults = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return [];
    const results: { id: string; kind: string; title: string; subtitle: string; onSelect: () => void }[] = [];

    hosts
      .filter((h) => h.ip.toLowerCase().includes(q) || h.hostname.toLowerCase().includes(q) || h.os.toLowerCase().includes(q))
      .slice(0, 4)
      .forEach((h) => {
        results.push({
          id: `host-${h.ip}`,
          kind: 'Host',
          title: `${h.ip} (${h.hostname})`,
          subtitle: `${h.os} · Ports ${h.ports.join(', ')}`,
          onSelect: () => {
            setSelectedHostIp(h.ip);
            router.push('/target-map');
          },
        });
      });

    modules
      .filter((m) => m.path.toLowerCase().includes(q) || m.description.toLowerCase().includes(q))
      .slice(0, 4)
      .forEach((m) => {
        results.push({
          id: `mod-${m.id}`,
          kind: 'Module',
          title: m.path,
          subtitle: `${m.platform} · Rank: ${m.rank}`,
          onSelect: () => {
            setSelectedModuleId(m.id);
            router.push('/modules');
          },
        });
      });

    sessions
      .filter((s) => s.ip.toLowerCase().includes(q) || s.hostname.toLowerCase().includes(q) || s.user.toLowerCase().includes(q))
      .slice(0, 3)
      .forEach((s) => {
        results.push({
          id: `sess-${s.id}`,
          kind: 'Session',
          title: `Session #${s.id} — ${s.ip}`,
          subtitle: `${s.hostname} (${s.user})`,
          onSelect: () => {
            setSelectedSessionId(s.id);
            router.push('/sessions');
          },
        });
      });

    return results;
  }, [searchQuery, hosts, modules, sessions, router, setSelectedHostIp, setSelectedModuleId, setSelectedSessionId]);

  const isNotificationsActive = pathname.startsWith('/notifications');
  const workspaceOptions = useMemo(
    () => workspaces.map((item) => ({ id: item.id, label: item.name })),
    [workspaces]
  );
  const activeWorkspace = useMemo(
    () => workspaces.find((item) => item.id === workspace) ?? null,
    [workspaces, workspace]
  );
  const activeWorkspaceName = activeWorkspace?.name ?? 'No workspace';
  const databaseLabel =
    databaseStatus === 'checking'
      ? 'Checking…'
      : databaseStatus === 'connected'
        ? databaseDriver
          ? databaseDriver.toLowerCase() === 'postgresql'
            ? 'PostgreSQL'
            : databaseDriver.toUpperCase()
          : 'PostgreSQL'
        : databaseStatus === 'disconnected'
          ? 'Disconnected'
          : 'Unavailable';

  const engineLabel =
    engineStatus === 'connected'
      ? 'Connected: msfrpcd'
      : engineStatus === 'checking'
        ? 'Engine: Checking…'
        : engineStatus === 'not_configured'
          ? 'Engine: Not configured'
          : engineStatus === 'unauthenticated'
            ? 'Engine: Authentication required'
            : engineStatus === 'unsupported_protocol'
              ? 'Engine: Unsupported protocol'
              : 'Engine: Unavailable';

  const formattedRam =
    processMemoryMb === null
      ? '—'
      : processMemoryMb >= 1024
        ? `${(processMemoryMb / 1024).toFixed(1)} GB`
        : `${processMemoryMb.toFixed(1)} MB`;

  return (
    <div className={`${pathname.startsWith('/modules') ? 'h-[100dvh] max-h-[100dvh] overflow-hidden' : 'min-h-screen'} flex flex-col bg-dark-background text-dark-on-surface`}>
      {/* Top Application Bar */}
      <header className="h-12 px-gutter-md bg-dark-surface-container-low border-b border-dark-outline-variant flex items-center justify-between gap-gutter-md shrink-0 relative z-30">
        <div className="flex items-center gap-gutter-md min-w-0">
          <Link href="/" className="flex items-center gap-gutter-sm shrink-0">
            <div className="w-7 h-7 rounded bg-gradient-to-br from-[#38BDF8] to-[#0284C7] text-[#051824] flex items-center justify-center shadow-[0_0_12px_rgba(56,189,248,0.28)]">
              <ShieldCheck className="w-4 h-4 stroke-[2.2]" aria-hidden="true" />
            </div>
            <div className="flex flex-col leading-none">
              <span className="font-headline text-title-md text-dark-on-surface tracking-wider uppercase whitespace-nowrap">
                METASPLOIT NEXUS
              </span>
              <span className="font-mono text-[11px] text-dark-on-surface-variant whitespace-nowrap">
                MSF-UI v3.0
              </span>
            </div>
          </Link>

          {/* Workspace Selector */}
          <div className="relative">
            <button
              type="button"
              onClick={() => setWsOpen((o) => !o)}
              aria-expanded={wsOpen}
              className="flex items-center gap-gutter-xs px-gutter-sm py-1 rounded bg-dark-surface-container border border-dark-outline-variant hover:border-dark-primary transition-colors cursor-pointer whitespace-nowrap"
            >
              <FolderOpen className="w-3.5 h-3.5 text-dark-on-surface-variant shrink-0" aria-hidden="true" />
              <span className="font-label text-label-md text-dark-on-surface-variant">
                Workspace: <span className="font-mono text-dark-on-surface">{activeWorkspaceName}</span>
              </span>
              <ChevronDown className="w-3.5 h-3.5 text-dark-on-surface-variant shrink-0" aria-hidden="true" />
            </button>

            {wsOpen && (
              <div className="absolute left-0 mt-1 w-64 rounded-md bg-dark-surface-container-high border border-dark-outline-variant shadow-lg py-1 z-50">
                <div className="px-3 py-1 font-label text-label-sm text-dark-on-surface-variant border-b border-dark-outline-variant">
                  Switch Framework Workspace
                </div>
                {workspaceOptions.map((ws) => (
                  <button
                    key={ws.id}
                    type="button"
                    onClick={() => {
                      void setWorkspace(ws.id).then(() => {
                        setWsOpen(false);
                        pushActivity({
                          tag: '[*]',
                          tone: 'primary',
                          text: `Switched active Framework workspace to ${ws.label}`,
                        });
                      }).catch((error: unknown) => {
                        console.error(error instanceof Error ? error.message : 'Framework workspace selection failed.');
                      });
                    }}
                    className={`w-full text-left px-3 py-1.5 font-mono text-mono-sm flex items-center justify-between hover:bg-dark-surface-container cursor-pointer ${
                      workspace === ws.id ? 'text-dark-primary bg-dark-secondary-container/40' : 'text-dark-on-surface'
                    }`}
                  >
                    <span className="min-w-0 flex flex-col">
                      <span>{ws.label}</span>
                      </span>
                    {workspace === ws.id && <span className="font-label text-label-sm text-success shrink-0">Active</span>}
                  </button>
                ))}
              </div>
            )}
          </div>
        </div>

        {/* Global Search + Operator Controls */}
        <div className="flex items-center gap-gutter-md shrink-0">
          <div className="relative hidden md:block w-72 lg:w-80">
            <label className="relative flex items-center w-full">
              <span className="sr-only">Search modules, hosts, services</span>
              <Search className="w-4 h-4 text-dark-on-surface-variant absolute left-2.5 pointer-events-none" aria-hidden="true" />
              <input
                ref={searchInputRef}
                type="search"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                onFocus={() => setSearchFocused(true)}
                onBlur={() => window.setTimeout(() => setSearchFocused(false), 180)}
                placeholder="Search modules, hosts, exploits... (Ctrl+K)"
                className="w-full rounded bg-dark-surface-container-lowest border border-dark-outline-variant pl-8 pr-gutter-sm py-1 font-body text-body-sm text-dark-on-surface placeholder:text-dark-on-surface-variant focus:border-dark-primary focus-visible:ring-2 focus-visible:ring-dark-primary outline-none"
              />
            </label>

            {searchFocused && searchQuery.trim().length > 0 && (
              <div className="absolute right-0 mt-1 w-96 rounded-md bg-dark-surface-container-high border border-dark-outline-variant shadow-xl py-1 z-50">
                {searchResults.length === 0 ? (
                  <div className="px-3 py-2 font-body text-body-sm text-dark-on-surface-variant">
                    No matching hosts, modules, or sessions found.
                  </div>
                ) : (
                  searchResults.map((r) => (
                    <button
                      key={r.id}
                      type="button"
                      onMouseDown={(e) => {
                        e.preventDefault();
                        r.onSelect();
                        setSearchQuery('');
                        setSearchFocused(false);
                      }}
                      className="w-full text-left px-3 py-1.5 hover:bg-dark-surface-container flex items-center justify-between gap-2 cursor-pointer"
                    >
                      <div className="min-w-0">
                        <div className="font-mono text-mono-sm text-dark-primary truncate">{r.title}</div>
                        <div className="font-body text-body-sm text-dark-on-surface-variant truncate">{r.subtitle}</div>
                      </div>
                      <span className="px-1.5 py-0.5 rounded-sm bg-dark-surface-container border border-dark-outline-variant font-label text-label-sm text-dark-on-surface-variant shrink-0">
                        {r.kind}
                      </span>
                    </button>
                  ))
                )}
              </div>
            )}
          </div>

          <div className="flex items-center gap-gutter-sm">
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
              className="w-7 h-7 rounded text-dark-on-surface-variant hover:text-dark-on-surface hover:bg-dark-surface-container-high flex items-center justify-center transition-colors cursor-pointer shrink-0"
            >
              {themeMode === 'dark' ? (
                <Moon className="w-4 h-4" aria-hidden="true" />
              ) : (
                <Sun className="w-4 h-4" aria-hidden="true" />
              )}
            </button>
            <Link
              href="/operator"
              className={`hidden sm:flex items-center gap-gutter-xs px-gutter-sm py-1 rounded transition-colors ${
                pathname.startsWith('/operator')
                  ? 'bg-dark-secondary-container border border-dark-primary/40 text-dark-primary'
                  : 'text-dark-on-surface-variant hover:text-dark-on-surface hover:bg-dark-surface-container-high'
              }`}
            >
              <User className="w-4 h-4" aria-hidden="true" />
              <span className="font-label text-label-md text-dark-on-surface">Operator</span>
            </Link>
            <Link
              href="/notifications"
              aria-label="Notifications"
              className={`relative w-7 h-7 rounded flex items-center justify-center transition-colors ${
                isNotificationsActive
                  ? 'bg-dark-secondary-container border border-dark-primary/40 text-dark-primary'
                  : 'text-dark-on-surface-variant hover:text-dark-on-surface hover:bg-dark-surface-container-high'
              }`}
            >
              <Bell className="w-4 h-4" aria-hidden="true" />
              {unreadAlertsCount > 0 && (
                <span className="absolute -top-0.5 -right-0.5 w-3.5 h-3.5 rounded-full bg-dark-error text-dark-on-error font-mono text-[9px] font-bold flex items-center justify-center tabular-nums">
                  {unreadAlertsCount}
                </span>
              )}
            </Link>
            <Link
              href="/tasks/settings"
              aria-label="Task engine settings"
              className={`w-7 h-7 rounded flex items-center justify-center transition-colors ${
                pathname.startsWith('/tasks/settings')
                  ? 'bg-dark-secondary-container border border-dark-primary/40 text-dark-primary'
                  : 'text-dark-on-surface-variant hover:text-dark-on-surface hover:bg-dark-surface-container-high'
              }`}
            >
              <Settings className="w-4 h-4" aria-hidden="true" />
            </Link>
            <Link
              href="/operator"
              aria-label="Operator profile and preferences"
              className={`w-7 h-7 rounded-full bg-dark-secondary-container border flex items-center justify-center text-dark-on-secondary-container font-label text-label-sm transition-colors ${
                pathname.startsWith('/operator')
                  ? 'border-dark-primary text-dark-primary'
                  : 'border-dark-primary/40 hover:border-dark-primary'
              }`}
            >
              OP
            </Link>
            {process.env.NEXT_PUBLIC_NEXUS_REQUIRE_AUTH === 'true' && (
              <button
                type="button"
                onClick={handleLogout}
                aria-label="Sign out"
                title="Sign out"
                className="w-7 h-7 rounded flex items-center justify-center text-dark-on-surface-variant hover:text-dark-error hover:bg-dark-surface-container-high transition-colors"
              >
                <LogOut className="w-4 h-4" aria-hidden="true" />
              </button>
            )}
          </div>
        </div>
      </header>

      {authActionError && (
        <div role="alert" className="px-gutter-md py-2 bg-dark-error-container text-dark-on-error-container text-body-sm">
          {authActionError}
        </div>
      )}

      {/* Telemetry Sub-Bar */}
      <div className="h-9 px-gutter-md bg-dark-surface border-b border-dark-outline-variant flex items-center justify-between gap-gutter-md shrink-0 overflow-x-auto">
        <div className="flex items-center gap-gutter-lg whitespace-nowrap">
          <div className="flex items-center gap-gutter-xs">
            <span
              className={`inline-block w-2 h-2 rounded-full ${
                engineStatus === 'connected'
                  ? 'bg-success'
                  : engineStatus === 'checking'
                    ? 'bg-warning animate-pulse'
                    : 'bg-warning'
              }`}
              role="status"
              aria-label={`Engine ${engineStatus.replace('_', ' ')}`}
            />
            <span
              className={`font-label text-label-sm ${
                engineStatus === 'connected' ? 'text-dark-on-surface' : 'text-warning'
              }`}
            >
              {engineLabel}
            </span>
          </div>

          <div
            className="hidden sm:flex items-center gap-gutter-xs text-dark-on-surface-variant"
            title={
              databaseStatus === 'disconnected'
                ? 'Framework RPC is reachable, but the Framework database is not connected.'
                : undefined
            }
          >
            <Database className="w-3.5 h-3.5" aria-hidden="true" />
            <span className="font-label text-label-sm">
              DB:{' '}
              <span className={databaseStatus === 'connected' ? 'text-dark-on-surface' : 'text-warning'}>
                {databaseLabel}
              </span>
            </span>
          </div>

          <Link
            href="/listeners"
            className="hidden md:flex items-center gap-gutter-xs text-dark-on-surface-variant hover:text-dark-primary transition-colors"
          >
            <Radio className="w-3.5 h-3.5" aria-hidden="true" />
            <span className="font-label text-label-sm">
              Active listeners: <span className="font-mono text-dark-on-surface tabular-nums">{activeListenerCount}</span>
            </span>
          </Link>

          <Link
            href="/sessions"
            className="hidden md:flex items-center gap-gutter-xs text-dark-on-surface-variant hover:text-dark-primary transition-colors"
          >
            <Users className="w-3.5 h-3.5" aria-hidden="true" />
            <span className="font-label text-label-sm">
              Active sessions: <span className="font-mono text-dark-on-surface tabular-nums">{activeSessionCount}</span>
            </span>
          </Link>

          <div className="flex items-center gap-gutter-sm">
            <Switch
              checked={safeMode}
              onChange={(next) => {
                setSafeMode(next);
                pushActivity({
                  tag: next ? '[+]' : '[!]',
                  tone: next ? 'success' : 'warning',
                  text: next ? 'Safe mode guardrails activated' : 'Safe mode guardrails paused by Operator',
                });
              }}
              label={safeMode ? 'Safe mode active' : 'Safe mode paused'}
            />
            <span className={`font-label text-label-sm ${safeMode ? 'text-dark-on-surface' : 'text-warning'}`}>
              {safeMode ? 'Safe mode active' : 'Safe mode paused'}
            </span>
          </div>
        </div>

        <div className="flex items-center gap-gutter-md whitespace-nowrap shrink-0">
          <div
            className="hidden lg:flex items-center gap-gutter-md font-label text-label-sm text-dark-on-surface-variant"
            title="Resource usage of the Nexus backend process"
          >
            <span className="inline-flex items-center gap-1">
              <Cpu className="w-3.5 h-3.5" aria-hidden="true" />
              CPU:{' '}
              <span className="font-mono text-dark-on-surface tabular-nums">
                {processCpu === null ? '—' : `${processCpu.toFixed(1)}%`}
              </span>
            </span>
            <span className="inline-flex items-center gap-1">
              <MemoryStick className="w-3.5 h-3.5" aria-hidden="true" />
              RAM:{' '}
              <span className="font-mono text-dark-on-surface tabular-nums">{formattedRam}</span>
            </span>
          </div>

          <Link
            href="/sessions"
            className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded bg-success-container/75 border border-success/45 text-on-success-container font-label text-label-sm tabular-nums hover:brightness-110 transition-all whitespace-nowrap shrink-0"
          >
            <Users className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Active Sessions:</span>
            <span className="font-mono font-bold">{activeSessionCount}</span>
          </Link>
        </div>
      </div>

      {/* Mobile Nav Strip */}
      <nav aria-label="Mobile workbench navigation" className="md:hidden flex items-center gap-1 px-2 py-1.5 bg-dark-surface-container-low border-b border-dark-outline-variant overflow-x-auto">
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          const active = item.match(pathname);
          return (
            <Link
              key={item.href}
              href={item.href}
              className={`px-2.5 py-1 rounded flex items-center gap-1.5 font-label text-label-sm whitespace-nowrap shrink-0 ${
                active
                  ? 'bg-dark-secondary-container border border-dark-primary/40 text-dark-primary'
                  : 'text-dark-on-surface-variant hover:text-dark-on-surface'
              }`}
            >
              <Icon className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{item.label}</span>
            </Link>
          );
        })}
      </nav>

      {/* Main Workbench Body */}
      <div className="flex-1 flex min-h-0">
        {/* Left Slim Navigation Rail (~66px) */}
        <aside className="hidden md:flex w-[66px] bg-dark-surface-container-low border-r border-dark-outline-variant py-1.5 px-1 flex-col justify-between gap-1 shrink-0">
          <nav aria-label="Primary workbench navigation" className="flex flex-col items-center gap-0.5 overflow-y-auto">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              const active = item.match(pathname);
              return (
                <Link
                  key={item.href}
                  href={item.href}
                  aria-current={active ? 'page' : undefined}
                  className={`w-full py-1 px-0.5 rounded flex flex-col items-center gap-0.5 transition-colors ${
                    active
                      ? 'bg-dark-secondary-container/75 text-dark-primary shadow-[inset_3px_0_0_var(--nexus-accent-rail)]'
                      : 'text-dark-on-surface-variant hover:text-dark-on-surface hover:bg-dark-surface-container'
                  }`}
                >
                  <Icon className="w-[15px] h-[15px] shrink-0" aria-hidden="true" />
                  <span className="font-label text-[10px] font-medium text-center leading-[11px] break-words w-full">
                    {item.label}
                  </span>
                </Link>
              );
            })}
          </nav>

          <div className="pt-1.5 border-t border-dark-outline-variant px-0.5 flex flex-col gap-1 text-left shrink-0">
            <div>
              <div className="font-label text-[9px] leading-3 text-dark-on-surface-variant">Hosts</div>
              <div className="font-mono text-[13px] leading-4 font-semibold text-dark-on-surface tabular-nums">
                {hosts.length}
              </div>
            </div>
            <div>
              <div className="font-label text-[9px] leading-3 text-dark-on-surface-variant">Open Ports</div>
              <div className="font-mono text-[13px] leading-4 font-semibold text-dark-on-surface tabular-nums">
                {totalOpenPorts}
              </div>
            </div>
            <Link href="/vulnerabilities" className="group">
              <div className="font-label text-[9px] leading-3 tracking-tight text-dark-on-surface-variant group-hover:text-dark-primary transition-colors">
                Vulnerabilities
              </div>
              <div className="font-mono text-[13px] leading-4 font-semibold text-warning tabular-nums">
                {vulnerabilities.length}
              </div>
            </Link>
            <Link href="/loot" className="group">
              <div className="font-label text-[9px] leading-3 text-dark-on-surface-variant group-hover:text-dark-primary transition-colors">
                Creds
              </div>
              <div className="font-mono text-[13px] leading-4 font-semibold text-dark-on-surface tabular-nums">
                {credentials.length}
              </div>
            </Link>
          </div>
        </aside>

        {/* Page Viewport + Inline msfconsole */}
        <div className="flex-1 flex flex-col min-w-0 min-h-0">
          <motion.div
            key={pathname}
            initial={{ opacity: 0.92, y: 2 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.14, ease: [0.2, 0, 0, 1] }}
            className="flex-1 flex flex-col min-w-0 min-h-0"
          >
            {children}
          </motion.div>
          <FrameworkConsoleDock
            workspace={workspace}
            engineConnected={engineStatus === 'connected'}
            pathname={pathname}
          />
        </div>
      </div>
    </div>
  );
}
