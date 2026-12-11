'use client';

import React, { useEffect, useMemo, useRef, useState } from 'react';
import { Check, Play, Radar } from 'lucide-react';
import { useNexus } from '@/lib/nexus-store';
import { PageHeader, Panel, StatusPill, ToolButton } from './ui/primitives';

const SCAN_PRESETS = [
  { id: 'db_nmap', label: 'db_nmap Service Scan (Default)' },
  { id: 'ping', label: 'Ping Discovery' },
  { id: 'syn', label: 'SYN Port Sweep' },
  { id: 'smb_http', label: 'SMB/HTTP Enumeration' },
  { id: 'arp', label: 'ARP Discovery' },
  { id: 'udp', label: 'UDP Fast Scan' },
];

type ReconTask = {
  id: string;
  command: string;
  scope: string;
  status: 'RUNNING' | 'QUEUED' | 'COMPLETED' | 'FAILED';
  progress: number | null;
  hosts_alive: number;
  packets_sent: number | null;
  packet_rate: number | null;
};

type QueuedReconDraft = {
  id: string;
  command: string;
  scope: string;
  preset: string;
  request: {
    workspace_id: string;
    scope: string;
    preset: string;
    ports: 'top1000' | 'all' | 'custom';
    custom_ports: string;
    timing: number;
  };
  warnings: string[];
};

type ScopeState = {
  valid: boolean;
  total_ips: number;
  blocks: number;
  safe_mode: boolean;
  max_rate: number | null;
  timing_ceiling: number;
  errors: string[];
};

function emitReconLog(line: string) {
  window.dispatchEvent(new CustomEvent('nexus-task-stream', { detail: { line } }));
}

export function ScanReconView() {
  const {
    hosts,
    safeMode,
    workspace,
    refreshFrameworkInventory,
  } = useNexus();

  const [scopeInput, setScopeInput] = useState('');
  const [selectedPreset, setSelectedPreset] = useState('db_nmap');
  const [portProfile, setPortProfile] = useState<'top1000' | 'all' | 'custom'>('top1000');
  const [customPorts, setCustomPorts] = useState('22,80,443,445,8080');
  const [timingProfile, setTimingProfile] = useState(3);
  const [hostSearch, setHostSearch] = useState('');
  const [osFilter, setOsFilter] = useState<'Any' | 'Win' | 'Linux' | 'IoT'>('Any');
  const [sortBy, setSortBy] = useState<'Last Seen' | 'Confidence' | 'IP'>('Last Seen');
  const [reconTasks, setReconTasks] = useState<ReconTask[]>([]);
  const [queuedReconTasks, setQueuedReconTasks] = useState<QueuedReconDraft[]>([]);
  const [previewCommand, setPreviewCommand] = useState('');
  const [previewWarnings, setPreviewWarnings] = useState<string[]>([]);
  const [previewErrors, setPreviewErrors] = useState<string[]>([]);
  const [scopeState, setScopeState] = useState<ScopeState | null>(null);
  const [matchedModules, setMatchedModules] = useState<Record<string, string[]>>({});
  const [matchedWorkspace, setMatchedWorkspace] = useState('');
  const [isPreviewOpen, setIsPreviewOpen] = useState(false);
  const [isExecuting, setIsExecuting] = useState(false);
  const completedTasksRef = useRef<Set<string>>(new Set());

  useEffect(() => {
    const timer = window.setTimeout(() => {
      setScopeInput('');
      setQueuedReconTasks([]);
    }, 0);
    return () => window.clearTimeout(timer);
  }, [workspace]);

  const scopeBlocks = useMemo(
    () => scopeInput.split(',').filter((entry) => entry.trim()).length,
    [scopeInput],
  );

  const csrfToken = async (): Promise<string> => {
    let token = sessionStorage.getItem('nexus_csrf_token');
    if (!token) {
      const response = await fetch('/api/auth/session', { cache: 'no-store' });
      if (!response.ok) throw new Error('Operator session could not be validated.');
      const payload = (await response.json()) as { csrf_token?: string };
      token = payload.csrf_token ?? null;
    }
    if (!token) throw new Error('Session CSRF token is unavailable.');
    return token;
  };

  const reconRequest = {
    workspace_id: workspace,
    scope: scopeInput.trim(),
    preset: selectedPreset,
    ports: portProfile,
    custom_ports: customPorts,
    timing: timingProfile,
  };

  useEffect(() => {
    if (!workspace || !scopeInput.trim()) {
      return;
    }
    let cancelled = false;
    const timer = setTimeout(async () => {
      setPreviewCommand('');
      try {
        const response = await fetch('/api/recon/validate-scope', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': await csrfToken() },
          body: JSON.stringify(reconRequest),
          cache: 'no-store',
        });
        const payload = (await response.json()) as ScopeState;
        if (!cancelled) setScopeState(payload);
      } catch {
        if (!cancelled) {
          setScopeState({
            valid: false,
            total_ips: 0,
            blocks: 0,
            safe_mode: safeMode,
            max_rate: safeMode ? 100 : null,
            timing_ceiling: safeMode ? 3 : 4,
            errors: ['Scope validation service is unavailable.'],
          });
        }
      }
    }, 350);
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
    // The request fields are represented by their primitive dependencies.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [workspace, scopeInput, selectedPreset, portProfile, customPorts, timingProfile, safeMode]);

  const effectiveScopeState = workspace && scopeInput.trim() ? scopeState : null;

  const refreshReconData = async () => {
    if (!workspace) return;
    try {
      const taskResponse = await fetch(
        `/api/recon/tasks/${encodeURIComponent(workspace)}`,
        { cache: 'no-store' },
      );
      if (taskResponse.ok) {
        const payload = (await taskResponse.json()) as { tasks?: ReconTask[] };
        const incomingTasks = Array.isArray(payload.tasks) ? payload.tasks : [];
        for (const task of incomingTasks) {
          if (task.status === 'COMPLETED' && !completedTasksRef.current.has(task.id)) {
            completedTasksRef.current.add(task.id);
            void refreshFrameworkInventory();
          }
        }
        setReconTasks(incomingTasks);
        if (incomingTasks.some((task) => task.status === 'RUNNING')) {
          void refreshFrameworkInventory();
        }
      }
      const moduleResponse = await fetch(
        `/api/recon/match-modules/${encodeURIComponent(workspace)}`,
        { cache: 'no-store' },
      );
      if (moduleResponse.ok) {
        const payload = (await moduleResponse.json()) as {
          matches?: Array<{ host?: unknown; port?: number; candidates?: Array<{ path?: string }> }>;
        };
        const grouped: Record<string, string[]> = {};
        for (const match of payload.matches ?? []) {
          const hostKey = String(match.host ?? '');
          const paths = (match.candidates ?? [])
            .map((candidate) => candidate.path)
            .filter((path): path is string => Boolean(path));
          grouped[hostKey] = [...(grouped[hostKey] ?? []), ...paths];
        }
        setMatchedModules(grouped);
        setMatchedWorkspace(workspace);
      } else {
        setMatchedModules({});
        setMatchedWorkspace(workspace);
      }
    } catch {
      // Keep the last verified task and matcher state visible while the API reconnects.
    }
  };

  useEffect(() => {
    if (!workspace) return;
    const initial = window.setTimeout(() => {
      void refreshReconData();
    }, 0);
    const timer = setInterval(() => void refreshReconData(), 5000);
    return () => {
      window.clearTimeout(initial);
      clearInterval(timer);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [workspace]);

  const filteredHosts = useMemo(() => {
    const q = hostSearch.trim().toLowerCase();
    const list = hosts.filter((host) => {
      if (osFilter !== 'Any' && host.osShort !== osFilter) return false;
      if (!q) return true;
      return (
        host.ip.toLowerCase().includes(q) ||
        host.hostname.toLowerCase().includes(q) ||
        host.banners.toLowerCase().includes(q)
      );
    });
    if (sortBy === 'Confidence') return [...list].sort((a, b) => b.confidence - a.confidence);
    if (sortBy === 'IP') return [...list].sort((a, b) => a.ip.localeCompare(b.ip));
    return list;
  }, [hosts, hostSearch, osFilter, sortBy]);

  const handleDryRun = async () => {
    if (!workspace) {
      setPreviewErrors(['Select a persisted workspace first.']);
      setIsPreviewOpen(true);
      return;
    }
    try {
      const response = await fetch('/api/recon/preview', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': await csrfToken() },
        body: JSON.stringify(reconRequest),
        cache: 'no-store',
      });
      const payload = (await response.json()) as {
        valid?: boolean;
        command?: string;
        warnings?: string[];
        errors?: string[];
        error?: string;
      };
      setPreviewCommand(payload.command ?? '');
      setPreviewWarnings(payload.warnings ?? []);
      setPreviewErrors(
        payload.errors ?? (response.ok ? [] : [payload.error ?? 'Preview was rejected.']),
      );
      if (response.ok && payload.valid && payload.command) {
        const draft: QueuedReconDraft = {
          id: `draft-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
          command: payload.command,
          scope: scopeInput.trim(),
          preset: selectedPreset,
          request: { ...reconRequest },
          warnings: payload.warnings ?? [],
        };
        setQueuedReconTasks((current) => [draft, ...current]);
        emitReconLog(`[+] Dry run added ${draft.id} to the queue (no traffic sent).`);
      }
      setIsPreviewOpen(true);
      emitReconLog(
        payload.command
          ? '[*] Reconnaissance preview generated by the backend.'
          : '[!] Reconnaissance preview rejected.',
      );
    } catch (error) {
      setPreviewErrors([error instanceof Error ? error.message : 'Preview service unavailable.']);
      setIsPreviewOpen(true);
    }
  };

  const handleExecuteScan = async (draft: QueuedReconDraft) => {
    if (!workspace || draft.request.workspace_id !== workspace) {
      emitReconLog('[!] Select the workspace that owns this queued operation.');
      return;
    }
    setIsExecuting(true);
    try {
      const response = await fetch('/api/recon/execute', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': await csrfToken() },
        body: JSON.stringify(draft.request),
        cache: 'no-store',
      });
      const payload = (await response.json()) as ReconTask & { error?: string };
      if (!response.ok) throw new Error(payload.error ?? 'Framework rejected the reconnaissance task.');
      setReconTasks((current) => [payload, ...current.filter((task) => task.id !== payload.id)]);
      setQueuedReconTasks((current) => current.filter((item) => item.id !== draft.id));
      emitReconLog(`[+] Recon task ${payload.id} accepted by Framework.`);
      emitReconLog(payload.command);
      setIsPreviewOpen(false);
    } catch (error) {
      emitReconLog(
        `[!] ${error instanceof Error ? error.message : 'Reconnaissance execution failed.'}`,
      );
    } finally {
      setIsExecuting(false);
      void refreshReconData();
      void refreshFrameworkInventory();
    }
  };

  return (
    <main className="flex-1 px-gutter-lg pt-gutter-md pb-gutter-md flex flex-col gap-gutter-md bg-dark-background min-w-0">
      <PageHeader
        title="Scan & Recon"
        subtitle="Information Gathering, Network Discovery & Service Enumeration"
      />

      {/* Target Scope & Scan Profile Panel */}
      <Panel bodyClassName="flex flex-col gap-gutter-sm">
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-gutter-sm items-end">
          <div className="lg:col-span-5 flex flex-col gap-1">
            <label htmlFor="scan-scope" className="font-label text-label-sm text-dark-on-surface-variant">
              Target Scope
            </label>
            <div className="flex items-center gap-gutter-xs">
              <input
                id="scan-scope"
                type="text"
                value={scopeInput}
                placeholder="IP address or network range — comma separated"
                onChange={(e) => setScopeInput(e.target.value)}
                className="w-full rounded bg-dark-surface-container-lowest border border-dark-outline-variant px-gutter-sm py-1.5 font-mono text-mono-sm text-dark-on-surface focus:border-dark-primary outline-none"
              />
              <ToolButton onClick={() => setScopeInput('')}>Clear Scope</ToolButton>
              <span className="px-2 py-1.5 rounded bg-dark-surface-container border border-dark-outline-variant font-mono text-mono-sm text-dark-on-surface-variant whitespace-nowrap tabular-nums shrink-0">
                {effectiveScopeState ? `${effectiveScopeState.total_ips.toLocaleString()} IPs` : `${scopeBlocks} blocks`}
              </span>
            </div>
          </div>

          <div className="lg:col-span-7 flex flex-col gap-1">
            <span className="font-label text-label-sm text-dark-on-surface-variant">
              Scan Profile Toggles / Presets
            </span>
            <div className="flex flex-wrap gap-1.5">
              {SCAN_PRESETS.map((p) => {
                const active = p.id === selectedPreset;
                return (
                  <button
                    key={p.id}
                    type="button"
                    onClick={() => setSelectedPreset(p.id)}
                    className={`px-2.5 py-1.5 rounded border font-label text-label-sm cursor-pointer transition-colors whitespace-nowrap shrink-0 ${
                      active
                        ? 'bg-dark-secondary-container/80 border-dark-primary text-dark-primary'
                        : 'bg-dark-surface-container border-dark-outline-variant text-dark-on-surface hover:border-dark-primary/50'
                    }`}
                  >
                    {p.label}
                  </button>
                );
              })}
            </div>
          </div>
        </div>

        <div className="pt-gutter-sm border-t border-dark-outline-variant flex flex-wrap items-center justify-between gap-2">
          <div className="inline-flex items-center gap-2 px-2.5 py-1 rounded bg-dark-surface-container border border-dark-outline-variant">
            <span className={`w-2 h-2 rounded-full ${safeMode ? 'bg-success' : 'bg-warning'}`} />
            <span className={`font-mono text-mono-sm ${safeMode ? 'text-success' : 'text-warning'}`}>
              {safeMode
                ? 'Safe Mode Rate-Limit: 100 pkt/s · T3 max'
                : 'Safe Mode off · T4 available'}
            </span>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <label className="flex items-center gap-1.5 font-label text-label-sm text-dark-on-surface-variant">
              Ports:
              <select
                value={portProfile}
                onChange={(event) => setPortProfile(event.target.value as typeof portProfile)}
                className="rounded bg-dark-surface-container border border-dark-outline-variant px-2 py-1 text-dark-on-surface outline-none"
              >
                <option value="top1000">Top 1000</option>
                <option value="all">All 65535</option>
                <option value="custom">Custom</option>
              </select>
            </label>
            {portProfile === 'custom' && (
              <input
                aria-label="Custom ports"
                value={customPorts}
                onChange={(event) => setCustomPorts(event.target.value)}
                placeholder="22,80,443,8000-8100"
                className="w-44 rounded bg-dark-surface-container-lowest border border-dark-outline-variant px-2 py-1 font-mono text-mono-sm text-dark-on-surface outline-none"
              />
            )}
            <label className="flex items-center gap-1.5 font-label text-label-sm text-dark-on-surface-variant">
              Timing:
              <select
                value={timingProfile}
                onChange={(event) => setTimingProfile(Number(event.target.value))}
                className="rounded bg-dark-surface-container border border-dark-outline-variant px-2 py-1 text-dark-on-surface outline-none"
              >
                <option value={1}>T1 · Slow</option>
                <option value={2}>T2 · Polite</option>
                <option value={3}>T3 · Normal</option>
                <option value={4} disabled={safeMode}>T4 · Aggressive</option>
              </select>
            </label>
            <ToolButton onClick={handleDryRun}>Dry Run / Preview</ToolButton>
            <ToolButton
              variant="primary"
              icon={<Play className="w-3.5 h-3.5" aria-hidden="true" />}
              onClick={() =>
                queuedReconTasks.length > 0 &&
                void handleExecuteScan(queuedReconTasks[queuedReconTasks.length - 1])
              }
              disabled={isExecuting || queuedReconTasks.length === 0}
            >
              {isExecuting ? 'Dispatching…' : 'Execute Scan'}
            </ToolButton>
          </div>
        </div>
      </Panel>

      {effectiveScopeState && (
        <div
          className={`rounded border px-3 py-2 font-body text-body-sm ${
            effectiveScopeState.valid
              ? 'border-success/40 bg-success-container/20 text-success'
              : 'border-warning/40 bg-warning-container/20 text-warning'
          }`}
        >
          {effectiveScopeState.valid
            ? `Target selection validated: ${effectiveScopeState.total_ips.toLocaleString()} addresses across ${effectiveScopeState.blocks} entries.`
            : effectiveScopeState.errors.join(' ')}
        </div>
      )}

      {isPreviewOpen && (
        <Panel
          title="Dry Run · Exact Framework Commands"
          className="border-dark-primary/40"
          headerRight={
            <button
              type="button"
              onClick={() => setIsPreviewOpen(false)}
              className="font-label text-label-sm text-dark-on-surface-variant hover:text-dark-on-surface cursor-pointer"
            >
              Close
            </button>
          }
          bodyClassName="flex flex-col gap-2"
        >
          {previewErrors.map((error) => (
            <p key={error} className="font-body text-body-sm text-warning">
              {error}
            </p>
          ))}
          {previewCommand && (
            <pre className="overflow-x-auto rounded bg-dark-surface-container-lowest p-3 font-mono text-mono-sm text-dark-on-surface whitespace-pre-wrap">
              {previewCommand}
            </pre>
          )}
          {previewWarnings.map((warning) => (
            <p key={warning} className="font-body text-body-sm text-warning">
              {warning}
            </p>
          ))}
          <p className="font-body text-body-sm text-dark-on-surface-variant">
            Preview does not send traffic. Execute Scan dispatches these generated commands to the selected Framework workspace.
          </p>
        </Panel>
      )}

      {/* Middle Split: Scan Tasks & Job Queue (4 cols) | Discovered Hosts & Service Inventory (8 cols) */}
      <div className="grid grid-cols-12 gap-gutter-md flex-1 min-h-0">
        <Panel
          title="Scan Tasks & Job Queue"
          icon={<Radar className="w-4 h-4 text-dark-primary" aria-hidden="true" />}
          className="col-span-12 lg:col-span-4"
          bodyClassName="flex flex-col justify-between gap-3 flex-1"
        >
          <div className="flex flex-col gap-2">
            {queuedReconTasks.map((draft) => (
              <div
                key={draft.id}
                className="p-2.5 rounded bg-dark-surface-container border border-dark-primary/40 flex flex-col gap-2"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-mono-sm text-dark-on-surface truncate">
                    {draft.scope}
                  </span>
                  <StatusPill tone="info">QUEUED</StatusPill>
                </div>
                <div className="font-mono text-[11px] text-dark-on-surface-variant break-all">
                  {draft.command}
                </div>
                <div className="flex items-center justify-between gap-2">
                  <span className="font-label text-[11px] text-dark-on-surface-variant">
                    Dry run · No traffic sent
                  </span>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() =>
                        setQueuedReconTasks((items) => items.filter((item) => item.id !== draft.id))
                      }
                      className="font-label text-[11px] text-dark-on-surface-variant hover:text-dark-on-surface cursor-pointer"
                    >
                      Remove
                    </button>
                    <button
                      type="button"
                      disabled={isExecuting}
                      onClick={() => void handleExecuteScan(draft)}
                      className="rounded bg-dark-primary-container px-2 py-0.5 font-label text-[11px] text-dark-on-primary-container disabled:opacity-40 cursor-pointer"
                    >
                      Execute
                    </button>
                  </div>
                </div>
              </div>
            ))}

            {reconTasks.length === 0 && queuedReconTasks.length === 0 ? (
              <div className="py-8 text-center font-body text-body-sm text-dark-on-surface-variant">
                No recon jobs queued or running. Enter a target scope and click Dry Run / Preview.
              </div>
            ) : (
              reconTasks.slice(0, 4).map((t, idx) => (
                <div
                  key={t.id}
                  className="p-2.5 rounded bg-dark-surface-container border border-dark-outline-variant flex flex-col gap-1.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2 min-w-0">
                      <span className="px-1.5 py-0.5 rounded bg-dark-surface-container-high font-mono text-[10px] text-dark-on-surface-variant shrink-0 tabular-nums">
                        #{idx + 1}
                      </span>
                      <div className="min-w-0">
                        <div className="font-mono text-mono-sm text-dark-on-surface truncate">
                          {t.command || t.id}
                        </div>
                        <div className="font-body text-[11px] text-dark-on-surface-variant">
                          {t.hosts_alive} hosts alive · Packets {t.packets_sent ?? '—'} · Rate{' '}
                          {t.packet_rate === null ? '—' : `${t.packet_rate.toFixed(1)} pkt/s`}
                        </div>
                      </div>
                    </div>
                    {t.status === 'COMPLETED' ? (
                      <StatusPill tone="success" className="gap-1">
                        <Check className="w-3 h-3" aria-hidden="true" />
                        <span>COMPLETED</span>
                      </StatusPill>
                    ) : t.status === 'RUNNING' ? (
                      <StatusPill tone="info">
                        {t.progress === null ? 'RUNNING' : `RUNNING (${t.progress}%)`}
                      </StatusPill>
                    ) : (
                      <StatusPill tone={t.status === 'FAILED' ? 'critical' : 'neutral'}>
                        {t.status}
                      </StatusPill>
                    )}
                  </div>
                  {t.status === 'RUNNING' && t.progress !== null && (
                    <div className="h-1 rounded-full bg-dark-surface-container-highest overflow-hidden">
                      <div
                        className="h-full bg-dark-primary-container transition-all"
                        style={{ width: `${t.progress}%` }}
                      />
                    </div>
                  )}
                </div>
              ))
            )}
          </div>

          <div className="grid grid-cols-3 gap-gutter-xs pt-gutter-sm border-t border-dark-outline-variant font-mono tabular-nums">
            <div>
              <div className="font-label text-label-sm text-dark-on-surface-variant">Known Hosts</div>
              <div className="text-[16px] font-bold text-dark-on-surface">{hosts.length}</div>
            </div>
            <div>
              <div className="font-label text-label-sm text-dark-on-surface-variant">Tracked Jobs</div>
              <div className="text-[16px] font-bold text-dark-on-surface">
                {reconTasks.length + queuedReconTasks.length}
              </div>
            </div>
            <div>
              <div className="font-label text-label-sm text-dark-on-surface-variant">Hosts Alive</div>
              <div className="text-[16px] font-bold text-dark-on-surface">
                {reconTasks.reduce((total, task) => total + (task.hosts_alive ?? 0), 0)}
              </div>
            </div>
          </div>
        </Panel>

        <Panel
          title="Discovered Hosts & Service Inventory"
          className="col-span-12 lg:col-span-8"
          bodyClassName="px-0 pb-0 flex-1 flex flex-col"
          headerRight={
            <div className="flex flex-wrap items-center gap-1.5">
              <input
                type="search"
                value={hostSearch}
                onChange={(e) => setHostSearch(e.target.value)}
                placeholder="Search hosts..."
                className="w-40 rounded bg-dark-surface-container-lowest border border-dark-outline-variant px-2.5 py-1 font-body text-body-sm text-dark-on-surface placeholder:text-dark-on-surface-variant focus:border-dark-primary outline-none"
              />
              <select
                aria-label="Filter by OS"
                value={osFilter}
                onChange={(e) => setOsFilter(e.target.value as typeof osFilter)}
                className="rounded bg-dark-surface-container border border-dark-outline-variant px-2 py-1 font-label text-label-sm text-dark-on-surface outline-none"
              >
                <option value="Any">OS: Any</option>
                <option value="Win">OS: Windows</option>
                <option value="Linux">OS: Linux</option>
                <option value="IoT">OS: IoT</option>
              </select>
              <select
                aria-label="Sort hosts"
                value={sortBy}
                onChange={(e) => setSortBy(e.target.value as typeof sortBy)}
                className="rounded bg-dark-surface-container border border-dark-outline-variant px-2 py-1 font-label text-label-sm text-dark-on-surface outline-none"
              >
                <option value="Last Seen">Sort: Last Seen</option>
                <option value="Confidence">Sort: Confidence</option>
                <option value="IP">Sort: IP Address</option>
              </select>
            </div>
          }
        >
          <div className="overflow-x-auto flex-1">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="bg-dark-surface-container-high border-y border-dark-outline-variant font-label text-label-sm text-dark-on-surface-variant">
                  <th className="py-2 pl-gutter-md pr-2">IP Address</th>
                  <th className="py-2 px-2">Hostname / OS</th>
                  <th className="py-2 px-2">Ports &amp; Services</th>
                  <th className="py-2 px-2">Banner / Version</th>
                  <th className="py-2 px-2">Matched Modules</th>
                  <th className="py-2 px-2">Confidence</th>
                  <th className="py-2 pl-2 pr-gutter-md">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-dark-outline-variant/60 font-mono text-mono-sm">
                {filteredHosts.length === 0 ? (
                  <tr>
                    <td
                      colSpan={7}
                      className="py-12 px-gutter-md text-center font-body text-body-sm text-dark-on-surface-variant"
                    >
                      {hosts.length === 0
                        ? 'No discovered hosts reported in this workspace yet.'
                        : 'No hosts match the active search or OS filter.'}
                    </td>
                  </tr>
                ) : (
                  filteredHosts.map((h) => {
                    const matched = matchedWorkspace === workspace ? matchedModules[h.ip] ?? [] : [];
                    return (
                      <tr key={h.ip} className="hover:bg-dark-surface-container/70 transition-colors">
                        <td className="py-2 pl-gutter-md pr-2 text-dark-on-surface tabular-nums whitespace-nowrap">
                          {h.ip}
                        </td>
                        <td className="py-2 px-2">
                          <div className="text-dark-on-surface">{h.hostname || '—'}</div>
                          <div className="font-body text-[11px] text-dark-on-surface-variant">
                            {h.os}
                          </div>
                        </td>
                        <td className="py-2 px-2 text-dark-on-surface-variant">
                          {h.services?.length
                            ? h.services.join(', ')
                            : h.ports.map((p) => `${p}/tcp`).join(', ') || '—'}
                        </td>
                        <td className="py-2 px-2 text-dark-on-surface-variant">{h.banners || '—'}</td>
                        <td className="py-2 px-2 font-body text-label-sm text-dark-primary">
                          {matched.length > 0 ? (
                            <div className="flex flex-col gap-0.5">
                              {matched.slice(0, 3).map((modulePath) => (
                                <a
                                  key={modulePath}
                                  href={`/modules?search=${encodeURIComponent(modulePath)}`}
                                  className="hover:underline whitespace-nowrap"
                                >
                                  {modulePath.split('/').slice(-2).join('/')}
                                </a>
                              ))}
                            </div>
                          ) : (
                            '—'
                          )}
                        </td>
                        <td className="py-2 px-2 text-dark-on-surface tabular-nums">
                          {h.confidence > 0 ? `${h.confidence}%` : '—'}
                        </td>
                        <td className="py-2 pl-2 pr-gutter-md">
                          <StatusPill tone={h.status === 'Active' ? 'success' : 'neutral'}>
                            {h.status}
                          </StatusPill>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </Panel>
      </div>
    </main>
  );
}
