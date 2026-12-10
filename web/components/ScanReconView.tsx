'use client';

import React, { useEffect, useMemo, useRef, useState } from 'react';
import { Check, Play, Radar, Terminal } from 'lucide-react';
import { useNexus } from '@/lib/nexus-store';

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
  request: { workspace_id: string; scope: string; preset: string; ports: 'top1000' | 'all' | 'custom'; custom_ports: string; timing: number };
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

export function ScanReconView() {
  const {
    hosts,
    safeMode,
    workspace,
    workspaces,
    refreshFrameworkInventory,
  } = useNexus();

  const [scopeInput, setScopeInput] = useState('');
  useEffect(() => {
    setScopeInput('');
  }, [workspace]);

  const [selectedPreset, setSelectedPreset] = useState('db_nmap');
  const [portProfile, setPortProfile] = useState<'top1000' | 'all' | 'custom'>('top1000');
  const [customPorts, setCustomPorts] = useState('22,80,443,445,8080');
  const [timingProfile, setTimingProfile] = useState(3);
  const [hostSearch, setHostSearch] = useState('');
  const [osFilter, setOsFilter] = useState<'Any' | 'Win' | 'Linux' | 'IoT'>('Any');
  const [sortBy, setSortBy] = useState<'Last Seen' | 'Confidence' | 'IP'>('Last Seen');
  const [reconLogs, setReconLogs] = useState<string[]>([]);
  const [reconTasks, setReconTasks] = useState<ReconTask[]>([]);
  const [queuedReconTasks, setQueuedReconTasks] = useState<QueuedReconDraft[]>([]);
  const [previewCommand, setPreviewCommand] = useState('');
  const [previewRequestKey, setPreviewRequestKey] = useState('');
  const [previewWarnings, setPreviewWarnings] = useState<string[]>([]);
  const [previewErrors, setPreviewErrors] = useState<string[]>([]);
  const [scopeState, setScopeState] = useState<ScopeState | null>(null);
  const [matchedModules, setMatchedModules] = useState<Record<string, string[]>>({});
  const [matchedWorkspace, setMatchedWorkspace] = useState('');
  const [isPreviewOpen, setIsPreviewOpen] = useState(false);
  const [isExecuting, setIsExecuting] = useState(false);
  const completedTasksRef = useRef<Set<string>>(new Set());

  const scopeBlocks = useMemo(() => scopeInput.split(',').filter((entry) => entry.trim()).length, [scopeInput]);

  const csrfToken = async (): Promise<string> => {
    let token = sessionStorage.getItem('nexus_csrf_token');
    if (!token) {
      const response = await fetch('/api/auth/session', { cache: 'no-store' });
      if (!response.ok) throw new Error('Operator session could not be validated.');
      const payload = await response.json() as { csrf_token?: string };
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
      setScopeState(null);
      return;
    }
    let cancelled = false;
    setPreviewCommand('');
    setPreviewRequestKey('');
    const timer = setTimeout(async () => {
      try {
        const response = await fetch('/api/recon/validate-scope', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': await csrfToken() },
          body: JSON.stringify(reconRequest),
          cache: 'no-store',
        });
        const payload = await response.json() as ScopeState;
        if (!cancelled) setScopeState(payload);
      } catch {
        if (!cancelled) setScopeState({
          valid: false, total_ips: 0, blocks: 0, safe_mode: safeMode,
          max_rate: safeMode ? 100 : null, timing_ceiling: safeMode ? 3 : 4,
          errors: ['Scope validation service is unavailable.'],
        });
      }
    }, 350);
    return () => { cancelled = true; clearTimeout(timer); };
  // The request fields are deliberately represented by their primitive dependencies.
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [workspace, scopeInput, selectedPreset, portProfile, customPorts, timingProfile, safeMode]);

  const refreshReconData = async () => {
    if (!workspace) return;
    try {
      const taskResponse = await fetch(
        `/api/recon/tasks/${encodeURIComponent(workspace)}`,
        { cache: 'no-store' }
      );
      if (taskResponse.ok) {
        const payload = await taskResponse.json() as { tasks?: ReconTask[] };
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
        { cache: 'no-store' }
      );
      if (moduleResponse.ok) {
        const payload = await moduleResponse.json() as { matches?: Array<{ host?: unknown; port?: number; candidates?: Array<{ path?: string }> }> };
        const grouped: Record<string, string[]> = {};
        for (const match of payload.matches ?? []) {
          const hostKey = String(match.host ?? '');
          const paths = (match.candidates ?? []).map((candidate) => candidate.path).filter((path): path is string => Boolean(path));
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
    if (!workspace) {
      setReconTasks([]);
      setQueuedReconTasks([]);
      setMatchedModules({});
      return;
    }
    void refreshReconData();
    const timer = setInterval(() => void refreshReconData(), 5000);
    return () => clearInterval(timer);
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [workspace]);

  useEffect(() => {
    if (!workspace) return;
    let disposed = false;
    let socket: WebSocket | null = null;
    let retry: ReturnType<typeof setTimeout> | null = null;
    const connect = async () => {
      try {
        const response = await fetch('/api/console/config', { cache: 'no-store' });
        if (!response.ok) throw new Error('Console stream unavailable.');
        const config = await response.json() as { url?: string };
        if (!config.url || disposed) return;
        const endpoint = new URL(config.url);
        endpoint.hostname = window.location.hostname;
        endpoint.protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
        socket = new WebSocket(endpoint.toString());
        socket.onmessage = (event) => {
          if (!disposed && typeof event.data === 'string') {
            const lines = event.data.split(/\\r?\\n/).filter(Boolean);
            setReconLogs((current) => [...current, ...lines].slice(-500));
          }
        };
        socket.onclose = () => { if (!disposed) retry = setTimeout(() => void connect(), 4000); };
        socket.onerror = () => socket?.close();
      } catch {
        if (!disposed) retry = setTimeout(() => void connect(), 5000);
      }
    };
    void connect();
    return () => { disposed = true; if (retry) clearTimeout(retry); socket?.close(); };
  }, [workspace]);

  const filteredHosts = useMemo(() => {
    const q = hostSearch.trim().toLowerCase();
    const list = hosts.filter((host) => {
      if (osFilter !== 'Any' && host.osShort !== osFilter) return false;
      if (!q) return true;
      return host.ip.toLowerCase().includes(q) || host.hostname.toLowerCase().includes(q) || host.banners.toLowerCase().includes(q);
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
      const payload = await response.json() as { valid?: boolean; command?: string; warnings?: string[]; errors?: string[]; error?: string };
      setPreviewCommand(payload.command ?? '');
      setPreviewRequestKey(payload.command ? JSON.stringify(reconRequest) : '');
      setPreviewWarnings(payload.warnings ?? []);
      setPreviewErrors(payload.errors ?? (response.ok ? [] : [payload.error ?? 'Preview was rejected.']));
      if (response.ok && payload.valid && payload.command) {
        const draft: QueuedReconDraft = {
          id: 'draft-' + Date.now() + '-' + Math.random().toString(36).slice(2, 7),
          command: payload.command,
          scope: scopeInput.trim(),
          preset: selectedPreset,
          request: { ...reconRequest },
          warnings: payload.warnings ?? [],
        };
        setQueuedReconTasks((current) => [draft, ...current]);
        setReconLogs((prev) => [...prev, '[+] Dry run added ' + draft.id + ' to the queue (no traffic sent).']);
      }
      setIsPreviewOpen(true);
      setReconLogs((prev) => [...prev, payload.command ? '[*] Reconnaissance preview generated by the backend.' : '[!] Reconnaissance preview rejected.']);
    } catch (error) {
      setPreviewErrors([error instanceof Error ? error.message : 'Preview service unavailable.']);
      setIsPreviewOpen(true);
    }
  };

  const handleExecuteScan = async (draft: QueuedReconDraft) => {
    if (!workspace || draft.request.workspace_id !== workspace) {
      setReconLogs((prev) => [...prev, '[!] Select the workspace that owns this queued operation.']);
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
      const payload = await response.json() as ReconTask & { error?: string };
      if (!response.ok) throw new Error(payload.error ?? 'Framework rejected the reconnaissance task.');
      setReconTasks((current) => [payload, ...current.filter((task) => task.id !== payload.id)]);
      setQueuedReconTasks((current) => current.filter((item) => item.id !== draft.id));
      setReconLogs((current) => [...current, '[+] Recon task ' + payload.id + ' accepted by Framework.', payload.command]);
      setIsPreviewOpen(false);
    } catch (error) {
      setReconLogs((prev) => [...prev, `[!] ${error instanceof Error ? error.message : 'Reconnaissance execution failed.'}`]);
    } finally {
      setIsExecuting(false);
      void refreshReconData();
      void refreshFrameworkInventory();
    }
  };

  return (
    <main className="flex-1 p-gutter-md flex flex-col gap-gutter-sm bg-dark-background min-w-0">
      <div>
        <h1 className="font-headline text-headline-lg text-dark-on-surface">Scan &amp; Recon</h1>
        <p className="font-body text-body-sm text-dark-on-surface-variant">
          Information gathering, network discovery, and service enumeration.
        </p>
      </div>

      {/* Target Scope & Scan Profile Card */}
      <section className="rounded-md bg-dark-surface-container-low border border-dark-outline-variant p-gutter-md flex flex-col gap-gutter-sm">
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
                className="w-full rounded bg-dark-surface-container-lowest border border-dark-outline-variant px-gutter-sm py-1.5 font-mono text-mono-sm text-dark-on-surface focus-visible:ring-2 focus-visible:ring-dark-primary outline-none"
              />
              <button
                type="button"
                onClick={() => setScopeInput('')}
                className="px-gutter-sm py-1.5 rounded bg-dark-surface-container border border-dark-outline-variant font-label text-label-sm text-dark-on-surface whitespace-nowrap hover:border-dark-primary cursor-pointer shrink-0"
              >
                Clear Scope
              </button>
              <span className="px-2 py-1.5 rounded bg-dark-surface-container border border-dark-outline-variant font-mono text-mono-sm text-dark-on-surface-variant whitespace-nowrap tabular-nums shrink-0">
                {scopeState ? `${scopeState.total_ips.toLocaleString()} IPs` : `${scopeBlocks} scope blocks`}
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

        <div className="pt-gutter-xs border-t border-dark-outline-variant flex flex-wrap items-center justify-between gap-2">
          <div className="inline-flex items-center gap-2 px-2.5 py-1 rounded bg-dark-surface-container border border-dark-outline-variant">
            <span className={`w-2 h-2 rounded-full ${safeMode ? 'bg-success' : 'bg-warning'}`} />
            <span className={`font-mono text-mono-sm ${safeMode ? 'text-success' : 'text-warning'}`}>
              {safeMode
                ? 'Safe Mode: 100 pkt/s ceiling · T3 maximum'
                : 'Safe Mode off · T4 available'}
            </span>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <label className="flex items-center gap-1.5 font-label text-label-sm text-dark-on-surface-variant">
              Ports
              <select
                value={portProfile}
                onChange={(event) => setPortProfile(event.target.value as typeof portProfile)}
                className="rounded bg-dark-surface-container border border-dark-outline-variant px-2 py-1 text-dark-on-surface"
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
                className="w-44 rounded bg-dark-surface-container border border-dark-outline-variant px-2 py-1 font-mono text-mono-sm text-dark-on-surface"
              />
            )}
            <label className="flex items-center gap-1.5 font-label text-label-sm text-dark-on-surface-variant">
              Timing
              <select
                value={timingProfile}
                onChange={(event) => setTimingProfile(Number(event.target.value))}
                className="rounded bg-dark-surface-container border border-dark-outline-variant px-2 py-1 text-dark-on-surface"
              >
                <option value={1}>T1 · Slow</option>
                <option value={2}>T2 · Polite</option>
                <option value={3}>T3 · Normal</option>
                <option value={4} disabled={safeMode}>T4 · Aggressive</option>
              </select>
            </label>
            <button
              type="button"
              onClick={handleDryRun}
              className="px-gutter-sm py-1 rounded bg-dark-surface-container-high border border-dark-outline-variant font-label text-label-sm text-dark-on-surface hover:bg-dark-surface-bright cursor-pointer whitespace-nowrap shrink-0"
            >
              Dry Run / Preview
            </button>
            <button
              type="button"
              onClick={() => queuedReconTasks.length > 0 && void handleExecuteScan(queuedReconTasks[queuedReconTasks.length - 1])}
              disabled={isExecuting || queuedReconTasks.length === 0}
              className="inline-flex items-center gap-1.5 px-gutter-md py-1 rounded bg-dark-primary-container text-dark-on-primary-container font-label text-label-sm font-medium hover:brightness-110 cursor-pointer whitespace-nowrap shrink-0 disabled:opacity-40 disabled:cursor-not-allowed"
            >
              <Play className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{isExecuting ? 'Dispatching…' : 'Execute Scan'}</span>
            </button>
          </div>
        </div>
      </section>

      {scopeState && (
        <div className={`rounded border px-3 py-2 font-body text-body-xs ${scopeState.valid ? 'border-success/40 bg-success-container/20 text-success' : 'border-warning/40 bg-warning-container/20 text-warning'}`}>
          {scopeState.valid
            ? `Target selection validated: ${scopeState.total_ips.toLocaleString()} addresses across ${scopeState.blocks} entries.`
            : scopeState.errors.join(' ')}
        </div>
      )}

      {isPreviewOpen && (
        <section className="rounded-md border border-dark-primary/40 bg-dark-surface-container-low p-gutter-md flex flex-col gap-2">
          <div className="flex items-center justify-between">
            <h2 className="font-headline text-title-sm text-dark-on-surface">Dry Run · Exact Framework Commands</h2>
            <button type="button" onClick={() => setIsPreviewOpen(false)} className="font-label text-label-sm text-dark-on-surface-variant hover:text-dark-on-surface">Close</button>
          </div>
          {previewErrors.map((error) => <p key={error} className="font-body text-body-sm text-warning">{error}</p>)}
          {previewCommand && <pre className="overflow-x-auto rounded bg-dark-surface-container-lowest p-3 font-mono text-mono-sm text-dark-on-surface whitespace-pre-wrap">{previewCommand}</pre>}
          {previewWarnings.map((warning) => <p key={warning} className="font-body text-body-xs text-warning">{warning}</p>)}
          <p className="font-body text-body-xs text-dark-on-surface-variant">Preview does not send traffic. Execute Scan dispatches these generated commands to the selected Framework workspace.</p>
        </section>
      )}

      {/* Middle Split: Queue + Inventory */}
      <div className="grid grid-cols-12 gap-gutter-sm flex-1 min-h-0">
        {/* Scan Tasks & Job Queue */}
        <section className="col-span-12 lg:col-span-4 rounded-md bg-dark-surface-container-low border border-dark-outline-variant p-gutter-sm flex flex-col justify-between gap-gutter-sm">
          <div className="flex flex-col gap-gutter-xs">
            <h2 className="flex items-center gap-1.5 font-headline text-title-sm text-dark-on-surface pb-1 border-b border-dark-outline-variant">
              <Radar className="w-4 h-4 text-dark-primary" aria-hidden="true" />
              <span>Scan Tasks &amp; Job Queue</span>
            </h2>
            {queuedReconTasks.map((draft) => (
              <div key={draft.id} className="p-gutter-sm rounded bg-dark-surface-container border border-dark-primary/40 flex flex-col gap-2">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-mono-sm text-dark-on-surface truncate">{draft.scope}</span>
                  <span className="px-2 py-0.5 rounded-sm bg-dark-surface-container-high text-dark-primary font-label text-[10px] shrink-0">QUEUED</span>
                </div>
                <div className="font-mono text-[11px] text-dark-on-surface-variant break-all">{draft.command}</div>
                <div className="flex items-center justify-between gap-2">
                  <span className="font-label text-label-xs text-dark-on-surface-variant">Dry run · No traffic sent</span>
                  <div className="flex items-center gap-2">
                    <button type="button" onClick={() => setQueuedReconTasks((items) => items.filter((item) => item.id !== draft.id))} className="font-label text-label-xs text-dark-on-surface-variant hover:text-dark-on-surface">Remove</button>
                    <button type="button" disabled={isExecuting} onClick={() => void handleExecuteScan(draft)} className="rounded bg-dark-primary-container px-2 py-1 font-label text-label-xs text-dark-on-primary-container disabled:opacity-40">Execute</button>
                  </div>
                </div>
              </div>
            ))}
            {reconTasks.slice(0, 4).map((t, idx) => (
              <div
                key={t.id}
                className="p-gutter-sm rounded bg-dark-surface-container border border-dark-outline-variant flex flex-col gap-1.5"
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 min-w-0">
                    <span className="px-1.5 py-0.5 rounded bg-dark-surface-container-high font-mono text-[10px] text-dark-on-surface-variant shrink-0 tabular-nums">
                      #{idx + 1}
                    </span>
                    <div className="min-w-0">
                      <div className="font-mono text-mono-sm text-dark-on-surface truncate">{t.id}</div>
                      <div className="font-label text-label-sm text-dark-on-surface-variant truncate">{t.command}</div>
                      <div className="font-body text-body-xs text-dark-on-surface-variant">
                        {t.hosts_alive} hosts alive · Packets sent {t.packets_sent ?? '—'} · Rate {t.packet_rate === null ? '—' : t.packet_rate.toFixed(1)} pkt/s
                      </div>
                    </div>
                  </div>
                  {t.status === 'COMPLETED' ? (
                    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-sm bg-success-container text-on-success-container font-label text-[10px] shrink-0 whitespace-nowrap">
                      <Check className="w-3 h-3" aria-hidden="true" />
                      <span>COMPLETED</span>
                    </span>
                  ) : t.status === 'RUNNING' ? (
                    <span className="px-2 py-0.5 rounded-sm bg-dark-secondary-container text-dark-primary font-mono text-[10px] tabular-nums shrink-0 whitespace-nowrap">
                      {t.progress === null ? 'RUNNING' : `RUNNING (${t.progress}%)`}
                    </span>
                  ) : (
                    <span className="px-2 py-0.5 rounded-sm bg-dark-surface-container-high text-dark-on-surface-variant font-label text-[10px] shrink-0 whitespace-nowrap">
                      {t.status}
                    </span>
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
            ))}
          </div>

          <div className="grid grid-cols-3 gap-gutter-xs pt-gutter-sm border-t border-dark-outline-variant font-mono tabular-nums">
            <div>
              <div className="font-label text-label-sm text-dark-on-surface-variant">Known Hosts</div>
              <div className="text-[16px] font-bold text-dark-on-surface">{hosts.length}</div>
            </div>
            <div>
              <div className="font-label text-label-sm text-dark-on-surface-variant">Tracked Jobs</div>
              <div className="text-[16px] font-bold text-dark-on-surface">{reconTasks.length + queuedReconTasks.length}</div>
            </div>
            <div>
              <div className="font-label text-label-sm text-dark-on-surface-variant">Hosts Alive</div>
              <div className="text-[16px] font-bold text-dark-on-surface">{reconTasks.reduce((total, task) => total + (task.hosts_alive ?? 0), 0)}</div>
            </div>
          </div>
        </section>

        {/* Discovered Hosts & Service Inventory */}
        <section className="col-span-12 lg:col-span-8 rounded-md bg-dark-surface-container-low border border-dark-outline-variant overflow-hidden flex flex-col">
          <header className="px-gutter-md py-gutter-sm border-b border-dark-outline-variant flex flex-wrap items-center justify-between gap-2">
            <h2 className="font-headline text-title-sm text-dark-on-surface">
              Discovered Hosts &amp; Service Inventory
            </h2>
            <div className="flex flex-wrap items-center gap-1.5">
              <input
                type="search"
                value={hostSearch}
                onChange={(e) => setHostSearch(e.target.value)}
                placeholder="Search hosts..."
                className="w-40 rounded bg-dark-surface-container border border-dark-outline-variant px-2 py-1 font-body text-body-sm text-dark-on-surface focus-visible:ring-2 focus-visible:ring-dark-primary outline-none"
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
          </header>
          <div className="overflow-x-auto flex-1">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-dark-outline-variant font-label text-label-sm text-dark-on-surface-variant bg-dark-surface-container">
                  <th className="p-2">IP Address</th>
                  <th className="p-2">Hostname / OS</th>
                  <th className="p-2">Ports &amp; Services</th>
                  <th className="p-2">Banner / Version</th>
                  <th className="p-2">Matched Modules</th>
                  <th className="p-2">Confidence</th>
                  <th className="p-2">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-dark-outline-variant/60 font-mono text-mono-sm">
                {filteredHosts.map((h) => (
                  <tr key={h.ip} className="hover:bg-dark-surface-container transition-colors">
                    <td className="p-2 text-dark-on-surface tabular-nums whitespace-nowrap">{h.ip}</td>
                    <td className="p-2">
                      <div className="text-dark-on-surface">{h.hostname}</div>
                      <div className="font-body text-[10.5px] text-dark-on-surface-variant">{h.os}</div>
                    </td>
                    <td className="p-2 text-dark-on-surface-variant">
                      {h.services?.length ? h.services.join(', ') : h.ports.map((p) => `${p}/tcp`).join(', ')}
                    </td>
                    <td className="p-2 text-dark-on-surface-variant">{h.banners}</td>
                    <td className="p-2 font-body text-label-sm text-dark-primary">
                      {(matchedWorkspace === workspace ? matchedModules[h.ip] ?? [] : []).length > 0 ? (
                        <div className="flex flex-col gap-1">
                          {(matchedWorkspace === workspace ? matchedModules[h.ip] ?? [] : []).slice(0, 4).map((modulePath) => (
                            <a key={modulePath} href={`/modules?search=${encodeURIComponent(modulePath)}`} className="hover:underline whitespace-nowrap">{modulePath.split('/').slice(-2).join('/')}</a>
                          ))}
                        </div>
                      ) : '—'}
                    </td>
                    <td className="p-2 text-dark-on-surface tabular-nums">{h.confidence > 0 ? `${h.confidence}%` : '—'}</td>
                    <td className="p-2">
                      <span className={`px-1.5 py-0.5 rounded-sm font-label text-label-sm ${h.status === 'Active' ? 'bg-success-container text-on-success-container' : 'bg-dark-surface-container-high text-dark-on-surface-variant'}`}>
                        {h.status}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      </div>

      {/* Bottom Recon Console */}
      <section className="h-48 rounded-md bg-dark-surface-container-low border border-dark-outline-variant flex flex-col overflow-hidden shrink-0">
        <header className="px-gutter-md py-gutter-xs border-b border-dark-outline-variant flex items-center gap-1.5">
          <Terminal className="w-3.5 h-3.5 text-dark-primary" aria-hidden="true" />
          <span className="font-mono text-mono-md text-dark-on-surface">
            msfconsole (Recon &amp; Scan Outputs)
          </span>
        </header>
        <div className="flex-1 p-gutter-sm bg-dark-surface-container-lowest font-mono text-mono-sm text-dark-on-surface-variant space-y-0.5 overflow-y-auto whitespace-pre">
          {reconLogs.map((line, i) => (
            <div
              key={`${i}-${line.slice(0, 12)}`}
              className={
                line.startsWith('[+]')
                  ? 'text-success'
                  : line.startsWith('msf6') || line.startsWith('[*]')
                  ? 'text-dark-primary'
                  : 'text-dark-on-surface-variant'
              }
            >
              {line}
            </div>
          ))}
        </div>
      </section>
    </main>
  );
}
