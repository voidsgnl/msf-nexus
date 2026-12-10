'use client';

import React, { useEffect, useMemo, useState } from 'react';
import { Check, Play, Radar, Terminal } from 'lucide-react';
import { useNexus } from '@/lib/nexus-store';

const SCAN_PRESETS = [
  { id: 'db_nmap', label: 'db_nmap Service Scan (Default)' },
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
  progress: number;
  hosts_alive: number;
  packets_sent: number | null;
  packet_rate: number | null;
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
    taskSettings,
    workspace,
    workspaces,
    refreshFrameworkInventory,
  } = useNexus();

  const [scopeInput, setScopeInput] = useState('');
  const activeWorkspace = workspaces.find((item) => item.id === workspace);
  useEffect(() => {
    const configuredScope = activeWorkspace?.cidr?.trim();
    setScopeInput(configuredScope && configuredScope !== 'Scope not configured' ? configuredScope : '');
  }, [workspace, activeWorkspace?.cidr]);

  const [selectedPreset, setSelectedPreset] = useState('db_nmap');
  const [portProfile, setPortProfile] = useState<'top1000' | 'all' | 'custom'>('top1000');
  const [customPorts, setCustomPorts] = useState('22,80,443,445,8080');
  const [timingProfile, setTimingProfile] = useState(3);
  const [hostSearch, setHostSearch] = useState('');
  const [osFilter, setOsFilter] = useState<'Any' | 'Win' | 'Linux' | 'IoT'>('Any');
  const [sortBy, setSortBy] = useState<'Last Seen' | 'Confidence' | 'IP'>('Last Seen');
  const [reconLogs, setReconLogs] = useState<string[]>([]);
  const [reconTasks, setReconTasks] = useState<ReconTask[]>([]);
  const [previewCommand, setPreviewCommand] = useState('');
  const [previewWarnings, setPreviewWarnings] = useState<string[]>([]);
  const [previewErrors, setPreviewErrors] = useState<string[]>([]);
  const [scopeState, setScopeState] = useState<ScopeState | null>(null);
  const [matchedModules, setMatchedModules] = useState<Record<string, string[]>>({});
  const [isPreviewOpen, setIsPreviewOpen] = useState(false);
  const [isExecuting, setIsExecuting] = useState(false);

  const preset = SCAN_PRESETS.find((item) => item.id === selectedPreset);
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
      const [taskResponse, moduleResponse] = await Promise.all([
        fetch(`/api/recon/tasks/${encodeURIComponent(workspace)}`, { cache: 'no-store' }),
        fetch(`/api/recon/match-modules/${encodeURIComponent(workspace)}`, { cache: 'no-store' }),
      ]);
      if (taskResponse.ok) {
        const payload = await taskResponse.json() as { tasks?: ReconTask[] };
        setReconTasks(Array.isArray(payload.tasks) ? payload.tasks : []);
      }
      if (moduleResponse.ok) {
        const payload = await moduleResponse.json() as { matches?: Array<{ host?: unknown; port?: number; candidates?: Array<{ path?: string }> }> };
        const grouped: Record<string, string[]> = {};
        for (const match of payload.matches ?? []) {
          const hostKey = String(match.host ?? '');
          const paths = (match.candidates ?? []).map((candidate) => candidate.path).filter((path): path is string => Boolean(path));
          grouped[hostKey] = [...(grouped[hostKey] ?? []), ...paths];
        }
        setMatchedModules(grouped);
      }
    } catch {
      // Keep the last verified task and matcher state visible while the API reconnects.
    }
  };

  useEffect(() => {
    if (!workspace) {
      setReconTasks([]);
      setMatchedModules({});
      return;
    }
    void refreshReconData();
    const timer = setInterval(() => void refreshReconData(), 2000);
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
      setPreviewWarnings(payload.warnings ?? []);
      setPreviewErrors(payload.errors ?? (response.ok ? [] : [payload.error ?? 'Preview was rejected.']));
      setIsPreviewOpen(true);
      setReconLogs((prev) => [...prev, payload.command ? '[*] Reconnaissance preview generated by the backend.' : '[!] Reconnaissance preview rejected.']);
    } catch (error) {
      setPreviewErrors([error instanceof Error ? error.message : 'Preview service unavailable.']);
      setIsPreviewOpen(true);
    }
  };

  const handleExecuteScan = async () => {
    if (!workspace || !scopeState?.valid || !previewCommand) {
      setReconLogs((prev) => [...prev, '[!] Validate scope and generate a valid dry-run preview before execution.']);
      return;
    }
    setIsExecuting(true);
    try {
      const response = await fetch('/api/recon/execute', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': await csrfToken() },
        body: JSON.stringify(reconRequest),
        cache: 'no-store',
      });
      const payload = await response.json() as ReconTask & { error?: string };
      if (!response.ok) throw new Error(payload.error ?? 'Framework rejected the reconnaissance task.');
      setReconTasks((current) => [payload, ...current.filter((task) => task.id !== payload.id)]);
      setReconLogs((current) => [...current, `[+] Recon task ${payload.id} accepted by Framework.`, payload.command]);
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
        h.ip.toLowerCase().includes(q) ||
        h.hostname.toLowerCase().includes(q) ||
        h.banners.toLowerCase().includes(q)
      );
    });
    if (sortBy === 'Confidence') {
      return [...list].sort((a, b) => b.confidence - a.confidence);
    }
    if (sortBy === 'IP') {
      return [...list].sort((a, b) => a.ip.localeCompare(b.ip));
    }
    return list;
  }, [hosts, hostSearch, osFilter, sortBy]);

  const handleDryRun = () => {
    setReconLogs((prev) => [
      ...prev,
      `[*] Dry Run Preview: ${preset?.cmd ?? ''} ${scopeInput} (Ports: ${portProfile}, Timing: ${timingProfile}, Rate: ${taskSettings.packetRateLimit} pkt/s)`,
      '[*] Preview only. This checks the selected parameters; it does not validate reachability or send network traffic.',
    ]);
  };

  const handleExecuteScan = async () => {
    if (!preset || !scopeInput.trim()) {
      setReconLogs((prev) => [...prev, '[!] Select a scan preset and enter an authorized target scope.']);
      return;
    }
    if (!workspace) {
      setReconLogs((prev) => [...prev, '[!] Select a persisted workspace before executing a scan.']);
      return;
    }
    try {
      setReconLogs((prev) => [...prev, `[*] Creating approved scan operation for ${scopeInput.trim()}`]);
      let operation = await createOperation(scopeInput.trim(), 445, taskSettings.threadsPerModule);
      operation = await approveOperation(operation.id);
      operation = await dispatchOperation(operation.id);
      setReconLogs((prev) => [
        ...prev,
        `[+] Scan operation ${operation.id} dispatched; persisted status: ${operation.status}.`,
      ]);
    } catch (error) {
      setReconLogs((prev) => [
        ...prev,
        `[!] ${error instanceof Error ? error.message : 'Scan execution failed.'}`,
      ]);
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
                ? `Safe Mode Rate-Limit: ${taskSettings.packetRateLimit} pkt/s`
                : 'Safe Mode Paused (Unthrottled)'}
            </span>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => setPortProfile((prev) => prev === 'top1000' ? 'all' : prev === 'all' ? 'custom' : 'top1000')}
              className="px-gutter-sm py-1 rounded bg-dark-surface-container border border-dark-outline-variant font-label text-label-sm text-dark-on-surface hover:border-dark-primary cursor-pointer whitespace-nowrap shrink-0"
            >
              Ports: {portProfile === 'top1000' ? 'Top 1000' : portProfile === 'all' ? 'All 65535' : 'Custom'}
            </button>
            <button
              type="button"
              onClick={() => setTimingProfile((prev) => prev >= (safeMode ? 3 : 4) ? 1 : prev + 1)}
              className="px-gutter-sm py-1 rounded bg-dark-surface-container border border-dark-outline-variant font-label text-label-sm text-dark-on-surface hover:border-dark-primary cursor-pointer whitespace-nowrap shrink-0"
            >
              Timing: T{timingProfile} {timingProfile === 1 ? '(Slow)' : timingProfile === 2 ? '(Polite)' : timingProfile === 3 ? '(Normal)' : '(Aggressive)'}
            </button>
            <button
              type="button"
              onClick={handleDryRun}
              className="px-gutter-sm py-1 rounded bg-dark-surface-container-high border border-dark-outline-variant font-label text-label-sm text-dark-on-surface hover:bg-dark-surface-bright cursor-pointer whitespace-nowrap shrink-0"
            >
              Dry Run / Preview
            </button>
            <button
              type="button"
              onClick={handleExecuteScan}
              className="inline-flex items-center gap-1.5 px-gutter-md py-1 rounded bg-dark-primary-container text-dark-on-primary-container font-label text-label-sm font-medium hover:brightness-110 cursor-pointer whitespace-nowrap shrink-0"
            >
              <Play className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Execute Scan</span>
            </button>
          </div>
        </div>
      </section>

      {/* Middle Split: Queue + Inventory */}
      <div className="grid grid-cols-12 gap-gutter-sm flex-1 min-h-0">
        {/* Scan Tasks & Job Queue */}
        <section className="col-span-12 lg:col-span-4 rounded-md bg-dark-surface-container-low border border-dark-outline-variant p-gutter-sm flex flex-col justify-between gap-gutter-sm">
          <div className="flex flex-col gap-gutter-xs">
            <h2 className="flex items-center gap-1.5 font-headline text-title-sm text-dark-on-surface pb-1 border-b border-dark-outline-variant">
              <Radar className="w-4 h-4 text-dark-primary" aria-hidden="true" />
              <span>Scan Tasks &amp; Job Queue</span>
            </h2>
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
                    </div>
                  </div>
                  {t.status === 'COMPLETED' ? (
                    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-sm bg-success-container text-on-success-container font-label text-[10px] shrink-0 whitespace-nowrap">
                      <Check className="w-3 h-3" aria-hidden="true" />
                      <span>COMPLETED</span>
                    </span>
                  ) : t.status === 'RUNNING' ? (
                    <span className="px-2 py-0.5 rounded-sm bg-dark-secondary-container text-dark-primary font-mono text-[10px] tabular-nums shrink-0 whitespace-nowrap">
                      RUNNING ({t.progress}%)
                    </span>
                  ) : (
                    <span className="px-2 py-0.5 rounded-sm bg-dark-surface-container-high text-dark-on-surface-variant font-label text-[10px] shrink-0 whitespace-nowrap">
                      {t.status}
                    </span>
                  )}
                </div>
                {t.status === 'Running' && (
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
              <div className="text-[16px] font-bold text-dark-on-surface">{reconTasks.length}</div>
            </div>
            <div>
              <div className="font-label text-label-sm text-dark-on-surface-variant">Scope Blocks</div>
              <div className="text-[16px] font-bold text-dark-on-surface">{scopeBlocks}</div>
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
                      {h.ports.map((p) => `${p}/tcp`).join(', ')}
                    </td>
                    <td className="p-2 text-dark-on-surface-variant">{h.banners}</td>
                    <td className="p-2 font-body text-label-sm text-dark-primary">
                      —
                    </td>
                    <td className="p-2 text-dark-on-surface tabular-nums">{h.confidence > 0 ? `${h.confidence}%` : '—'}</td>
                    <td className="p-2">
                      <span className="px-1.5 py-0.5 rounded-sm bg-success-container text-on-success-container font-label text-label-sm">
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
