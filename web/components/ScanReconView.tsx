'use client';

import React, { useMemo, useState } from 'react';
import { Check, Play, Radar, Terminal } from 'lucide-react';
import { useNexus } from '@/lib/nexus-store';

const SCAN_PRESETS = [
  { id: 'db_nmap', label: 'db_nmap Service Scan (Default)', cmd: 'db_nmap -sV -O -p-' },
  { id: 'syn', label: 'SYN Port Sweep', cmd: 'db_nmap -sS -T3' },
  { id: 'smb_http', label: 'SMB/HTTP Enumeration', cmd: 'auxiliary/scanner/smb/smb_version' },
  { id: 'arp', label: 'ARP Discovery', cmd: 'auxiliary/scanner/discovery/arp_sweep' },
  { id: 'udp', label: 'UDP Fast Scan', cmd: 'db_nmap -sU --top-ports 100' },
];

export function ScanReconView() {
  const { hosts, tasks, addTask, safeMode, taskSettings, pushActivity } = useNexus();

  const [scopeInput, setScopeInput] = useState('10.0.4.0/24, 192.168.50.0/24');
  const [selectedPreset, setSelectedPreset] = useState('db_nmap');
  const [portProfile, setPortProfile] = useState<'Top 1000 + Custom' | 'All 65535 TCP' | 'Service Ports Only'>(
    'Top 1000 + Custom'
  );
  const [timingProfile, setTimingProfile] = useState<'T3 (Normal)' | 'T2 (Polite)' | 'T4 (Aggressive)'>('T3 (Normal)');
  const [hostSearch, setHostSearch] = useState('');
  const [osFilter, setOsFilter] = useState<'Any' | 'Win' | 'Linux' | 'IoT'>('Any');
  const [sortBy, setSortBy] = useState<'Last Seen' | 'Confidence' | 'IP'>('Last Seen');
  const [reconLogs, setReconLogs] = useState<string[]>([
    'msf6 auxiliary(scanner/discovery/udp_sweep) > db_nmap -sV -O -p- 10.0.4.0/24',
    '[*] Nmap: Starting Nmap 7.92 ( https://nmap.org ) at 2026-12-08 21:26 CAT',
    '[*] Nmap: Nmap scan report for 10.0.4.102 (10.0.4.102)',
    '[*] Nmap: PORT     STATE SERVICE  VERSION',
    '[*] Nmap: 22/tcp   open  ssh      OpenSSH 8.3p1 Ubuntu (Ubuntu Linux)',
    '[*] Nmap: 80/tcp   open  http     Apache httpd 2.4.41 ((Ubuntu))',
    '[*] Nmap: 443/tcp  open  ssl/http Apache httpd 2.4.41 ((Ubuntu))',
    '[*] Nmap: Nmap scan report for 10.0.4.112 (10.0.4.112)',
    '[*] Nmap: 445/tcp  open  microsoft-ds Windows Server 2019 Standard 17763',
    '[*] Nmap: 3389/tcp open  ms-wbt-server Microsoft Terminal Services',
    '[+] db_nmap: Scan progress 68.4% completed (142 of 256 IPs scanned)...',
  ]);

  const preset = SCAN_PRESETS.find((p) => p.id === selectedPreset) || SCAN_PRESETS[0];

  const ipCount = useMemo(() => {
    const parts = scopeInput.split(',').filter((s) => s.trim().length > 0);
    return parts.length * 256;
  }, [scopeInput]);

  const filteredHosts = useMemo(() => {
    const q = hostSearch.trim().toLowerCase();
    const list = hosts.filter((h) => {
      if (osFilter !== 'Any' && h.osShort !== osFilter) return false;
      if (!q) return true;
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
      `[*] Dry Run Preview: ${preset.cmd} ${scopeInput} (Ports: ${portProfile}, Timing: ${timingProfile}, Rate: ${taskSettings.packetRateLimit} pkt/s)`,
      '[+] Scope validated against excluded CIDR list.',
    ]);
  };

  const handleExecuteScan = () => {
    const newTaskId = addTask({
      name: preset.label,
      command: `${preset.cmd} ${scopeInput} --max-rate ${taskSettings.packetRateLimit}`,
      scope: scopeInput.split(',')[0].trim() || '10.0.4.0/24',
      priority: 'Normal',
      progress: 12,
      status: 'Running',
      summary: 'Scan initialized via Recon console',
      ipsScanned: `18 / ${ipCount}`,
      portsFound: '6 TCP',
      workers: 4,
    });
    setReconLogs((prev) => [
      ...prev,
      `msf6 > ${preset.cmd} ${scopeInput}`,
      `[*] Queued Task #${newTaskId} with Safe Mode rate ceiling ${taskSettings.packetRateLimit} pkt/s`,
      `[+] Worker pool started scanning ${ipCount} target addresses...`,
    ]);
    pushActivity({
      tag: '[*]',
      tone: 'primary',
      text: `Started ${preset.label} on ${scopeInput}`,
    });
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
                onClick={() => {
                  if (!scopeInput.includes('172.16.10.0/24')) {
                    setScopeInput((s) => (s.trim() ? `${s}, 172.16.10.0/24` : '172.16.10.0/24'));
                  }
                }}
                className="px-gutter-sm py-1.5 rounded bg-dark-surface-container border border-dark-outline-variant font-label text-label-sm text-dark-on-surface whitespace-nowrap hover:border-dark-primary cursor-pointer shrink-0"
              >
                + Add Range
              </button>
              <span className="px-2 py-1.5 rounded bg-dark-surface-container border border-dark-outline-variant font-mono text-mono-sm text-dark-on-surface-variant whitespace-nowrap tabular-nums shrink-0">
                {ipCount} IPs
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
              onClick={() =>
                setPortProfile((prev) =>
                  prev === 'Top 1000 + Custom'
                    ? 'All 65535 TCP'
                    : prev === 'All 65535 TCP'
                    ? 'Service Ports Only'
                    : 'Top 1000 + Custom'
                )
              }
              className="px-gutter-sm py-1 rounded bg-dark-surface-container border border-dark-outline-variant font-label text-label-sm text-dark-on-surface hover:border-dark-primary cursor-pointer whitespace-nowrap shrink-0"
            >
              Ports: {portProfile}
            </button>
            <button
              type="button"
              onClick={() =>
                setTimingProfile((prev) =>
                  prev === 'T3 (Normal)' ? 'T2 (Polite)' : prev === 'T2 (Polite)' ? 'T4 (Aggressive)' : 'T3 (Normal)'
                )
              }
              className="px-gutter-sm py-1 rounded bg-dark-surface-container border border-dark-outline-variant font-label text-label-sm text-dark-on-surface hover:border-dark-primary cursor-pointer whitespace-nowrap shrink-0"
            >
              Timing: {timingProfile}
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
            {tasks.slice(0, 4).map((t, idx) => (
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
                      <div className="font-mono text-mono-sm text-dark-on-surface truncate">{t.name}</div>
                      <div className="font-label text-label-sm text-dark-on-surface-variant truncate">{t.summary}</div>
                    </div>
                  </div>
                  {t.status === 'Completed' ? (
                    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-sm bg-success-container text-on-success-container font-label text-[10px] shrink-0 whitespace-nowrap">
                      <Check className="w-3 h-3" aria-hidden="true" />
                      <span>COMPLETED</span>
                    </span>
                  ) : t.status === 'Running' ? (
                    <span className="px-2 py-0.5 rounded-sm bg-dark-secondary-container text-dark-primary font-mono text-[10px] tabular-nums shrink-0 whitespace-nowrap">
                      RUNNING ({t.progress}%)
                    </span>
                  ) : (
                    <span className="px-2 py-0.5 rounded-sm bg-dark-surface-container-high text-dark-on-surface-variant font-label text-[10px] shrink-0 whitespace-nowrap">
                      {t.status.toUpperCase()}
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
              <div className="font-label text-label-sm text-dark-on-surface-variant">Total Packets Sent</div>
              <div className="text-[16px] font-bold text-dark-on-surface">24,812</div>
            </div>
            <div>
              <div className="font-label text-label-sm text-dark-on-surface-variant">Packet Rate</div>
              <div className="text-[16px] font-bold text-dark-on-surface">92 pkt/s</div>
            </div>
            <div>
              <div className="font-label text-label-sm text-dark-on-surface-variant">Hosts Alive</div>
              <div className="text-[16px] font-bold text-dark-on-surface">32 / {ipCount}</div>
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
                      {h.osShort === 'Win' ? '3 scanners' : '2 auxiliary'}
                    </td>
                    <td className="p-2 text-dark-on-surface tabular-nums">{h.confidence}%</td>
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
