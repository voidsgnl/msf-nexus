'use client';

import React, { useMemo, useState } from 'react';
import { Code2, Copy, Play, Search, ShieldCheck, SlidersHorizontal, X } from 'lucide-react';
import { useNexus } from '@/lib/nexus-store';

export function ModuleBrowserView() {
  const { modules, selectedModuleId, setSelectedModuleId, selectedHostIp, addTask, pushActivity } =
    useNexus();

  const [filterText, setFilterText] = useState('');
  const [categoryFilter, setCategoryFilter] = useState('All');
  const [platformFilter, setPlatformFilter] = useState('All');
  const [rankFilter, setRankFilter] = useState('All');
  const [disclosedFilter, setDisclosedFilter] = useState('All Time');
  const [targetProfile, setTargetProfile] = useState('0 - Windows Server 2012/2016/2019 (x64)');
  const [rhostsVal, setRhostsVal] = useState(selectedHostIp || '');
  const [rportVal, setRportVal] = useState('445');
  const [threadsVal, setThreadsVal] = useState('4');
  const [lhostVal, setLhostVal] = useState('');
  const [sourceModalOpen, setSourceModalOpen] = useState(false);
  const [copiedTerm, setCopiedTerm] = useState(false);

  const [consoleOut, setConsoleOut] = useState<string[]>([
    '[DEMO] Sample module catalog transcript — no Metasploit connection is active.',
    'msf6 > search smb_ms17_010',
    'Matching Modules',
    '================',
    '   #  Name                                 Disclosure Date  Rank       Check  Description',
    '   -  ----                                 ---------------  ----       -----  -----------',
    '   0  auxiliary/scanner/smb/smb_ms17_010   2017-03-14       excellent  Yes    SMB Posture Detection',
    '   1  auxiliary/scanner/smb/smb_version    2024-02-12       normal     Yes    SMB Version & OS Fingerprinting',
    '[*] Using auxiliary/scanner/smb/smb_ms17_010',
    '[DEMO] Sample host output only — no network connection was attempted.',
  ]);

  const filteredModules = useMemo(() => {
    const q = filterText.trim().toLowerCase();
    return modules.filter((m) => {
      if (categoryFilter !== 'All' && m.category !== categoryFilter) return false;
      if (platformFilter !== 'All' && m.platform !== platformFilter) return false;
      if (rankFilter === 'Great / Excellent' && m.rank !== 'Great' && m.rank !== 'Excellent') return false;
      if (rankFilter === 'Normal' && m.rank !== 'Normal') return false;
      if (disclosedFilter === '2020+' && m.cve && m.cve.includes('2017')) return false;
      if (!q) return true;
      return (
        m.path.toLowerCase().includes(q) ||
        m.description.toLowerCase().includes(q) ||
        m.platform.toLowerCase().includes(q) ||
        (m.cve && m.cve.toLowerCase().includes(q))
      );
    });
  }, [modules, filterText, categoryFilter, platformFilter, rankFilter, disclosedFilter]);

  const selectedModule = modules.find((m) => m.id === selectedModuleId) || modules[0];

  const handleSelectModule = (id: string) => {
    setSelectedModuleId(id);
    const mod = modules.find((m) => m.id === id);
    if (mod) {
      setRportVal(mod.defaultPort);
      setConsoleOut((prev) => [...prev, `[*] Using ${mod.path}`]);
    }
  };

  const handleCheckTarget = () => {
    setConsoleOut((prev) => [
      ...prev,
      `[*] Demo check requested for ${rhostsVal}:${rportVal} using ${selectedModule.name} (${targetProfile}).`,
      `[!] DEMO ONLY: no network check was performed because the Metasploit engine is not connected.`,
    ]);
  };

  const handleRunModule = () => {
    const port = Number(rportVal);
    const threads = Number(threadsVal);
    if (!rhostsVal.trim() || !Number.isInteger(port) || port < 1 || port > 65535) {
      setConsoleOut((prev) => [...prev, '[!] Enter a target and a valid port (1–65535) before queueing this demo task.']);
      return;
    }
    if (!Number.isInteger(threads) || threads < 1 || threads > 64) {
      setConsoleOut((prev) => [...prev, '[!] Threads must be a whole number between 1 and 64.']);
      return;
    }

    const taskId = addTask({
      name: selectedModule.path,
      command: `use ${selectedModule.path}; set RHOSTS ${rhostsVal}; set RPORT ${port}; run`,
      scope: rhostsVal,
      priority: 'Normal',
      progress: 0,
      status: 'Queued',
      summary: 'Demo request queued locally; awaiting Metasploit engine integration.',
      ipsScanned: '—',
      portsFound: '—',
      workers: threads,
    });
    setConsoleOut((prev) => [
      ...prev,
      `[*] Demo request #${taskId} queued: ${selectedModule.path} → ${rhostsVal}:${port}.`,
      '[!] DEMO ONLY: no module was executed and no network traffic was sent.',
    ]);
    pushActivity({
      tag: '[*]',
      tone: 'primary',
      text: `Demo request for ${selectedModule.path} queued on ${rhostsVal}; no engine connected.`,
    });
  };

  if (!selectedModule) {
    return (
      <main className="flex-1 p-gutter-md flex flex-col gap-gutter-sm bg-dark-background min-w-0">
        <div>
          <h1 className="font-headline text-headline-lg text-dark-on-surface">Module Browser</h1>
          <p className="font-body text-body-sm text-dark-on-surface-variant">
            Browse modules provided by the connected Metasploit Framework.
          </p>
        </div>
        <section className="flex-1 min-h-64 rounded-md bg-dark-surface-container-low border border-dark-outline-variant flex flex-col items-center justify-center gap-2 p-8 text-center">
          <Code2 className="w-8 h-8 text-dark-on-surface-variant" aria-hidden="true" />
          <h2 className="font-headline text-title-md text-dark-on-surface">Module catalogue unavailable</h2>
          <p className="max-w-lg font-body text-body-sm text-dark-on-surface-variant">
            No module records are loaded. Connect to Metasploit and retrieve its module catalogue to populate this view.
          </p>
        </section>
      </main>
    );
  }

  return (
    <main className="flex-1 p-gutter-md flex flex-col gap-gutter-sm bg-dark-background min-w-0">
      <div>
        <h1 className="font-headline text-headline-lg text-dark-on-surface">Module Browser</h1>
        <p className="font-body text-body-sm text-dark-on-surface-variant">
          Explore, search, and configure auxiliary scanners, diagnostics, listeners, and post-exploitation checks.
        </p>
      </div>

      {/* Search & Filter Bar */}
      <div className="flex flex-wrap items-center gap-gutter-sm">
        <label className="relative flex-1 min-w-[260px] flex items-center">
          <span className="sr-only">Filter modules</span>
          <Search className="w-4 h-4 text-dark-on-surface-variant absolute left-2.5 pointer-events-none" aria-hidden="true" />
          <input
            type="search"
            value={filterText}
            onChange={(e) => setFilterText(e.target.value)}
            placeholder="Search: windows smb scan / CVE-2017-0143..."
            className="w-full rounded bg-dark-surface-container border border-dark-outline-variant pl-8 pr-gutter-sm py-1.5 font-mono text-mono-sm text-dark-on-surface placeholder:text-dark-on-surface-variant focus:border-dark-primary focus-visible:ring-2 focus-visible:ring-dark-primary outline-none"
          />
        </label>
        <select
          aria-label="Category"
          value={categoryFilter}
          onChange={(e) => setCategoryFilter(e.target.value)}
          className="rounded bg-dark-surface-container border border-dark-outline-variant px-gutter-sm py-1.5 font-label text-label-sm text-dark-on-surface outline-none"
        >
          <option value="All">Category: All</option>
          <option value="Auxiliary">Category: Auxiliary</option>
          <option value="Scanners">Category: Scanners</option>
          <option value="Post-Checks">Category: Post-Checks</option>
        </select>
        <select
          aria-label="Platform"
          value={platformFilter}
          onChange={(e) => setPlatformFilter(e.target.value)}
          className="rounded bg-dark-surface-container border border-dark-outline-variant px-gutter-sm py-1.5 font-label text-label-sm text-dark-on-surface outline-none"
        >
          <option value="All">Platform: All</option>
          <option value="Windows">Platform: Windows</option>
          <option value="Linux">Platform: Linux</option>
          <option value="Multi">Platform: Multi</option>
        </select>
        <select
          aria-label="Rank"
          value={rankFilter}
          onChange={(e) => setRankFilter(e.target.value)}
          className="rounded bg-dark-surface-container border border-dark-outline-variant px-gutter-sm py-1.5 font-label text-label-sm text-dark-on-surface outline-none"
        >
          <option value="All">Rank: All</option>
          <option value="Great / Excellent">Rank: Great / Excellent</option>
          <option value="Normal">Rank: Normal</option>
        </select>
        <select
          aria-label="Disclosed"
          value={disclosedFilter}
          onChange={(e) => setDisclosedFilter(e.target.value)}
          className="rounded bg-dark-surface-container border border-dark-outline-variant px-gutter-sm py-1.5 font-label text-label-sm text-dark-on-surface outline-none"
        >
          <option value="All Time">Disclosed: All Time</option>
          <option value="2020+">Disclosed: 2020+</option>
        </select>
      </div>

      <div className="font-mono text-mono-sm text-dark-on-surface-variant tabular-nums">
        Showing {filteredModules.length} matched · {modules.length} Framework modules
      </div>

      {/* 3-Pane Split */}
      <div className="grid grid-cols-12 gap-gutter-sm flex-1 min-h-0">
        {/* Module Tree */}
        <section
          aria-label="Module Tree"
          className="col-span-12 lg:col-span-3 rounded-md bg-dark-surface-container-low border border-dark-outline-variant p-gutter-sm flex flex-col gap-gutter-xs overflow-y-auto"
        >
          <h2 className="font-headline text-title-sm text-dark-on-surface pb-1 border-b border-dark-outline-variant">
            Module Tree / Categories
          </h2>
          <div className="font-mono text-mono-sm space-y-1">
            <div className="text-dark-on-surface">▾ Auxiliary</div>
            <div className="pl-3 text-dark-on-surface">▾ scanner/</div>
            <div className="pl-6 text-dark-primary">▾ smb/</div>
            {modules
              .filter((m) => m.subtree === 'scanner/smb')
              .map((m) => (
                <button
                  key={m.id}
                  type="button"
                  onClick={() => handleSelectModule(m.id)}
                  className={`w-full text-left pl-8 pr-1.5 py-1 rounded flex items-center justify-between gap-1 cursor-pointer ${
                    selectedModule.id === m.id
                      ? 'bg-dark-secondary-container text-dark-on-secondary-container shadow-[inset_3px_0_0_var(--nexus-accent-rail)]'
                      : 'hover:bg-dark-surface-container text-dark-on-surface-variant'
                  }`}
                >
                  <span className="truncate">{m.name}</span>
                  <span
                    className={`px-1.5 py-0.5 rounded-sm font-label text-label-sm shrink-0 ${
                      m.rank === 'Excellent'
                        ? 'bg-success-container text-on-success-container'
                        : 'bg-dark-surface-container-high text-dark-on-surface-variant'
                    }`}
                  >
                    {m.rank}
                  </span>
                </button>
              ))}
            <div className="pl-6 text-dark-primary">▾ rdp/</div>
            {modules
              .filter((m) => m.subtree === 'scanner/rdp')
              .map((m) => (
                <button
                  key={m.id}
                  type="button"
                  onClick={() => handleSelectModule(m.id)}
                  className={`w-full text-left pl-8 pr-1.5 py-1 rounded flex items-center justify-between gap-1 cursor-pointer ${
                    selectedModule.id === m.id
                      ? 'bg-dark-secondary-container text-dark-on-secondary-container shadow-[inset_3px_0_0_var(--nexus-accent-rail)]'
                      : 'hover:bg-dark-surface-container text-dark-on-surface-variant'
                  }`}
                >
                  <span className="truncate">{m.name}</span>
                  <span className="px-1.5 py-0.5 rounded-sm bg-dark-surface-container-high font-label text-label-sm shrink-0">
                    {m.rank}
                  </span>
                </button>
              ))}
            <div className="pl-6 text-dark-primary">▾ http/</div>
            {modules
              .filter((m) => m.subtree === 'scanner/http')
              .map((m) => (
                <button
                  key={m.id}
                  type="button"
                  onClick={() => handleSelectModule(m.id)}
                  className={`w-full text-left pl-8 pr-1.5 py-1 rounded flex items-center justify-between gap-1 cursor-pointer ${
                    selectedModule.id === m.id
                      ? 'bg-dark-secondary-container text-dark-on-secondary-container shadow-[inset_3px_0_0_var(--nexus-accent-rail)]'
                      : 'hover:bg-dark-surface-container text-dark-on-surface-variant'
                  }`}
                >
                  <span className="truncate">{m.name}</span>
                  <span className="px-1.5 py-0.5 rounded-sm bg-dark-surface-container-high font-label text-label-sm shrink-0">
                    {m.rank}
                  </span>
                </button>
              ))}
            <div className="text-dark-on-surface-variant pt-1">▾ Post-Checks</div>
            {modules
              .filter((m) => m.subtree === 'gather')
              .map((m) => (
                <button
                  key={m.id}
                  type="button"
                  onClick={() => handleSelectModule(m.id)}
                  className={`w-full text-left pl-6 pr-1.5 py-1 rounded flex items-center justify-between gap-1 cursor-pointer ${
                    selectedModule.id === m.id
                      ? 'bg-dark-secondary-container text-dark-on-secondary-container shadow-[inset_3px_0_0_var(--nexus-accent-rail)]'
                      : 'hover:bg-dark-surface-container text-dark-on-surface-variant'
                  }`}
                >
                  <span className="truncate">{m.name}</span>
                  <span className="px-1.5 py-0.5 rounded-sm bg-dark-surface-container-high font-label text-label-sm shrink-0">
                    {m.rank}
                  </span>
                </button>
              ))}
          </div>
        </section>

        {/* Results List */}
        <section
          aria-label="Module Results List"
          className="col-span-12 lg:col-span-4 rounded-md bg-dark-surface-container-low border border-dark-outline-variant p-gutter-sm flex flex-col gap-gutter-xs overflow-y-auto"
        >
          <h2 className="font-headline text-title-sm text-dark-on-surface pb-1 border-b border-dark-outline-variant">
            Module Search &amp; Results List
          </h2>
          <div className="flex flex-col gap-gutter-xs">
            {filteredModules.length === 0 ? (
              <div className="p-4 text-center font-body text-body-sm text-dark-on-surface-variant">
                No modules match the active filters.
              </div>
            ) : (
              filteredModules.map((m) => {
                const active = m.id === selectedModule.id;
                return (
                  <button
                    key={m.id}
                    type="button"
                    onClick={() => handleSelectModule(m.id)}
                    className={`w-full text-left p-gutter-sm rounded border flex flex-col gap-0.5 transition-colors cursor-pointer ${
                      active
                        ? 'bg-dark-secondary-container/75 border-dark-primary/60 shadow-[inset_3px_0_0_var(--nexus-accent-rail)]'
                        : 'bg-dark-surface-container border-dark-outline-variant hover:border-dark-primary/40'
                    }`}
                  >
                    <div
                      className={`font-mono text-mono-sm font-medium truncate ${
                        active ? 'text-dark-primary' : 'text-dark-primary'
                      }`}
                    >
                      {m.path}
                    </div>
                    <div className="font-body text-body-sm text-dark-on-surface">{m.description}</div>
                    <div className="font-label text-label-sm text-dark-on-surface-variant">
                      Rank: <span className={m.rank === 'Excellent' ? 'text-success' : 'text-dark-on-surface'}>{m.rank}</span> | Platform: {m.platform}
                      {m.cve ? ` | ${m.cve}` : m.date ? ` | Date: ${m.date}` : m.readOnly ? ' | Read-only' : m.portLabel ? ` | ${m.portLabel}` : ''}
                    </div>
                  </button>
                );
              })
            )}
          </div>
        </section>

        {/* Selected Module Details */}
        <section
          aria-label="Selected Module Details"
          className="col-span-12 lg:col-span-5 rounded-md bg-dark-surface-container-low border border-dark-outline-variant p-gutter-md flex flex-col justify-between gap-gutter-sm"
        >
          <div className="flex flex-col gap-gutter-sm">
            <div className="font-mono text-title-sm text-dark-primary break-all">{selectedModule.path}</div>
            <div className="flex flex-wrap gap-1.5">
              <span className="px-2 py-0.5 rounded-sm bg-dark-surface-container-high border border-dark-outline-variant font-label text-label-sm text-dark-on-surface uppercase">
                {selectedModule.category}
              </span>
              <span className="px-2 py-0.5 rounded-sm bg-success-container text-on-success-container font-label text-label-sm uppercase">
                RANK: {selectedModule.rank}
              </span>
              {selectedModule.cve && (
                <span className="px-2 py-0.5 rounded-sm bg-warning-container text-on-warning-container font-mono text-mono-sm">
                  {selectedModule.cve}
                </span>
              )}
            </div>
            <p className="font-body text-body-sm text-dark-on-surface-variant">{selectedModule.description}</p>

            <div className="rounded bg-dark-surface-container border border-dark-outline-variant overflow-hidden">
              <table className="w-full text-left border-collapse font-mono text-mono-sm">
                <thead>
                  <tr className="border-b border-dark-outline-variant text-dark-on-surface-variant font-label text-label-sm">
                    <th className="p-2">Parameter</th>
                    <th className="p-2">Value</th>
                    <th className="p-2">Description</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-dark-outline-variant/60">
                  <tr>
                    <td className="p-2 text-dark-on-surface">RHOSTS</td>
                    <td className="p-2">
                      <input
                        type="text"
                        value={rhostsVal}
                        onChange={(e) => setRhostsVal(e.target.value)}
                        className="w-full bg-dark-surface-container-lowest border border-dark-outline-variant rounded px-1.5 py-0.5 text-dark-primary outline-none focus:border-dark-primary"
                      />
                    </td>
                    <td className="p-2 text-dark-on-surface-variant">Target IP</td>
                  </tr>
                  <tr>
                    <td className="p-2 text-dark-on-surface">RPORT</td>
                    <td className="p-2">
                      <input
                        type="text"
                        value={rportVal}
                        onChange={(e) => setRportVal(e.target.value)}
                        className="w-full bg-dark-surface-container-lowest border border-dark-outline-variant rounded px-1.5 py-0.5 text-dark-on-surface outline-none focus:border-dark-primary"
                      />
                    </td>
                    <td className="p-2 text-dark-on-surface-variant">Service Port</td>
                  </tr>
                  <tr>
                    <td className="p-2 text-dark-on-surface">THREADS</td>
                    <td className="p-2">
                      <input
                        type="text"
                        value={threadsVal}
                        onChange={(e) => setThreadsVal(e.target.value)}
                        className="w-full bg-dark-surface-container-lowest border border-dark-outline-variant rounded px-1.5 py-0.5 text-dark-on-surface outline-none focus:border-dark-primary"
                      />
                    </td>
                    <td className="p-2 text-dark-on-surface-variant">Concurrent workers</td>
                  </tr>
                  <tr>
                    <td className="p-2 text-dark-on-surface">LHOST</td>
                    <td className="p-2">
                      <input
                        type="text"
                        value={lhostVal}
                        onChange={(e) => setLhostVal(e.target.value)}
                        className="w-full bg-dark-surface-container-lowest border border-dark-outline-variant rounded px-1.5 py-0.5 text-dark-on-surface outline-none focus:border-dark-primary"
                      />
                    </td>
                    <td className="p-2 text-dark-on-surface-variant">Local interface</td>
                  </tr>
                </tbody>
              </table>
            </div>

            {/* Targets selector */}
            <label className="flex items-center gap-2">
              <span className="font-label text-label-sm text-dark-on-surface-variant shrink-0">Targets</span>
              <select
                value={targetProfile}
                onChange={(e) => setTargetProfile(e.target.value)}
                className="flex-1 rounded bg-dark-surface-container border border-dark-outline-variant px-2 py-1 font-mono text-mono-sm text-dark-on-surface outline-none focus:border-dark-primary"
              >
                <option value="0 - Windows Server 2012/2016/2019 (x64)">
                  0 - Windows Server 2012/2016/2019 (x64)
                </option>
                <option value="1 - Windows 10 Enterprise (x64)">
                  1 - Windows 10 Enterprise (x64)
                </option>
                <option value="2 - Linux x64 / Multi-Platform">
                  2 - Linux x64 / Multi-Platform
                </option>
              </select>
            </label>

            <div className="font-body text-body-sm text-dark-on-surface-variant">{selectedModule.opsecNote}</div>
          </div>

          <div className="pt-gutter-sm border-t border-dark-outline-variant flex flex-wrap items-center justify-between gap-1.5">
            <div className="flex flex-wrap items-center gap-1.5">
              <button
                type="button"
                onClick={handleCheckTarget}
                className="inline-flex items-center gap-1 px-gutter-sm py-1.5 rounded bg-dark-surface-container-high border border-dark-outline-variant font-label text-label-sm text-dark-on-surface hover:bg-dark-surface-bright cursor-pointer whitespace-nowrap shrink-0"
              >
                <ShieldCheck className="w-3.5 h-3.5 text-success" aria-hidden="true" />
                <span>Check Target</span>
              </button>
              <button
                type="button"
                onClick={() => setSourceModalOpen(true)}
                className="inline-flex items-center gap-1 px-gutter-sm py-1.5 rounded bg-dark-surface-container-high border border-dark-outline-variant font-label text-label-sm text-dark-on-surface hover:bg-dark-surface-bright cursor-pointer whitespace-nowrap shrink-0"
              >
                <Code2 className="w-3.5 h-3.5 text-dark-primary" aria-hidden="true" />
                <span>View Source</span>
              </button>
              <button
                type="button"
                onClick={() =>
                  setConsoleOut((prev) => [
                    ...prev,
                    `[*] Configured session profile for ${selectedModule.name}: ${targetProfile}`,
                  ])
                }
                className="inline-flex items-center gap-1 px-gutter-sm py-1.5 rounded bg-dark-surface-container-high border border-dark-outline-variant font-label text-label-sm text-dark-on-surface hover:bg-dark-surface-bright cursor-pointer whitespace-nowrap shrink-0"
              >
                <SlidersHorizontal className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Configure Session</span>
              </button>
            </div>
            <button
              type="button"
              onClick={handleRunModule}
              className="inline-flex items-center gap-1 px-gutter-md py-1.5 rounded bg-dark-primary-container text-dark-on-primary-container font-label text-label-sm font-medium hover:brightness-110 cursor-pointer whitespace-nowrap shrink-0"
            >
              <Play className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Run Module</span>
            </button>
          </div>
        </section>
      </div>

      {/* Bottom Module Terminal */}
      <section
        aria-label="Module Terminal"
        className="h-48 rounded-md bg-dark-surface-container-low border border-dark-outline-variant flex flex-col overflow-hidden shrink-0"
      >
        <header className="px-gutter-md py-gutter-xs border-b border-dark-outline-variant flex items-center justify-between">
          <span className="font-mono text-mono-md text-dark-on-surface">msfconsole (Module Terminal)</span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => {
                navigator.clipboard?.writeText(consoleOut.join('\n'));
                setCopiedTerm(true);
                window.setTimeout(() => setCopiedTerm(false), 1500);
              }}
              className="inline-flex items-center gap-1 font-label text-label-sm text-dark-on-surface-variant hover:text-dark-on-surface cursor-pointer"
            >
              <Copy className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{copiedTerm ? 'Copied' : 'Copy'}</span>
            </button>
            <button
              type="button"
              onClick={() => setConsoleOut([])}
              className="font-label text-label-sm text-dark-on-surface-variant hover:text-dark-on-surface cursor-pointer"
            >
              Clear
            </button>
          </div>
        </header>
        <div className="flex-1 p-gutter-sm bg-dark-surface-container-lowest font-mono text-mono-sm overflow-y-auto space-y-0.5 whitespace-pre">
          {consoleOut.map((line, idx) => (
            <div
              key={`${idx}-${line.slice(0, 12)}`}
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

      {/* View Source Modal */}
      {sourceModalOpen && (
        <div className="fixed inset-0 z-50 bg-black/70 flex items-center justify-center p-4">
          <div className="w-full max-w-2xl rounded-md bg-dark-surface-container-low border border-dark-outline-variant overflow-hidden shadow-2xl">
            <header className="px-gutter-md py-gutter-sm border-b border-dark-outline-variant flex items-center justify-between">
              <div className="font-mono text-title-sm text-dark-primary truncate">{selectedModule.path}.rb</div>
              <button
                type="button"
                aria-label="Close source viewer"
                onClick={() => setSourceModalOpen(false)}
                className="w-6 h-6 rounded flex items-center justify-center text-dark-on-surface-variant hover:text-dark-on-surface hover:bg-dark-surface-container-high cursor-pointer"
              >
                <X className="w-4 h-4" aria-hidden="true" />
              </button>
            </header>
            <pre className="p-gutter-md bg-dark-surface-container-lowest font-mono text-mono-sm text-dark-on-surface overflow-x-auto max-h-[60vh]">
              {selectedModule.sourceSnippet}
            </pre>
          </div>
        </div>
      )}
    </main>
  );
}
