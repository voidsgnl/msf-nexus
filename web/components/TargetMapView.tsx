'use client';

import React, { useEffect, useRef, useState } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import {
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  ChevronsLeft,
  ChevronsRight,
  Copy,
  ExternalLink,
  Fingerprint,
  Folder,
  GitCompare,
  KeyRound,
  Maximize2,
  Minimize2,
  Monitor,
  Network,
  Play,
  Plus,
  Radar,
  RefreshCw,
  Route,
  ScanSearch,
  ShieldAlert,
  Terminal,
  Trash2,
  TriangleAlert,
  X,
  ZoomIn,
  ZoomOut,
  Bug,
  BarChart3,
  BadgeCheck,
} from 'lucide-react';
import { useNexus } from '@/lib/nexus-store';

const SUBNETS = ['10.0.4.0/24', '192.168.50.0/24', '172.16.10.0/24', '10.0.8.0/24'];

interface ConsoleLine {
  id: string;
  htmlType: 'prompt' | 'info' | 'success' | 'warn' | 'muted';
  prefix?: string;
  text: string;
}

export function TargetMapView() {
  const router = useRouter();
  const {
    hosts,
    addHost,
    selectedHostIp,
    setSelectedHostIp,
    modules,
    selectedModuleId,
    sessions,
    setSelectedSessionId,
    pushActivity,
    addTask,
  } = useNexus();

  const selectedHost = hosts.find((h) => h.ip === selectedHostIp) || hosts[0];
  const selectedModule = modules.find((m) => m.id === selectedModuleId) || modules[0];

  const [collapsedSubnets, setCollapsedSubnets] = useState<Record<string, boolean>>({});
  const [treeCollapsed, setTreeCollapsed] = useState(false);
  const [addTargetOpen, setAddTargetOpen] = useState(false);
  const [newIp, setNewIp] = useState('');
  const [newHostname, setNewHostname] = useState('');
  const [newSubnet, setNewSubnet] = useState('');
  const [newOs, setNewOs] = useState<'Linux' | 'Win' | 'IoT'>('Linux');

  // Topology controls
  const [scale, setScale] = useState(1);
  const [comparisonMode, setComparisonMode] = useState(false);
  const [topoFullscreen, setTopoFullscreen] = useState(false);
  const [showHostInspector, setShowHostInspector] = useState(true);
  const [showServiceScan, setShowServiceScan] = useState(true);

  // Module Configuration panel
  const [activeTab, setActiveTab] = useState<'options' | 'modules' | 'advanced' | 'dependencies'>('options');
  const [rhosts, setRhosts] = useState(selectedHost ? `${selectedHost.ip} (Selected target)` : '');
  const [rport, setRport] = useState('');
  const [payloadSession, setPayloadSession] = useState('windows/x64/session/reverse_tcp');
  const [lhost, setLhost] = useState('');
  const [lport, setLport] = useState('4444');
  const [threadsVal, setThreadsVal] = useState('4');

  // Console state
  const [consoleExpanded, setConsoleExpanded] = useState(false);
  const [consoleInput, setConsoleInput] = useState('');
  const [copiedConsole, setCopiedConsole] = useState(false);
  const [consoleLines, setConsoleLines] = useState<ConsoleLine[]>([
    { id: '0', htmlType: 'warn', prefix: '[DEMO]', text: 'Sample console transcript. No Metasploit engine is connected and no hosts have been contacted.' },
    { id: '1', htmlType: 'prompt', prefix: 'msf6 auxiliary(scanner/smb/smb_ms17_010) >', text: 'run' },
    { id: '2', htmlType: 'info', prefix: '[SAMPLE]', text: '10.0.4.112:445 - Example SMB dialect check output.' },
    { id: '3', htmlType: 'info', prefix: '[SAMPLE]', text: '10.0.4.112:445 - Example OS fingerprint: Windows Server 2019 Standard 17763.' },
    { id: '4', htmlType: 'info', prefix: '[SAMPLE]', text: '10.0.4.112:445 - Example service record for port 445.' },
    { id: '5', htmlType: 'info', prefix: '[SAMPLE]', text: 'Example session record #3 (10.0.4.5:4444 -> 10.0.4.112). No session exists on a remote host.' },
  ]);
  const [scannerLogs, setScannerLogs] = useState<string[]>([
    '[DEMO] Sample activity timeline — not live scanner output.',
    '[SAMPLE] Scanner task record for subnet 10.0.4.0/24.',
    '[SAMPLE] Example service record for 10.0.4.112:445.',
    '[SAMPLE] Example workspace state event.',
    '[SAMPLE] Example session #3 heartbeat event.',
    '[SAMPLE] Example loot index event (4 items).',
  ]);

  const consoleEndRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    consoleEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [consoleLines]);

  const appendConsole = (line: Omit<ConsoleLine, 'id'>) => {
    setConsoleLines((prev) => [...prev, { ...line, id: `${Date.now()}-${Math.random()}` }]);
  };

  const appendScannerLog = (msg: string) => {
    const now = new Date();
    const ts = now.toTimeString().slice(0, 8);
    setScannerLogs((prev) => [...prev, `${ts} ${msg}`]);
  };

  const handleSelectHost = (ip: string) => {
    setSelectedHostIp(ip);
    setRhosts(`${ip} (Selected target)`);
    setShowHostInspector(true);
    setShowServiceScan(true);
  };

  const handleAddTarget = (e: React.FormEvent) => {
    e.preventDefault();
    if (!newIp.trim()) return;
    addHost({
      ip: newIp.trim(),
      subnet: newSubnet,
      hostname: newHostname.trim() || newIp.trim(),
      os: newOs === 'Win' ? 'Windows Server 2022' : newOs === 'IoT' ? 'Embedded Linux' : 'Ubuntu 22.04 LTS',
      osShort: newOs,
      ports: newOs === 'Win' ? ['445', '3389'] : ['22', '80'],
      banners: newOs === 'Win' ? 'SMBv3 / RDP' : 'OpenSSH 9.0 / nginx',
      confidence: 90,
      status: 'Active',
      openCount: 2,
      x: 245,
      y: 135,
    });
    appendConsole({
      htmlType: 'success',
      prefix: '[+]',
      text: `Added host ${newIp.trim()} (${newHostname.trim()}) to ${newSubnet}`,
    });
    appendScannerLog(`Host ${newIp.trim()} registered in topology`);
    setAddTargetOpen(false);
  };

  const handleConsoleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const cmd = consoleInput.trim();
    if (!cmd) return;
    appendConsole({
      htmlType: 'prompt',
      prefix: `msf6 auxiliary(${selectedModule.name}) >`,
      text: cmd,
    });

    if (cmd === 'clear') {
      setConsoleLines([]);
    } else if (cmd === 'help') {
      appendConsole({
        htmlType: 'muted',
        text: 'Demo commands: help, sessions, status, run, check, clear. All data is sample data; no commands are sent to Metasploit or remote hosts.',
      });
    } else if (cmd === 'sessions') {
      appendConsole({
        htmlType: 'success',
        prefix: '[SAMPLE]',
        text: `Sample session records: ${sessions
          .filter((s) => s.status !== 'Closed')
          .map((s) => `#${s.id} (${s.ip})`)
          .join(', ')}`,
      });
    } else if (cmd === 'status') {
      appendConsole({
        htmlType: 'info',
        prefix: '[*]',
        text: `Demo mode | Metasploit engine disconnected | ${sessions.filter((s) => s.status !== 'Closed').length} sample session records`,
      });
    } else if (cmd === 'run' || cmd === 'check') {
      const targetIp = rhosts.split(' ')[0] || selectedHost.ip;
      appendConsole({
        htmlType: 'warn',
        prefix: '[DEMO]',
        text: `${cmd === 'run' ? 'Module run' : 'Target check'} requested for ${selectedModule.path} on ${targetIp}:${rport.split(' ')[0]}, but no operation was performed.`,
      });
      appendConsole({
        htmlType: 'warn',
        prefix: '[!]',
        text: 'Metasploit engine is not connected. No network traffic was sent and no target was checked.',
      });
      appendScannerLog(`Demo request recorded for ${selectedModule.name} on ${targetIp}; not executed`);
    } else {
      appendConsole({ htmlType: 'warn', prefix: '[!]', text: `Command not executed: "${cmd}". The Metasploit engine is not connected.` });
    }
    setConsoleInput('');
  };

  const handleCopyConsole = () => {
    const text = consoleLines.map((l) => `${l.prefix ? l.prefix + ' ' : ''}${l.text}`).join('\n');
    navigator.clipboard?.writeText(text);
    setCopiedConsole(true);
    window.setTimeout(() => setCopiedConsole(false), 1500);
  };

  if (!selectedHost || !selectedModule) {
    return (
      <main className="flex-1 p-gutter-md flex flex-col gap-gutter-sm bg-dark-background min-w-0">
        <div>
          <h1 className="font-headline text-headline-lg text-dark-on-surface">Target Map</h1>
          <p className="font-body text-body-sm text-dark-on-surface-variant">
            Network topology and target intelligence from the active workspace.
          </p>
        </div>
        <section className="flex-1 min-h-64 rounded-md bg-dark-surface-container-low border border-dark-outline-variant flex flex-col items-center justify-center gap-2 p-8 text-center">
          <Network className="w-8 h-8 text-dark-on-surface-variant" aria-hidden="true" />
          <h2 className="font-headline text-title-md text-dark-on-surface">No target data available</h2>
          <p className="max-w-lg font-body text-body-sm text-dark-on-surface-variant">
            This workspace has no target or module records. Target topology will appear when data is retrieved from the connected Framework.
          </p>
        </section>
      </main>
    );
  }

  return (
    <main className="flex-1 p-gutter-sm grid grid-cols-12 gap-gutter-sm bg-dark-background min-w-0">
      {/* Column 1: Targets Tree */}
      <section
        aria-label="Targets Tree"
        className={`col-span-12 lg:col-span-3 xl:col-span-2 rounded-md bg-dark-surface-container-low border border-dark-outline-variant flex flex-col overflow-hidden ${
          treeCollapsed ? 'lg:max-w-[64px]' : ''
        }`}
      >
        <header className="px-gutter-md py-gutter-sm border-b border-dark-outline-variant flex items-center justify-between gap-1">
          {!treeCollapsed && (
            <h2 className="font-headline text-title-sm text-dark-on-surface truncate">Targets Tree</h2>
          )}
          <div className="flex items-center gap-1">
            {!treeCollapsed && (
              <button
                type="button"
                aria-label="Add target"
                onClick={() => setAddTargetOpen((o) => !o)}
                className="w-6 h-6 rounded flex items-center justify-center text-dark-on-surface-variant hover:text-dark-on-surface hover:bg-dark-surface-container-high cursor-pointer"
              >
                <Plus className="w-3.5 h-3.5" aria-hidden="true" />
              </button>
            )}
            <button
              type="button"
              aria-label={treeCollapsed ? 'Expand tree' : 'Collapse tree'}
              onClick={() => setTreeCollapsed((c) => !c)}
              className="w-6 h-6 rounded flex items-center justify-center text-dark-on-surface-variant hover:text-dark-on-surface hover:bg-dark-surface-container-high cursor-pointer"
            >
              {treeCollapsed ? (
                <ChevronsRight className="w-3.5 h-3.5" aria-hidden="true" />
              ) : (
                <ChevronsLeft className="w-3.5 h-3.5" aria-hidden="true" />
              )}
            </button>
          </div>
        </header>

        {!treeCollapsed && (
          <div className="p-gutter-sm flex-1 overflow-y-auto flex flex-col gap-gutter-sm">
            {addTargetOpen && (
              <form
                onSubmit={handleAddTarget}
                className="p-2 rounded bg-dark-surface-container border border-dark-primary/40 flex flex-col gap-1.5"
              >
                <div className="font-label text-label-sm text-dark-primary">Add Target Host</div>
                <input
                  type="text"
                  value={newIp}
                  onChange={(e) => setNewIp(e.target.value)}
                  placeholder="IP Address"
                  className="rounded bg-dark-surface-container-lowest border border-dark-outline-variant px-2 py-1 font-mono text-mono-sm text-dark-on-surface outline-none focus:border-dark-primary"
                />
                <input
                  type="text"
                  value={newHostname}
                  onChange={(e) => setNewHostname(e.target.value)}
                  placeholder="Hostname"
                  className="rounded bg-dark-surface-container-lowest border border-dark-outline-variant px-2 py-1 font-mono text-mono-sm text-dark-on-surface outline-none focus:border-dark-primary"
                />
                <div className="grid grid-cols-2 gap-1">
                  <select
                    value={newSubnet}
                    onChange={(e) => setNewSubnet(e.target.value)}
                    className="rounded bg-dark-surface-container-lowest border border-dark-outline-variant px-1.5 py-1 font-mono text-mono-sm text-dark-on-surface outline-none"
                  >
                    {SUBNETS.map((s) => (
                      <option key={s} value={s}>
                        {s}
                      </option>
                    ))}
                  </select>
                  <select
                    value={newOs}
                    onChange={(e) => setNewOs(e.target.value as 'Linux' | 'Win' | 'IoT')}
                    className="rounded bg-dark-surface-container-lowest border border-dark-outline-variant px-1.5 py-1 font-label text-label-sm text-dark-on-surface outline-none"
                  >
                    <option value="Linux">Linux</option>
                    <option value="Win">Win</option>
                    <option value="IoT">IoT</option>
                  </select>
                </div>
                <div className="flex justify-end gap-1 pt-0.5">
                  <button
                    type="button"
                    onClick={() => setAddTargetOpen(false)}
                    className="px-2 py-0.5 rounded bg-dark-surface-container-high font-label text-label-sm text-dark-on-surface-variant cursor-pointer"
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    className="px-2 py-0.5 rounded bg-dark-primary-container text-dark-on-primary-container font-label text-label-sm cursor-pointer"
                  >
                    Add
                  </button>
                </div>
              </form>
            )}

            {/* Subnets Root */}
            <div className="flex items-center justify-between px-1 text-dark-on-surface-variant">
              <div className="flex items-center gap-1">
                <ChevronDown className="w-3.5 h-3.5" aria-hidden="true" />
                <Folder className="w-3.5 h-3.5" aria-hidden="true" />
                <span className="font-label text-label-md text-dark-on-surface">Subnets</span>
              </div>
              <span className="font-mono text-mono-sm tabular-nums">{hosts.length}</span>
            </div>

            {SUBNETS.map((subnet) => {
              const subnetHosts = hosts.filter((h) => h.subnet === subnet);
              const isCollapsed = !!collapsedSubnets[subnet];
              return (
                <div key={subnet} className="flex flex-col gap-1">
                  <button
                    type="button"
                    onClick={() =>
                      setCollapsedSubnets((prev) => ({ ...prev, [subnet]: !prev[subnet] }))
                    }
                    className="flex items-center justify-between px-1.5 py-1 rounded hover:bg-dark-surface-container text-left cursor-pointer"
                  >
                    <div className="flex items-center gap-1.5 min-w-0">
                      {isCollapsed ? (
                        <ChevronRight className="w-3.5 h-3.5 text-dark-on-surface-variant shrink-0" aria-hidden="true" />
                      ) : (
                        <ChevronDown className="w-3.5 h-3.5 text-dark-on-surface-variant shrink-0" aria-hidden="true" />
                      )}
                      <Network className="w-3.5 h-3.5 text-dark-primary shrink-0" aria-hidden="true" />
                      <span className="font-mono text-mono-sm text-dark-on-surface tabular-nums truncate">
                        {subnet}
                      </span>
                    </div>
                  </button>

                  {!isCollapsed && (
                    <div className="pl-3 flex flex-col gap-1">
                      {subnetHosts.map((host) => {
                        const isSelected = host.ip === selectedHostIp;
                        return (
                          <button
                            key={host.ip}
                            type="button"
                            onClick={() => handleSelectHost(host.ip)}
                            className={`w-full text-left p-gutter-xs rounded border flex flex-col gap-1 transition-colors cursor-pointer ${
                              isSelected
                                ? 'bg-dark-secondary-container border-dark-primary/60'
                                : 'border-transparent hover:bg-dark-surface-container'
                            }`}
                          >
                            <div className="flex items-center justify-between gap-1">
                              <div className="flex items-center gap-1.5 min-w-0">
                                <span
                                  className={`w-2 h-2 rounded-full shrink-0 ${
                                    isSelected
                                      ? 'bg-dark-primary'
                                      : host.hasSession
                                      ? 'bg-warning'
                                      : 'bg-success'
                                  }`}
                                />
                                <span className="font-mono text-mono-sm text-dark-on-surface tabular-nums truncate">
                                  {host.ip}
                                </span>
                              </div>
                              <span
                                className={`px-1.5 py-0.5 rounded-sm font-label text-label-sm shrink-0 ${
                                  host.osShort === 'IoT'
                                    ? 'bg-dark-surface-container-high border border-dark-outline-variant text-dark-on-surface-variant'
                                    : 'bg-success-container text-on-success-container'
                                }`}
                              >
                                {host.osShort}
                              </span>
                            </div>

                            <div
                              className={`flex items-center gap-2 pl-3.5 font-label text-label-sm ${
                                isSelected ? 'text-dark-on-secondary-container' : 'text-dark-on-surface-variant'
                              }`}
                            >
                              <span>{host.ports[0] ? `Port ${host.ports[0]}` : host.osShort}</span>
                              <span>{host.ports.length} open</span>
                            </div>

                            {host.tags && host.tags.length > 0 && (
                              <div className="flex items-center gap-1 pl-3.5 flex-wrap">
                                {host.tags.map((tag) => (
                                  <span
                                    key={tag}
                                    className="px-1.5 py-0.5 rounded-sm bg-dark-surface-container-high border border-dark-outline-variant font-mono text-mono-sm text-dark-on-surface-variant"
                                  >
                                    {tag}
                                  </span>
                                ))}
                              </div>
                            )}

                            {host.hasSession && (
                              <div className="pl-3.5">
                                <span className="inline-flex px-1.5 py-0.5 rounded-sm bg-warning-container text-on-warning-container font-label text-label-sm">
                                  Session Active
                                </span>
                              </div>
                            )}
                          </button>
                        );
                      })}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* Center Columns: Topology + Module Config on top, msfconsole on bottom */}
      <div className="col-span-12 lg:col-span-6 xl:col-span-7 flex flex-col gap-gutter-sm min-w-0">
        {/* Top Split: Topology View & Module Config */}
        <div className="grid grid-cols-1 xl:grid-cols-2 gap-gutter-sm flex-1 min-h-0">
          {/* Network & Host Topology View */}
          <section
            aria-label="Network and Host Topology View"
            className={`rounded-md bg-dark-surface-container-low border border-dark-outline-variant flex flex-col overflow-hidden min-h-[420px] ${
              topoFullscreen ? 'xl:col-span-2' : ''
            }`}
          >
            <header className="px-gutter-sm py-gutter-sm border-b border-dark-outline-variant flex items-center justify-between gap-gutter-xs">
              <div className="flex items-center gap-1.5 min-w-0">
                <Network className="w-4 h-4 text-dark-primary shrink-0" aria-hidden="true" />
                <h2 className="font-headline text-label-md text-dark-on-surface truncate">
                  Network &amp; Host Topology View
                </h2>
              </div>
              <div className="flex items-center gap-1 shrink-0">
                <button
                  type="button"
                  onClick={() => setComparisonMode((m) => !m)}
                  className={`inline-flex items-center gap-1 px-2 py-0.5 rounded border text-label-sm transition-colors cursor-pointer ${
                    comparisonMode
                      ? 'bg-dark-secondary-container border-dark-primary text-dark-primary'
                      : 'bg-dark-surface-container border-dark-outline-variant text-dark-on-surface hover:border-dark-primary'
                  }`}
                >
                  <GitCompare className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Comparison</span>
                </button>
                <button
                  type="button"
                  aria-label="Refresh topology"
                  onClick={() => {
                    setShowHostInspector(true);
                    setShowServiceScan(true);
                    appendScannerLog('Topology graph refreshed');
                  }}
                  className="w-6 h-6 rounded flex items-center justify-center text-dark-on-surface-variant hover:text-dark-on-surface hover:bg-dark-surface-container-high cursor-pointer"
                >
                  <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
                </button>
                <button
                  type="button"
                  aria-label="Fullscreen topology"
                  onClick={() => setTopoFullscreen((f) => !f)}
                  className="w-6 h-6 rounded flex items-center justify-center text-dark-on-surface-variant hover:text-dark-on-surface hover:bg-dark-surface-container-high cursor-pointer"
                >
                  {topoFullscreen ? (
                    <Minimize2 className="w-3.5 h-3.5" aria-hidden="true" />
                  ) : (
                    <Maximize2 className="w-3.5 h-3.5" aria-hidden="true" />
                  )}
                </button>
              </div>
            </header>

            <div className="relative flex-1 bg-dark-surface-container-lowest overflow-hidden min-h-[360px]">
              {/* Zoom Controls */}
              <div className="absolute top-2.5 left-2.5 z-10 flex flex-col rounded bg-dark-surface-container border border-dark-outline-variant divide-y divide-dark-outline-variant">
                <button
                  type="button"
                  aria-label="Zoom in"
                  onClick={() => setScale((s) => Math.min(1.5, Number((s + 0.15).toFixed(2))))}
                  className="w-7 h-7 flex items-center justify-center text-dark-on-surface-variant hover:text-dark-on-surface hover:bg-dark-surface-container-high cursor-pointer"
                >
                  <ZoomIn className="w-3.5 h-3.5" aria-hidden="true" />
                </button>
                <button
                  type="button"
                  aria-label="Zoom out"
                  onClick={() => setScale((s) => Math.max(0.75, Number((s - 0.15).toFixed(2))))}
                  className="w-7 h-7 flex items-center justify-center text-dark-on-surface-variant hover:text-dark-on-surface hover:bg-dark-surface-container-high cursor-pointer"
                >
                  <ZoomOut className="w-3.5 h-3.5" aria-hidden="true" />
                </button>
                <button
                  type="button"
                  aria-label="Fit graph"
                  onClick={() => setScale(1)}
                  className="w-7 h-7 flex items-center justify-center text-dark-on-surface-variant hover:text-dark-on-surface hover:bg-dark-surface-container-high cursor-pointer"
                >
                  <ScanSearch className="w-3.5 h-3.5" aria-hidden="true" />
                </button>
              </div>

              {/* SVG Node-Link Topology */}
              <svg
                viewBox="0 0 460 390"
                className="w-full h-full transition-transform duration-150"
                style={{ transform: `scale(${scale})`, transformOrigin: 'center' }}
              >
                <defs>
                  <pattern id="topo-grid" width="20" height="20" patternUnits="userSpaceOnUse">
                    <circle cx="10" cy="10" r="0.8" fill="var(--nexus-outline-variant)" opacity="0.7" />
                  </pattern>
                  <radialGradient id="hub-glow" cx="50%" cy="50%" r="50%">
                    <stop offset="0%" stopColor="var(--nexus-primary-container)" stopOpacity="0.35" />
                    <stop offset="100%" stopColor="var(--nexus-primary-container)" stopOpacity="0" />
                  </radialGradient>
                </defs>
                <rect width="460" height="390" fill="url(#topo-grid)" />

                {/* Links from pivot hub */}
                <g
                  stroke={comparisonMode ? 'var(--nexus-primary-container)' : 'var(--nexus-outline-variant)'}
                  strokeWidth={comparisonMode ? '1.8' : '1.4'}
                  strokeDasharray={comparisonMode ? '4 3' : undefined}
                >
                  {hosts
                    .filter((h) => h.ip !== '10.0.4.112')
                    .map((h) => (
                      <line key={`link-${h.ip}`} x1="175" y1="190" x2={h.x} y2={h.y} />
                    ))}
                  <line x1="105" y1="115" x2="80" y2="180" />
                  <line x1="120" y1="275" x2="100" y2="325" />
                </g>

                {/* Active link highlight to selected node */}
                {selectedHost && selectedHost.ip !== '10.0.4.112' && (
                  <line
                    x1="175"
                    y1="190"
                    x2={selectedHost.x}
                    y2={selectedHost.y}
                    stroke="var(--nexus-primary-container)"
                    strokeWidth="1.8"
                    opacity="0.85"
                  />
                )}

                {/* Host Nodes */}
                {hosts.map((host) => {
                  const isSelected = host.ip === selectedHostIp;
                  const nodeStroke = isSelected
                    ? 'var(--nexus-primary-container)'
                    : host.hasSession
                    ? 'var(--nexus-success)'
                    : 'var(--nexus-outline)';
                  return (
                    <g
                      key={host.ip}
                      transform={`translate(${host.x},${host.y})`}
                      onClick={() => handleSelectHost(host.ip)}
                      className="cursor-pointer"
                    >
                      {isSelected && (
                        <>
                          <circle r="28" fill="url(#hub-glow)" />
                          <circle r="21" fill="none" stroke="var(--nexus-primary-container)" strokeWidth="1" opacity="0.45" />
                        </>
                      )}
                      <circle
                        r={isSelected ? 16 : 13}
                        fill={isSelected ? 'var(--nexus-secondary-container)' : 'var(--nexus-surface-container)'}
                        stroke={nodeStroke}
                        strokeWidth={isSelected ? 2 : 1.5}
                      />
                      {/* Monitor icon glyph inside node */}
                      <rect
                        x={isSelected ? -6.5 : -5}
                        y={isSelected ? -5.5 : -4.5}
                        width={isSelected ? 13 : 10}
                        height={isSelected ? 8.5 : 6.5}
                        rx="1.2"
                        fill="none"
                        stroke={isSelected ? 'var(--nexus-primary)' : 'var(--nexus-on-surface-variant)'}
                        strokeWidth="1.2"
                      />
                      <line
                        x1={isSelected ? -3 : -2.5}
                        y1={isSelected ? 5 : 4}
                        x2={isSelected ? 3 : 2.5}
                        y2={isSelected ? 5 : 4}
                        stroke={isSelected ? 'var(--nexus-primary)' : 'var(--nexus-on-surface-variant)'}
                        strokeWidth="1.2"
                      />
                      <text
                        y={isSelected ? 30 : 24}
                        fontFamily="var(--font-red-hat-mono), monospace"
                        fontSize={isSelected ? 10 : 9}
                        fontWeight={isSelected ? 600 : 400}
                        fill={isSelected ? 'var(--nexus-on-surface)' : 'var(--nexus-on-surface-variant)'}
                        textAnchor="middle"
                      >
                        {host.ip}
                      </text>
                    </g>
                  );
                })}
              </svg>

              {/* Floating Host Inspector Card */}
              {showHostInspector && (
                <article className="absolute top-3 right-3 w-64 rounded-md bg-dark-surface-container-high border border-dark-outline-variant p-gutter-md flex flex-col gap-gutter-sm z-10">
                  <header className="flex items-center justify-between gap-gutter-xs">
                    <div className="flex items-center gap-1.5 min-w-0">
                      <Monitor className="w-4 h-4 text-dark-primary shrink-0" aria-hidden="true" />
                      <h3 className="font-mono text-title-sm text-dark-on-surface tabular-nums truncate">
                        {selectedHost.ip} ({selectedHost.hostname})
                      </h3>
                    </div>
                    <button
                      type="button"
                      aria-label="Close inspector"
                      onClick={() => setShowHostInspector(false)}
                      className="text-dark-on-surface-variant hover:text-dark-on-surface cursor-pointer"
                    >
                      <X className="w-3.5 h-3.5" aria-hidden="true" />
                    </button>
                  </header>
                  <div className="grid grid-cols-2 gap-y-1 text-body-sm">
                    <span className="text-dark-on-surface-variant">OS:</span>
                    <span className="text-dark-on-surface truncate">{selectedHost.os}</span>
                    <span className="text-dark-on-surface-variant">Hostname:</span>
                    <span className="font-mono text-mono-sm text-dark-on-surface truncate">{selectedHost.hostname}</span>
                    <span className="text-dark-on-surface-variant">Directive:</span>
                    <span className="text-dark-on-surface">Active network graph</span>
                  </div>
                  <div className="flex flex-col gap-1 pt-1 border-t border-dark-outline-variant">
                    <span className="font-label text-label-sm text-dark-on-surface-variant">Detected Services</span>
                    <div className="flex flex-wrap gap-1.5">
                      {selectedHost.ports.map((p) => (
                        <span
                          key={p}
                          className="inline-flex items-center px-2 py-0.5 rounded-sm bg-success-container text-on-success-container font-mono text-mono-sm tabular-nums"
                        >
                          {p}
                        </span>
                      ))}
                    </div>
                  </div>
                </article>
              )}

              {/* Floating Service Scan Card */}
              {showServiceScan && (
                <article className="hidden sm:flex absolute bottom-3 right-3 w-64 rounded-md bg-dark-surface-container-high border border-dark-outline-variant p-gutter-md flex-col gap-gutter-sm z-10">
                  <header className="flex items-center justify-between gap-gutter-xs">
                    <div className="flex items-center gap-1.5">
                      <Radar className="w-4 h-4 text-dark-primary" aria-hidden="true" />
                      <h3 className="font-title text-title-sm text-dark-on-surface">Service scan</h3>
                    </div>
                    <button
                      type="button"
                      aria-label="Close service scan"
                      onClick={() => setShowServiceScan(false)}
                      className="text-dark-on-surface-variant hover:text-dark-on-surface cursor-pointer"
                    >
                      <X className="w-3.5 h-3.5" aria-hidden="true" />
                    </button>
                  </header>
                  <div className="p-gutter-sm rounded bg-dark-surface-container border border-dark-outline-variant flex flex-col gap-0.5">
                    <span className="font-label text-label-md text-dark-on-surface-variant">Sample banner data</span>
                    <span className="font-mono text-mono-sm text-dark-on-surface-variant truncate">
                      {selectedHost.banners}
                    </span>
                  </div>
                  <div className="flex flex-col gap-1">
                    <div className="flex items-center gap-1 text-dark-on-surface">
                      <Terminal className="w-3.5 h-3.5 text-dark-primary" aria-hidden="true" />
                      <span className="font-label text-label-sm">Nmap scan</span>
                    </div>
                    <div className="p-gutter-xs rounded bg-dark-surface-container-lowest border border-dark-outline-variant font-mono text-mono-sm text-dark-on-surface-variant leading-tight">
                      <div>db_nmap -sV -O -p- {selectedHost.ip}</div>
                      <div>[SAMPLE] PORT {selectedHost.ports[0] || '80'}/tcp open</div>
                    </div>
                  </div>
                </article>
              )}
            </div>
          </section>

          {/* Module Configuration Panel */}
          {!topoFullscreen && (
            <section
              aria-label="Module Configuration"
              className="rounded-md bg-dark-surface-container-low border border-dark-outline-variant flex flex-col overflow-hidden min-h-[420px]"
            >
              <header className="px-gutter-md py-gutter-sm border-b border-dark-outline-variant flex items-center justify-between gap-gutter-sm">
                <div className="flex items-center gap-gutter-xs min-w-0">
                  <ShieldAlert className="w-4 h-4 text-warning shrink-0" aria-hidden="true" />
                  <h2 className="font-mono text-mono-md text-dark-on-surface truncate">
                    Module: <span className="text-dark-primary">{selectedModule.path}</span>
                  </h2>
                </div>
                <div className="flex items-center gap-1 shrink-0">
                  <Link
                    href="/modules"
                    aria-label="Open module in browser"
                    className="w-6 h-6 rounded flex items-center justify-center text-dark-on-surface-variant hover:text-dark-on-surface hover:bg-dark-surface-container-high"
                  >
                    <ExternalLink className="w-3.5 h-3.5" aria-hidden="true" />
                  </Link>
                </div>
              </header>

              {/* Tabs */}
              <div
                role="tablist"
                aria-label="Module sections"
                className="px-gutter-md border-b border-dark-outline-variant flex items-center gap-gutter-lg overflow-x-auto"
              >
                {(['options', 'modules', 'advanced', 'dependencies'] as const).map((tab) => (
                  <button
                    key={tab}
                    type="button"
                    role="tab"
                    aria-selected={activeTab === tab}
                    onClick={() => setActiveTab(tab)}
                    className={`py-gutter-sm border-b-2 font-label text-label-md capitalize whitespace-nowrap cursor-pointer transition-colors ${
                      activeTab === tab
                        ? 'border-dark-primary text-dark-primary'
                        : 'border-transparent text-dark-on-surface-variant hover:text-dark-on-surface'
                    }`}
                  >
                    {tab}
                  </button>
                ))}
              </div>

              {/* Tab Panels */}
              <div className="p-gutter-md flex-1 flex flex-col justify-between gap-gutter-md overflow-y-auto">
                {activeTab === 'options' && (
                  <div className="flex flex-col gap-gutter-md">
                    <div className="flex flex-col gap-gutter-sm">
                      <h3 className="font-title text-title-sm text-dark-on-surface">Options</h3>

                      <div className="grid grid-cols-12 gap-gutter-sm items-center text-label-sm text-dark-on-surface-variant pb-1 border-b border-dark-outline-variant">
                        <span className="col-span-3">Parameter</span>
                        <span className="col-span-9">Value</span>
                      </div>

                      <div className="grid grid-cols-12 gap-gutter-sm items-center">
                        <label htmlFor="opt-rhosts" className="col-span-3 font-mono text-mono-sm text-dark-on-surface">
                          RHOSTS
                        </label>
                        <div className="col-span-9 flex items-center gap-1.5">
                          <input
                            id="opt-rhosts"
                            type="text"
                            value={rhosts}
                            onChange={(e) => setRhosts(e.target.value)}
                            className="w-full rounded bg-dark-surface-container-lowest border border-dark-outline-variant px-gutter-sm py-1 font-mono text-mono-sm text-dark-on-surface focus:border-dark-primary outline-none"
                          />
                          <button
                            type="button"
                            aria-label="Clear RHOSTS"
                            onClick={() => setRhosts('')}
                            className="w-6 h-6 rounded flex items-center justify-center text-dark-error hover:bg-dark-surface-container-high shrink-0 cursor-pointer"
                          >
                            <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                          </button>
                        </div>
                      </div>

                      <div className="grid grid-cols-12 gap-gutter-sm items-center">
                        <label htmlFor="opt-rport" className="col-span-3 font-mono text-mono-sm text-dark-on-surface">
                          RPORT
                        </label>
                        <div className="col-span-9 flex items-center gap-1.5">
                          <input
                            id="opt-rport"
                            type="text"
                            value={rport}
                            onChange={(e) => setRport(e.target.value)}
                            className="w-full rounded bg-dark-surface-container-lowest border border-dark-outline-variant px-gutter-sm py-1 font-mono text-mono-sm text-dark-on-surface focus:border-dark-primary outline-none"
                          />
                          <button
                            type="button"
                            aria-label="Reset RPORT"
                            onClick={() => setRport('445 (SMB)')}
                            className="w-6 h-6 rounded flex items-center justify-center text-dark-on-surface-variant hover:text-dark-on-surface hover:bg-dark-surface-container-high shrink-0 cursor-pointer"
                          >
                            <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
                          </button>
                        </div>
                      </div>

                      <div className="grid grid-cols-12 gap-gutter-sm items-center">
                        <label htmlFor="opt-payload" className="col-span-3 font-mono text-mono-sm text-dark-on-surface">
                          SESSION
                        </label>
                        <div className="col-span-9 flex items-center gap-1.5">
                          <select
                            id="opt-payload"
                            value={payloadSession}
                            onChange={(e) => setPayloadSession(e.target.value)}
                            className="w-full rounded bg-dark-surface-container-lowest border border-dark-outline-variant px-gutter-sm py-1 font-mono text-mono-sm text-dark-on-surface focus:border-dark-primary outline-none"
                          >
                            <option value="windows/x64/session/reverse_tcp">windows/x64/session/reverse_tcp</option>
                            <option value="windows/x64/shell/bind_tcp">windows/x64/shell/bind_tcp</option>
                            <option value="generic/shell_reverse_tcp">generic/shell_reverse_tcp</option>
                          </select>
                          <button
                            type="button"
                            aria-label="Reset SESSION"
                            onClick={() => setPayloadSession('windows/x64/session/reverse_tcp')}
                            className="w-6 h-6 rounded flex items-center justify-center text-dark-on-surface-variant hover:text-dark-on-surface hover:bg-dark-surface-container-high shrink-0 cursor-pointer"
                          >
                            <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
                          </button>
                        </div>
                      </div>

                      <div className="grid grid-cols-12 gap-gutter-sm items-center">
                        <label htmlFor="opt-lhost" className="col-span-3 font-mono text-mono-sm text-dark-on-surface">
                          LHOST
                        </label>
                        <div className="col-span-9 flex items-center gap-1.5">
                          <input
                            id="opt-lhost"
                            type="text"
                            value={lhost}
                            onChange={(e) => setLhost(e.target.value)}
                            className="w-full rounded bg-dark-surface-container-lowest border border-dark-outline-variant px-gutter-sm py-1 font-mono text-mono-sm text-dark-on-surface focus:border-dark-primary outline-none"
                          />
                          <span className="w-6 shrink-0" />
                        </div>
                      </div>

                      <div className="grid grid-cols-12 gap-gutter-sm items-center">
                        <label htmlFor="opt-lport" className="col-span-3 font-mono text-mono-sm text-dark-on-surface">
                          LPORT
                        </label>
                        <div className="col-span-9 flex items-center gap-1.5">
                          <input
                            id="opt-lport"
                            type="text"
                            value={lport}
                            onChange={(e) => setLport(e.target.value)}
                            className="w-full rounded bg-dark-surface-container-lowest border border-dark-outline-variant px-gutter-sm py-1 font-mono text-mono-sm text-dark-on-surface tabular-nums focus:border-dark-primary outline-none"
                          />
                          <span className="w-6 shrink-0" />
                        </div>
                      </div>
                    </div>

                    <div className="flex flex-col gap-gutter-sm">
                      <h3 className="font-title text-title-sm text-dark-on-surface">Safety &amp; Configuration</h3>
                      <div className="rounded bg-dark-surface-container border border-dark-outline-variant p-gutter-sm flex flex-col gap-gutter-xs">
                        <div className="flex items-center gap-gutter-xs text-warning">
                          <TriangleAlert className="w-4 h-4 shrink-0" aria-hidden="true" />
                          <span className="font-body text-body-sm">
                            OPSEC Noise: <strong className="font-semibold">LOW-MEDIUM</strong> (Targeted Check)
                          </span>
                        </div>
                        <div className="flex items-center gap-gutter-xs text-success">
                          <CheckCircle2 className="w-4 h-4 shrink-0" aria-hidden="true" />
                          <span className="font-body text-body-sm">
                            Check Feature: <span className="text-dark-on-surface">Supported (Verification Ready)</span>
                          </span>
                        </div>
                      </div>
                    </div>
                  </div>
                )}

                {activeTab === 'modules' && (
                  <div className="flex flex-col gap-gutter-sm">
                    <h3 className="font-title text-title-sm text-dark-on-surface">Related SMB Audit Modules</h3>
                    <div className="rounded bg-dark-surface-container border border-dark-outline-variant divide-y divide-dark-outline-variant font-mono text-mono-sm">
                      {modules.slice(0, 4).map((m) => (
                        <Link
                          key={m.id}
                          href="/modules"
                          className="p-gutter-sm flex items-center justify-between hover:bg-dark-surface-container-high"
                        >
                          <span className="text-dark-primary truncate">{m.path}</span>
                          <span className="text-success shrink-0">{m.rank}</span>
                        </Link>
                      ))}
                    </div>
                  </div>
                )}

                {activeTab === 'advanced' && (
                  <div className="flex flex-col gap-gutter-sm">
                    <h3 className="font-title text-title-sm text-dark-on-surface">Advanced Timeout &amp; Threading</h3>
                    <div className="grid grid-cols-2 gap-gutter-sm font-mono text-mono-sm">
                      <label className="p-gutter-sm rounded bg-dark-surface-container border border-dark-outline-variant flex flex-col gap-1">
                        <span className="text-dark-on-surface-variant">THREADS</span>
                        <input
                          type="number"
                          min={1}
                          max={32}
                          value={threadsVal}
                          onChange={(e) => setThreadsVal(e.target.value)}
                          className="rounded bg-dark-surface-container-lowest border border-dark-outline-variant px-2 py-1 text-dark-on-surface"
                        />
                      </label>
                      <div className="p-gutter-sm rounded bg-dark-surface-container border border-dark-outline-variant flex flex-col justify-center">
                        <span className="text-dark-on-surface-variant">ConnectTimeout</span>
                        <span className="text-dark-on-surface mt-1">10s (Safe Mode)</span>
                      </div>
                    </div>
                  </div>
                )}

                {activeTab === 'dependencies' && (
                  <div className="flex flex-col gap-gutter-sm">
                    <h3 className="font-title text-title-sm text-dark-on-surface">Module Dependencies</h3>
                    <p className="text-body-sm text-dark-on-surface-variant">
                      Requires active <span className="font-mono text-dark-on-surface">msfrpcd</span> worker and TCP reachability on port {rport.split(' ')[0]}.
                    </p>
                  </div>
                )}

                {/* Bottom Action Row */}
                <div className="pt-gutter-sm border-t border-dark-outline-variant flex flex-wrap items-center justify-between gap-1.5">
                  <button
                    type="button"
                    onClick={() => {
                      const ip = rhosts.trim().split(' ')[0] || selectedHost.ip;
                      const port = Number(rport.split(' ')[0]);
                      const valid = Boolean(ip) && Number.isInteger(port) && port >= 1 && port <= 65535;
                      appendConsole({
                        htmlType: valid ? 'info' : 'warn',
                        prefix: valid ? '[LOCAL]' : '[!]',
                        text: valid
                          ? `Local configuration check passed for ${ip}:${port}. No network check was performed.`
                          : 'Invalid target or port. Enter a target and a port between 1 and 65535.',
                      });
                    }}
                    className="inline-flex items-center justify-center gap-1 px-2 py-1.5 rounded bg-dark-surface-container-high border border-dark-outline-variant text-dark-on-surface font-label text-label-sm hover:bg-dark-surface-bright cursor-pointer whitespace-nowrap"
                  >
                    <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Dry Run / Check</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      const target = rhosts.trim().split(' ')[0];
                      const targetPort = Number(rport.split(' ')[0]);
                      const localHost = lhost.trim().split(' ')[0];
                      const localPort = Number(lport);
                      const valid = Boolean(target && localHost) &&
                        Number.isInteger(targetPort) && targetPort >= 1 && targetPort <= 65535 &&
                        Number.isInteger(localPort) && localPort >= 1 && localPort <= 65535;
                      appendConsole({
                        htmlType: valid ? 'info' : 'warn',
                        prefix: valid ? '[LOCAL]' : '[!]',
                        text: valid
                          ? 'Required options are present and ports are in range. This is local form validation only; no engine check was made.'
                          : 'One or more required options are missing or invalid. Check RHOSTS, RPORT, LHOST and LPORT.',
                      });
                    }}
                    className="inline-flex items-center justify-center gap-1 px-2 py-1.5 rounded bg-dark-surface-container-high border border-dark-outline-variant text-dark-on-surface font-label text-label-sm hover:bg-dark-surface-bright cursor-pointer whitespace-nowrap"
                  >
                    <BadgeCheck className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Verify Options</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      const ip = rhosts.trim().split(' ')[0] || selectedHost.ip;
                      const port = Number(rport.split(' ')[0]);
                      if (!ip || !Number.isInteger(port) || port < 1 || port > 65535) {
                        appendConsole({ htmlType: 'warn', prefix: '[!]', text: 'Enter a target and a valid port (1–65535) before queueing this demo request.' });
                        return;
                      }
                      const taskId = addTask({
                        name: selectedModule.path,
                        command: `use ${selectedModule.path}; set RHOSTS ${ip}; set RPORT ${port}; run`,
                        scope: ip,
                        priority: 'Normal',
                        progress: 0,
                        status: 'Queued',
                        summary: 'Demo request queued locally; awaiting Metasploit engine integration.',
                        ipsScanned: '—',
                        portsFound: '—',
                        workers: 1,
                      });
                      appendConsole({
                        htmlType: 'warn',
                        prefix: '[DEMO]',
                        text: `Request #${taskId} queued for ${selectedModule.name} on ${ip}:${port}. No module was executed and no network traffic was sent.`,
                      });
                      appendScannerLog(`Demo request #${taskId} queued for ${selectedModule.name}; not executed`);
                      pushActivity({
                        tag: '[*]',
                        tone: 'primary',
                        text: `Demo request #${taskId} queued for ${selectedModule.name}; no engine connected.`,
                      });
                    }}
                    className="inline-flex items-center justify-center gap-1 px-2.5 py-1.5 rounded bg-dark-primary-container text-dark-on-primary-container font-label text-label-sm hover:brightness-110 cursor-pointer whitespace-nowrap"
                  >
                    <Play className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Queue Demo Check</span>
                  </button>
                </div>
              </div>
            </section>
          )}
        </div>

        {/* Bottom Panel: Metasploit console output */}
        <section
          aria-label="Metasploit console output"
          className={`${
            consoleExpanded ? 'h-80' : 'h-56'
          } rounded-md bg-dark-surface-container-low border border-dark-outline-variant flex flex-col overflow-hidden shrink-0 transition-all`}
        >
          <header className="px-gutter-md py-gutter-xs border-b border-dark-outline-variant flex items-center justify-between">
            <div className="flex items-center gap-gutter-xs">
              <Terminal className="w-4 h-4 text-dark-primary" aria-hidden="true" />
              <h2 className="font-mono text-mono-md text-dark-on-surface">Metasploit Console · Engine Disconnected</h2>
            </div>
            <div className="flex items-center gap-1">
              <button
                type="button"
                aria-label="Copy console output"
                onClick={handleCopyConsole}
                className="px-1.5 h-6 rounded flex items-center gap-1 text-dark-on-surface-variant hover:text-dark-on-surface hover:bg-dark-surface-container-high cursor-pointer font-label text-label-sm"
              >
                <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                {copiedConsole && <span className="text-success">Copied</span>}
              </button>
              <button
                type="button"
                aria-label="Expand console"
                onClick={() => setConsoleExpanded((e) => !e)}
                className="w-6 h-6 rounded flex items-center justify-center text-dark-on-surface-variant hover:text-dark-on-surface hover:bg-dark-surface-container-high cursor-pointer"
              >
                {consoleExpanded ? (
                  <Minimize2 className="w-3.5 h-3.5" aria-hidden="true" />
                ) : (
                  <Maximize2 className="w-3.5 h-3.5" aria-hidden="true" />
                )}
              </button>
            </div>
          </header>

          <div className="flex-1 grid grid-cols-12 min-h-0 bg-dark-surface-container-lowest">
            <div className="col-span-12 md:col-span-7 border-b md:border-b-0 md:border-r border-dark-outline-variant p-gutter-sm flex flex-col justify-between min-h-0">
              <div className="flex-1 overflow-y-auto font-mono text-mono-sm leading-relaxed space-y-0.5 pr-1">
                {consoleLines.map((line) => (
                  <div
                    key={line.id}
                    className={
                      line.htmlType === 'success'
                        ? 'text-success'
                        : line.htmlType === 'warn'
                        ? 'text-warning'
                        : line.htmlType === 'prompt'
                        ? 'text-dark-on-surface'
                        : 'text-dark-on-surface-variant'
                    }
                  >
                    {line.prefix && (
                      <span
                        className={
                          line.htmlType === 'success'
                            ? 'text-success mr-1'
                            : line.htmlType === 'prompt'
                            ? 'text-dark-primary mr-1'
                            : 'text-dark-primary mr-1'
                        }
                      >
                        {line.prefix}
                      </span>
                    )}
                    <span>{line.text}</span>
                  </div>
                ))}
                <div ref={consoleEndRef} />
              </div>
              <form
                onSubmit={handleConsoleSubmit}
                className="pt-1 flex items-center gap-1.5 border-t border-dark-outline-variant/60"
              >
                <span className="font-mono text-mono-sm text-dark-on-surface shrink-0">
                  msf6 <span className="text-dark-primary">auxiliary({selectedModule.name})</span> &gt;
                </span>
                <input
                  type="text"
                  value={consoleInput}
                  onChange={(e) => setConsoleInput(e.target.value)}
                  placeholder="Type help, sessions, status, or clear..."
                  className="flex-1 bg-transparent border-none p-0 font-mono text-mono-sm text-dark-on-surface placeholder:text-dark-on-surface-variant focus:ring-0 outline-none"
                />
              </form>
            </div>

            <div className="col-span-12 md:col-span-5 p-gutter-sm overflow-y-auto font-mono text-mono-sm text-dark-on-surface-variant space-y-1 tabular-nums">
              {scannerLogs.map((log, i) => {
                const [ts, ...rest] = log.split(' ');
                return (
                  <div key={`${ts}-${i}`}>
                    <span className="text-dark-primary">{ts}</span> {rest.join(' ')}
                  </div>
                );
              })}
            </div>
          </div>
        </section>
      </div>

      {/* Column 4: Active Sessions + Loot & Credentials */}
      <aside aria-label="Sessions and Loot" className="col-span-12 lg:col-span-3 flex flex-col gap-gutter-sm min-w-0">
        {/* Active Sessions */}
        <section
          aria-label="Active Sessions"
          className="rounded-md bg-dark-surface-container-low border border-dark-outline-variant flex flex-col overflow-hidden"
        >
          <header className="px-gutter-md py-gutter-sm border-b border-dark-outline-variant flex items-center justify-between">
            <div className="flex items-center gap-gutter-xs">
              <Terminal className="w-4 h-4 text-dark-primary" aria-hidden="true" />
              <h2 className="font-headline text-title-sm text-dark-on-surface">Active Sessions</h2>
            </div>
            <Link href="/sessions" className="font-label text-label-sm text-dark-primary hover:underline">
              View All
            </Link>
          </header>

          <div className="p-gutter-sm flex flex-col gap-gutter-sm">
            {sessions.slice(0, 2).map((sess) => (
              <article
                key={sess.id}
                className="rounded-md bg-dark-surface-container border border-dark-outline-variant p-gutter-sm flex flex-col gap-gutter-xs"
              >
                <header className="flex items-center justify-between">
                  <span className="font-label text-label-md text-dark-on-surface-variant">
                    Session ID <span className="font-mono text-dark-on-surface tabular-nums">{sess.ip}</span>
                  </span>
                  <span className="px-1.5 py-0.5 rounded-sm bg-success-container text-on-success-container font-label text-label-sm">
                    {sess.osShort}
                  </span>
                </header>
                <div className="grid grid-cols-3 gap-y-0.5 text-body-sm">
                  <span className="text-dark-on-surface-variant">Host</span>
                  <span className="col-span-2 font-mono text-mono-sm text-dark-on-surface truncate">
                    {sess.hostname}
                  </span>
                  <span className="text-dark-on-surface-variant">Type</span>
                  <span className="col-span-2 text-dark-on-surface">{sess.sessionType}</span>
                  <span className="text-dark-on-surface-variant">User</span>
                  <span className="col-span-2 font-mono text-mono-sm text-dark-on-surface truncate">{sess.user}</span>
                </div>
                <footer className="pt-1 flex flex-wrap gap-1">
                  {[
                    { label: 'Shell', icon: Terminal },
                    { label: 'Interact', icon: RefreshCw },
                    { label: 'Inspect', icon: ScanSearch },
                    { label: 'Pivot', icon: Route },
                    { label: 'Files', icon: Folder },
                  ].map((act) => {
                    const Icon = act.icon;
                    return (
                      <button
                        key={act.label}
                        type="button"
                        onClick={() => {
                          setSelectedSessionId(sess.id);
                          router.push('/sessions');
                        }}
                        className="inline-flex items-center gap-1 px-2 py-0.5 rounded-sm bg-dark-surface-container-high border border-dark-outline-variant text-dark-on-surface font-label text-label-sm hover:border-dark-primary hover:text-dark-primary cursor-pointer"
                      >
                        <Icon className="w-3 h-3 text-dark-primary" aria-hidden="true" />
                        <span>{act.label}</span>
                      </button>
                    );
                  })}
                </footer>
              </article>
            ))}
          </div>
        </section>

        {/* Loot & Credentials */}
        <section
          aria-label="Loot and Credentials"
          className="flex-1 rounded-md bg-dark-surface-container-low border border-dark-outline-variant flex flex-col overflow-hidden"
        >
          <header className="px-gutter-md py-gutter-sm border-b border-dark-outline-variant flex items-center justify-between">
            <div className="flex items-center gap-gutter-xs">
              <KeyRound className="w-4 h-4 text-warning" aria-hidden="true" />
              <h2 className="font-headline text-title-sm text-dark-on-surface">Loot &amp; Credentials</h2>
            </div>
            <Link href="/loot" className="font-label text-label-sm text-dark-primary hover:underline">
              Vault
            </Link>
          </header>

          <div className="p-gutter-sm flex-1 overflow-y-auto flex flex-col gap-gutter-xs">
            {[
              { title: 'Extracted Hashes', sub: '6282-8696-684886d37f1b0', icon: Fingerprint, color: 'text-dark-primary', href: '/loot' },
              { title: 'Extracted Hash', sub: '2383d6314-88238969f7c90', icon: BadgeCheck, color: 'text-dark-primary', href: '/loot' },
              { title: 'SSH Keys', sub: '4288a60a-122f-93d363e67', icon: KeyRound, color: 'text-warning', href: '/loot' },
              { title: 'API Tokens', sub: '1660f-5863-168880e166965', icon: KeyRound, color: 'text-warning', href: '/loot' },
              { title: 'Findings', sub: 'Discovered findings (6)', icon: Bug, color: 'text-dark-error', href: '/vulnerabilities' },
              { title: 'Evaluate', sub: 'Posture assessment', icon: BarChart3, color: 'text-dark-primary', href: '/recon' },
            ].map((item) => {
              const Icon = item.icon;
              return (
                <button
                  key={item.title}
                  type="button"
                  onClick={() => router.push(item.href)}
                  className="w-full text-left rounded bg-dark-surface-container border border-dark-outline-variant px-gutter-sm py-gutter-xs flex items-center justify-between hover:border-dark-primary transition-colors cursor-pointer"
                >
                  <div className="flex items-center gap-gutter-sm min-w-0">
                    <Icon className={`w-4 h-4 shrink-0 ${item.color}`} aria-hidden="true" />
                    <div className="flex flex-col min-w-0">
                      <span className="font-title text-title-sm text-dark-on-surface">{item.title}</span>
                      <span className="font-mono text-mono-sm text-dark-on-surface-variant tabular-nums truncate">
                        {item.sub}
                      </span>
                    </div>
                  </div>
                  <ChevronRight className="w-4 h-4 text-dark-on-surface-variant shrink-0" aria-hidden="true" />
                </button>
              );
            })}
          </div>
        </section>
      </aside>
    </main>
  );
}
