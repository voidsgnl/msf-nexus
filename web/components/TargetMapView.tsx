'use client';

import React, { useMemo, useState } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import {
  BadgeCheck,
  Bug,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  ChevronsLeft,
  ChevronsRight,
  ExternalLink,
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
} from 'lucide-react';
import { useNexus } from '@/lib/nexus-store';
import { Panel, StatusPill, ToolButton } from './ui/primitives';

function emitTargetConsole(line: string) {
  window.dispatchEvent(new CustomEvent('nexus-task-stream', { detail: { line } }));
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
    credentials,
    lootFiles,
    vulnerabilities,
  } = useNexus();

  const selectedHost = hosts.find((h) => h.ip === selectedHostIp) || hosts[0] || null;
  const selectedModule = modules.find((m) => m.id === selectedModuleId) || modules[0] || null;
  const subnets = useMemo(() => [...new Set(hosts.map((host) => host.subnet))], [hosts]);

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
  const [rhostsOverride, setRhostsOverride] = useState<string | null>(null);
  const [rport, setRport] = useState('');
  const [payloadSession, setPayloadSession] = useState('windows/x64/meterpreter/reverse_tcp');
  const [lhost, setLhost] = useState('');
  const [lport, setLport] = useState('4444');
  const [threadsVal, setThreadsVal] = useState('4');

  const rhosts = rhostsOverride ?? (selectedHost ? `${selectedHost.ip} (Selected target)` : '');

  const handleSelectHost = (ip: string) => {
    setSelectedHostIp(ip);
    setRhostsOverride(`${ip} (Selected target)`);
    setShowHostInspector(true);
    setShowServiceScan(true);
  };

  const handleAddTarget = (e: React.FormEvent) => {
    e.preventDefault();
    if (!newIp.trim()) return;
    const subnetVal = newSubnet.trim() || subnets[0] || '0.0.0.0/0';
    addHost({
      ip: newIp.trim(),
      subnet: subnetVal,
      hostname: newHostname.trim() || newIp.trim(),
      os:
        newOs === 'Win'
          ? 'Windows Server 2022'
          : newOs === 'IoT'
            ? 'Embedded Linux'
            : 'Ubuntu 22.04 LTS',
      osShort: newOs,
      ports: newOs === 'Win' ? ['445', '3389'] : ['22', '80'],
      banners: '',
      confidence: 0,
      status: 'Idle',
      openCount: 0,
      x: 245,
      y: 135,
    });
    emitTargetConsole(`[+] Added host ${newIp.trim()} (${newHostname.trim() || newIp.trim()}) to ${subnetVal}`);
    setNewIp('');
    setNewHostname('');
    setAddTargetOpen(false);
  };

  const activeSessions = useMemo(
    () => sessions.filter((s) => s.status !== 'Closed'),
    [sessions],
  );

  return (
    <main className="flex-1 px-gutter-lg pt-gutter-md pb-gutter-md grid grid-cols-12 gap-gutter-md bg-dark-background min-w-0">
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
                  <input
                    type="text"
                    value={newSubnet}
                    onChange={(e) => setNewSubnet(e.target.value)}
                    placeholder={subnets[0] ?? '10.0.4.0/24'}
                    className="rounded bg-dark-surface-container-lowest border border-dark-outline-variant px-1.5 py-1 font-mono text-mono-sm text-dark-on-surface outline-none"
                  />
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

            <div className="flex items-center justify-between px-1 text-dark-on-surface-variant">
              <div className="flex items-center gap-1">
                <ChevronDown className="w-3.5 h-3.5" aria-hidden="true" />
                <Folder className="w-3.5 h-3.5" aria-hidden="true" />
                <span className="font-label text-label-md text-dark-on-surface">Subnets</span>
              </div>
              <span className="font-mono text-mono-sm tabular-nums">{hosts.length}</span>
            </div>

            {hosts.length === 0 ? (
              <div className="p-3 rounded bg-dark-surface-container/60 border border-dark-outline-variant/60 text-center font-body text-body-sm text-dark-on-surface-variant">
                No target hosts discovered in this workspace yet.
              </div>
            ) : (
              subnets.map((subnet) => {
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
                          const isSelected = selectedHost ? host.ip === selectedHost.ip : false;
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
                                <StatusPill tone={host.osShort === 'IoT' ? 'neutral' : 'success'}>
                                  {host.osShort}
                                </StatusPill>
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
                                      className="px-1.5 py-0.5 rounded-sm bg-dark-surface-container-high border border-dark-outline-variant font-mono text-[11px] text-dark-on-surface-variant"
                                    >
                                      {tag}
                                    </span>
                                  ))}
                                </div>
                              )}

                              {host.hasSession && (
                                <div className="pl-3.5">
                                  <StatusPill tone="warning">Session Active</StatusPill>
                                </div>
                              )}
                            </button>
                          );
                        })}
                      </div>
                    )}
                  </div>
                );
              })
            )}
          </div>
        )}
      </section>

      {/* Center Columns: Topology + Module Config */}
      <div className="col-span-12 lg:col-span-6 xl:col-span-7 flex flex-col gap-gutter-md min-w-0">
        <div className="grid grid-cols-1 xl:grid-cols-2 gap-gutter-md flex-1 min-h-0">
          {/* Network & Host Topology View */}
          <section
            aria-label="Network and Host Topology View"
            className={`rounded-md bg-dark-surface-container-low border border-dark-outline-variant flex flex-col overflow-hidden min-h-[420px] ${
              topoFullscreen ? 'xl:col-span-2' : ''
            }`}
          >
            <header className="px-gutter-md py-gutter-sm border-b border-dark-outline-variant flex items-center justify-between gap-gutter-xs">
              <div className="flex items-center gap-1.5 min-w-0">
                <Network className="w-4 h-4 text-dark-primary shrink-0" aria-hidden="true" />
                <h2 className="font-headline text-title-sm text-dark-on-surface truncate">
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
                    emitTargetConsole('[*] Topology graph refreshed.');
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

              {hosts.length === 0 ? (
                <div className="absolute inset-0 flex flex-col items-center justify-center p-6 text-center gap-2">
                  <Network className="w-8 h-8 text-dark-on-surface-variant" aria-hidden="true" />
                  <div className="font-headline text-title-sm text-dark-on-surface">No topology nodes</div>
                  <p className="max-w-xs font-body text-body-sm text-dark-on-surface-variant">
                    Run a discovery scan or add a target host to render the live network topology graph.
                  </p>
                </div>
              ) : (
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

                  <g
                    stroke={comparisonMode ? 'var(--nexus-primary-container)' : 'var(--nexus-outline-variant)'}
                    strokeWidth={comparisonMode ? '1.8' : '1.4'}
                    strokeDasharray={comparisonMode ? '4 3' : undefined}
                  >
                    {hosts
                      .filter((h) => h.ip !== selectedHost?.ip)
                      .map((h) => (
                        <line key={`link-${h.ip}`} x1="175" y1="190" x2={h.x} y2={h.y} />
                      ))}
                  </g>

                  {selectedHost && selectedHost.ip !== hosts[0]?.ip && (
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

                  {hosts.map((host) => {
                    const isSelected = selectedHost ? host.ip === selectedHost.ip : false;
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
                          fontFamily="monospace"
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
              )}

              {/* Floating Host Inspector Card */}
              {selectedHost && showHostInspector && (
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
                        <StatusPill key={p} tone="success" className="font-mono tabular-nums">
                          {p}
                        </StatusPill>
                      ))}
                    </div>
                  </div>
                </article>
              )}

              {/* Floating Service Scan Card */}
              {selectedHost && showServiceScan && (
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
                    <span className="font-label text-label-md text-dark-on-surface-variant">Service banner</span>
                    <span className="font-mono text-mono-sm text-dark-on-surface-variant truncate">
                      {selectedHost.banners || 'No banner recorded'}
                    </span>
                  </div>
                  <div className="flex flex-col gap-1">
                    <div className="flex items-center gap-1 text-dark-on-surface">
                      <Terminal className="w-3.5 h-3.5 text-dark-primary" aria-hidden="true" />
                      <span className="font-label text-label-sm">Nmap scan</span>
                    </div>
                    <div className="p-gutter-xs rounded bg-dark-surface-container-lowest border border-dark-outline-variant font-mono text-mono-sm text-dark-on-surface-variant leading-tight">
                      <div>db_nmap -sV -O -p- {selectedHost.ip}</div>
                      <div>PORT {selectedHost.ports[0] || '—'}/tcp</div>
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
                    Module:{' '}
                    <span className="text-dark-primary">
                      {selectedModule ? selectedModule.path : 'Select in Module Browser'}
                    </span>
                  </h2>
                </div>
                <Link
                  href="/modules"
                  aria-label="Open module in browser"
                  className="w-6 h-6 rounded flex items-center justify-center text-dark-on-surface-variant hover:text-dark-on-surface hover:bg-dark-surface-container-high shrink-0"
                >
                  <ExternalLink className="w-3.5 h-3.5" aria-hidden="true" />
                </Link>
              </header>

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

              <div className="p-gutter-md flex-1 flex flex-col justify-between gap-gutter-md overflow-y-auto">
                {activeTab === 'options' && (
                  <div className="flex flex-col gap-gutter-md">
                    <div className="flex flex-col gap-gutter-sm">
                      <h3 className="font-title text-title-sm text-dark-on-surface">Options</h3>

                      <div className="grid grid-cols-12 gap-gutter-sm items-center bg-dark-surface-container-high px-2 py-1 rounded text-label-sm text-dark-on-surface-variant border border-dark-outline-variant">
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
                            onChange={(e) => setRhostsOverride(e.target.value)}
                            placeholder="Select host or enter target"
                            className="w-full rounded bg-dark-surface-container-lowest border border-dark-outline-variant px-gutter-sm py-1 font-mono text-mono-sm text-dark-on-surface focus:border-dark-primary outline-none"
                          />
                          <button
                            type="button"
                            aria-label="Clear RHOSTS"
                            onClick={() => setRhostsOverride('')}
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
                            placeholder="e.g. 445"
                            className="w-full rounded bg-dark-surface-container-lowest border border-dark-outline-variant px-gutter-sm py-1 font-mono text-mono-sm text-dark-on-surface focus:border-dark-primary outline-none"
                          />
                          <button
                            type="button"
                            aria-label="Reset RPORT"
                            onClick={() => setRport(selectedHost?.ports[0] ?? '445')}
                            className="w-6 h-6 rounded flex items-center justify-center text-dark-on-surface-variant hover:text-dark-on-surface hover:bg-dark-surface-container-high shrink-0 cursor-pointer"
                          >
                            <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
                          </button>
                        </div>
                      </div>

                      <div className="grid grid-cols-12 gap-gutter-sm items-center">
                        <label htmlFor="opt-payload" className="col-span-3 font-mono text-mono-sm text-dark-on-surface">
                          PAYLOAD
                        </label>
                        <div className="col-span-9 flex items-center gap-1.5">
                          <select
                            id="opt-payload"
                            value={payloadSession}
                            onChange={(e) => setPayloadSession(e.target.value)}
                            className="w-full rounded bg-dark-surface-container-lowest border border-dark-outline-variant px-gutter-sm py-1 font-mono text-mono-sm text-dark-on-surface focus:border-dark-primary outline-none"
                          >
                            <option value="windows/x64/meterpreter/reverse_tcp">windows/x64/meterpreter/reverse_tcp</option>
                            <option value="windows/x64/shell/bind_tcp">windows/x64/shell/bind_tcp</option>
                            <option value="generic/shell_reverse_tcp">generic/shell_reverse_tcp</option>
                          </select>
                          <button
                            type="button"
                            aria-label="Reset PAYLOAD"
                            onClick={() => setPayloadSession('windows/x64/meterpreter/reverse_tcp')}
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
                            placeholder="Operator listener IP"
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
                            Check Feature: <span className="text-dark-on-surface">Supported in Module Browser</span>
                          </span>
                        </div>
                      </div>
                    </div>
                  </div>
                )}

                {activeTab === 'modules' && (
                  <div className="flex flex-col gap-gutter-sm">
                    <h3 className="font-title text-title-sm text-dark-on-surface">Related Framework Modules</h3>
                    {modules.length === 0 ? (
                      <div className="p-4 rounded bg-dark-surface-container border border-dark-outline-variant text-body-sm text-dark-on-surface-variant">
                        Open{' '}
                        <Link href="/modules" className="text-dark-primary hover:underline">
                          Module Browser
                        </Link>{' '}
                        to browse and execute live Metasploit modules.
                      </div>
                    ) : (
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
                    )}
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
                      Requires active <span className="font-mono text-dark-on-surface">msfrpcd</span> worker and TCP reachability on port{' '}
                      {rport.split(' ')[0] || '—'}.
                    </p>
                  </div>
                )}

                <div className="pt-gutter-sm border-t border-dark-outline-variant flex flex-wrap items-center justify-between gap-1.5">
                  <ToolButton
                    icon={<RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />}
                    onClick={() => {
                      const ip = rhosts.trim().split(' ')[0] || selectedHost?.ip || '';
                      const port = Number(rport.split(' ')[0]);
                      const valid = Boolean(ip) && Number.isInteger(port) && port >= 1 && port <= 65535;
                      emitTargetConsole(
                        valid
                          ? `[LOCAL] Configuration check passed for ${ip}:${port}.`
                          : '[!] Invalid target or port. Enter a target and a port between 1 and 65535.',
                      );
                    }}
                  >
                    Dry Run / Check
                  </ToolButton>
                  <ToolButton
                    icon={<BadgeCheck className="w-3.5 h-3.5" aria-hidden="true" />}
                    onClick={() => {
                      const target = rhosts.trim().split(' ')[0];
                      const targetPort = Number(rport.split(' ')[0]);
                      const localHost = lhost.trim().split(' ')[0];
                      const localPort = Number(lport);
                      const valid =
                        Boolean(target && localHost) &&
                        Number.isInteger(targetPort) &&
                        targetPort >= 1 &&
                        targetPort <= 65535 &&
                        Number.isInteger(localPort) &&
                        localPort >= 1 &&
                        localPort <= 65535;
                      emitTargetConsole(
                        valid
                          ? '[LOCAL] Required options are present and ports are in range.'
                          : '[!] One or more required options are missing or invalid. Check RHOSTS, RPORT, LHOST and LPORT.',
                      );
                    }}
                  >
                    Verify Options
                  </ToolButton>
                  <ToolButton
                    variant="primary"
                    icon={<Play className="w-3.5 h-3.5" aria-hidden="true" />}
                    onClick={() => router.push('/modules')}
                  >
                    Open in Module Browser
                  </ToolButton>
                </div>
              </div>
            </section>
          )}
        </div>
      </div>

      {/* Column 4: Active Sessions + Loot & Credentials */}
      <aside aria-label="Sessions and Loot" className="col-span-12 lg:col-span-3 flex flex-col gap-gutter-md min-w-0">
        <Panel
          title="Active Meterpreter Sessions"
          icon={<Terminal className="w-4 h-4 text-dark-primary" aria-hidden="true" />}
          headerRight={
            <Link href="/sessions" className="font-label text-label-sm text-dark-primary hover:underline">
              View All
            </Link>
          }
          bodyClassName="flex flex-col gap-2"
        >
          {activeSessions.length === 0 ? (
            <div className="py-6 text-center font-body text-body-sm text-dark-on-surface-variant">
              No active sessions reported by the Framework.
            </div>
          ) : (
            activeSessions.slice(0, 2).map((sess) => (
              <article
                key={sess.id}
                className="rounded-md bg-dark-surface-container border border-dark-outline-variant p-gutter-sm flex flex-col gap-1.5"
              >
                <header className="flex items-center justify-between">
                  <span className="font-label text-label-md text-dark-on-surface-variant">
                    Session ID <span className="font-mono text-dark-on-surface tabular-nums">#{sess.id}</span>
                  </span>
                  <StatusPill tone="success">{sess.osShort}</StatusPill>
                </header>
                <div className="grid grid-cols-3 gap-y-0.5 text-body-sm">
                  <span className="text-dark-on-surface-variant">Host</span>
                  <span className="col-span-2 font-mono text-mono-sm text-dark-on-surface truncate">
                    {sess.hostname || sess.ip}
                  </span>
                  <span className="text-dark-on-surface-variant">Type</span>
                  <span className="col-span-2 text-dark-on-surface">{sess.sessionType || sess.kind}</span>
                  <span className="text-dark-on-surface-variant">User</span>
                  <span className="col-span-2 font-mono text-mono-sm text-dark-on-surface truncate">
                    {sess.user}
                  </span>
                </div>
                <footer className="pt-1 flex flex-wrap gap-1">
                  {[
                    { label: 'Shell', icon: Terminal },
                    { label: 'Interact', icon: RefreshCw },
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
                        className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-dark-surface-container-high border border-dark-outline-variant text-dark-on-surface font-label text-[11px] hover:border-dark-primary hover:text-dark-primary cursor-pointer"
                      >
                        <Icon className="w-3 h-3 text-dark-primary" aria-hidden="true" />
                        <span>{act.label}</span>
                      </button>
                    );
                  })}
                </footer>
              </article>
            ))
          )}
        </Panel>

        <Panel
          title="Loot & Credentials"
          icon={<KeyRound className="w-4 h-4 text-warning" aria-hidden="true" />}
          headerRight={
            <Link href="/loot" className="font-label text-label-sm text-dark-primary hover:underline">
              Vault
            </Link>
          }
          className="flex-1"
          bodyClassName="flex flex-col gap-1.5 overflow-y-auto"
        >
          {credentials.slice(0, 3).map((cred) => (
            <button
              key={cred.id}
              type="button"
              onClick={() => router.push('/loot')}
              className="w-full text-left rounded bg-dark-surface-container border border-dark-outline-variant px-gutter-sm py-gutter-xs flex items-center justify-between hover:border-dark-primary transition-colors cursor-pointer"
            >
              <div className="flex items-center gap-gutter-sm min-w-0">
                <KeyRound className="w-4 h-4 shrink-0 text-dark-primary" aria-hidden="true" />
                <div className="flex flex-col min-w-0">
                  <span className="font-title text-title-sm text-dark-on-surface truncate">
                    {cred.type} ({cred.account})
                  </span>
                  <span className="font-mono text-mono-sm text-dark-on-surface-variant tabular-nums truncate">
                    {cred.valueMasked}
                  </span>
                </div>
              </div>
              <ChevronRight className="w-4 h-4 text-dark-on-surface-variant shrink-0" aria-hidden="true" />
            </button>
          ))}

          {lootFiles.slice(0, 2).map((loot) => (
            <button
              key={loot.id}
              type="button"
              onClick={() => router.push('/loot')}
              className="w-full text-left rounded bg-dark-surface-container border border-dark-outline-variant px-gutter-sm py-gutter-xs flex items-center justify-between hover:border-dark-primary transition-colors cursor-pointer"
            >
              <div className="flex items-center gap-gutter-sm min-w-0">
                <KeyRound className="w-4 h-4 shrink-0 text-warning" aria-hidden="true" />
                <div className="flex flex-col min-w-0">
                  <span className="font-title text-title-sm text-dark-on-surface truncate">
                    {loot.filename}
                  </span>
                  <span className="font-mono text-mono-sm text-dark-on-surface-variant tabular-nums truncate">
                    {loot.sourceHost}
                  </span>
                </div>
              </div>
              <ChevronRight className="w-4 h-4 text-dark-on-surface-variant shrink-0" aria-hidden="true" />
            </button>
          ))}

          <button
            type="button"
            onClick={() => router.push('/vulnerabilities')}
            className="w-full text-left rounded bg-dark-surface-container border border-dark-outline-variant px-gutter-sm py-gutter-xs flex items-center justify-between hover:border-dark-primary transition-colors cursor-pointer"
          >
            <div className="flex items-center gap-gutter-sm min-w-0">
              <Bug className="w-4 h-4 shrink-0 text-dark-error" aria-hidden="true" />
              <div className="flex flex-col min-w-0">
                <span className="font-title text-title-sm text-dark-on-surface">Vulnerabilities</span>
                <span className="font-mono text-mono-sm text-dark-on-surface-variant tabular-nums truncate">
                  {vulnerabilities.length} discovered
                </span>
              </div>
            </div>
            <ChevronRight className="w-4 h-4 text-dark-on-surface-variant shrink-0" aria-hidden="true" />
          </button>

          {credentials.length === 0 && lootFiles.length === 0 && (
            <div className="py-3 text-center font-body text-body-sm text-dark-on-surface-variant">
              No credentials or loot files stored in this workspace yet.
            </div>
          )}
        </Panel>
      </aside>
    </main>
  );
}
