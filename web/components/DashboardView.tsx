'use client';

import React, { useEffect, useState } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import {
  Activity,
  Bug,
  Database,
  FileDown,
  History,
  Lock,
  Network,
  Radio,
  RefreshCw,
  Server,
  Shield,
  Terminal,
} from 'lucide-react';
import { useNexus } from '@/lib/nexus-store';
import { ExportReportModal } from './ExportReportModal';
import { ThreatIntelWidget } from './ThreatIntelWidget';

type EngineStatusPayload = {
  status: 'not_configured' | 'unsupported_protocol' | 'unauthenticated' | 'unavailable' | 'connected';
  version?: { version?: string } | null;
};

type OperatorSessionPayload = {
  authenticated: boolean;
  csrf_token?: string;
};

export function DashboardView() {
  const router = useRouter();
  const {
    hosts,
    sessions,
    credentials,
    listeners,
    vulnerabilities,
    activityLog,
    lastSyncedLabel,
    syncNow,
    setSelectedHostIp,
    setSelectedSessionId,
  } = useNexus();

  const [exportOpen, setExportOpen] = useState(false);
  const [engineStatus, setEngineStatus] = useState<EngineStatusPayload | null>(null);
  const [csrfToken, setCsrfToken] = useState<string | null>(null);
  const [reconnecting, setReconnecting] = useState(false);
  const [engineMessage, setEngineMessage] = useState<string | null>(null);

  useEffect(() => {
    let active = true;

    const loadEngineStatus = async () => {
      try {
        const [statusResponse, sessionResponse] = await Promise.all([
          fetch('/api/engine/status', { cache: 'no-store' }),
          fetch('/api/auth/session', { cache: 'no-store' }),
        ]);

        if (!statusResponse.ok) throw new Error('Engine status request failed.');
        const statusPayload = (await statusResponse.json()) as EngineStatusPayload;
        if (active) setEngineStatus(statusPayload);

        if (sessionResponse.ok) {
          const sessionPayload = (await sessionResponse.json()) as OperatorSessionPayload;
          if (active && sessionPayload.authenticated && sessionPayload.csrf_token) {
            setCsrfToken(sessionPayload.csrf_token);
          }
        }
      } catch {
        if (active) setEngineStatus({ status: 'unavailable' });
      }
    };

    void loadEngineStatus();
    return () => {
      active = false;
    };
  }, []);

  const engineStatusLabel = !engineStatus
    ? 'Checking...'
    : engineStatus.status === 'connected'
      ? `Connected${engineStatus.version?.version ? ` · ${engineStatus.version.version}` : ''}`
      : engineStatus.status === 'not_configured'
        ? 'Not configured'
        : engineStatus.status === 'unsupported_protocol'
          ? 'Unsupported protocol'
          : engineStatus.status === 'unauthenticated'
            ? 'Authentication required'
            : 'Unavailable';
  const engineStatusClass = engineStatus?.status === 'connected'
    ? 'text-success'
    : engineStatus?.status === 'not_configured'
      ? 'text-dark-on-surface-variant'
      : 'text-warning';

  const reconnectFramework = async () => {
    if (!csrfToken || reconnecting) return;
    setReconnecting(true);
    setEngineMessage(null);

    try {
      const response = await fetch('/api/engine/reconnect', {
        method: 'POST',
        headers: { 'x-csrf-token': csrfToken },
        cache: 'no-store',
      });
      const payload = (await response.json()) as EngineStatusPayload;
      if (!response.ok) throw new Error('Framework session recovery request failed.');
      setEngineStatus(payload);
      setEngineMessage(
        payload.status === 'connected'
          ? 'Framework connection restored and verified.'
          : 'Framework connection could not be restored.'
      );
    } catch {
      setEngineStatus({ status: 'unavailable' });
      setEngineMessage('Framework session recovery failed.');
    } finally {
      setReconnecting(false);
    }
  };

  const activeSessions = sessions.filter((s) => s.status !== 'Closed');
  const interactiveCount = activeSessions.filter((s) => s.kind === 'Interactive').length;
  const shellCount = activeSessions.filter((s) => s.kind === 'Shell').length;
  const linuxHostCount = hosts.filter((host) => host.osShort === 'Linux').length;
  const windowsHostCount = hosts.filter((host) => host.osShort === 'Win').length;
  const otherHostCount = hosts.filter((host) => host.osShort === 'IoT').length;
  const hostTotal = Math.max(hosts.length, 1);
  const linuxPercent = (linuxHostCount / hostTotal) * 100;
  const windowsPercent = (windowsHostCount / hostTotal) * 100;
  const otherPercent = (otherHostCount / hostTotal) * 100;
  const criticalCount = vulnerabilities.filter((finding) => finding.severity === 'Critical').length;
  const highCount = vulnerabilities.filter((finding) => finding.severity === 'High').length;
  const mediumCount = vulnerabilities.filter((finding) => finding.severity === 'Medium').length;
  const ntlmHashCount = credentials.filter((credential) => credential.type === 'NTLM Hash' || credential.type === 'SHA-512 Hash').length;
  const sshKeyCount = credentials.filter((credential) => credential.type === 'SSH Key').length;
  const apiTokenCount = credentials.filter((credential) => credential.type === 'API Token').length;

  if (
    hosts.length === 0 &&
    sessions.length === 0 &&
    credentials.length === 0 &&
    listeners.length === 0 &&
    vulnerabilities.length === 0 &&
    activityLog.length === 0
  ) {
    return (
      <main className="flex-1 p-gutter-lg flex flex-col gap-gutter-md bg-dark-background min-w-0">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h1 className="font-headline text-headline-lg text-dark-on-surface">Dashboard</h1>
          <span className="font-mono text-mono-sm text-dark-on-surface-variant">No operational records</span>
        </div>
        <section className="rounded-md bg-dark-surface-container-low border border-dark-outline-variant p-gutter-lg flex flex-col items-center text-center gap-3 min-h-72 justify-center">
          <Network className="w-9 h-9 text-dark-on-surface-variant" aria-hidden="true" />
          <h2 className="font-headline text-title-lg text-dark-on-surface">Workspace is clean</h2>
          <p className="max-w-xl font-body text-body-sm text-dark-on-surface-variant">
            No hosts, sessions, credentials, findings, listeners or activity records are loaded. Nexus does not create example operational data.
          </p>
          <div className="mt-2 flex flex-wrap items-center justify-center gap-3 text-body-sm">
            <span className={`font-mono ${engineStatusClass}`}>Framework: {engineStatusLabel}</span>
            {csrfToken && (
              <button
                type="button"
                onClick={reconnectFramework}
                disabled={reconnecting}
                className="px-3 py-1.5 rounded bg-dark-primary-container text-dark-on-primary-container font-label text-label-sm disabled:opacity-50"
              >
                {reconnecting ? 'Reconnecting…' : 'Reconnect Framework'}
              </button>
            )}
          </div>
          {engineMessage && <p role="status" className="font-body text-body-sm text-dark-on-surface-variant">{engineMessage}</p>}
        </section>
      </main>
    );
  }

  return (
    <main className="flex-1 p-gutter-lg flex flex-col gap-gutter-md bg-dark-background min-w-0">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h1 className="font-headline text-headline-lg text-dark-on-surface">Dashboard View</h1>
        <div className="flex items-center gap-gutter-sm">
          <button
            type="button"
            onClick={syncNow}
            aria-label="Refresh dashboard data"
            className="inline-flex items-center gap-1.5 font-mono text-mono-sm text-dark-on-surface-variant hover:text-dark-primary transition-colors cursor-pointer whitespace-nowrap shrink-0"
          >
            <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Last refresh: {lastSyncedLabel}</span>
          </button>
          <button
            type="button"
            onClick={() => setExportOpen(true)}
            className="inline-flex items-center gap-1.5 px-gutter-sm py-1.5 rounded bg-dark-primary-container text-dark-on-primary-container font-label text-label-sm font-medium hover:brightness-110 transition-all cursor-pointer whitespace-nowrap shrink-0"
          >
            <FileDown className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Export Report</span>
          </button>
        </div>
      </div>

      {/* Top 4 KPI Cards */}
      <section aria-label="Workspace KPIs" className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-gutter-md items-stretch">
        <Link
          href="/target-map"
          className="rounded-md bg-dark-surface-container-low border border-dark-outline-variant p-gutter-md flex flex-col justify-between gap-gutter-sm hover:border-dark-primary/60 transition-colors"
        >
          <div className="flex items-start justify-between gap-2">
            <div className="flex flex-col gap-1">
              <div className="flex items-center gap-gutter-xs text-dark-on-surface-variant">
                <Server className="w-4 h-4 text-dark-primary" aria-hidden="true" />
                <span className="font-label text-label-md">Discovered Assets</span>
              </div>
              <div className="font-headline text-[24px] leading-7 font-bold text-dark-on-surface tabular-nums">
                {hosts.length} Hosts
              </div>
            </div>
            <svg viewBox="0 0 76 28" className="w-20 h-8 shrink-0 mt-1" aria-hidden="true">
              <defs>
                <linearGradient id="kpi-spark" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#38BDF8" stopOpacity="0.35" />
                  <stop offset="100%" stopColor="#38BDF8" stopOpacity="0" />
                </linearGradient>
              </defs>
              <path
                d="M2,24 L15,17 L28,19 L42,10 L56,14 L74,4 L74,27 L2,27 Z"
                fill="url(#kpi-spark)"
              />
              <polyline
                fill="none"
                stroke="#38BDF8"
                strokeWidth="1.8"
                strokeLinecap="round"
                strokeLinejoin="round"
                points="2,24 15,17 28,19 42,10 56,14 74,4"
              />
            </svg>
          </div>
          <div className="flex flex-col gap-1.5">
            <div className="h-1.5 rounded-full bg-dark-surface-container-highest overflow-hidden flex">
              <div className="bg-dark-primary-container" style={{ width: `${linuxPercent}%` }} />
              <div className="bg-success" style={{ width: `${windowsPercent}%` }} />
              <div className="bg-warning" style={{ width: `${otherPercent}%` }} />
            </div>
            <div className="font-label text-label-sm text-dark-on-surface-variant tabular-nums">
              {linuxHostCount} Linux · {windowsHostCount} Windows · {otherHostCount} Other
            </div>
          </div>
        </Link>

        <Link
          href="/sessions"
          className="rounded-md bg-dark-surface-container-low border border-dark-outline-variant p-gutter-md flex flex-col justify-between gap-gutter-sm hover:border-dark-primary/60 transition-colors"
        >
          <div className="flex items-start justify-between gap-2">
            <div className="flex flex-col gap-1">
              <div className="flex items-center gap-gutter-xs text-dark-on-surface-variant">
                <Terminal className="w-4 h-4 text-success" aria-hidden="true" />
                <span className="font-label text-label-md">Active Sessions</span>
              </div>
              <div className="font-headline text-[24px] leading-7 font-bold text-dark-on-surface tabular-nums">
                {activeSessions.length} Sessions
              </div>
            </div>
            <span className="px-2 py-0.5 rounded-full bg-success-container/70 border border-success/40 text-on-success-container font-label text-label-sm whitespace-nowrap shrink-0">
              Session records
            </span>
          </div>
          <div className="flex flex-col gap-1.5">
            <div className="h-1.5 rounded-full bg-dark-surface-container-highest overflow-hidden">
              <div className="bg-dark-primary-container w-[52%] h-full" />
            </div>
            <div className="font-label text-label-sm text-dark-on-surface-variant tabular-nums">
              {interactiveCount} Interactive · {shellCount} Shell
            </div>
          </div>
        </Link>

        <Link
          href="/vulnerabilities"
          className="rounded-md bg-dark-surface-container-low border border-dark-outline-variant p-gutter-md flex flex-col justify-between gap-gutter-sm hover:border-dark-primary/60 transition-colors"
        >
          <div className="flex flex-col gap-1">
            <div className="flex items-center gap-gutter-xs text-dark-on-surface-variant">
              <Bug className="w-4 h-4 text-dark-error" aria-hidden="true" />
              <span className="font-label text-label-md">Exposure Summary</span>
            </div>
            <div className="font-headline text-[24px] leading-7 font-bold text-dark-on-surface tabular-nums">
              {vulnerabilities.length} Findings
            </div>
          </div>
          <div className="flex flex-col gap-1.5">
            <div className="h-1.5 rounded-full bg-dark-surface-container-highest overflow-hidden flex gap-0.5">
              <div className="bg-[#EF4444]" style={{ width: `${vulnerabilities.length ? (criticalCount / vulnerabilities.length) * 100 : 0}%` }} />
              <div className="bg-warning" style={{ width: `${vulnerabilities.length ? (highCount / vulnerabilities.length) * 100 : 0}%` }} />
              <div className="bg-dark-primary-container" style={{ width: `${vulnerabilities.length ? (mediumCount / vulnerabilities.length) * 100 : 0}%` }} />
            </div>
            <div className="font-label text-label-sm text-dark-on-surface-variant tabular-nums">
              <span className="text-dark-error">{criticalCount} Critical</span> · <span className="text-warning">{highCount} High</span> · {mediumCount} Medium
            </div>
          </div>
        </Link>

        <Link
          href="/loot"
          className="rounded-md bg-dark-surface-container-low border border-dark-outline-variant p-gutter-md flex flex-col justify-between gap-gutter-sm hover:border-dark-primary/60 transition-colors"
        >
          <div className="flex flex-col gap-1">
            <div className="flex items-center gap-gutter-xs text-dark-on-surface-variant">
              <Lock className="w-4 h-4 text-warning" aria-hidden="true" />
              <span className="font-label text-label-md">Loot &amp; Credentials</span>
            </div>
            <div className="font-headline text-[24px] leading-7 font-bold text-dark-on-surface tabular-nums">
              {credentials.length} Records
            </div>
          </div>
          <div className="flex flex-col gap-1.5">
            <div className="h-1.5 rounded-full bg-dark-surface-container-highest overflow-hidden">
              <div className="bg-dark-primary-container h-full" style={{ width: `${credentials.length ? (ntlmHashCount / credentials.length) * 100 : 0}%` }} />
            </div>
            <div className="font-label text-label-sm text-dark-on-surface-variant tabular-nums">
              {ntlmHashCount} Hashes · {sshKeyCount} SSH Keys · {apiTokenCount} API Tokens
            </div>
          </div>
        </Link>
      </section>

      {/* Middle 3-Column Row */}
      <section className="grid grid-cols-1 xl:grid-cols-12 gap-gutter-md items-stretch">
        {/* Network Scan & Recon Activity */}
        <article className="xl:col-span-4 rounded-md bg-dark-surface-container-low border border-dark-outline-variant p-gutter-md flex flex-col gap-gutter-sm">
          <header className="flex items-center justify-between gap-2 pb-1 border-b border-dark-outline-variant/60">
            <div className="flex items-center gap-gutter-xs">
              <Activity className="w-4 h-4 text-dark-primary" aria-hidden="true" />
              <h2 className="font-headline text-title-sm text-dark-on-surface">Recon Activity</h2>
            </div>
            <Link href="/recon" className="font-label text-label-sm text-dark-primary hover:underline whitespace-nowrap shrink-0">
              Open Recon
            </Link>
          </header>

          <div className="rounded bg-dark-surface-container-lowest border border-dark-outline-variant p-2">
            <svg
              viewBox="0 0 340 132"
              className="w-full h-36"
              aria-label="Scan activity multi-series chart"
            >
              <defs>
                <linearGradient id="area-nmap" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#38BDF8" stopOpacity="0.32" />
                  <stop offset="100%" stopColor="#38BDF8" stopOpacity="0" />
                </linearGradient>
                <linearGradient id="area-smb" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#10B981" stopOpacity="0.22" />
                  <stop offset="100%" stopColor="#10B981" stopOpacity="0" />
                </linearGradient>
              </defs>
              {/* Horizontal Grid + Y-axis labels */}
              {[
                { y: 18, label: '200' },
                { y: 42, label: '150' },
                { y: 66, label: '100' },
                { y: 90, label: '50' },
                { y: 112, label: '0' },
              ].map((row) => (
                <g key={row.label}>
                  <line x1="28" y1={row.y} x2="332" y2={row.y} stroke="var(--nexus-outline-variant)" strokeWidth="0.8" />
                  <text
                    x="22"
                    y={row.y + 3}
                    textAnchor="end"
                    fontFamily="var(--font-red-hat-mono), monospace"
                    fontSize="8"
                    fill="var(--nexus-on-surface-variant)"
                  >
                    {row.label}
                  </text>
                </g>
              ))}

              {/* Series 1: db_nmap sweeps */}
              <path
                d="M32,102 C68,96 92,72 132,78 C172,84 202,38 242,46 C282,54 306,24 330,18 L330,112 L32,112 Z"
                fill="url(#area-nmap)"
              />
              <path
                d="M32,102 C68,96 92,72 132,78 C172,84 202,38 242,46 C282,54 306,24 330,18"
                fill="none"
                stroke="#38BDF8"
                strokeWidth="2"
              />

              {/* Series 2: auxiliary portscans */}
              <path
                d="M32,106 C70,101 102,86 142,90 C182,94 212,56 254,66 C290,74 312,48 330,44"
                fill="none"
                stroke="#22D3EE"
                strokeWidth="1.6"
              />

              {/* Series 3: SMB discovery */}
              <path
                d="M32,109 C74,107 108,95 148,98 C192,101 224,78 264,82 C296,86 314,68 330,64 L330,112 L32,112 Z"
                fill="url(#area-smb)"
              />
              <path
                d="M32,109 C74,107 108,95 148,98 C192,101 224,78 264,82 C296,86 314,68 330,64"
                fill="none"
                stroke="#10B981"
                strokeWidth="1.6"
              />

              {/* X-axis timestamps */}
              {[
                { x: 34, label: '15:30' },
                { x: 94, label: '16:30' },
                { x: 154, label: '17:30' },
                { x: 214, label: '18:30' },
                { x: 274, label: '20:30' },
                { x: 326, label: '22:30' },
              ].map((tick) => (
                <text
                  key={tick.label}
                  x={tick.x}
                  y="126"
                  textAnchor="middle"
                  fontFamily="var(--font-red-hat-mono), monospace"
                  fontSize="8"
                  fill="var(--nexus-on-surface-variant)"
                >
                  {tick.label}
                </text>
              ))}
            </svg>
            <div className="flex flex-wrap items-center justify-center gap-4 pt-1 border-t border-dark-outline-variant/50 font-label text-label-sm text-dark-on-surface-variant">
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-full bg-[#38BDF8]" />
                <span>Sample db_nmap sweeps</span>
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-full bg-[#22D3EE]" />
                <span>Sample auxiliary portscans</span>
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-full bg-[#10B981]" />
                <span>Sample SMB discovery</span>
              </span>
            </div>
          </div>

          <div className="flex flex-col gap-1.5 font-body text-body-sm">
            {[
              {
                name: 'TCP Portscan',
                scope: '(10.0.4.0/24)',
                status: 'Sample result',
                statusTone: 'text-dark-on-surface-variant',
                detail: '24 open ports found',
              },
              {
                name: 'HTTP Banner Grab',
                scope: '(192.168.50.0/24)',
                status: 'Sample result',
                statusTone: 'text-dark-on-surface-variant',
                detail: '8 web services',
              },
              {
                name: 'SMB Version Enumeration',
                scope: '',
                status: 'Sample result',
                statusTone: 'text-success',
                detail: '12 hosts identified',
              },
              {
                name: 'UDP Sweep',
                scope: '(10.0.4.0/24)',
                status: 'Sample result',
                statusTone: 'text-dark-on-surface-variant',
                detail: '5 services found',
              },
            ].map((row) => (
              <div key={row.name} className="grid grid-cols-12 items-center gap-1 text-[11.5px]">
                <span className="col-span-6 text-dark-on-surface truncate">
                  {row.name}{' '}
                  {row.scope && <span className="font-mono text-dark-on-surface-variant">{row.scope}</span>}
                </span>
                <span className={`col-span-3 font-mono text-mono-sm tabular-nums ${row.statusTone}`}>
                  {row.status}
                </span>
                <span className="col-span-3 text-right font-mono text-mono-sm text-dark-on-surface-variant tabular-nums truncate">
                  {row.detail}
                </span>
              </div>
            ))}
          </div>
        </article>

        {/* Service & Exposure Breakdown */}
        <article className="xl:col-span-4 rounded-md bg-dark-surface-container-low border border-dark-outline-variant p-gutter-md flex flex-col gap-gutter-sm">
          <header className="flex items-center gap-gutter-xs pb-1 border-b border-dark-outline-variant/60">
            <Shield className="w-4 h-4 text-warning" aria-hidden="true" />
            <h2 className="font-headline text-title-sm text-dark-on-surface">Service &amp; Exposure Breakdown</h2>
          </header>

          <div className="grid grid-cols-1 sm:grid-cols-12 gap-gutter-sm items-center flex-1">
            <div className="sm:col-span-6 flex flex-col items-center gap-1">
              <div className="font-label text-label-sm text-dark-on-surface-variant self-start">
                Findings by Service
              </div>
              <svg viewBox="0 0 180 155" className="w-full max-w-[195px] h-40" aria-label="Findings by service donut chart">
                {/* Donut segments */}
                <g transform="translate(90,78)">
                  <circle r="40" fill="none" stroke="var(--nexus-surface-container-highest)" strokeWidth="16" />
                  <circle
                    r="40"
                    fill="none"
                    stroke="#EF4444"
                    strokeWidth="16"
                    strokeDasharray="68 184"
                    strokeDashoffset="40"
                  />
                  <circle
                    r="40"
                    fill="none"
                    stroke="#F59E0B"
                    strokeWidth="16"
                    strokeDasharray="106 146"
                    strokeDashoffset="-28"
                  />
                  <circle
                    r="40"
                    fill="none"
                    stroke="#10B981"
                    strokeWidth="16"
                    strokeDasharray="46 206"
                    strokeDashoffset="-134"
                  />
                  <circle
                    r="40"
                    fill="none"
                    stroke="#38BDF8"
                    strokeWidth="16"
                    strokeDasharray="32 220"
                    strokeDashoffset="-180"
                  />
                </g>
                {/* Annotated labels around ring */}
                <text x="48" y="18" textAnchor="end" fontFamily="var(--font-instrument-sans), sans-serif" fontSize="9" fill="var(--nexus-on-surface-variant)">
                  HTTP
                </text>
                <text x="48" y="29" textAnchor="end" fontFamily="var(--font-red-hat-mono), monospace" fontSize="9" fontWeight="600" fill="var(--nexus-on-surface)">
                  80/443
                </text>

                <text x="144" y="42" fontFamily="var(--font-instrument-sans), sans-serif" fontSize="9" fill="var(--nexus-on-surface-variant)">
                  SMB
                </text>
                <text x="144" y="53" fontFamily="var(--font-red-hat-mono), monospace" fontSize="9" fontWeight="600" fill="var(--nexus-on-surface)">
                  445
                </text>

                <text x="22" y="72" textAnchor="end" fontFamily="var(--font-instrument-sans), sans-serif" fontSize="9" fill="var(--nexus-on-surface-variant)">
                  SSH
                </text>
                <text x="22" y="83" textAnchor="end" fontFamily="var(--font-red-hat-mono), monospace" fontSize="9" fontWeight="600" fill="var(--nexus-on-surface)">
                  22
                </text>

                <text x="90" y="138" textAnchor="middle" fontFamily="var(--font-instrument-sans), sans-serif" fontSize="9" fill="var(--nexus-on-surface-variant)">
                  RDP
                </text>
                <text x="90" y="149" textAnchor="middle" fontFamily="var(--font-red-hat-mono), monospace" fontSize="9" fontWeight="600" fill="var(--nexus-on-surface)">
                  3389
                </text>
              </svg>
            </div>

            <div className="sm:col-span-6 flex flex-col gap-gutter-xs">
              <div className="font-label text-label-md text-dark-on-surface">Top Priority Targets</div>
              {[
                { ip: '10.0.4.112 (WIN-SRV-2019)', label: 'Critical: SMBv1 Audit', tone: 'text-dark-error', targetIp: '10.0.4.112' },
                { ip: '10.0.4.102 (Ubuntu-Web-01)', label: 'High: Apache CVE-2021-41773', tone: 'text-warning', targetIp: '10.0.4.102' },
                { ip: '172.16.10.25 (Win10-Dev)', label: 'High: RDP Exposure', tone: 'text-warning', targetIp: '172.16.10.25' },
              ].map((target) => (
                <button
                  key={target.targetIp}
                  type="button"
                  onClick={() => {
                    setSelectedHostIp(target.targetIp);
                    router.push('/target-map');
                  }}
                  className="text-left p-2 rounded bg-dark-surface-container border border-dark-outline-variant hover:border-dark-primary transition-colors cursor-pointer"
                >
                  <div className="font-mono text-mono-sm text-dark-on-surface truncate">{target.ip}</div>
                  <div className={`font-label text-label-sm ${target.tone}`}>{target.label}</div>
                </button>
              ))}
            </div>
          </div>
        </article>

        {/* Active Sessions Table */}
        <article className="xl:col-span-4 rounded-md bg-dark-surface-container-low border border-dark-outline-variant p-gutter-md flex flex-col gap-gutter-sm">
          <header className="flex items-center justify-between pb-1 border-b border-dark-outline-variant/60">
            <div className="flex items-center gap-gutter-xs">
              <Terminal className="w-4 h-4 text-dark-primary" aria-hidden="true" />
              <h2 className="font-headline text-title-sm text-dark-on-surface">Active Sessions</h2>
            </div>
            <Link
              href="/sessions"
              className="px-2 py-0.5 rounded bg-dark-surface-container border border-dark-outline-variant font-label text-label-sm text-dark-on-surface-variant hover:border-dark-primary hover:text-dark-primary whitespace-nowrap shrink-0"
            >
              Interactive
            </Link>
          </header>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-dark-outline-variant font-label text-label-sm text-dark-on-surface-variant">
                  <th className="py-1.5 pr-2">ID</th>
                  <th className="py-1.5 pr-2">Host</th>
                  <th className="py-1.5 pr-2">Context</th>
                  <th className="py-1.5 pr-2">Type</th>
                  <th className="py-1.5">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-dark-outline-variant/60 font-mono text-mono-sm">
                {sessions.map((s) => (
                  <tr
                    key={s.id}
                    onClick={() => {
                      setSelectedSessionId(s.id);
                      router.push('/sessions');
                    }}
                    className="cursor-pointer hover:bg-dark-surface-container transition-colors"
                  >
                    <td className="py-2 pr-2 text-dark-on-surface-variant tabular-nums">{s.id}</td>
                    <td className="py-2 pr-2">
                      <div className="text-dark-on-surface tabular-nums">{s.ip}</div>
                      <div className="font-body text-[10.5px] text-dark-on-surface-variant truncate max-w-[100px]">
                        {s.platform}
                      </div>
                    </td>
                    <td className="py-2 pr-2 text-dark-on-surface-variant truncate max-w-[96px]">
                      {s.user.includes('\\') ? s.user.split('\\')[1] : s.user}
                    </td>
                    <td className="py-2 pr-2 font-body text-label-sm text-dark-on-surface-variant">
                      {s.kind}
                    </td>
                    <td
                      className={`py-2 whitespace-nowrap ${
                        s.status === 'Active'
                          ? 'text-success'
                          : s.status === 'Closed'
                          ? 'text-dark-error'
                          : 'text-warning'
                      }`}
                    >
                      {s.status}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </article>
      </section>

      {/* Live Threat Intelligence Feed */}
      <ThreatIntelWidget />

      {/* Bottom Row: Recent Activity + Resource Usage */}
      <section className="grid grid-cols-1 xl:grid-cols-12 gap-gutter-md items-stretch flex-1">
        <article className="xl:col-span-8 rounded-md bg-dark-surface-container-low border border-dark-outline-variant p-gutter-md flex flex-col gap-gutter-sm">
          <header className="flex items-center justify-between gap-2 pb-1 border-b border-dark-outline-variant/60">
            <div className="flex items-center gap-gutter-xs">
              <History className="w-4 h-4 text-dark-primary" aria-hidden="true" />
              <h2 className="font-headline text-title-sm text-dark-on-surface">
                Recent Activity &amp; Tasks
              </h2>
            </div>
            <Link href="/tasks" className="font-label text-label-sm text-dark-primary hover:underline whitespace-nowrap shrink-0">
              View Job Queue
            </Link>
          </header>
          <div className="font-label text-label-sm text-dark-on-surface">Workspace activity records</div>
          <div className="rounded bg-dark-surface-container-lowest border border-dark-outline-variant p-gutter-sm font-mono text-mono-sm space-y-2 flex-1">
            {activityLog.slice(0, 6).map((item) => (
              <div key={item.id} className="flex items-center justify-between gap-2">
                <span className="truncate">
                  <span
                    className={
                      item.tone === 'success'
                        ? 'text-success'
                        : item.tone === 'warning'
                        ? 'text-warning'
                        : 'text-dark-primary'
                    }
                  >
                    {item.tag}
                  </span>{' '}
                  {item.text}
                </span>
                <span className="text-dark-on-surface-variant tabular-nums shrink-0">{item.time}</span>
              </div>
            ))}
          </div>
        </article>

        <article className="xl:col-span-4 rounded-md bg-dark-surface-container-low border border-dark-outline-variant p-gutter-md flex flex-col gap-gutter-sm">
          <header className="flex items-center gap-gutter-xs pb-1 border-b border-dark-outline-variant/60">
            <Network className="w-4 h-4 text-dark-primary" aria-hidden="true" />
            <h2 className="font-headline text-title-sm text-dark-on-surface">Engine Integration Status</h2>
          </header>
          <div className="font-label text-label-sm text-dark-on-surface">Connection State</div>
          <div className="flex flex-col gap-2 text-body-sm">
            <div className="flex items-center justify-between">
              <span className="inline-flex items-center gap-1.5 text-dark-on-surface-variant">
                <Database className="w-3.5 h-3.5 text-dark-primary" aria-hidden="true" />
                <span>Database</span>
              </span>
              <span className="text-success font-mono text-mono-sm">Local workspace state</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="inline-flex items-center gap-1.5 text-dark-on-surface-variant">
                <Server className="w-3.5 h-3.5 text-dark-primary" aria-hidden="true" />
                <span>RPC Server</span>
              </span>
              <span className={`${engineStatusClass} font-mono text-mono-sm`} aria-live="polite">{engineStatusLabel}</span>
            </div>
            <div className="flex items-center justify-between gap-3 pt-1">
              <span className="font-label text-label-xs text-dark-on-surface-variant" aria-live="polite">
                {engineMessage ?? (reconnecting ? 'Reconnecting to Framework...' : '')}
              </span>
              <button
                type="button"
                onClick={reconnectFramework}
                disabled={!csrfToken || reconnecting || engineStatus?.status === 'not_configured'}
                className="inline-flex items-center gap-1.5 rounded border border-dark-outline-variant px-2.5 py-1.5 font-label text-label-xs text-dark-on-surface hover:border-dark-primary hover:text-dark-primary disabled:cursor-not-allowed disabled:opacity-50 transition-colors"
              >
                <RefreshCw className={`h-3 w-3 ${reconnecting ? 'animate-spin' : ''}`} aria-hidden="true" />
                {reconnecting ? 'Reconnecting' : 'Reconnect'}
              </button>
            </div>
            <Link
              href="/listeners"
              className="pt-2 border-t border-dark-outline-variant/70 flex items-start gap-2 font-mono text-mono-sm text-dark-on-surface-variant tabular-nums hover:text-dark-primary transition-colors group"
            >
              <Radio className="w-3.5 h-3.5 text-success mt-0.5 shrink-0" aria-hidden="true" />
              <div className="space-y-0.5 flex-1">
                <div className="flex items-center justify-between">
                  <span className="font-label text-label-sm text-dark-on-surface group-hover:text-dark-primary">
                    Sample listeners ({listeners.filter((l) => l.status === 'Listening').length} marked listening)
                  </span>
                  <span className="font-label text-label-sm text-dark-primary">Manage</span>
                </div>
                {listeners.slice(0, 3).map((lst) => (
                  <div key={lst.id}>
                    LHOST {lst.lhost}:{lst.lport} [{lst.protocol}]
                  </div>
                ))}
              </div>
            </Link>
          </div>
        </article>
      </section>

      {exportOpen && (
        <ExportReportModal
          onClose={() => setExportOpen(false)}
          defaultOnlyActiveSessions={true}
        />
      )}
    </main>
  );
}
