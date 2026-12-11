'use client';

import React, { useEffect, useMemo, useState } from 'react';
import Link from 'next/link';
import {
  Activity,
  Bug,
  Cpu,
  Database,
  FileDown,
  History,
  Lock,
  Radio,
  RefreshCw,
  Server,
  ShieldAlert,
  Terminal,
} from 'lucide-react';
import { useNexus } from '@/lib/nexus-store';
import { ExportReportModal } from './ExportReportModal';
import { PageHeader, Panel, SegmentedBar, StatCard, StatusPill, ToolButton } from './ui/primitives';

type EngineStatusPayload = {
  status: 'not_configured' | 'unsupported_protocol' | 'unauthenticated' | 'unavailable' | 'connected';
  version?: { version?: string } | null;
};

type OperatorSessionPayload = {
  authenticated: boolean;
  csrf_token?: string;
};

type WorkspacesStatusPayload = {
  database_connected?: boolean;
  database_driver?: string | null;
};

type HealthTelemetryPayload = {
  process_cpu_percent?: number | null;
  process_memory_mb?: number | null;
};

const DONUT_COLORS = ['#d64645', '#ef8426', '#43b6ed', '#2eb66e', '#f1a02b', '#a4cce6'];

function Sparkline({ points }: { points: number[] }) {
  const width = 92;
  const height = 28;
  if (points.length === 0) {
    return (
      <svg width={width} height={height} viewBox={`0 0 ${width} ${height}`} className="shrink-0" aria-hidden="true">
        <line
          x1="2"
          y1={height - 6}
          x2={width - 2}
          y2={height - 6}
          stroke="#2b3743"
          strokeWidth="1.5"
          strokeDasharray="3 3"
        />
      </svg>
    );
  }
  const normalized = points.length === 1 ? [points[0], points[0]] : points;
  const min = Math.min(...normalized);
  const max = Math.max(...normalized);
  const span = max - min || 1;
  const coords = normalized.map((val, idx) => {
    const x = 2 + (idx / (normalized.length - 1)) * (width - 4);
    const y = height - 4 - ((val - min) / span) * (height - 10);
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  });
  const areaPoints = `2,${height - 2} ${coords.join(' ')} ${width - 2},${height - 2}`;

  return (
    <svg width={width} height={height} viewBox={`0 0 ${width} ${height}`} className="shrink-0" aria-hidden="true">
      <defs>
        <linearGradient id="nexus-spark-fill" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor="#43b6ed" stopOpacity="0.35" />
          <stop offset="100%" stopColor="#43b6ed" stopOpacity="0" />
        </linearGradient>
      </defs>
      <polygon points={areaPoints} fill="url(#nexus-spark-fill)" />
      <polyline
        fill="none"
        stroke="#43b6ed"
        strokeWidth="1.75"
        strokeLinecap="round"
        strokeLinejoin="round"
        points={coords.join(' ')}
      />
    </svg>
  );
}

function ExposureDonut({
  slices,
  total,
}: {
  slices: Array<{ label: string; count: number; color: string }>;
  total: number;
}) {
  const size = 124;
  const cx = size / 2;
  const cy = size / 2;
  const radius = 44;
  const circumference = 2 * Math.PI * radius;

  const segments = useMemo(() => {
    if (total <= 0) return [];
    let offset = 0;
    return slices.map((slice) => {
      const length = (slice.count / total) * circumference;
      const item = { ...slice, length, offset };
      offset += length;
      return item;
    });
  }, [slices, total, circumference]);

  return (
    <div className="flex flex-col items-center gap-2.5">
      <div className="relative w-[124px] h-[124px] flex items-center justify-center">
        <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} className="-rotate-90" aria-hidden="true">
          <circle
            cx={cx}
            cy={cy}
            r={radius}
            fill="none"
            stroke="#2b3743"
            strokeWidth="15"
          />
          {segments.map((seg) => (
            <circle
              key={seg.label}
              cx={cx}
              cy={cy}
              r={radius}
              fill="none"
              stroke={seg.color}
              strokeWidth="15"
              strokeDasharray={`${seg.length} ${circumference - seg.length}`}
              strokeDashoffset={-seg.offset}
            />
          ))}
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center text-center pointer-events-none">
          <span className="font-headline text-[18px] leading-5 font-bold text-dark-on-surface tabular-nums">
            {total}
          </span>
          <span className="font-label text-[10px] text-dark-on-surface-variant">
            {total === 1 ? 'Finding' : 'Findings'}
          </span>
        </div>
      </div>

      {slices.length > 0 ? (
        <div className="flex flex-wrap justify-center gap-x-3 gap-y-1">
          {slices.map((slice) => (
            <span key={slice.label} className="inline-flex items-center gap-1 font-label text-[11px] text-dark-on-surface-variant">
              <span className="w-2 h-2 rounded-full shrink-0" style={{ backgroundColor: slice.color }} />
              <span className="text-dark-on-surface font-mono">{slice.label}</span>
              <span className="tabular-nums">({slice.count})</span>
            </span>
          ))}
        </div>
      ) : (
        <span className="font-body text-[11px] text-dark-on-surface-variant">No exposed services reported</span>
      )}
    </div>
  );
}

function ScanActivityChart({
  series,
}: {
  series: Array<{ label: string; progress: number; ports: number }>;
}) {
  const width = 360;
  const height = 108;
  const padX = 26;
  const padY = 12;
  const innerW = width - padX - 8;
  const innerH = height - padY * 2;

  if (series.length === 0) {
    return (
      <div className="relative h-[116px] rounded bg-dark-surface-container-lowest/70 border border-dark-outline-variant/60 flex items-center justify-center px-4 text-center">
        <span className="font-body text-body-sm text-dark-on-surface-variant">
          No scan or background job telemetry recorded for this workspace yet.
        </span>
      </div>
    );
  }

  const pts = series.length === 1 ? [series[0], series[0]] : series;
  const progressCoords = pts.map((item, i) => {
    const x = padX + (i / (pts.length - 1)) * innerW;
    const y = padY + (1 - Math.min(100, Math.max(0, item.progress)) / 100) * innerH;
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  });

  const maxPorts = Math.max(1, ...pts.map((p) => p.ports));
  const portCoords = pts.map((item, i) => {
    const x = padX + (i / (pts.length - 1)) * innerW;
    const y = padY + (1 - item.ports / maxPorts) * innerH;
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  });

  return (
    <div className="rounded bg-dark-surface-container-lowest/60 border border-dark-outline-variant/50 p-2">
      <svg viewBox={`0 0 ${width} ${height}`} className="w-full h-[108px]" aria-label="Scan and job activity chart">
        {[0, 50, 100].map((tick) => {
          const y = padY + (1 - tick / 100) * innerH;
          return (
            <g key={tick}>
              <line x1={padX} y1={y} x2={width - 8} y2={y} stroke="#2b3743" strokeWidth="1" strokeDasharray="2 3" />
              <text x="2" y={y + 3} fill="#64748b" fontSize="9" fontFamily="monospace">
                {tick}%
              </text>
            </g>
          );
        })}
        <polyline
          fill="none"
          stroke="#43b6ed"
          strokeWidth="2"
          strokeLinecap="round"
          strokeLinejoin="round"
          points={progressCoords.join(' ')}
        />
        <polyline
          fill="none"
          stroke="#2eb66e"
          strokeWidth="1.75"
          strokeLinecap="round"
          strokeLinejoin="round"
          strokeDasharray="4 2"
          points={portCoords.join(' ')}
        />
      </svg>
      <div className="mt-1 flex flex-wrap items-center gap-4 px-1 font-label text-[11px] text-dark-on-surface-variant">
        <span className="inline-flex items-center gap-1.5">
          <span className="w-2.5 h-0.5 bg-[#43b6ed]" /> Task Progress
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="w-2.5 h-0.5 bg-[#2eb66e]" /> Open Ports / Host
        </span>
      </div>
    </div>
  );
}

export function DashboardView() {
  const {
    hosts,
    workspace,
    sessions,
    credentials,
    lootFiles,
    listeners,
    tasks,
    operations,
    vulnerabilities,
    activityLog,
    lastSyncedLabel,
    syncNow,
  } = useNexus();

  const [exportOpen, setExportOpen] = useState(false);
  const [engineStatus, setEngineStatus] = useState<EngineStatusPayload | null>(null);
  const [dbStatus, setDbStatus] = useState<{ connected: boolean | null; driver: string | null }>({
    connected: null,
    driver: null,
  });
  const [telemetry, setTelemetry] = useState<HealthTelemetryPayload>({});
  const [csrfToken, setCsrfToken] = useState<string | null>(null);
  const [reconnecting, setReconnecting] = useState(false);
  const [engineMessage, setEngineMessage] = useState<string | null>(null);

  useEffect(() => {
    let active = true;

    const loadStatus = async () => {
      try {
        const [statusRes, sessionRes, wsRes, healthRes] = await Promise.all([
          fetch('/api/engine/status', { cache: 'no-store' }),
          fetch('/api/auth/session', { cache: 'no-store' }),
          fetch('/api/workspaces', { cache: 'no-store' }),
          fetch('/api/health', { cache: 'no-store' }),
        ]);

        if (statusRes.ok && active) {
          setEngineStatus((await statusRes.json()) as EngineStatusPayload);
        } else if (active) {
          setEngineStatus({ status: 'unavailable' });
        }

        if (sessionRes.ok && active) {
          const sessionPayload = (await sessionRes.json()) as OperatorSessionPayload;
          if (sessionPayload.authenticated && sessionPayload.csrf_token) {
            setCsrfToken(sessionPayload.csrf_token);
          }
        }

        if (wsRes.ok && active) {
          const wsPayload = (await wsRes.json()) as WorkspacesStatusPayload;
          setDbStatus({
            connected: Boolean(wsPayload.database_connected),
            driver: wsPayload.database_driver ?? null,
          });
        }

        if (healthRes.ok && active) {
          setTelemetry((await healthRes.json()) as HealthTelemetryPayload);
        }
      } catch {
        if (active) setEngineStatus({ status: 'unavailable' });
      }
    };

    void loadStatus();
    const refreshRpcStatus = () => {
      void fetch('/api/engine/status', { cache: 'no-store' })
        .then(async (response) => {
          if (!active) return;
          setEngineStatus(
            response.ok
              ? ((await response.json()) as EngineStatusPayload)
              : { status: 'unavailable' },
          );
        })
        .catch(() => {
          if (active) setEngineStatus({ status: 'unavailable' });
        });
    };
    const timer = window.setInterval(refreshRpcStatus, 10_000);
    window.addEventListener('nexus-rpc-connection-changed', refreshRpcStatus);
    return () => {
      active = false;
      window.clearInterval(timer);
      window.removeEventListener('nexus-rpc-connection-changed', refreshRpcStatus);
    };
  }, []);

  useEffect(() => {
    if (!workspace) return;
    void syncNow();
    const timer = setInterval(() => void syncNow(), 10_000);
    return () => clearInterval(timer);
    // The active workspace is the only value that changes the inventory scope.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [workspace]);

  const reconnectFramework = async () => {
    if (reconnecting) return;
    setReconnecting(true);
    setEngineMessage(null);

    try {
      const headers: Record<string, string> = {};
      if (csrfToken) headers['x-csrf-token'] = csrfToken;
      const response = await fetch('/api/engine/reconnect', {
        method: 'POST',
        headers,
        cache: 'no-store',
      });
      const payload = (await response.json()) as EngineStatusPayload;
      if (!response.ok) throw new Error('Framework session recovery request failed.');
      setEngineStatus(payload);
      window.dispatchEvent(new CustomEvent('nexus-rpc-connection-changed'));
      setEngineMessage(
        payload.status === 'connected'
          ? 'Framework connection restored and verified.'
          : 'Framework connection could not be restored.',
      );
    } catch {
      setEngineStatus({ status: 'unavailable' });
      setEngineMessage('Framework session recovery failed.');
    } finally {
      setReconnecting(false);
    }
  };

  // Live derived counts (no invented numbers)
  const linuxHosts = useMemo(() => hosts.filter((h) => h.osShort === 'Linux').length, [hosts]);
  const winHosts = useMemo(() => hosts.filter((h) => h.osShort === 'Win').length, [hosts]);
  const otherHosts = Math.max(0, hosts.length - linuxHosts - winHosts);
  const hostSparkline = useMemo(
    () => hosts.slice(-8).map((h) => Math.max(1, h.ports.length)),
    [hosts],
  );

  const activeSessions = useMemo(
    () => sessions.filter((session) => session.status !== 'Closed'),
    [sessions],
  );
  const meterpreterCount = useMemo(
    () =>
      activeSessions.filter(
        (s) => s.kind === 'Interactive' || /meterpreter/i.test(s.sessionType),
      ).length,
    [activeSessions],
  );
  const shellCount = Math.max(0, activeSessions.length - meterpreterCount);

  const critVulns = useMemo(
    () => vulnerabilities.filter((v) => v.severity === 'Critical').length,
    [vulnerabilities],
  );
  const highVulns = useMemo(
    () => vulnerabilities.filter((v) => v.severity === 'High').length,
    [vulnerabilities],
  );
  const medVulns = useMemo(
    () => vulnerabilities.filter((v) => v.severity === 'Medium').length,
    [vulnerabilities],
  );

  const hashCreds = useMemo(
    () => credentials.filter((c) => c.type === 'NTLM Hash' || c.type === 'SHA-512 Hash').length,
    [credentials],
  );
  const sshCreds = useMemo(
    () => credentials.filter((c) => c.type === 'SSH Key').length,
    [credentials],
  );
  const tokenOrLootCount = useMemo(
    () => credentials.filter((c) => c.type === 'API Token').length + lootFiles.length,
    [credentials, lootFiles],
  );

  const scanActivityRows = useMemo(() => {
    const taskRows = tasks.map((t) => ({
      id: `task-${t.id}`,
      name: t.name,
      scope: t.scope,
      status: t.status,
      progress: t.progress,
      summary: t.portsFound || t.ipsScanned || t.summary || '—',
    }));
    const opRows = operations.map((op) => ({
      id: `op-${op.id}`,
      name: op.action,
      scope: `${op.target}:${op.port}`,
      status:
        op.status === 'completed'
          ? 'Completed'
          : op.status === 'running' || op.status === 'dispatching'
            ? 'Running'
            : op.status === 'failed' || op.status === 'cancelled'
              ? 'Failed'
              : 'Queued',
      progress: op.status === 'completed' ? 100 : op.status === 'running' ? 50 : 0,
      summary: op.framework_job_id ? `Job #${op.framework_job_id}` : op.status.replace('_', ' '),
    }));
    return [...taskRows, ...opRows];
  }, [tasks, operations]);

  const chartSeries = useMemo(() => {
    if (scanActivityRows.length === 0 && hosts.length === 0) return [];
    const maxLen = Math.max(scanActivityRows.length, Math.min(hosts.length, 6));
    return Array.from({ length: maxLen }, (_, idx) => ({
      label: scanActivityRows[idx]?.name ?? hosts[idx]?.ip ?? String(idx + 1),
      progress: scanActivityRows[idx]?.progress ?? 0,
      ports: hosts[idx]?.ports.length ?? 0,
    }));
  }, [scanActivityRows, hosts]);

  const serviceSlices = useMemo(() => {
    const counts = new Map<string, number>();
    for (const vuln of vulnerabilities) {
      const key = vuln.port ? `${vuln.service.toUpperCase()} ${vuln.port}` : vuln.service.toUpperCase();
      counts.set(key, (counts.get(key) ?? 0) + 1);
    }
    return [...counts.entries()]
      .sort((a, b) => b[1] - a[1])
      .slice(0, 5)
      .map(([label, count], idx) => ({
        label,
        count,
        color: DONUT_COLORS[idx % DONUT_COLORS.length],
      }));
  }, [vulnerabilities]);

  const topRiskTargets = useMemo(() => {
    const rankOrder: Record<string, number> = { Critical: 0, High: 1, Medium: 2 };
    return [...vulnerabilities]
      .sort((a, b) => (rankOrder[a.severity] ?? 3) - (rankOrder[b.severity] ?? 3))
      .slice(0, 4);
  }, [vulnerabilities]);

  const engineStatusLabel = !engineStatus
    ? 'Checking…'
    : engineStatus.status === 'connected'
      ? `Connected${engineStatus.version?.version ? ` (${engineStatus.version.version})` : ''}`
      : engineStatus.status === 'not_configured'
        ? 'Not configured'
        : engineStatus.status === 'unsupported_protocol'
          ? 'Unsupported protocol'
          : engineStatus.status === 'unauthenticated'
            ? 'Authentication required'
            : 'Unavailable';

  const engineStatusClass =
    engineStatus?.status === 'connected'
      ? 'text-success'
      : engineStatus?.status === 'not_configured'
        ? 'text-dark-on-surface-variant'
        : 'text-warning';

  const databaseLabel =
    dbStatus.connected === null
      ? 'Checking…'
      : dbStatus.connected
        ? dbStatus.driver
          ? dbStatus.driver.toLowerCase() === 'postgresql'
            ? 'PostgreSQL (Connected)'
            : `${dbStatus.driver.toUpperCase()} (Connected)`
          : 'Connected'
        : 'Disconnected';

  return (
    <main className="flex-1 px-gutter-lg pt-gutter-md pb-gutter-md flex flex-col gap-gutter-md bg-dark-background min-w-0">
      <PageHeader
        title="Dashboard View"
        actions={
          <>
            <ToolButton
              icon={<RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />}
              onClick={syncNow}
              aria-label="Refresh dashboard data"
            >
              <span>Refresh · {lastSyncedLabel}</span>
            </ToolButton>
            <ToolButton
              variant="primary"
              icon={<FileDown className="w-3.5 h-3.5" aria-hidden="true" />}
              onClick={() => setExportOpen(true)}
              disabled={activeSessions.length === 0 && vulnerabilities.length === 0}
            >
              Export Report
            </ToolButton>
          </>
        }
      />

      {/* Row 1: 4 KPI StatCards */}
      <section aria-label="Workspace metrics" className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-gutter-md">
        <StatCard
          href="/target-map"
          title="Discovered Assets"
          icon={<Server className="w-4 h-4 text-dark-primary" aria-hidden="true" />}
          value={`${hosts.length} ${hosts.length === 1 ? 'Host' : 'Hosts'}`}
          visual={<Sparkline points={hostSparkline} />}
          bar={
            <SegmentedBar
              segments={[
                { label: 'Linux', value: linuxHosts, colorClass: 'bg-dark-primary-container' },
                { label: 'Windows', value: winHosts, colorClass: 'bg-dark-primary' },
                { label: 'Other', value: otherHosts, colorClass: 'bg-dark-outline' },
              ]}
            />
          }
          caption={
            <span className="flex flex-wrap items-center gap-x-2 gap-y-0.5 tabular-nums">
              <span>
                <strong className="text-dark-primary font-semibold">{linuxHosts}</strong> Linux
              </span>
              <span>·</span>
              <span>
                <strong className="text-dark-on-surface font-semibold">{winHosts}</strong> Windows
              </span>
              <span>·</span>
              <span>
                <strong className="text-dark-on-surface-variant font-semibold">{otherHosts}</strong> Other
              </span>
            </span>
          }
        />

        <StatCard
          href="/sessions"
          title="Active Sessions"
          icon={<Terminal className="w-4 h-4 text-success" aria-hidden="true" />}
          badge={
            activeSessions.length > 0 ? (
              <StatusPill tone="success">● Live session activity</StatusPill>
            ) : (
              <StatusPill tone="neutral">No live shells</StatusPill>
            )
          }
          value={`${activeSessions.length} ${activeSessions.length === 1 ? 'Live Shell' : 'Live Shells'}`}
          bar={
            <SegmentedBar
              segments={[
                { label: 'Meterpreter', value: meterpreterCount, colorClass: 'bg-dark-primary-container' },
                { label: 'Shell', value: shellCount, colorClass: 'bg-success' },
              ]}
            />
          }
          caption={
            <span className="flex flex-wrap items-center gap-x-2 gap-y-0.5 tabular-nums">
              <span>
                <strong className="text-dark-primary font-semibold">{meterpreterCount}</strong> Meterpreter
              </span>
              <span>·</span>
              <span>
                <strong className="text-dark-on-surface font-semibold">{shellCount}</strong> Shell
              </span>
            </span>
          }
        />

        <StatCard
          href="/vulnerabilities"
          title="Vulnerability Summary"
          icon={<Bug className="w-4 h-4 text-dark-error" aria-hidden="true" />}
          value={`${vulnerabilities.length} Identified`}
          bar={
            <SegmentedBar
              segments={[
                { label: 'Critical', value: critVulns, colorClass: 'bg-dark-error' },
                { label: 'High', value: highVulns, colorClass: 'bg-warning' },
                { label: 'Medium', value: medVulns, colorClass: 'bg-dark-tertiary-container' },
              ]}
            />
          }
          caption={
            <span className="flex flex-wrap items-center gap-x-2 gap-y-0.5 tabular-nums">
              <span>
                <strong className="text-dark-error font-semibold">{critVulns}</strong> Critical
              </span>
              <span>·</span>
              <span>
                <strong className="text-warning font-semibold">{highVulns}</strong> High
              </span>
              <span>·</span>
              <span>
                <strong className="text-dark-tertiary font-semibold">{medVulns}</strong> Medium
              </span>
            </span>
          }
        />

        <StatCard
          href="/loot"
          title="Loot & Credentials"
          icon={<Lock className="w-4 h-4 text-dark-on-surface-variant" aria-hidden="true" />}
          value={`${credentials.length + lootFiles.length} Collected`}
          bar={
            <SegmentedBar
              segments={[
                { label: 'Hashes', value: hashCreds, colorClass: 'bg-dark-primary-container' },
                { label: 'SSH Keys', value: sshCreds, colorClass: 'bg-success' },
                { label: 'Tokens & Loot', value: tokenOrLootCount, colorClass: 'bg-dark-secondary' },
              ]}
            />
          }
          caption={
            <span className="flex flex-wrap items-center gap-x-2 gap-y-0.5 tabular-nums">
              <span>
                <strong className="text-dark-primary font-semibold">{hashCreds}</strong> Hashes
              </span>
              <span>·</span>
              <span>
                <strong className="text-dark-on-surface font-semibold">{sshCreds}</strong> SSH Keys
              </span>
              <span>·</span>
              <span>
                <strong className="text-dark-on-surface font-semibold">{tokenOrLootCount}</strong> Tokens/Loot
              </span>
            </span>
          }
        />
      </section>

      {/* Row 2: Scan Activity, Vulnerability Breakdown, Active Sessions Table */}
      <section className="grid grid-cols-1 xl:grid-cols-12 gap-gutter-md">
        <Panel
          title="Network Scan & Recon Activity"
          icon={<Activity className="w-4 h-4 text-dark-primary" aria-hidden="true" />}
          headerRight={
            <Link href="/recon" className="font-label text-label-sm text-dark-primary hover:underline">
              Open Recon
            </Link>
          }
          className="xl:col-span-4"
          bodyClassName="flex flex-col gap-3 flex-1 justify-between"
        >
          <ScanActivityChart series={chartSeries} />

          <div className="divide-y divide-dark-outline-variant/60">
            {scanActivityRows.length === 0 ? (
              <div className="py-4 text-center font-body text-body-sm text-dark-on-surface-variant">
                No background scan jobs or operations queued.
              </div>
            ) : (
              scanActivityRows.slice(0, 4).map((job) => (
                <div key={job.id} className="py-2 flex items-center justify-between gap-2 text-body-sm">
                  <div className="min-w-0">
                    <div className="text-dark-on-surface truncate">
                      {job.name}
                      {job.scope ? <span className="text-dark-on-surface-variant"> ({job.scope})</span> : null}
                    </div>
                  </div>
                  <div className="flex items-center gap-3 shrink-0 tabular-nums">
                    <span
                      className={
                        job.status === 'Completed'
                          ? 'text-success font-label text-label-sm'
                          : job.status === 'Running'
                            ? 'text-dark-primary font-label text-label-sm'
                            : job.status === 'Failed'
                              ? 'text-dark-error font-label text-label-sm'
                              : 'text-dark-on-surface-variant font-label text-label-sm'
                      }
                    >
                      {job.status === 'Completed'
                        ? '100% Complete'
                        : job.status === 'Running'
                          ? `Running (${job.progress}%)`
                          : job.status}
                    </span>
                    <span className="font-mono text-mono-sm text-dark-on-surface-variant">{job.summary}</span>
                  </div>
                </div>
              ))
            )}
          </div>
        </Panel>

        <Panel
          title="Vulnerability & Exposure Breakdown"
          icon={<ShieldAlert className="w-4 h-4 text-warning" aria-hidden="true" />}
          headerRight={
            <Link href="/vulnerabilities" className="font-label text-label-sm text-dark-primary hover:underline">
              All Findings
            </Link>
          }
          className="xl:col-span-4"
        >
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-gutter-md items-start">
            <div className="flex flex-col gap-2">
              <div className="font-label text-label-md text-dark-on-surface">Vulnerabilities by Service</div>
              <ExposureDonut slices={serviceSlices} total={vulnerabilities.length} />
            </div>

            <div className="flex flex-col gap-2 min-w-0">
              <div className="font-label text-label-md text-dark-on-surface">Top Risk Targets</div>
              {topRiskTargets.length === 0 ? (
                <div className="rounded bg-dark-surface-container-lowest/70 border border-dark-outline-variant/60 p-3 font-body text-body-sm text-dark-on-surface-variant">
                  No verified vulnerability targets reported yet.
                </div>
              ) : (
                <div className="space-y-2.5">
                  {topRiskTargets.map((item) => {
                    const barColor =
                      item.severity === 'Critical'
                        ? 'bg-dark-error'
                        : item.severity === 'High'
                          ? 'bg-warning'
                          : 'bg-dark-tertiary-container';
                    const textColor =
                      item.severity === 'Critical'
                        ? 'text-dark-error'
                        : item.severity === 'High'
                          ? 'text-warning'
                          : 'text-dark-tertiary';
                    return (
                      <div key={item.id} className="flex items-start gap-2 min-w-0">
                        <span className={`w-1 self-stretch rounded-full shrink-0 ${barColor}`} aria-hidden="true" />
                        <div className="min-w-0">
                          <div className="font-mono text-mono-sm text-dark-on-surface truncate">
                            {item.hostIp}
                            {item.hostname ? ` (${item.hostname})` : ''}
                          </div>
                          <div className="font-body text-[12px] leading-4 truncate">
                            <span className={`font-semibold ${textColor}`}>{item.severity}:</span>{' '}
                            <span className="text-dark-on-surface-variant">{item.cve || item.title}</span>
                          </div>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          </div>
        </Panel>

        <Panel
          title="Active Meterpreter & Shell Sessions"
          icon={<Terminal className="w-4 h-4 text-dark-primary" aria-hidden="true" />}
          headerRight={
            <Link
              href="/sessions"
              className="inline-flex items-center gap-1 rounded border border-dark-outline-variant bg-dark-surface-container px-2 py-0.5 font-label text-label-sm text-dark-on-surface hover:border-dark-primary transition-colors"
            >
              <RefreshCw className="w-3 h-3" aria-hidden="true" />
              <span>Interactive</span>
            </Link>
          }
          className="xl:col-span-4"
          bodyClassName="px-0 pb-0"
        >
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="bg-dark-surface-container-high border-y border-dark-outline-variant font-label text-label-sm text-dark-on-surface-variant">
                  <th className="py-1.5 pl-gutter-md pr-2">ID</th>
                  <th className="py-1.5 px-2">Name</th>
                  <th className="py-1.5 px-2">User</th>
                  <th className="py-1.5 px-2">Type</th>
                  <th className="py-1.5 pl-2 pr-gutter-md text-right">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-dark-outline-variant/60 text-body-sm">
                {activeSessions.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="py-10 px-gutter-md text-center text-dark-on-surface-variant">
                      No active sessions reported by the Framework.
                    </td>
                  </tr>
                ) : (
                  activeSessions.slice(0, 5).map((session) => (
                    <tr key={session.id} className="hover:bg-dark-surface-container/60 transition-colors">
                      <td className="py-2 pl-gutter-md pr-2 font-mono text-mono-sm text-dark-on-surface tabular-nums">
                        {session.id}
                      </td>
                      <td className="py-2 px-2 min-w-0">
                        <div className="font-mono text-mono-sm text-dark-on-surface truncate">{session.ip}</div>
                        <div className="text-[11px] text-dark-on-surface-variant truncate">
                          {session.os || session.hostname || session.platform}
                        </div>
                      </td>
                      <td className="py-2 px-2 font-mono text-mono-sm text-dark-on-surface truncate max-w-[120px]">
                        {session.user || '—'}
                      </td>
                      <td className="py-2 px-2 text-dark-on-surface-variant whitespace-nowrap">
                        {session.sessionType || session.kind}
                      </td>
                      <td className="py-2 pl-2 pr-gutter-md text-right whitespace-nowrap">
                        <span
                          className={
                            session.status === 'Active'
                              ? 'text-success font-label text-label-sm'
                              : 'text-dark-on-surface-variant font-label text-label-sm'
                          }
                        >
                          {session.status}
                        </span>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </Panel>
      </section>

      {/* Row 3: Recent Activity Log & Background Jobs + Resource Usage / msfrpcd Status */}
      <section className="grid grid-cols-1 xl:grid-cols-12 gap-gutter-md">
        <Panel
          title="Recent Activity Log & Background Jobs"
          icon={<History className="w-4 h-4 text-dark-on-surface-variant" aria-hidden="true" />}
          headerRight={
            <Link href="/tasks" className="font-label text-label-sm text-dark-primary hover:underline">
              View Tasks
            </Link>
          }
          className="xl:col-span-9"
        >
          <div className="font-label text-label-md text-dark-on-surface mb-2">Recent Framework Events</div>
          {activityLog.length === 0 ? (
            <p className="py-6 text-center font-body text-body-sm text-dark-on-surface-variant">
              No recent Framework events recorded in this workspace.
            </p>
          ) : (
            <div className="space-y-2">
              {activityLog.slice(0, 6).map((item) => (
                <div key={item.id} className="flex items-start justify-between gap-3 font-mono text-mono-sm">
                  <span className="min-w-0 text-dark-on-surface">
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
                  <span className="shrink-0 text-dark-on-surface-variant tabular-nums">{item.time}</span>
                </div>
              ))}
            </div>
          )}
        </Panel>

        <Panel
          title="Resource Usage / msfrpcd Status"
          icon={<Cpu className="w-4 h-4 text-dark-on-surface-variant" aria-hidden="true" />}
          className="xl:col-span-3"
          bodyClassName="flex flex-col gap-2.5 justify-between flex-1"
        >
          <div className="space-y-2">
            <div className="font-label text-label-md text-dark-on-surface">Framework Services Status</div>

            <div className="flex items-center justify-between gap-2 text-body-sm">
              <span className="inline-flex items-center gap-1.5 text-dark-on-surface-variant">
                <Database className="w-3.5 h-3.5" aria-hidden="true" />
                Database
              </span>
              <span
                className={`font-mono text-mono-sm ${
                  dbStatus.connected ? 'text-success' : dbStatus.connected === false ? 'text-warning' : 'text-dark-on-surface-variant'
                }`}
              >
                {databaseLabel}
              </span>
            </div>

            <div className="flex items-center justify-between gap-2 text-body-sm">
              <span className="inline-flex items-center gap-1.5 text-dark-on-surface-variant">
                <Server className="w-3.5 h-3.5" aria-hidden="true" />
                RPC Server
              </span>
              <span className={`font-mono text-mono-sm ${engineStatusClass}`} aria-live="polite">
                {engineStatusLabel}
              </span>
            </div>

            <div className="pt-1 border-t border-dark-outline-variant/60">
              <div className="flex items-center gap-1.5 text-body-sm text-dark-on-surface-variant mb-1">
                <Radio className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Listeners</span>
              </div>
              {listeners.length === 0 ? (
                <div className="font-mono text-mono-sm text-dark-on-surface-variant">No active listeners</div>
              ) : (
                <div className="space-y-0.5">
                  {listeners.slice(0, 3).map((l) => (
                    <div key={l.id} className="font-mono text-[12px] text-dark-on-surface truncate">
                      LHOST {l.lhost}:{l.lport} [{l.protocol}]
                    </div>
                  ))}
                </div>
              )}
            </div>

            {(typeof telemetry.process_cpu_percent === 'number' || typeof telemetry.process_memory_mb === 'number') && (
              <div className="pt-1 border-t border-dark-outline-variant/60 flex items-center justify-between font-mono text-[12px] text-dark-on-surface-variant tabular-nums">
                <span>
                  CPU:{' '}
                  <span className="text-dark-on-surface">
                    {typeof telemetry.process_cpu_percent === 'number'
                      ? `${telemetry.process_cpu_percent.toFixed(1)}%`
                      : '—'}
                  </span>
                </span>
                <span>
                  RAM:{' '}
                  <span className="text-dark-on-surface">
                    {typeof telemetry.process_memory_mb === 'number'
                      ? telemetry.process_memory_mb >= 1024
                        ? `${(telemetry.process_memory_mb / 1024).toFixed(1)} GB`
                        : `${telemetry.process_memory_mb.toFixed(1)} MB`
                      : '—'}
                  </span>
                </span>
              </div>
            )}

            {engineMessage && (
              <p role="status" className="font-body text-[12px] text-dark-on-surface-variant">
                {engineMessage}
              </p>
            )}
          </div>

          <div className="flex items-center justify-end gap-2 pt-1">
            <Link
              href="/settings"
              className="inline-flex items-center gap-1.5 rounded border border-dark-outline-variant bg-dark-surface-container-highest px-2.5 py-1 font-label text-label-sm text-dark-on-surface hover:border-dark-primary/50 hover:text-dark-primary transition-colors"
            >
              Manage RPC
            </Link>
            <ToolButton
              icon={<RefreshCw className={`w-3 h-3 ${reconnecting ? 'animate-spin' : ''}`} aria-hidden="true" />}
              onClick={reconnectFramework}
              disabled={reconnecting || engineStatus?.status === 'not_configured'}
              className="py-1 text-label-sm"
            >
              {reconnecting ? 'Reconnecting' : 'Reconnect'}
            </ToolButton>
          </div>
        </Panel>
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
