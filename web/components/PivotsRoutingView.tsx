'use client';

import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  ArrowLeftRight,
  ArrowRight,
  Layers,
  Network,
  Play,
  Plus,
  RefreshCw,
  Route,
  Server,
  Settings2,
  User,
} from 'lucide-react';
import { useNexus } from '@/lib/nexus-store';
import {
  cx,
  PageHeader,
  Panel,
  StatCard,
  StatusPill,
  ToolButton,
} from './ui/primitives';

type RouteRuleKind = 'Autoroute' | 'SOCKS5' | 'SOCKS4a' | 'PortForward';
type BuilderMode = 'autoroute' | 'socks' | 'portfwd';

interface PivotRouteRule {
  id: string;
  workspaceId: string;
  kind: RouteRuleKind;
  destination: string;
  netmask: string | null;
  gatewaySessionId: string;
  gatewayLabel: string;
  gatewayIp: string | null;
  localBind: string;
  localPort: number | null;
  remoteHost: string | null;
  remotePort: number | null;
  status: 'STAGED' | 'ACTIVE' | 'PAUSED';
  layer: number;
  autoRegister: boolean;
  enforceHopLimit: boolean;
  frameworkJobId: string | null;
  lastVerifiedAt: number | null;
  lastLatencyMs: number | null;
  lastError: string | null;
  createdAt: number;
  updatedAt: number;
}

interface PivotListResponse {
  engineConnected?: boolean;
  pivots?: PivotRouteRule[];
  error?: string;
}

interface PivotMutationResponse {
  engineConnected?: boolean;
  dispatched?: boolean;
  commandPreview?: string;
  message?: string;
  pivot?: PivotRouteRule;
  error?: string;
}

interface PivotTestResponse {
  ok?: boolean;
  engineConnected?: boolean;
  latencyMs?: number | null;
  message?: string;
  pivot?: PivotRouteRule;
  error?: string;
}

const NETMASK_OPTIONS = [
  '255.255.255.0 (/24)',
  '255.255.0.0 (/16)',
  '255.0.0.0 (/8)',
  '255.255.255.255 (/32)',
];

function emitPivotConsole(line: string) {
  window.dispatchEvent(new CustomEvent('nexus-task-stream', { detail: { line } }));
}

function shortRuleId(id: string, index: number): string {
  if (id.startsWith('piv-') && id.length >= 10) {
    return `#${index + 1} (${id.slice(4, 8)})`;
  }
  return `#${index + 1}`;
}

export function PivotsRoutingView() {
  const { workspace, workspaces, sessions, safeMode, pushActivity } = useNexus();

  const activeWorkspaceId = useMemo(() => {
    const matched = workspaces.find((w) => w.name === workspace || w.id === workspace);
    return matched?.id || workspace || 'default';
  }, [workspace, workspaces]);

  const [routes, setRoutes] = useState<PivotRouteRule[]>([]);
  const [engineConnected, setEngineConnected] = useState(false);
  const [loading, setLoading] = useState(true);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [csrfToken, setCsrfToken] = useState<string | null>(null);

  const [builderMode, setBuilderMode] = useState<BuilderMode>('autoroute');
  const [gatewaySessionId, setGatewaySessionId] = useState<string>(sessions[0]?.id ?? '');
  const [subnetCidr, setSubnetCidr] = useState('');
  const [netmask, setNetmask] = useState(NETMASK_OPTIONS[0]);
  const [socksPort, setSocksPort] = useState('1080');
  const [socksVersion, setSocksVersion] = useState<'SOCKS5' | 'SOCKS4a'>('SOCKS5');
  const [localPort, setLocalPort] = useState('8443');
  const [remoteHost, setRemoteHost] = useState('');
  const [remotePort, setRemotePort] = useState('443');
  const [autoRegister, setAutoRegister] = useState(true);
  const [enforceHopLimit, setEnforceHopLimit] = useState(true);
  const [feedback, setFeedback] = useState<string | null>(null);

  const subnetInputRef = useRef<HTMLInputElement>(null);

  const authHeaders = useCallback(
    (includeJson = false): Record<string, string> => {
      const headers: Record<string, string> = {};
      if (includeJson) headers['Content-Type'] = 'application/json';
      if (csrfToken) headers['x-csrf-token'] = csrfToken;
      return headers;
    },
    [csrfToken],
  );

  const loadPivots = useCallback(
    async (withSpinner = true) => {
      if (withSpinner) setLoading(true);
      try {
        const res = await fetch(`/api/pivots/${encodeURIComponent(activeWorkspaceId)}`, {
          cache: 'no-store',
        });
        if (!res.ok) {
          const err = (await res.json().catch(() => ({}))) as PivotListResponse;
          setFeedback(err.error ?? 'Could not load persisted pivot routes from backend.');
          return;
        }
        const data = (await res.json()) as PivotListResponse;
        setRoutes(Array.isArray(data.pivots) ? data.pivots : []);
        setEngineConnected(Boolean(data.engineConnected));
      } catch {
        setFeedback('Could not reach the pivots and routing backend service.');
      } finally {
        setLoading(false);
      }
    },
    [activeWorkspaceId],
  );

  useEffect(() => {
    let active = true;
    fetch('/api/auth/session', { cache: 'no-store' })
      .then((res) => (res.ok ? res.json() : null))
      .then((data: { authenticated?: boolean; csrf_token?: string } | null) => {
        if (active && data?.authenticated && data.csrf_token) {
          setCsrfToken(data.csrf_token);
        }
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    let active = true;
    fetch(`/api/pivots/${encodeURIComponent(activeWorkspaceId)}`, { cache: 'no-store' })
      .then(async (res) => {
        if (!active) return;
        if (!res.ok) {
          const err = (await res.json().catch(() => ({}))) as PivotListResponse;
          setFeedback(err.error ?? 'Could not load persisted pivot routes from backend.');
          return;
        }
        const data = (await res.json()) as PivotListResponse;
        setRoutes(Array.isArray(data.pivots) ? data.pivots : []);
        setEngineConnected(Boolean(data.engineConnected));
      })
      .catch(() => {
        if (active) setFeedback('Could not reach the pivots and routing backend service.');
      })
      .finally(() => {
        if (active) setLoading(false);
      });

    const onRpcChanged = () => {
      void loadPivots(true);
    };
    window.addEventListener('nexus-rpc-connection-changed', onRpcChanged);
    return () => {
      active = false;
      window.removeEventListener('nexus-rpc-connection-changed', onRpcChanged);
    };
  }, [activeWorkspaceId, loadPivots]);

  const activeSessions = useMemo(
    () => sessions.filter((s) => s.status !== 'Closed'),
    [sessions],
  );

  const selectedSession =
    activeSessions.find((s) => s.id === gatewaySessionId) ?? activeSessions[0] ?? null;

  const autorouteEntries = useMemo(
    () => routes.filter((r) => r.kind === 'Autoroute'),
    [routes],
  );
  const proxyEntries = useMemo(
    () => routes.filter((r) => r.kind === 'SOCKS5' || r.kind === 'SOCKS4a' || r.kind === 'PortForward'),
    [routes],
  );
  const activeCount = useMemo(
    () => routes.filter((r) => r.status === 'ACTIVE').length,
    [routes],
  );
  const verifiedLatencies = useMemo(
    () =>
      routes
        .map((r) => r.lastLatencyMs)
        .filter((ms): ms is number => typeof ms === 'number' && Number.isFinite(ms)),
    [routes],
  );
  const avgLatencyMs = useMemo(() => {
    if (verifiedLatencies.length === 0) return null;
    const sum = verifiedLatencies.reduce((acc, v) => acc + v, 0);
    return Math.round(sum / verifiedLatencies.length);
  }, [verifiedLatencies]);

  const maxHopLayers = useMemo(() => {
    if (routes.length === 0) return 0;
    return routes.reduce((max, r) => Math.max(max, r.layer), 1);
  }, [routes]);

  const hopChainLabel = useMemo(() => {
    if (routes.length === 0) return 'No active lateral pivot chains';
    const gateways = Array.from(
      new Set(
        routes.map((r) =>
          r.gatewaySessionId === 'unassigned'
            ? 'Unassigned'
            : `Session #${r.gatewaySessionId}`,
        ),
      ),
    );
    return ['Operator', ...gateways.slice(0, 3)].join(' → ');
  }, [routes]);

  const resolveGatewayMeta = () => {
    if (selectedSession) {
      return {
        id: selectedSession.id,
        label: `Session #${selectedSession.id} (${selectedSession.ip})`,
        ip: selectedSession.ip,
      };
    }
    const fallbackId = gatewaySessionId.trim() || 'unassigned';
    return {
      id: fallbackId,
      label: fallbackId === 'unassigned' ? 'Unassigned session' : `Session #${fallbackId}`,
      ip: undefined,
    };
  };

  const createPivotRule = async (payload: Record<string, unknown>, activityLabel: string) => {
    setBusyAction('create');
    setFeedback(null);
    try {
      const res = await fetch(`/api/pivots/${encodeURIComponent(activeWorkspaceId)}`, {
        method: 'POST',
        headers: authHeaders(true),
        body: JSON.stringify(payload),
        cache: 'no-store',
      });
      const data = (await res.json().catch(() => ({}))) as PivotMutationResponse;
      if (!res.ok || !data.pivot) {
        const msg = data.error ?? 'Failed to save pivot rule.';
        setFeedback(msg);
        emitPivotConsole(`[!] ${msg}`);
        return;
      }
      setRoutes((prev) => [...prev, data.pivot!]);
      setEngineConnected(Boolean(data.engineConnected));
      setFeedback(data.message ?? `Saved ${activityLabel}.`);
      if (data.commandPreview) emitPivotConsole(data.commandPreview);
      if (data.dispatched) {
        emitPivotConsole(`[+] ${data.message}`);
      }
      pushActivity({
        tag: data.dispatched ? '[+]' : '[*]',
        tone: data.dispatched ? 'success' : 'primary',
        text: `${data.dispatched ? 'Activated' : 'Staged'} ${activityLabel}`,
      });
    } catch {
      setFeedback('Could not reach the pivots backend service.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleAddAutoroute = async () => {
    const cidr = subnetCidr.trim();
    if (!cidr) {
      setFeedback('Enter a target subnet CIDR (for example 192.168.50.0/24) before adding a route.');
      emitPivotConsole('[!] Missing target subnet CIDR for autoroute rule.');
      return;
    }
    const gw = resolveGatewayMeta();
    await createPivotRule(
      {
        kind: 'Autoroute',
        subnet: cidr,
        netmask,
        gatewaySessionId: gw.id,
        gatewayLabel: gw.label,
        gatewayIp: gw.ip,
        autoRegister,
        enforceHopLimit: safeMode || enforceHopLimit,
      },
      `autoroute ${cidr} via ${gw.label}`,
    );
  };

  const handleStartSocks = async () => {
    const port = Math.max(1, Math.min(65535, Number(socksPort) || 1080));
    const gw = resolveGatewayMeta();
    await createPivotRule(
      {
        kind: socksVersion,
        localBindHost: '127.0.0.1',
        localPort: port,
        gatewaySessionId: gw.id,
        gatewayLabel: gw.label,
        gatewayIp: gw.ip,
        autoRegister,
        enforceHopLimit: safeMode || enforceHopLimit,
      },
      `${socksVersion} proxy on 127.0.0.1:${port}`,
    );
  };

  const handleForwardPort = async () => {
    const lport = Math.max(1, Math.min(65535, Number(localPort) || 8443));
    const rport = Math.max(1, Math.min(65535, Number(remotePort) || 443));
    const rhost = remoteHost.trim();
    if (!rhost) {
      setFeedback('Enter a remote target host IP before adding a port forward.');
      emitPivotConsole('[!] Missing remote host for portfwd rule.');
      return;
    }
    const gw = resolveGatewayMeta();
    await createPivotRule(
      {
        kind: 'PortForward',
        localBindHost: '127.0.0.1',
        localPort: lport,
        remoteHost: rhost,
        remotePort: rport,
        gatewaySessionId: gw.id,
        gatewayLabel: gw.label,
        gatewayIp: gw.ip,
        autoRegister,
        enforceHopLimit: safeMode || enforceHopLimit,
      },
      `portfwd 127.0.0.1:${lport} → ${rhost}:${rport}`,
    );
  };

  const handleActivateRoute = async (rule: PivotRouteRule) => {
    setBusyAction(`activate:${rule.id}`);
    setFeedback(null);
    try {
      const res = await fetch(
        `/api/pivots/${encodeURIComponent(activeWorkspaceId)}/${encodeURIComponent(rule.id)}/activate`,
        {
          method: 'POST',
          headers: authHeaders(),
          cache: 'no-store',
        },
      );
      const data = (await res.json().catch(() => ({}))) as PivotMutationResponse;
      if (!res.ok || !data.pivot) {
        const msg = data.error ?? `Could not activate ${rule.destination} on Framework RPC.`;
        setFeedback(msg);
        emitPivotConsole(`[!] ${msg}`);
        void loadPivots();
        return;
      }
      setRoutes((prev) => prev.map((r) => (r.id === rule.id ? data.pivot! : r)));
      setEngineConnected(true);
      setFeedback(data.message ?? `Activated ${rule.destination}.`);
      if (data.commandPreview) emitPivotConsole(data.commandPreview);
      emitPivotConsole(`[+] ${data.message}`);
      pushActivity({
        tag: '[+]',
        tone: 'success',
        text: `Activated ${rule.kind} (${rule.destination})`,
      });
    } catch {
      setFeedback('Activation request failed.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleTestRoute = async (rule: PivotRouteRule) => {
    setBusyAction(`test:${rule.id}`);
    setFeedback(null);
    try {
      const res = await fetch(
        `/api/pivots/${encodeURIComponent(activeWorkspaceId)}/${encodeURIComponent(rule.id)}/test`,
        {
          method: 'POST',
          headers: authHeaders(),
          cache: 'no-store',
        },
      );
      const data = (await res.json().catch(() => ({}))) as PivotTestResponse;
      if (!res.ok) {
        setFeedback(data.error ?? 'Route verification request failed.');
        return;
      }
      if (data.pivot) {
        setRoutes((prev) => prev.map((r) => (r.id === rule.id ? data.pivot! : r)));
      }
      setEngineConnected(Boolean(data.engineConnected));
      const latencySuffix =
        typeof data.latencyMs === 'number' ? ` (${data.latencyMs} ms RPC RTT)` : '';
      const msg = `${data.message ?? 'Verification completed.'}${latencySuffix}`;
      setFeedback(msg);
      emitPivotConsole(`${data.ok ? '[+]' : '[*]'} ${msg}`);
    } catch {
      setFeedback('Could not reach the pivots verification endpoint.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleRemoveRoute = async (rule: PivotRouteRule) => {
    setBusyAction(`remove:${rule.id}`);
    setFeedback(null);
    try {
      const res = await fetch(
        `/api/pivots/${encodeURIComponent(activeWorkspaceId)}/${encodeURIComponent(rule.id)}`,
        {
          method: 'DELETE',
          headers: authHeaders(),
          cache: 'no-store',
        },
      );
      if (!res.ok) {
        const err = (await res.json().catch(() => ({}))) as { error?: string };
        setFeedback(err.error ?? 'Failed to remove pivot rule.');
        return;
      }
      setRoutes((prev) => prev.filter((r) => r.id !== rule.id));
      const msg = `Removed ${rule.kind} rule (${rule.destination}).`;
      setFeedback(msg);
      emitPivotConsole(`[!] ${msg}`);
      pushActivity({
        tag: '[!]',
        tone: 'warning',
        text: msg,
      });
    } catch {
      setFeedback('Could not reach the pivots backend service.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleFlushRoutes = async () => {
    setBusyAction('flush');
    setFeedback(null);
    try {
      const res = await fetch(
        `/api/pivots/${encodeURIComponent(activeWorkspaceId)}/flush`,
        {
          method: 'POST',
          headers: authHeaders(),
          cache: 'no-store',
        },
      );
      const data = (await res.json().catch(() => ({}))) as {
        message?: string;
        engineConnected?: boolean;
        error?: string;
      };
      if (!res.ok) {
        setFeedback(data.error ?? 'Failed to flush workspace pivot rules.');
        return;
      }
      setRoutes([]);
      setEngineConnected(Boolean(data.engineConnected));
      setFeedback(data.message ?? 'Cleared all workspace pivot routes and proxy rules.');
      emitPivotConsole('msf6 > route flush');
      pushActivity({
        tag: '[!]',
        tone: 'warning',
        text: 'Flushed workspace pivot routes and proxy rules',
      });
    } catch {
      setFeedback('Could not reach the pivots backend service.');
    } finally {
      setBusyAction(null);
    }
  };

  const uniqueHopNodes = useMemo(() => {
    const seen = new Map<string, { sessionId: string; ip?: string; subnets: string[] }>();
    for (const r of routes) {
      const existing = seen.get(r.gatewaySessionId) ?? {
        sessionId: r.gatewaySessionId,
        ip: r.gatewayIp ?? undefined,
        subnets: [],
      };
      if (r.kind === 'Autoroute' && !existing.subnets.includes(r.destination)) {
        existing.subnets.push(r.destination);
      }
      seen.set(r.gatewaySessionId, existing);
    }
    return Array.from(seen.values());
  }, [routes]);

  const tunnelHealthValue = useMemo(() => {
    if (engineConnected && activeCount > 0) {
      return avgLatencyMs !== null ? `Online · ${avgLatencyMs} ms` : `${activeCount} Active`;
    }
    if (engineConnected) return 'RPC Connected';
    if (routes.length > 0) return 'Staged Local';
    return 'Not Connected';
  }, [engineConnected, activeCount, avgLatencyMs, routes.length]);

  const tunnelHealthCaption = useMemo(() => {
    if (engineConnected && activeCount > 0) {
      return `${activeCount} of ${routes.length} rule(s) active on Metasploit Framework`;
    }
    if (engineConnected) {
      return 'Framework RPC ready — click Activate on staged rules';
    }
    if (routes.length > 0) {
      return 'Persisted on server — connect Framework RPC to activate';
    }
    return 'No active tunnel telemetry';
  }, [engineConnected, activeCount, routes.length]);

  return (
    <main className="flex-1 px-gutter-lg pt-gutter-md pb-gutter-md flex flex-col gap-gutter-md bg-dark-background min-w-0">
      <PageHeader
        title="Pivots & Routing"
        subtitle="Manage multi-hop lateral movement, SOCKS proxies, port forwarding, and autoroute rules"
        actions={
          <>
            <ToolButton
              variant="primary"
              icon={<Plus className="w-3.5 h-3.5" aria-hidden="true" />}
              onClick={() => {
                setBuilderMode('autoroute');
                subnetInputRef.current?.focus();
              }}
            >
              Add New Pivot Route
            </ToolButton>
            <ToolButton
              icon={<Play className="w-3.5 h-3.5" aria-hidden="true" />}
              onClick={() => setBuilderMode('socks')}
            >
              Start SOCKS Proxy
            </ToolButton>
            <ToolButton
              icon={<RefreshCw className={cx('w-3.5 h-3.5', loading && 'animate-spin')} aria-hidden="true" />}
              onClick={() => void loadPivots()}
              disabled={loading || busyAction !== null}
            >
              Sync
            </ToolButton>
            <ToolButton
              icon={<RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />}
              onClick={() => void handleFlushRoutes()}
              disabled={routes.length === 0 || busyAction !== null}
            >
              Flush Routes
            </ToolButton>
          </>
        }
      />

      {feedback && (
        <div
          role="status"
          className="rounded-md bg-dark-surface-container border border-dark-primary/40 px-gutter-md py-gutter-xs flex items-center justify-between gap-2 font-body text-body-sm text-dark-on-surface"
        >
          <span>{feedback}</span>
          <button
            type="button"
            onClick={() => setFeedback(null)}
            className="font-label text-label-sm text-dark-primary hover:underline cursor-pointer"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* 4-Column KPI Row */}
      <section className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-gutter-md">
        <StatCard
          title="Active Pivot Routes"
          icon={<Network className="w-4 h-4 text-success shrink-0" aria-hidden="true" />}
          value={`${autorouteEntries.length} Subnets Routed`}
          caption={
            autorouteEntries.length > 0
              ? autorouteEntries.map((r) => r.destination).join(', ')
              : 'No subnets routed'
          }
        />
        <StatCard
          title="SOCKS & Port Forwards"
          icon={<ArrowLeftRight className="w-4 h-4 text-dark-primary shrink-0" aria-hidden="true" />}
          value={`${proxyEntries.length} Proxies Configured`}
          caption={
            proxyEntries.length > 0
              ? proxyEntries.map((r) => `${r.kind} (${r.localBind})`).join(', ')
              : 'No active SOCKS or portfwd tunnels'
          }
        />
        <StatCard
          title="Pivot Jump Hops"
          icon={<Layers className="w-4 h-4 text-dark-primary shrink-0" aria-hidden="true" />}
          value={`${maxHopLayers} ${maxHopLayers === 1 ? 'Layer' : 'Layers'} Deep`}
          caption={hopChainLabel}
        />
        <StatCard
          title="Tunnel Health & Latency"
          icon={<Activity className="w-4 h-4 text-success shrink-0" aria-hidden="true" />}
          value={tunnelHealthValue}
          caption={tunnelHealthCaption}
        />
      </section>

      {/* Main Split Grid: Left Topology + Table (8 cols), Right Builder + Quick Actions (4 cols) */}
      <div className="grid grid-cols-12 gap-gutter-md flex-1 min-h-0">
        <div className="col-span-12 xl:col-span-8 flex flex-col gap-gutter-md min-w-0">
          {/* Pivot Topology Map */}
          <Panel
            title="Pivot Topology Map (Multi-Hop Lateral Path)"
            headerRight={
              <span className="font-mono text-mono-sm text-dark-on-surface-variant tabular-nums">
                {uniqueHopNodes.length} gateway {uniqueHopNodes.length === 1 ? 'hop' : 'hops'}
              </span>
            }
          >
            <div className="rounded bg-dark-surface-container-lowest border border-dark-outline-variant p-gutter-md overflow-x-auto">
              <div className="flex items-center gap-3 min-w-max">
                {/* Origin Operator Node */}
                <div className="rounded-md bg-dark-surface-container border border-dark-outline-variant px-3 py-2 flex items-center gap-2.5">
                  <User className="w-4 h-4 text-dark-primary shrink-0" aria-hidden="true" />
                  <div>
                    <div className="font-label text-label-sm text-dark-on-surface">
                      Operator / Local
                    </div>
                    <div className="font-mono text-[11px] text-dark-on-surface-variant">
                      {workspace || 'default'}
                    </div>
                  </div>
                </div>

                {uniqueHopNodes.length > 0 ? (
                  uniqueHopNodes.map((hop, idx) => (
                    <React.Fragment key={hop.sessionId}>
                      <div className="flex items-center gap-1.5 shrink-0">
                        <span className="h-px w-4 bg-dark-outline-variant" aria-hidden="true" />
                        <span className="rounded bg-dark-surface-container-high border border-dark-outline-variant px-1.5 py-0.5 font-mono text-[10px] text-dark-on-surface-variant">
                          {idx === 0 ? 'gateway' : `hop ${idx + 1}`}
                        </span>
                        <ArrowRight
                          className="w-3.5 h-3.5 text-dark-on-surface-variant shrink-0"
                          aria-hidden="true"
                        />
                      </div>
                      <div className="rounded-md bg-dark-surface-container border border-dark-primary/40 px-3 py-2 flex items-center gap-2.5">
                        <Server className="w-4 h-4 text-dark-primary shrink-0" aria-hidden="true" />
                        <div>
                          <div className="font-label text-label-sm text-dark-on-surface">
                            {hop.sessionId === 'unassigned'
                              ? 'Unassigned'
                              : `Session #${hop.sessionId}`}
                          </div>
                          <div className="font-mono text-[11px] text-dark-on-surface-variant tabular-nums">
                            {hop.ip ?? 'Gateway session'}
                          </div>
                        </div>
                      </div>
                      {hop.subnets.map((subnet) => (
                        <React.Fragment key={subnet}>
                          <ArrowRight
                            className="w-4 h-4 text-dark-on-surface-variant shrink-0"
                            aria-hidden="true"
                          />
                          <div className="rounded-md bg-dark-surface-container-high border border-dark-outline-variant px-3 py-2">
                            <div className="font-label text-[11px] text-dark-on-surface-variant">
                              Subnet
                            </div>
                            <div className="font-mono text-mono-sm text-dark-on-surface tabular-nums">
                              {subnet}
                            </div>
                          </div>
                        </React.Fragment>
                      ))}
                    </React.Fragment>
                  ))
                ) : (
                  <>
                    <ArrowRight
                      className="w-4 h-4 text-dark-on-surface-variant shrink-0"
                      aria-hidden="true"
                    />
                    <div className="rounded-md border border-dashed border-dark-outline-variant px-4 py-2 font-body text-body-sm text-dark-on-surface-variant">
                      No active pivot hops — create an Autoroute, SOCKS Proxy, or Port Forward rule to map lateral paths.
                    </div>
                  </>
                )}
              </div>
            </div>
          </Panel>

          {/* Active Routing & Port Forwarding Table */}
          <Panel
            title="Active Routing & Port Forwarding Table"
            headerRight={
              <span className="font-mono text-mono-sm text-dark-on-surface-variant tabular-nums">
                {loading ? 'Loading…' : `${routes.length} configured`}
              </span>
            }
            className="flex-1"
            bodyClassName="p-0 flex-1 flex flex-col"
          >
            <div className="overflow-x-auto flex-1">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-y border-dark-outline-variant bg-dark-surface-container-high font-label text-label-sm text-dark-on-surface-variant">
                    <th className="py-2.5 px-3">Route ID</th>
                    <th className="py-2.5 px-3">Target Subnet / Destination</th>
                    <th className="py-2.5 px-3">Gateway Session</th>
                    <th className="py-2.5 px-3">Type</th>
                    <th className="py-2.5 px-3">Local Bind</th>
                    <th className="py-2.5 px-3">RPC Telemetry</th>
                    <th className="py-2.5 px-3">Status</th>
                    <th className="py-2.5 px-3">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-dark-outline-variant/60 font-mono text-mono-sm">
                  {routes.map((rule, index) => {
                    const telemetryParts: string[] = [];
                    if (rule.frameworkJobId) telemetryParts.push(`Job #${rule.frameworkJobId}`);
                    if (typeof rule.lastLatencyMs === 'number') {
                      telemetryParts.push(`${rule.lastLatencyMs} ms`);
                    }
                    const telemetryLabel =
                      telemetryParts.length > 0 ? telemetryParts.join(' · ') : 'Not verified';
                    return (
                      <tr key={rule.id} className="hover:bg-dark-surface-container transition-colors">
                        <td className="py-2 px-3 text-dark-on-surface tabular-nums whitespace-nowrap">
                          {shortRuleId(rule.id, index)}
                        </td>
                        <td className="py-2 px-3 text-dark-on-surface">
                          <div>{rule.destination}</div>
                          {rule.lastError && (
                            <div className="font-body text-[11px] text-warning mt-0.5">
                              {rule.lastError}
                            </div>
                          )}
                        </td>
                        <td className="py-2 px-3 font-body text-body-sm text-dark-on-surface">
                          {rule.gatewayLabel}
                        </td>
                        <td className="py-2 px-3 text-dark-primary whitespace-nowrap">{rule.kind}</td>
                        <td className="py-2 px-3 text-dark-on-surface tabular-nums whitespace-nowrap">
                          {rule.localBind}
                        </td>
                        <td className="py-2 px-3 text-dark-on-surface-variant tabular-nums whitespace-nowrap">
                          {telemetryLabel}
                        </td>
                        <td className="py-2 px-3">
                          <StatusPill
                            tone={
                              rule.status === 'ACTIVE'
                                ? 'success'
                                : rule.status === 'STAGED'
                                  ? 'info'
                                  : 'warning'
                            }
                          >
                            {rule.status}
                          </StatusPill>
                        </td>
                        <td className="py-2 px-3 whitespace-nowrap">
                          <div className="flex items-center gap-1.5">
                            {rule.status !== 'ACTIVE' && (
                              <button
                                type="button"
                                disabled={busyAction !== null}
                                onClick={() => void handleActivateRoute(rule)}
                                className="px-2 py-0.5 rounded bg-dark-surface-container border border-dark-primary/60 font-label text-[11px] text-dark-primary hover:bg-dark-primary/15 cursor-pointer disabled:opacity-50"
                              >
                                {busyAction === `activate:${rule.id}` ? 'Starting…' : 'Activate'}
                              </button>
                            )}
                            <button
                              type="button"
                              disabled={busyAction !== null}
                              onClick={() => void handleTestRoute(rule)}
                              className="px-2 py-0.5 rounded bg-dark-surface-container border border-dark-outline-variant font-label text-[11px] text-dark-on-surface hover:border-dark-primary cursor-pointer disabled:opacity-50"
                            >
                              {busyAction === `test:${rule.id}` ? 'Testing…' : 'Test'}
                            </button>
                            <button
                              type="button"
                              disabled={busyAction !== null}
                              onClick={() => void handleRemoveRoute(rule)}
                              className="px-2 py-0.5 rounded bg-dark-surface-container border border-dark-outline-variant font-label text-[11px] text-dark-on-surface hover:border-dark-error cursor-pointer disabled:opacity-50"
                            >
                              {rule.kind === 'Autoroute' ? 'Remove' : 'Stop'}
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                  {!loading && routes.length === 0 && (
                    <tr>
                      <td
                        colSpan={8}
                        className="py-8 px-4 text-center font-body text-body-sm text-dark-on-surface-variant"
                      >
                        No pivot routes, SOCKS proxies, or port forwarding rules are active in this workspace.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </Panel>
        </div>

        {/* Right: Route & SOCKS Proxy Builder + Quick Actions (4 cols) */}
        <aside className="col-span-12 xl:col-span-4 flex flex-col gap-gutter-md min-w-0">
          <Panel
            title="Route & SOCKS Proxy Builder"
            bodyClassName="flex flex-col gap-gutter-sm"
          >
            <label className="flex flex-col gap-1">
              <span className="font-label text-label-sm text-dark-on-surface-variant">
                Gateway Session
              </span>
              <select
                value={gatewaySessionId}
                onChange={(e) => setGatewaySessionId(e.target.value)}
                className="w-full rounded bg-dark-surface-container border border-dark-outline-variant px-2.5 py-1.5 font-body text-body-sm text-dark-on-surface focus:border-dark-primary outline-none"
              >
                {activeSessions.length === 0 ? (
                  <option value="">No active Framework sessions available</option>
                ) : (
                  activeSessions.map((sess) => (
                    <option key={sess.id} value={sess.id}>
                      Session #{sess.id} - {sess.hostname} ({sess.ip})
                    </option>
                  ))
                )}
              </select>
            </label>

            {/* 3-Tab Mode Selector */}
            <div className="grid grid-cols-3 rounded bg-dark-surface-container border border-dark-outline-variant p-0.5 gap-0.5">
              {(
                [
                  { id: 'autoroute', label: 'Autoroute', icon: Route },
                  { id: 'socks', label: 'SOCKS Proxy', icon: Network },
                  { id: 'portfwd', label: 'Port Forward', icon: ArrowLeftRight },
                ] as const
              ).map((tab) => {
                const Icon = tab.icon;
                const active = builderMode === tab.id;
                return (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => setBuilderMode(tab.id)}
                    className={cx(
                      'py-1.5 px-2 rounded-sm font-label text-label-sm inline-flex items-center justify-center gap-1 transition-colors cursor-pointer whitespace-nowrap',
                      active
                        ? 'bg-dark-surface-container-high text-dark-primary'
                        : 'text-dark-on-surface-variant hover:text-dark-on-surface',
                    )}
                  >
                    <Icon className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                    <span>{tab.label}</span>
                  </button>
                );
              })}
            </div>

            {/* Subnet CIDR + Netmask */}
            <div className="grid grid-cols-2 gap-gutter-xs">
              <label className="flex flex-col gap-1 min-w-0">
                <span className="font-label text-label-sm text-dark-on-surface-variant">
                  Subnet CIDR / Target IP
                </span>
                <input
                  ref={subnetInputRef}
                  type="text"
                  placeholder="192.168.50.0/24"
                  value={subnetCidr}
                  onChange={(e) => setSubnetCidr(e.target.value)}
                  className="w-full rounded bg-dark-surface-container border border-dark-outline-variant px-2.5 py-1.5 font-mono text-mono-sm text-dark-on-surface placeholder:text-dark-on-surface-variant focus:border-dark-primary outline-none"
                />
              </label>
              <label className="flex flex-col gap-1 min-w-0">
                <span className="font-label text-label-sm text-dark-on-surface-variant">
                  Netmask
                </span>
                <select
                  value={netmask}
                  onChange={(e) => setNetmask(e.target.value)}
                  className="w-full rounded bg-dark-surface-container border border-dark-outline-variant px-2 py-1.5 font-mono text-mono-sm text-dark-on-surface focus:border-dark-primary outline-none"
                >
                  {NETMASK_OPTIONS.map((opt) => (
                    <option key={opt} value={opt}>
                      {opt}
                    </option>
                  ))}
                </select>
              </label>
            </div>

            {/* SOCKS Port + Version */}
            <div className="grid grid-cols-2 gap-gutter-xs">
              <label className="flex flex-col gap-1 min-w-0">
                <span className="font-label text-label-sm text-dark-on-surface-variant">
                  SOCKS Port
                </span>
                <input
                  type="number"
                  min={1}
                  max={65535}
                  value={socksPort}
                  onChange={(e) => setSocksPort(e.target.value)}
                  className="w-full rounded bg-dark-surface-container border border-dark-outline-variant px-2.5 py-1.5 font-mono text-mono-sm text-dark-on-surface tabular-nums focus:border-dark-primary outline-none"
                />
              </label>
              <label className="flex flex-col gap-1 min-w-0">
                <span className="font-label text-label-sm text-dark-on-surface-variant">
                  SOCKS Version
                </span>
                <select
                  value={socksVersion}
                  onChange={(e) => setSocksVersion(e.target.value as 'SOCKS5' | 'SOCKS4a')}
                  className="w-full rounded bg-dark-surface-container border border-dark-outline-variant px-2 py-1.5 font-mono text-mono-sm text-dark-on-surface focus:border-dark-primary outline-none"
                >
                  <option value="SOCKS5">SOCKS5</option>
                  <option value="SOCKS4a">SOCKS4a</option>
                </select>
              </label>
            </div>

            {/* PortFwd: Local Port / Remote Host / Remote Port */}
            <div className="grid grid-cols-12 gap-gutter-xs">
              <label className="col-span-4 flex flex-col gap-1 min-w-0">
                <span className="font-label text-label-sm text-dark-on-surface-variant">
                  Local Port
                </span>
                <input
                  type="number"
                  min={1}
                  max={65535}
                  value={localPort}
                  onChange={(e) => setLocalPort(e.target.value)}
                  className="w-full rounded bg-dark-surface-container border border-dark-outline-variant px-2 py-1.5 font-mono text-mono-sm text-dark-on-surface tabular-nums focus:border-dark-primary outline-none"
                />
              </label>
              <label className="col-span-5 flex flex-col gap-1 min-w-0">
                <span className="font-label text-label-sm text-dark-on-surface-variant">
                  Remote Host
                </span>
                <input
                  type="text"
                  placeholder="Target IP"
                  value={remoteHost}
                  onChange={(e) => setRemoteHost(e.target.value)}
                  className="w-full rounded bg-dark-surface-container border border-dark-outline-variant px-2 py-1.5 font-mono text-mono-sm text-dark-on-surface placeholder:text-dark-on-surface-variant focus:border-dark-primary outline-none"
                />
              </label>
              <label className="col-span-3 flex flex-col gap-1 min-w-0">
                <span className="font-label text-label-sm text-dark-on-surface-variant">
                  Remote Port
                </span>
                <input
                  type="number"
                  min={1}
                  max={65535}
                  value={remotePort}
                  onChange={(e) => setRemotePort(e.target.value)}
                  className="w-full rounded bg-dark-surface-container border border-dark-outline-variant px-2 py-1.5 font-mono text-mono-sm text-dark-on-surface tabular-nums focus:border-dark-primary outline-none"
                />
              </label>
            </div>

            {/* Guardrail checkboxes */}
            <div className="flex flex-col gap-1.5 pt-0.5 font-body text-body-sm text-dark-on-surface">
              <label className="inline-flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={autoRegister}
                  onChange={(e) => setAutoRegister(e.target.checked)}
                  className="accent-dark-primary-container"
                />
                <span>Auto-register route in Metasploit</span>
              </label>
              <label className="inline-flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={safeMode || enforceHopLimit}
                  onChange={(e) => setEnforceHopLimit(e.target.checked)}
                  className="accent-dark-primary-container"
                />
                <span>Safe Mode: Enforce hop rate limiting</span>
              </label>
            </div>

            {/* 3 Action Buttons */}
            <div className="flex flex-wrap items-center gap-gutter-xs pt-1">
              <ToolButton
                variant="primary"
                icon={<Plus className="w-3.5 h-3.5" aria-hidden="true" />}
                onClick={() => void handleAddAutoroute()}
                disabled={busyAction !== null}
                className="flex-1 justify-center px-2.5 text-label-sm"
              >
                Add Route
              </ToolButton>
              <ToolButton
                icon={<Play className="w-3 h-3" aria-hidden="true" />}
                onClick={() => void handleStartSocks()}
                disabled={busyAction !== null}
                className="flex-1 justify-center px-2.5 text-label-sm"
              >
                Start SOCKS Proxy
              </ToolButton>
              <ToolButton
                icon={<ArrowLeftRight className="w-3 h-3" aria-hidden="true" />}
                onClick={() => void handleForwardPort()}
                disabled={busyAction !== null}
                className="flex-1 justify-center px-2.5 text-label-sm"
              >
                Forward Port
              </ToolButton>
            </div>
          </Panel>

          {/* Quick Actions */}
          <Panel
            title="Quick Actions"
            bodyClassName="flex flex-col gap-gutter-xs"
          >
            <span className="font-label text-label-sm text-dark-on-surface-variant">
              Route Presets
            </span>
            <button
              type="button"
              onClick={() => {
                setBuilderMode('autoroute');
                emitPivotConsole('msf6 > run post/multi/manage/autoroute');
                setFeedback(
                  'Selected Autoroute mode. Enter a target subnet CIDR and click Add Route.',
                );
                subnetInputRef.current?.focus();
              }}
              className="w-full rounded bg-dark-surface-container border border-dark-outline-variant px-gutter-sm py-2 text-left font-label text-label-md text-dark-on-surface hover:border-dark-primary transition-colors flex items-center gap-2 cursor-pointer"
            >
              <ArrowLeftRight className="w-4 h-4 text-dark-primary shrink-0" aria-hidden="true" />
              <span>AutoRoute Subnets via Session</span>
            </button>
            <button
              type="button"
              onClick={() => {
                setBuilderMode('socks');
                setSocksPort('1080');
                setSocksVersion('SOCKS5');
                setFeedback(
                  'Configured global SOCKS5 preset on port 1080. Click Start SOCKS Proxy to register.',
                );
              }}
              className="w-full rounded bg-dark-surface-container border border-dark-outline-variant px-gutter-sm py-2 text-left font-label text-label-md text-dark-on-surface hover:border-dark-primary transition-colors flex items-center gap-2 cursor-pointer"
            >
              <Settings2 className="w-4 h-4 text-dark-on-surface-variant shrink-0" aria-hidden="true" />
              <span>Configure Global SOCKS5 Proxy</span>
            </button>
          </Panel>
        </aside>
      </div>
    </main>
  );
}
