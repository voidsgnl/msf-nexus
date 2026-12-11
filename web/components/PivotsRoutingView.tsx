'use client';

import React, { useEffect, useMemo, useRef, useState } from 'react';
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
  destination: string;
  netmask?: string;
  gatewaySessionId: string;
  gatewayLabel: string;
  gatewayIp?: string;
  kind: RouteRuleKind;
  localBind: string;
  trafficLabel: string;
  status: 'STAGED' | 'ACTIVE' | 'PAUSED';
  layer: number;
}

const NETMASK_OPTIONS = [
  '255.255.255.0 (/24)',
  '255.255.0.0 (/16)',
  '255.0.0.0 (/8)',
  '255.255.255.255 (/32)',
];

const PIVOT_STORAGE_PREFIX = 'metasploit_nexus_pivots_v1_';

function emitPivotConsole(line: string) {
  window.dispatchEvent(new CustomEvent('nexus-task-stream', { detail: { line } }));
}

export function PivotsRoutingView() {
  const { workspace, sessions, safeMode, pushActivity } = useNexus();

  const [routesByWorkspace, setRoutesByWorkspace] = useState<Record<string, PivotRouteRule[]>>({});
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

  const workspaceKey = workspace || 'default';
  const routes = useMemo(
    () => routesByWorkspace[workspaceKey] ?? [],
    [routesByWorkspace, workspaceKey],
  );

  useEffect(() => {
    try {
      const raw = window.localStorage.getItem(`${PIVOT_STORAGE_PREFIX}${workspaceKey}`);
      if (!raw) return;
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) {
        // Restore workspace-local staged routes after hydration.
        // eslint-disable-next-line react-hooks/set-state-in-effect
        setRoutesByWorkspace((prev) => ({
          ...prev,
          [workspaceKey]: parsed as PivotRouteRule[],
        }));
      }
    } catch {
      // Ignore malformed stored routes.
    }
  }, [workspaceKey]);

  const persistRoutes = (nextRoutes: PivotRouteRule[]) => {
    setRoutesByWorkspace((prev) => ({ ...prev, [workspaceKey]: nextRoutes }));
    try {
      window.localStorage.setItem(
        `${PIVOT_STORAGE_PREFIX}${workspaceKey}`,
        JSON.stringify(nextRoutes),
      );
    } catch {
      // Ignore storage quota errors.
    }
  };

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

  const maxHopLayers = useMemo(() => {
    if (routes.length === 0) return 0;
    return routes.reduce((max, r) => Math.max(max, r.layer), 1);
  }, [routes]);

  const hopChainLabel = useMemo(() => {
    if (routes.length === 0) return 'No active lateral pivot chains';
    const gateways = Array.from(new Set(routes.map((r) => `Session #${r.gatewaySessionId}`)));
    return ['Operator', ...gateways.slice(0, 3)].join(' → ');
  }, [routes]);

  const nextRouteId = () => `#${routes.length + 1}`;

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

  const handleAddAutoroute = () => {
    const cidr = subnetCidr.trim();
    if (!cidr) {
      setFeedback('Enter a target subnet CIDR (for example 192.168.50.0/24) before adding a route.');
      emitPivotConsole('[!] Missing target subnet CIDR for autoroute rule.');
      return;
    }
    const gw = resolveGatewayMeta();
    const rule: PivotRouteRule = {
      id: nextRouteId(),
      destination: cidr,
      netmask,
      gatewaySessionId: gw.id,
      gatewayLabel: gw.label,
      gatewayIp: gw.ip,
      kind: 'Autoroute',
      localBind: '—',
      trafficLabel: 'Not measured',
      status: 'STAGED',
      layer: Math.min(3, new Set(routes.map((r) => r.gatewaySessionId)).size + 1),
    };
    persistRoutes([...routes, rule]);
    setFeedback(
      `Staged autoroute for ${cidr} via ${gw.label}. Run route add inside a connected Framework session to activate.`,
    );
    emitPivotConsole(`msf6 > route add ${cidr.split('/')[0]} ${netmask.split(' ')[0]} ${gw.id}`);
    pushActivity({
      tag: '[*]',
      tone: 'primary',
      text: `Staged autoroute ${cidr} via ${gw.label}`,
    });
  };

  const handleStartSocks = () => {
    const port = Math.max(1, Math.min(65535, Number(socksPort) || 1080));
    const gw = resolveGatewayMeta();
    const rule: PivotRouteRule = {
      id: nextRouteId(),
      destination: `${socksVersion} Proxy`,
      gatewaySessionId: gw.id,
      gatewayLabel: gw.label,
      gatewayIp: gw.ip,
      kind: socksVersion,
      localBind: `127.0.0.1:${port}`,
      trafficLabel: 'Not measured',
      status: 'STAGED',
      layer: Math.max(1, maxHopLayers),
    };
    persistRoutes([...routes, rule]);
    setFeedback(
      `Staged ${socksVersion} proxy on 127.0.0.1:${port}. Start auxiliary/server/socks_proxy on a connected Framework RPC instance to bind.`,
    );
    emitPivotConsole('msf6 > use auxiliary/server/socks_proxy');
    emitPivotConsole(`msf6 auxiliary(server/socks_proxy) > set SRVPORT ${port}`);
    emitPivotConsole(
      `msf6 auxiliary(server/socks_proxy) > set VERSION ${socksVersion === 'SOCKS5' ? '5' : '4a'}`,
    );
    pushActivity({
      tag: '[*]',
      tone: 'primary',
      text: `Staged ${socksVersion} proxy on 127.0.0.1:${port}`,
    });
  };

  const handleForwardPort = () => {
    const lport = Math.max(1, Math.min(65535, Number(localPort) || 8443));
    const rport = Math.max(1, Math.min(65535, Number(remotePort) || 443));
    const rhost = remoteHost.trim();
    if (!rhost) {
      setFeedback('Enter a remote target host IP before staging a port forward.');
      emitPivotConsole('[!] Missing remote host for portfwd rule.');
      return;
    }
    const gw = resolveGatewayMeta();
    const rule: PivotRouteRule = {
      id: nextRouteId(),
      destination: `${rhost}:${rport} (PortFwd)`,
      gatewaySessionId: gw.id,
      gatewayLabel: gw.label,
      gatewayIp: gw.ip,
      kind: 'PortForward',
      localBind: `127.0.0.1:${lport}`,
      trafficLabel: 'Not measured',
      status: 'STAGED',
      layer: Math.max(1, maxHopLayers),
    };
    persistRoutes([...routes, rule]);
    setFeedback(
      `Staged port forward 127.0.0.1:${lport} → ${rhost}:${rport} via ${gw.label}.`,
    );
    emitPivotConsole(`meterpreter > portfwd add -l ${lport} -p ${rport} -r ${rhost}`);
    pushActivity({
      tag: '[*]',
      tone: 'primary',
      text: `Staged portfwd 127.0.0.1:${lport} → ${rhost}:${rport}`,
    });
  };

  const handleTestRoute = (rule: PivotRouteRule) => {
    emitPivotConsole(`msf6 > route print # verify ${rule.destination} via ${rule.gatewayLabel}`);
    setFeedback(
      `Queued verification command for ${rule.destination}. Live hop latency requires an active Framework RPC session.`,
    );
  };

  const handleRemoveRoute = (id: string) => {
    const next = routes.filter((r) => r.id !== id);
    persistRoutes(next);
    emitPivotConsole(`[!] Removed staged route ${id}.`);
  };

  const handleFlushRoutes = () => {
    persistRoutes([]);
    setFeedback('Cleared all locally staged pivot routes and proxy rules.');
    emitPivotConsole('msf6 > route flush');
  };

  const uniqueHopNodes = useMemo(() => {
    const seen = new Map<string, { sessionId: string; ip?: string; subnets: string[] }>();
    for (const r of routes) {
      const existing = seen.get(r.gatewaySessionId) ?? {
        sessionId: r.gatewaySessionId,
        ip: r.gatewayIp,
        subnets: [],
      };
      if (r.kind === 'Autoroute' && !existing.subnets.includes(r.destination)) {
        existing.subnets.push(r.destination);
      }
      seen.set(r.gatewaySessionId, existing);
    }
    return Array.from(seen.values());
  }, [routes]);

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
              icon={<RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />}
              onClick={handleFlushRoutes}
              disabled={routes.length === 0}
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
          value={`${proxyEntries.length} Proxies Active`}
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
          value={routes.length > 0 ? 'Staged Local' : 'Not Connected'}
          caption={
            routes.length > 0
              ? 'Framework RPC tunnel verification pending'
              : 'No active tunnel telemetry'
          }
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
                      {workspace || 'Local workbench'}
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
                            Session #{hop.sessionId}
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
                      No active pivot hops — stage an Autoroute, SOCKS Proxy, or Port Forward rule to map lateral paths.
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
                {routes.length} configured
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
                    <th className="py-2.5 px-3">Bytes Tx/Rx</th>
                    <th className="py-2.5 px-3">Status</th>
                    <th className="py-2.5 px-3">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-dark-outline-variant/60 font-mono text-mono-sm">
                  {routes.map((rule) => (
                    <tr key={rule.id} className="hover:bg-dark-surface-container transition-colors">
                      <td className="py-2 px-3 text-dark-on-surface tabular-nums">{rule.id}</td>
                      <td className="py-2 px-3 text-dark-on-surface">{rule.destination}</td>
                      <td className="py-2 px-3 font-body text-body-sm text-dark-on-surface">
                        {rule.gatewayLabel}
                      </td>
                      <td className="py-2 px-3 text-dark-primary">{rule.kind}</td>
                      <td className="py-2 px-3 text-dark-on-surface tabular-nums">
                        {rule.localBind}
                      </td>
                      <td className="py-2 px-3 text-dark-on-surface-variant tabular-nums">
                        {rule.trafficLabel}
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
                          <button
                            type="button"
                            onClick={() => handleTestRoute(rule)}
                            className="px-2 py-0.5 rounded bg-dark-surface-container border border-dark-outline-variant font-label text-[11px] text-dark-on-surface hover:border-dark-primary cursor-pointer"
                          >
                            Test
                          </button>
                          <button
                            type="button"
                            onClick={() => handleRemoveRoute(rule.id)}
                            className="px-2 py-0.5 rounded bg-dark-surface-container border border-dark-outline-variant font-label text-[11px] text-dark-on-surface hover:border-dark-error cursor-pointer"
                          >
                            {rule.kind === 'Autoroute' ? 'Remove' : 'Stop'}
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                  {routes.length === 0 && (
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
                onClick={handleAddAutoroute}
                className="flex-1 justify-center px-2.5 text-label-sm"
              >
                Add Route
              </ToolButton>
              <ToolButton
                icon={<Play className="w-3 h-3" aria-hidden="true" />}
                onClick={handleStartSocks}
                className="flex-1 justify-center px-2.5 text-label-sm"
              >
                Start SOCKS Proxy
              </ToolButton>
              <ToolButton
                icon={<ArrowLeftRight className="w-3 h-3" aria-hidden="true" />}
                onClick={handleForwardPort}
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
                  'Configured global SOCKS5 preset on port 1080. Click Start SOCKS to stage.',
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
