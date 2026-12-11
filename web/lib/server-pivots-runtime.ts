import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import {
  callActiveStandaloneRpc,
  isStandaloneRpcConfigured,
} from './server-rpc-runtime';

export type PivotRuleKind = 'Autoroute' | 'SOCKS5' | 'SOCKS4a' | 'PortForward';
export type PivotStatus = 'STAGED' | 'ACTIVE' | 'PAUSED';

export interface PivotRecord {
  id: string;
  workspaceId: string;
  kind: PivotRuleKind;
  destination: string;
  netmask: string | null;
  gatewaySessionId: string;
  gatewayLabel: string;
  gatewayIp: string | null;
  localBind: string;
  localPort: number | null;
  remoteHost: string | null;
  remotePort: number | null;
  status: PivotStatus;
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

export interface PivotListPayload {
  engineConnected: boolean;
  pivots: PivotRecord[];
}

export interface PivotMutationPayload {
  engineConnected: boolean;
  dispatched: boolean;
  commandPreview: string;
  message: string;
  pivot: PivotRecord;
}

export interface PivotTestPayload {
  ok: boolean;
  engineConnected: boolean;
  latencyMs: number | null;
  message: string;
  pivot: PivotRecord;
}

export interface PivotFlushPayload {
  removed: number;
  engineConnected: boolean;
  message: string;
}

const MAX_SAFE_HOP_LAYERS = 3;
const STORE_SYMBOL = Symbol.for('msf.nexus.pivots.store.v1');

interface PivotsDiskStore {
  workspaces: Record<string, PivotRecord[]>;
}

function resolveStoreFilePath(): string {
  const baseDir = path.resolve(process.cwd(), '.nexus');
  const filePath = path.resolve(baseDir, 'pivots-store.json');
  if (!filePath.startsWith(baseDir + path.sep)) {
    throw new Error('Invalid pivot store path.');
  }
  return filePath;
}

function loadStore(): PivotsDiskStore {
  const g = globalThis as Record<symbol, PivotsDiskStore | undefined>;
  if (g[STORE_SYMBOL]) return g[STORE_SYMBOL]!;

  let initial: PivotsDiskStore = { workspaces: {} };
  try {
    const filePath = resolveStoreFilePath();
    if (fs.existsSync(filePath)) {
      const raw = fs.readFileSync(filePath, 'utf8');
      const parsed = JSON.parse(raw) as Partial<PivotsDiskStore>;
      if (parsed && parsed.workspaces && typeof parsed.workspaces === 'object') {
        initial = { workspaces: parsed.workspaces };
      }
    }
  } catch {
    initial = { workspaces: {} };
  }
  g[STORE_SYMBOL] = initial;
  return initial;
}

function saveStore(store: PivotsDiskStore): void {
  try {
    const filePath = resolveStoreFilePath();
    const dir = path.dirname(filePath);
    fs.mkdirSync(dir, { recursive: true });
    const tmpPath = `${filePath}.${process.pid}.tmp`;
    fs.writeFileSync(tmpPath, JSON.stringify(store, null, 2), 'utf8');
    fs.renameSync(tmpPath, filePath);
  } catch {
    // Keep in-memory state consistent even if disk is read-only.
  }
}

export function isValidIdentifier(value: string): boolean {
  return /^[a-zA-Z0-9._-]{1,128}$/.test(value) && !value.includes('..');
}

function isValidIpv4(ip: string): boolean {
  const parts = ip.split('.');
  if (parts.length !== 4) return false;
  return parts.every((part) => {
    if (!/^\d{1,3}$/.test(part)) return false;
    const n = Number(part);
    return n >= 0 && n <= 255;
  });
}

function ipv4ToUint32(ip: string): number {
  const parts = ip.split('.').map(Number);
  return (((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3]) >>> 0;
}

function prefixToNetmask(prefix: number): string {
  if (prefix <= 0) return '0.0.0.0';
  const mask = (~0 << (32 - prefix)) >>> 0;
  return [
    (mask >>> 24) & 0xff,
    (mask >>> 16) & 0xff,
    (mask >>> 8) & 0xff,
    mask & 0xff,
  ].join('.');
}

function netmaskToPrefix(mask: string): number | null {
  if (!isValidIpv4(mask)) return null;
  const bits = ipv4ToUint32(mask);
  let seenZero = false;
  let ones = 0;
  for (let i = 31; i >= 0; i--) {
    const bit = (bits >>> i) & 1;
    if (bit === 1) {
      if (seenZero) return null;
      ones++;
    } else {
      seenZero = true;
    }
  }
  return ones;
}

function parseIpv4Subnet(
  rawSubnet: string,
  rawNetmask: string,
): { ok: true; cidr: string; ip: string; maskLabel: string } | { ok: false; error: string } {
  const trimmed = rawSubnet.trim();
  if (!trimmed || trimmed.length > 32) {
    return {
      ok: false,
      error: 'Target subnet must be a valid IPv4 address or CIDR (for example 192.168.50.0/24).',
    };
  }

  if (trimmed.includes('/')) {
    const [ipPart, prefixPart, extra] = trimmed.split('/');
    if (extra !== undefined || !isValidIpv4(ipPart) || !/^\d{1,2}$/.test(prefixPart)) {
      return { ok: false, error: 'Subnet must be a valid IPv4 CIDR (for example 192.168.50.0/24).' };
    }
    const prefix = Number(prefixPart);
    if (prefix < 0 || prefix > 32) {
      return { ok: false, error: 'CIDR prefix length must be between 0 and 32.' };
    }
    const mask = prefixToNetmask(prefix);
    return { ok: true, cidr: `${ipPart}/${prefix}`, ip: ipPart, maskLabel: `${mask} (/${prefix})` };
  }

  if (!isValidIpv4(trimmed)) {
    return { ok: false, error: 'Target subnet must be a valid IPv4 address or CIDR.' };
  }
  const maskToken = (rawNetmask.trim().split(/\s+/)[0] || '255.255.255.0').trim();
  const prefix = netmaskToPrefix(maskToken);
  if (prefix === null) {
    return {
      ok: false,
      error: 'Netmask must be a valid IPv4 subnet mask (for example 255.255.255.0).',
    };
  }
  return {
    ok: true,
    cidr: `${trimmed}/${prefix}`,
    ip: trimmed,
    maskLabel: `${maskToken} (/${prefix})`,
  };
}

function isValidHostnameOrIp(value: string): boolean {
  if (!value || value.length > 253) return false;
  if (isValidIpv4(value)) return true;
  if (/^[0-9a-fA-F:]+$/.test(value) && value.includes(':')) return true;
  return value.split('.').every(
    (label) =>
      label.length >= 1 &&
      label.length <= 63 &&
      !label.startsWith('-') &&
      !label.endsWith('-') &&
      /^[a-zA-Z0-9-]+$/.test(label),
  );
}

function parseGatewaySessionId(
  raw: unknown,
): { ok: true; value: string } | { ok: false; error: string } {
  const str = typeof raw === 'string' || typeof raw === 'number' ? String(raw).trim() : '';
  if (!str || str.toLowerCase() === 'unassigned') {
    return { ok: true, value: 'unassigned' };
  }
  if (!/^\d{1,6}$/.test(str)) {
    return { ok: false, error: 'Gateway session ID must be a positive integer.' };
  }
  const num = Number(str);
  if (num <= 0) {
    return { ok: false, error: 'Gateway session ID must be greater than zero.' };
  }
  return { ok: true, value: String(num) };
}

function parseLocalBindHost(raw: unknown): { ok: true; value: string } | { ok: false; error: string } {
  const str = typeof raw === 'string' ? raw.trim() : '';
  if (!str || str === '127.0.0.1') return { ok: true, value: '127.0.0.1' };
  if (str === '0.0.0.0') return { ok: true, value: '0.0.0.0' };
  return { ok: false, error: 'Local bind address must be 127.0.0.1 or 0.0.0.0.' };
}

function parsePort(raw: unknown): number | null {
  const n = typeof raw === 'number' ? raw : Number(raw);
  if (!Number.isInteger(n) || n < 1 || n > 65535) return null;
  return n;
}

function sanitizeLabel(raw: unknown, maxLen: number): string {
  if (typeof raw !== 'string') return '';
  return raw.replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, maxLen);
}

function commandPreviewFor(record: PivotRecord): string {
  if (record.kind === 'Autoroute') {
    const subnetIp = record.destination.split('/')[0];
    const maskDotted = record.netmask?.split(/\s+/)[0] || '255.255.255.0';
    return `msf6 > route add ${subnetIp} ${maskDotted} ${record.gatewaySessionId}`;
  }
  if (record.kind === 'SOCKS5' || record.kind === 'SOCKS4a') {
    const port = record.localPort ?? 1080;
    const version = record.kind === 'SOCKS5' ? '5' : '4a';
    return `msf6 > use auxiliary/server/socks_proxy; set SRVPORT ${port}; set VERSION ${version}; run -j`;
  }
  const lport = record.localPort ?? 8443;
  const rport = record.remotePort ?? 443;
  const rhost = record.remoteHost ?? '127.0.0.1';
  return `meterpreter > portfwd add -l ${lport} -p ${rport} -r ${rhost}`;
}

function extractJobId(value: Record<string, unknown>): string | null {
  const raw = value.job_id;
  if (typeof raw === 'number' && Number.isFinite(raw)) return String(raw);
  if (typeof raw === 'string' && raw.trim()) return raw.trim();
  return null;
}

function sessionExistsInMap(value: Record<string, unknown>, sessionId: string): boolean {
  const map =
    value.sessions && typeof value.sessions === 'object' && !Array.isArray(value.sessions)
      ? (value.sessions as Record<string, unknown>)
      : value;
  return Object.prototype.hasOwnProperty.call(map, sessionId);
}

function jobExistsInMap(value: Record<string, unknown>, jobId: string): boolean {
  const map =
    value.jobs && typeof value.jobs === 'object' && !Array.isArray(value.jobs)
      ? (value.jobs as Record<string, unknown>)
      : value;
  return (
    Object.prototype.hasOwnProperty.call(map, jobId) ||
    Object.prototype.hasOwnProperty.call(map, `job_${jobId}`)
  );
}

async function dispatchPivotToStandaloneRpc(
  record: PivotRecord,
): Promise<{ ok: true; jobId: string | null; latencyMs: number; message: string } | { ok: false; error: string }> {
  const started = Date.now();
  if (!isStandaloneRpcConfigured()) {
    return { ok: false, error: 'Framework RPC is not connected.' };
  }

  if (record.kind === 'Autoroute') {
    if (!/^\d+$/.test(record.gatewaySessionId)) {
      return {
        ok: false,
        error: 'Select an active numeric gateway session before activating an Autoroute.',
      };
    }
    const sessionsRes = await callActiveStandaloneRpc('session.list');
    if (!sessionsRes.ok) return { ok: false, error: 'Could not query live Framework sessions.' };
    if (!sessionExistsInMap(sessionsRes.value, record.gatewaySessionId)) {
      return {
        ok: false,
        error: `Gateway Session #${record.gatewaySessionId} is not active on the connected Framework instance.`,
      };
    }
    const subnetIp = record.destination.split('/')[0];
    const maskDotted = record.netmask?.split(/\s+/)[0] || '255.255.255.0';
    const execRes = await callActiveStandaloneRpc('module.execute', [
      'post',
      'multi/manage/autoroute',
      {
        SESSION: Number(record.gatewaySessionId),
        SUBNET: subnetIp,
        NETMASK: maskDotted,
        CMD: 'add',
      },
    ]);
    if (!execRes.ok) {
      return { ok: false, error: 'Framework rejected post/multi/manage/autoroute execution.' };
    }
    return {
      ok: true,
      jobId: extractJobId(execRes.value),
      latencyMs: Math.max(1, Date.now() - started),
      message: `Registered autoroute ${record.destination} via Session #${record.gatewaySessionId} on Metasploit Framework.`,
    };
  }

  if (record.kind === 'SOCKS5' || record.kind === 'SOCKS4a') {
    const bindHost = record.localBind.split(':')[0] === '0.0.0.0' ? '0.0.0.0' : '127.0.0.1';
    const port = record.localPort;
    if (!port) return { ok: false, error: 'SOCKS proxy rule is missing a local bind port.' };
    const version = record.kind === 'SOCKS5' ? '5' : '4a';
    const execRes = await callActiveStandaloneRpc('module.execute', [
      'auxiliary',
      'server/socks_proxy',
      {
        SRVHOST: bindHost,
        SRVPORT: port,
        VERSION: version,
      },
    ]);
    if (!execRes.ok) {
      return { ok: false, error: 'Framework rejected auxiliary/server/socks_proxy execution.' };
    }
    return {
      ok: true,
      jobId: extractJobId(execRes.value),
      latencyMs: Math.max(1, Date.now() - started),
      message: `Started ${record.kind} proxy on ${bindHost}:${port} via Metasploit Framework.`,
    };
  }

  if (record.kind === 'PortForward') {
    if (!/^\d+$/.test(record.gatewaySessionId)) {
      return {
        ok: false,
        error: 'Select an active numeric gateway session before activating a Port Forward.',
      };
    }
    const sessionsRes = await callActiveStandaloneRpc('session.list');
    if (!sessionsRes.ok) return { ok: false, error: 'Could not query live Framework sessions.' };
    if (!sessionExistsInMap(sessionsRes.value, record.gatewaySessionId)) {
      return {
        ok: false,
        error: `Gateway Session #${record.gatewaySessionId} is not active on the connected Framework instance.`,
      };
    }
    if (!record.localPort || !record.remotePort || !record.remoteHost || !isValidHostnameOrIp(record.remoteHost)) {
      return { ok: false, error: 'Port forward rule has invalid host or port parameters.' };
    }
    const cmd = `portfwd add -l ${record.localPort} -p ${record.remotePort} -r ${record.remoteHost}\n`;
    const writeRes = await callActiveStandaloneRpc('session.meterpreter_write', [
      record.gatewaySessionId,
      cmd,
    ]);
    if (!writeRes.ok) {
      return { ok: false, error: 'Framework rejected portfwd command on gateway session.' };
    }
    return {
      ok: true,
      jobId: null,
      latencyMs: Math.max(1, Date.now() - started),
      message: `Dispatched port forward 127.0.0.1:${record.localPort} -> ${record.remoteHost}:${record.remotePort} on Session #${record.gatewaySessionId}.`,
    };
  }

  return { ok: false, error: 'Unsupported pivot rule type.' };
}

export async function listStandalonePivots(workspaceId: string): Promise<PivotListPayload> {
  const store = loadStore();
  const list = [...(store.workspaces[workspaceId] ?? [])];
  let engineConnected = false;

  if (isStandaloneRpcConfigured()) {
    const versionRes = await callActiveStandaloneRpc('core.version', [], 5_000);
    if (versionRes.ok) {
      engineConnected = true;
      const [jobsRes, sessionsRes] = await Promise.all([
        callActiveStandaloneRpc('job.list', [], 5_000),
        callActiveStandaloneRpc('session.list', [], 5_000),
      ]);
      let dirty = false;
      const now = Math.floor(Date.now() / 1000);

      for (const item of list) {
        if (item.status !== 'ACTIVE') continue;
        let pauseReason: string | null = null;
        if (
          (item.kind === 'SOCKS5' || item.kind === 'SOCKS4a') &&
          item.frameworkJobId &&
          jobsRes.ok &&
          !jobExistsInMap(jobsRes.value, item.frameworkJobId)
        ) {
          pauseReason = 'Framework SOCKS proxy job is no longer running.';
        } else if (
          (item.kind === 'Autoroute' || item.kind === 'PortForward') &&
          item.gatewaySessionId !== 'unassigned' &&
          sessionsRes.ok &&
          !sessionExistsInMap(sessionsRes.value, item.gatewaySessionId)
        ) {
          pauseReason = 'Gateway session is no longer active on Metasploit Framework.';
        }

        if (pauseReason) {
          item.status = 'PAUSED';
          item.frameworkJobId = null;
          item.lastError = pauseReason;
          item.updatedAt = now;
          dirty = true;
        }
      }
      if (dirty) {
        store.workspaces[workspaceId] = list;
        saveStore(store);
      }
    }
  }

  return { engineConnected, pivots: list };
}

export async function createStandalonePivot(
  workspaceId: string,
  rawBody: unknown,
): Promise<{ ok: true; status: number; payload: PivotMutationPayload } | { ok: false; status: number; error: string }> {
  if (!rawBody || typeof rawBody !== 'object' || Array.isArray(rawBody)) {
    return { ok: false, status: 400, error: 'Request payload must be a JSON object.' };
  }
  const body = rawBody as Record<string, unknown>;

  const rawKind = typeof body.kind === 'string' ? body.kind.trim() : '';
  const kindMap: Record<string, PivotRuleKind> = {
    Autoroute: 'Autoroute',
    autoroute: 'Autoroute',
    SOCKS5: 'SOCKS5',
    socks5: 'SOCKS5',
    SOCKS4a: 'SOCKS4a',
    socks4a: 'SOCKS4a',
    PortForward: 'PortForward',
    portfwd: 'PortForward',
  };
  const kind = kindMap[rawKind];
  if (!kind) {
    return {
      ok: false,
      status: 400,
      error: 'Unsupported pivot rule type. Expected Autoroute, SOCKS5, SOCKS4a, or PortForward.',
    };
  }

  const gwParsed = parseGatewaySessionId(body.gatewaySessionId);
  if (!gwParsed.ok) return { ok: false, status: 400, error: gwParsed.error };
  const gatewaySessionId = gwParsed.value;

  const rawGatewayIp = typeof body.gatewayIp === 'string' ? body.gatewayIp.trim() : '';
  const gatewayIp = rawGatewayIp && isValidHostnameOrIp(rawGatewayIp) ? rawGatewayIp : null;
  const customLabel = sanitizeLabel(body.gatewayLabel, 128);
  const gatewayLabel =
    customLabel ||
    (gatewaySessionId === 'unassigned'
      ? 'Unassigned session'
      : gatewayIp
        ? `Session #${gatewaySessionId} (${gatewayIp})`
        : `Session #${gatewaySessionId}`);

  const autoRegister = body.autoRegister !== false;
  const enforceHopLimit = body.enforceHopLimit !== false;

  const store = loadStore();
  const existing = store.workspaces[workspaceId] ?? [];

  const distinctGateways = new Set(
    existing.map((r) => r.gatewaySessionId).filter((id) => id !== 'unassigned'),
  );
  if (gatewaySessionId !== 'unassigned') distinctGateways.add(gatewaySessionId);

  if (enforceHopLimit && distinctGateways.size > MAX_SAFE_HOP_LAYERS) {
    return {
      ok: false,
      status: 409,
      error: `Safe Mode hop limit reached: at most ${MAX_SAFE_HOP_LAYERS} distinct pivot gateway hops are allowed per workspace.`,
    };
  }

  let destination = '';
  let netmask: string | null = null;
  let localBind = '—';
  let localPort: number | null = null;
  let remoteHost: string | null = null;
  let remotePort: number | null = null;
  let layer = Math.max(1, existing.reduce((m, r) => Math.max(m, r.layer), 1));

  if (kind === 'Autoroute') {
    const parsedSubnet = parseIpv4Subnet(
      typeof body.subnet === 'string' ? body.subnet : '',
      typeof body.netmask === 'string' ? body.netmask : '',
    );
    if (!parsedSubnet.ok) return { ok: false, status: 400, error: parsedSubnet.error };
    if (
      existing.some(
        (r) =>
          r.kind === 'Autoroute' &&
          r.destination === parsedSubnet.cidr &&
          r.gatewaySessionId === gatewaySessionId,
      )
    ) {
      return {
        ok: false,
        status: 409,
        error: `Autoroute ${parsedSubnet.cidr} via ${gatewayLabel} already exists.`,
      };
    }
    destination = parsedSubnet.cidr;
    netmask = parsedSubnet.maskLabel;
    layer = Math.min(MAX_SAFE_HOP_LAYERS, Math.max(1, distinctGateways.size));
  } else if (kind === 'SOCKS5' || kind === 'SOCKS4a') {
    const bindParsed = parseLocalBindHost(body.localBindHost);
    if (!bindParsed.ok) return { ok: false, status: 400, error: bindParsed.error };
    const port = parsePort(body.localPort);
    if (!port) {
      return { ok: false, status: 400, error: 'SOCKS local port must be between 1 and 65535.' };
    }
    const bind = `${bindParsed.value}:${port}`;
    if (existing.some((r) => r.localBind === bind)) {
      return {
        ok: false,
        status: 409,
        error: `Local bind ${bind} is already assigned to another pivot rule.`,
      };
    }
    destination = `${kind} Proxy`;
    localBind = bind;
    localPort = port;
  } else {
    const bindParsed = parseLocalBindHost(body.localBindHost);
    if (!bindParsed.ok) return { ok: false, status: 400, error: bindParsed.error };
    const lport = parsePort(body.localPort);
    if (!lport) {
      return { ok: false, status: 400, error: 'Local port must be between 1 and 65535.' };
    }
    const rport = parsePort(body.remotePort);
    if (!rport) {
      return { ok: false, status: 400, error: 'Remote port must be between 1 and 65535.' };
    }
    const rhost = typeof body.remoteHost === 'string' ? body.remoteHost.trim() : '';
    if (!isValidHostnameOrIp(rhost)) {
      return { ok: false, status: 400, error: 'Remote host must be a valid IP address or hostname.' };
    }
    const bind = `${bindParsed.value}:${lport}`;
    if (existing.some((r) => r.localBind === bind)) {
      return {
        ok: false,
        status: 409,
        error: `Local bind ${bind} is already assigned to another pivot rule.`,
      };
    }
    destination = `${rhost}:${rport} (PortFwd)`;
    localBind = bind;
    localPort = lport;
    remoteHost = rhost;
    remotePort = rport;
  }

  const now = Math.floor(Date.now() / 1000);
  const record: PivotRecord = {
    id: `piv-${crypto.randomUUID()}`,
    workspaceId,
    kind,
    destination,
    netmask,
    gatewaySessionId,
    gatewayLabel,
    gatewayIp,
    localBind,
    localPort,
    remoteHost,
    remotePort,
    status: 'STAGED',
    layer,
    autoRegister,
    enforceHopLimit,
    frameworkJobId: null,
    lastVerifiedAt: null,
    lastLatencyMs: null,
    lastError: null,
    createdAt: now,
    updatedAt: now,
  };

  let engineConnected = false;
  let dispatched = false;
  let message = `Saved ${record.kind} rule (${record.destination}) as STAGED. Connect a live Framework RPC session to activate.`;

  if (autoRegister && isStandaloneRpcConfigured()) {
    engineConnected = true;
    const result = await dispatchPivotToStandaloneRpc(record);
    if (result.ok) {
      dispatched = true;
      message = result.message;
      record.status = 'ACTIVE';
      record.frameworkJobId = result.jobId;
      record.lastVerifiedAt = now;
      record.lastLatencyMs = result.latencyMs;
      record.lastError = null;
    } else {
      message = `Saved rule as STAGED (${result.error})`;
      record.lastError = result.error;
    }
  }

  store.workspaces[workspaceId] = [...existing, record];
  saveStore(store);

  return {
    ok: true,
    status: 201,
    payload: {
      engineConnected,
      dispatched,
      commandPreview: commandPreviewFor(record),
      message,
      pivot: record,
    },
  };
}

export async function activateStandalonePivot(
  workspaceId: string,
  pivotId: string,
): Promise<{ ok: true; payload: PivotMutationPayload } | { ok: false; status: number; error: string }> {
  const store = loadStore();
  const list = store.workspaces[workspaceId] ?? [];
  const idx = list.findIndex((r) => r.id === pivotId);
  if (idx === -1) return { ok: false, status: 404, error: 'Pivot rule not found.' };

  const record = { ...list[idx] };
  const result = await dispatchPivotToStandaloneRpc(record);
  const now = Math.floor(Date.now() / 1000);

  if (!result.ok) {
    record.lastError = result.error;
    record.updatedAt = now;
    list[idx] = record;
    store.workspaces[workspaceId] = list;
    saveStore(store);
    return { ok: false, status: 502, error: result.error };
  }

  record.status = 'ACTIVE';
  record.frameworkJobId = result.jobId;
  record.lastVerifiedAt = now;
  record.lastLatencyMs = result.latencyMs;
  record.lastError = null;
  record.updatedAt = now;
  list[idx] = record;
  store.workspaces[workspaceId] = list;
  saveStore(store);

  return {
    ok: true,
    payload: {
      engineConnected: true,
      dispatched: true,
      commandPreview: commandPreviewFor(record),
      message: result.message,
      pivot: record,
    },
  };
}

export async function testStandalonePivot(
  workspaceId: string,
  pivotId: string,
): Promise<{ ok: true; payload: PivotTestPayload } | { ok: false; status: number; error: string }> {
  const store = loadStore();
  const list = store.workspaces[workspaceId] ?? [];
  const idx = list.findIndex((r) => r.id === pivotId);
  if (idx === -1) return { ok: false, status: 404, error: 'Pivot rule not found.' };

  const record = { ...list[idx] };
  if (!isStandaloneRpcConfigured()) {
    return {
      ok: true,
      payload: {
        ok: false,
        engineConnected: false,
        latencyMs: null,
        message:
          'Framework RPC is not connected. Connect an active msfrpcd endpoint to verify live tunnel health.',
        pivot: record,
      },
    };
  }

  const started = Date.now();
  let ok = false;
  let nextStatus: PivotStatus = record.status;
  let nextJobId: string | null = record.frameworkJobId;
  let message = '';

  if (record.kind === 'SOCKS5' || record.kind === 'SOCKS4a') {
    const jobsRes = await callActiveStandaloneRpc('job.list', [], 6_000);
    if (!jobsRes.ok) {
      message = 'Could not query Framework job list to verify SOCKS proxy.';
    } else if (record.frameworkJobId && jobExistsInMap(jobsRes.value, record.frameworkJobId)) {
      ok = true;
      nextStatus = 'ACTIVE';
      message = `Verified ${record.kind} proxy job #${record.frameworkJobId} running on ${record.localBind}.`;
    } else if (record.frameworkJobId) {
      nextStatus = 'PAUSED';
      nextJobId = null;
      message = `SOCKS proxy job #${record.frameworkJobId} is no longer running on Framework.`;
    } else {
      nextStatus = 'STAGED';
      message = 'Rule is staged locally and has not been started on Framework yet.';
    }
  } else {
    const sessionsRes = await callActiveStandaloneRpc('session.list', [], 6_000);
    if (!sessionsRes.ok) {
      message = 'Could not query Framework sessions to verify gateway hop.';
    } else if (record.gatewaySessionId === 'unassigned') {
      nextStatus = 'STAGED';
      message = 'No gateway session assigned to this pivot rule.';
    } else if (sessionExistsInMap(sessionsRes.value, record.gatewaySessionId)) {
      if (record.status === 'ACTIVE') {
        ok = true;
        nextStatus = 'ACTIVE';
        message = `Verified gateway Session #${record.gatewaySessionId} is active for ${record.destination}.`;
      } else {
        nextStatus = 'STAGED';
        message = `Gateway Session #${record.gatewaySessionId} is online; click Activate to push ${record.destination} to Framework.`;
      }
    } else {
      nextStatus = 'PAUSED';
      nextJobId = null;
      message = `Gateway Session #${record.gatewaySessionId} is no longer active on Framework.`;
    }
  }

  const latencyMs = Math.max(1, Date.now() - started);
  const now = Math.floor(Date.now() / 1000);
  record.status = nextStatus;
  record.frameworkJobId = nextJobId;
  record.lastVerifiedAt = now;
  record.lastLatencyMs = latencyMs;
  record.lastError = ok ? null : message;
  record.updatedAt = now;

  list[idx] = record;
  store.workspaces[workspaceId] = list;
  saveStore(store);

  return {
    ok: true,
    payload: {
      ok,
      engineConnected: true,
      latencyMs,
      message,
      pivot: record,
    },
  };
}

export async function removeStandalonePivot(
  workspaceId: string,
  pivotId: string,
): Promise<{ ok: true; engineConnected: boolean; pivot: PivotRecord } | { ok: false; status: number; error: string }> {
  const store = loadStore();
  const list = store.workspaces[workspaceId] ?? [];
  const idx = list.findIndex((r) => r.id === pivotId);
  if (idx === -1) return { ok: false, status: 404, error: 'Pivot rule not found.' };

  const record = list[idx];
  let engineConnected = false;

  if (record.status === 'ACTIVE' && isStandaloneRpcConfigured()) {
    engineConnected = true;
    if (record.frameworkJobId) {
      await callActiveStandaloneRpc('job.stop', [record.frameworkJobId], 5_000);
    } else if (
      record.kind === 'PortForward' &&
      /^\d+$/.test(record.gatewaySessionId) &&
      record.localPort &&
      record.remotePort &&
      record.remoteHost &&
      isValidHostnameOrIp(record.remoteHost)
    ) {
      const cmd = `portfwd delete -l ${record.localPort} -p ${record.remotePort} -r ${record.remoteHost}\n`;
      await callActiveStandaloneRpc('session.meterpreter_write', [record.gatewaySessionId, cmd], 5_000);
    } else if (record.kind === 'Autoroute' && /^\d+$/.test(record.gatewaySessionId)) {
      const subnetIp = record.destination.split('/')[0];
      const maskDotted = record.netmask?.split(/\s+/)[0] || '255.255.255.0';
      await callActiveStandaloneRpc(
        'module.execute',
        [
          'post',
          'multi/manage/autoroute',
          {
            SESSION: Number(record.gatewaySessionId),
            SUBNET: subnetIp,
            NETMASK: maskDotted,
            CMD: 'delete',
          },
        ],
        5_000,
      );
    }
  }

  store.workspaces[workspaceId] = list.filter((r) => r.id !== pivotId);
  saveStore(store);

  return { ok: true, engineConnected, pivot: record };
}

export async function flushStandalonePivots(workspaceId: string): Promise<PivotFlushPayload> {
  const store = loadStore();
  const existing = store.workspaces[workspaceId] ?? [];
  store.workspaces[workspaceId] = [];
  saveStore(store);

  let engineConnected = false;
  if (isStandaloneRpcConfigured()) {
    engineConnected = true;
    for (const record of existing) {
      if (record.frameworkJobId) {
        await callActiveStandaloneRpc('job.stop', [record.frameworkJobId], 5_000);
      }
    }
    if (existing.some((r) => r.kind === 'Autoroute')) {
      const created = await callActiveStandaloneRpc('console.create', [], 5_000);
      if (created.ok && created.value.id !== undefined) {
        const cid = String(created.value.id);
        await callActiveStandaloneRpc('console.write', [cid, 'route flush\n'], 5_000);
        await callActiveStandaloneRpc('console.destroy', [cid], 5_000);
      }
    }
  }

  const count = existing.length;
  return {
    removed: count,
    engineConnected,
    message: engineConnected
      ? `Flushed ${count} workspace pivot rule(s) and stopped active Framework jobs.`
      : `Cleared ${count} persisted workspace pivot rule(s).`,
  };
}
