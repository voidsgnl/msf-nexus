import { NextRequest } from 'next/server';

export type EngineStatusKind =
  | 'connected'
  | 'not_configured'
  | 'unauthenticated'
  | 'unsupported_protocol'
  | 'unavailable';

export interface RpcConnectionProfile {
  host: string;
  port: number;
  transport: 'https' | 'http';
  servicePath: string;
  protocol: 'msgpack';
  timeoutMs: number;
  username: string;
  connectionMode: 'websocket' | 'polling';
  autoReconnect: boolean;
  retryIntervalSec: number;
  authMode: 'credentials' | 'token' | 'none';
  source: 'env' | 'runtime' | 'saved';
  connectedAt: number | null;
  updatedAt: number;
}

export interface EngineConnectionInfo {
  service: 'metasploit-framework';
  status: EngineStatusKind;
  version: Record<string, unknown> | null;
  canReconnect: boolean;
  profile: RpcConnectionProfile | null;
}

export interface EngineTestResult {
  ok: boolean;
  status: EngineStatusKind | 'invalid_config';
  latencyMs: number;
  version: Record<string, unknown> | null;
  message: string;
}

export interface RpcConnectInput {
  host: string;
  port: number;
  transport: 'https' | 'http';
  servicePath: string;
  protocol: 'msgpack';
  timeoutMs: number;
  username: string;
  password: string;
  token: string;
  connectionMode: 'websocket' | 'polling';
  autoReconnect: boolean;
  retryIntervalSec: number;
}

const MAX_RESPONSE_BYTES = 2 * 1024 * 1024;
const MSGPACK_CONTENT_TYPE = 'binary/message-pack';

interface StandaloneRuntimeState {
  endpointUrl: string | null;
  timeoutMs: number;
  token: string | null;
  credentials: { username: string; password: string } | null;
  profile: RpcConnectionProfile | null;
}

const RUNTIME_SYMBOL = Symbol.for('msf.nexus.rpc.runtime.v1');

function getRuntimeState(): StandaloneRuntimeState {
  const g = globalThis as Record<symbol, StandaloneRuntimeState | undefined>;
  if (!g[RUNTIME_SYMBOL]) {
    g[RUNTIME_SYMBOL] = {
      endpointUrl: null,
      timeoutMs: 15_000,
      token: null,
      credentials: null,
      profile: null,
    };
  }
  return g[RUNTIME_SYMBOL]!;
}

/**
 * Verify that state-changing standalone POST requests originate from the same
 * host to protect against cross-origin request forgery when auth is disabled.
 */
export function verifySameOriginRequest(request: NextRequest): boolean {
  const origin = request.headers.get('origin');
  if (!origin) return true;
  const expectedHost = (
    request.headers.get('x-forwarded-host') ??
    request.headers.get('host') ??
    ''
  )
    .split(',')[0]
    .trim()
    .toLowerCase();
  if (!expectedHost) return false;
  try {
    const parsedOrigin = new URL(origin);
    return parsedOrigin.host.toLowerCase() === expectedHost;
  } catch {
    return false;
  }
}

function isLoopbackHost(hostname: string): boolean {
  const lower = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (lower === 'localhost' || lower === '::1') return true;
  if (/^127\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)$/.test(lower)) {
    return true;
  }
  return false;
}

function isBlockedMetadataOrUnspecified(hostname: string): boolean {
  const lower = hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  if (!lower) return true;
  if (
    lower === '0.0.0.0' ||
    lower === '::' ||
    lower === 'metadata' ||
    lower === 'metadata.google.internal' ||
    lower.endsWith('.metadata.google.internal') ||
    lower === 'fd00:ec2::254'
  ) {
    return true;
  }
  // Block IPv4 link-local 169.254.0.0/16 (cloud metadata & APIPA)
  if (/^169\.254\.\d{1,3}\.\d{1,3}$/.test(lower)) {
    return true;
  }
  // Block IPv6 link-local fe80::/10
  if (/^fe[89ab][0-9a-f]:/i.test(lower)) {
    return true;
  }
  return false;
}

export function parseAndValidateConnectBody(
  raw: unknown,
  maxTimeoutMs = 120_000,
): { ok: true; input: RpcConnectInput; url: string } | { ok: false; error: string } {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, error: 'Request payload must be a JSON object.' };
  }
  const obj = raw as Record<string, unknown>;

  const host = typeof obj.host === 'string' ? obj.host.trim() : '';
  if (
    !host ||
    host.length > 253 ||
    /[\s/\\@?#\u0000-\u001f\u007f]/.test(host)
  ) {
    return { ok: false, error: 'RPC host must be a valid hostname or IP address.' };
  }

  const rawPort = typeof obj.port === 'number' ? obj.port : Number(obj.port);
  if (!Number.isInteger(rawPort) || rawPort < 1 || rawPort > 65535) {
    return { ok: false, error: 'RPC port must be an integer between 1 and 65535.' };
  }

  const rawTransport =
    typeof obj.transport === 'string' ? obj.transport.trim().toLowerCase() : 'https';
  if (rawTransport !== 'https' && rawTransport !== 'http') {
    return { ok: false, error: 'RPC transport must be https or http.' };
  }

  const rawProtocol =
    typeof obj.protocol === 'string' ? obj.protocol.trim().toLowerCase() : 'msgpack';
  if (rawProtocol !== 'msgpack') {
    return {
      ok: false,
      error: 'Only the MessagePack RPC protocol (msgpack) is supported for live connections.',
    };
  }

  const rawPath =
    typeof obj.servicePath === 'string' && obj.servicePath.trim()
      ? obj.servicePath.trim()
      : '/api/';
  if (
    !rawPath.startsWith('/') ||
    rawPath === '/' ||
    /[\s?#\u0000-\u001f\u007f]/.test(rawPath)
  ) {
    return {
      ok: false,
      error: 'RPC service path must begin with / (for example /api/).',
    };
  }

  const rawTimeout =
    typeof obj.timeoutMs === 'number'
      ? obj.timeoutMs
      : Number(obj.timeoutMs ?? 15_000);
  const timeoutMs = Number.isFinite(rawTimeout)
    ? Math.max(1_000, Math.min(maxTimeoutMs, Math.floor(rawTimeout)))
    : 15_000;

  const formattedHost =
    host.includes(':') && !host.startsWith('[') ? `[${host}]` : host;
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(`${rawTransport}://${formattedHost}:${rawPort}${rawPath}`);
  } catch {
    return { ok: false, error: 'RPC endpoint parameters are invalid.' };
  }

  if (parsedUrl.username || parsedUrl.password || parsedUrl.search || parsedUrl.hash) {
    return {
      ok: false,
      error: 'RPC endpoint must not embed credentials, query parameters, or fragments.',
    };
  }

  if (isBlockedMetadataOrUnspecified(parsedUrl.hostname)) {
    return {
      ok: false,
      error: 'RPC endpoint cannot target unspecified or link-local metadata addresses.',
    };
  }

  if (rawTransport === 'http' && !isLoopbackHost(parsedUrl.hostname)) {
    return {
      ok: false,
      error: 'HTTP is permitted only for loopback development endpoints; use HTTPS remotely.',
    };
  }

  const username = typeof obj.username === 'string' ? obj.username.trim().slice(0, 128) : '';
  const password = typeof obj.password === 'string' ? obj.password.slice(0, 512) : '';
  const token = typeof obj.token === 'string' ? obj.token.trim().slice(0, 512) : '';

  if (!token && (!username || !password)) {
    return {
      ok: false,
      error: 'Provide either an RPC username and password, or an RPC auth token.',
    };
  }

  const connectionMode: 'websocket' | 'polling' =
    obj.connectionMode === 'polling' ? 'polling' : 'websocket';
  const autoReconnect = obj.autoReconnect !== false;
  const rawRetry =
    typeof obj.retryIntervalSec === 'number'
      ? obj.retryIntervalSec
      : Number(obj.retryIntervalSec ?? 5);
  const retryIntervalSec = Number.isFinite(rawRetry)
    ? Math.max(2, Math.min(300, Math.floor(rawRetry)))
    : 5;

  return {
    ok: true,
    url: parsedUrl.toString(),
    input: {
      host: parsedUrl.hostname.replace(/^\[|\]$/g, ''),
      port: rawPort,
      transport: rawTransport,
      servicePath: parsedUrl.pathname,
      protocol: 'msgpack',
      timeoutMs,
      username,
      password,
      token,
      connectionMode,
      autoReconnect,
      retryIntervalSec,
    },
  };
}

// --- Minimal, bounds-checked MessagePack encoder/decoder for Metasploit RPC ---

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder('utf-8', { fatal: false });

function encodeMsgpackString(value: string, out: number[]): void {
  const bytes = textEncoder.encode(value);
  const len = bytes.length;
  if (len <= 31) {
    out.push(0xa0 | len);
  } else if (len <= 0xff) {
    out.push(0xd9, len);
  } else if (len <= 0xffff) {
    out.push(0xda, (len >> 8) & 0xff, len & 0xff);
  } else {
    out.push(
      0xdb,
      (len >>> 24) & 0xff,
      (len >>> 16) & 0xff,
      (len >>> 8) & 0xff,
      len & 0xff,
    );
  }
  for (let i = 0; i < len; i++) out.push(bytes[i]);
}

function encodeMsgpackInt(value: number, out: number[]): void {
  const n = Math.trunc(value);
  if (n >= 0 && n <= 0x7f) {
    out.push(n);
  } else if (n < 0 && n >= -32) {
    out.push(n & 0xff);
  } else if (n >= 0 && n <= 0xff) {
    out.push(0xcc, n);
  } else if (n >= 0 && n <= 0xffff) {
    out.push(0xcd, (n >> 8) & 0xff, n & 0xff);
  } else if (n >= 0 && n <= 0xffffffff) {
    out.push(0xce, (n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff);
  } else {
    out.push(0xd2, (n >> 24) & 0xff, (n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff);
  }
}

export type MsgpackRpcArg =
  | string
  | number
  | boolean
  | null
  | Record<string, string | number | boolean>;

function encodeMsgpackValue(value: MsgpackRpcArg, out: number[]): void {
  if (value === null) {
    out.push(0xc0);
  } else if (typeof value === 'boolean') {
    out.push(value ? 0xc3 : 0xc2);
  } else if (typeof value === 'number') {
    encodeMsgpackInt(value, out);
  } else if (typeof value === 'string') {
    encodeMsgpackString(value, out);
  } else if (typeof value === 'object') {
    const entries = Object.entries(value);
    const len = entries.length;
    if (len <= 15) {
      out.push(0x80 | len);
    } else if (len <= 0xffff) {
      out.push(0xde, (len >> 8) & 0xff, len & 0xff);
    } else {
      throw new Error('Too many RPC map entries.');
    }
    for (const [k, v] of entries) {
      encodeMsgpackString(k, out);
      encodeMsgpackValue(v, out);
    }
  }
}

function encodeMsgpackArray(items: MsgpackRpcArg[]): Uint8Array {
  const out: number[] = [];
  const len = items.length;
  if (len <= 15) {
    out.push(0x90 | len);
  } else if (len <= 0xffff) {
    out.push(0xdc, (len >> 8) & 0xff, len & 0xff);
  } else {
    throw new Error('Too many RPC arguments.');
  }
  for (const item of items) {
    encodeMsgpackValue(item, out);
  }
  return new Uint8Array(out);
}

class MsgpackReader {
  private readonly view: DataView;
  private offset = 0;

  constructor(private readonly buf: Uint8Array) {
    this.view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  }

  private need(bytes: number): void {
    if (this.offset + bytes > this.buf.length) {
      throw new Error('Truncated MessagePack payload.');
    }
  }

  readValue(depth = 0): unknown {
    if (depth > 16) throw new Error('MessagePack nesting depth exceeded.');
    this.need(1);
    const byte = this.buf[this.offset++];

    if (byte <= 0x7f) return byte;
    if (byte >= 0xe0) return byte - 256;
    if ((byte & 0xe0) === 0xa0) return this.readStr(byte & 0x1f);
    if ((byte & 0xf0) === 0x90) return this.readArray(byte & 0x0f, depth + 1);
    if ((byte & 0xf0) === 0x80) return this.readMap(byte & 0x0f, depth + 1);

    switch (byte) {
      case 0xc0:
        return null;
      case 0xc2:
        return false;
      case 0xc3:
        return true;
      case 0xc4: {
        this.need(1);
        return this.readBinAsString(this.buf[this.offset++]);
      }
      case 0xc5: {
        this.need(2);
        const len = this.view.getUint16(this.offset);
        this.offset += 2;
        return this.readBinAsString(len);
      }
      case 0xc6: {
        this.need(4);
        const len = this.view.getUint32(this.offset);
        this.offset += 4;
        return this.readBinAsString(len);
      }
      case 0xca: {
        this.need(4);
        const v = this.view.getFloat32(this.offset);
        this.offset += 4;
        return v;
      }
      case 0xcb: {
        this.need(8);
        const v = this.view.getFloat64(this.offset);
        this.offset += 8;
        return v;
      }
      case 0xcc: {
        this.need(1);
        return this.buf[this.offset++];
      }
      case 0xcd: {
        this.need(2);
        const v = this.view.getUint16(this.offset);
        this.offset += 2;
        return v;
      }
      case 0xce: {
        this.need(4);
        const v = this.view.getUint32(this.offset);
        this.offset += 4;
        return v;
      }
      case 0xcf: {
        this.need(8);
        const hi = this.view.getUint32(this.offset);
        const lo = this.view.getUint32(this.offset + 4);
        this.offset += 8;
        return hi * 4294967296 + lo;
      }
      case 0xd0: {
        this.need(1);
        return this.view.getInt8(this.offset++);
      }
      case 0xd1: {
        this.need(2);
        const v = this.view.getInt16(this.offset);
        this.offset += 2;
        return v;
      }
      case 0xd2: {
        this.need(4);
        const v = this.view.getInt32(this.offset);
        this.offset += 4;
        return v;
      }
      case 0xd9: {
        this.need(1);
        return this.readStr(this.buf[this.offset++]);
      }
      case 0xda: {
        this.need(2);
        const len = this.view.getUint16(this.offset);
        this.offset += 2;
        return this.readStr(len);
      }
      case 0xdb: {
        this.need(4);
        const len = this.view.getUint32(this.offset);
        this.offset += 4;
        return this.readStr(len);
      }
      case 0xdc: {
        this.need(2);
        const len = this.view.getUint16(this.offset);
        this.offset += 2;
        return this.readArray(len, depth + 1);
      }
      case 0xdd: {
        this.need(4);
        const len = this.view.getUint32(this.offset);
        this.offset += 4;
        return this.readArray(len, depth + 1);
      }
      case 0xde: {
        this.need(2);
        const len = this.view.getUint16(this.offset);
        this.offset += 2;
        return this.readMap(len, depth + 1);
      }
      case 0xdf: {
        this.need(4);
        const len = this.view.getUint32(this.offset);
        this.offset += 4;
        return this.readMap(len, depth + 1);
      }
      default:
        throw new Error(`Unsupported MessagePack format byte: 0x${byte.toString(16)}`);
    }
  }

  private readStr(len: number): string {
    this.need(len);
    const slice = this.buf.subarray(this.offset, this.offset + len);
    this.offset += len;
    return textDecoder.decode(slice);
  }

  private readBinAsString(len: number): string {
    this.need(len);
    const slice = this.buf.subarray(this.offset, this.offset + len);
    this.offset += len;
    return textDecoder.decode(slice);
  }

  private readArray(len: number, depth: number): unknown[] {
    const arr: unknown[] = [];
    for (let i = 0; i < len; i++) arr.push(this.readValue(depth));
    return arr;
  }

  private readMap(len: number, depth: number): Record<string, unknown> {
    const map: Record<string, unknown> = Object.create(null);
    for (let i = 0; i < len; i++) {
      const key = String(this.readValue(depth));
      const val = this.readValue(depth);
      if (key !== '__proto__' && key !== 'constructor' && key !== 'prototype') {
        map[key] = val;
      }
    }
    return map;
  }
}

async function callMsgpackRpc(
  endpointUrl: string,
  args: MsgpackRpcArg[],
  timeoutMs: number,
): Promise<
  | { ok: true; value: Record<string, unknown> }
  | { ok: false; status: EngineStatusKind; message: string }
> {
  const payload = encodeMsgpackArray(args);
  let response: Response;
  try {
    response = await fetch(endpointUrl, {
      method: 'POST',
      headers: {
        'Content-Type': MSGPACK_CONTENT_TYPE,
        Accept: MSGPACK_CONTENT_TYPE,
      },
      body: Buffer.from(payload),
      cache: 'no-store',
      redirect: 'manual',
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (err) {
    const isTimeout =
      err instanceof Error &&
      (err.name === 'TimeoutError' || err.name === 'AbortError');
    return {
      ok: false,
      status: 'unavailable',
      message: isTimeout
        ? 'Framework RPC endpoint timed out. Verify host, port, and firewall reachability.'
        : 'Could not reach the configured Framework RPC endpoint.',
    };
  }

  if (!response.ok) {
    return {
      ok: false,
      status: response.status === 401 || response.status === 403 ? 'unauthenticated' : 'unavailable',
      message: `Framework RPC returned HTTP status ${response.status}.`,
    };
  }

  const contentType = (response.headers.get('content-type') ?? '').split(';')[0].trim().toLowerCase();
  if (contentType !== MSGPACK_CONTENT_TYPE) {
    return {
      ok: false,
      status: 'unavailable',
      message: 'Endpoint responded but did not return binary/message-pack content.',
    };
  }

  const rawBuf = new Uint8Array(await response.arrayBuffer());
  if (rawBuf.byteLength > MAX_RESPONSE_BYTES) {
    return {
      ok: false,
      status: 'unavailable',
      message: 'Framework RPC response exceeded size limit.',
    };
  }

  let decoded: unknown;
  try {
    decoded = new MsgpackReader(rawBuf).readValue();
  } catch {
    return {
      ok: false,
      status: 'unavailable',
      message: 'Framework RPC returned invalid MessagePack data.',
    };
  }

  if (!decoded || typeof decoded !== 'object' || Array.isArray(decoded)) {
    return {
      ok: false,
      status: 'unavailable',
      message: 'Framework RPC returned an unexpected response structure.',
    };
  }

  const record = decoded as Record<string, unknown>;
  if (record.error === true) {
    const errCode = typeof record.error_code === 'number' ? record.error_code : 0;
    const isAuthError =
      errCode === 401 ||
      (typeof record.error_message === 'string' &&
        /auth|token|login|credential/i.test(record.error_message));
    return {
      ok: false,
      status: isAuthError ? 'unauthenticated' : 'unavailable',
      message: isAuthError
        ? 'Framework RPC authentication failed. Verify username/password or auth token.'
        : 'Framework RPC rejected the request.',
    };
  }

  return { ok: true, value: record };
}

async function authenticateAndVerify(
  url: string,
  input: RpcConnectInput,
): Promise<
  | { ok: true; token: string; ephemeral: boolean; version: Record<string, unknown> }
  | { ok: false; status: EngineStatusKind; message: string }
> {
  let token = input.token;
  let ephemeral = false;

  if (!token) {
    const loginRes = await callMsgpackRpc(
      url,
      ['auth.login', input.username, input.password],
      input.timeoutMs,
    );
    if (!loginRes.ok) return loginRes;
    if (loginRes.value.result !== 'success' || typeof loginRes.value.token !== 'string') {
      return {
        ok: false,
        status: 'unauthenticated',
        message: 'Framework RPC authentication failed. Verify username and password.',
      };
    }
    token = loginRes.value.token;
    ephemeral = true;
  }

  const versionRes = await callMsgpackRpc(url, ['core.version', token], input.timeoutMs);
  if (!versionRes.ok) {
    if (ephemeral) {
      void callMsgpackRpc(url, ['auth.logout', token, token], Math.min(input.timeoutMs, 5_000));
    }
    return versionRes;
  }

  return {
    ok: true,
    token,
    ephemeral,
    version: versionRes.value,
  };
}

export async function getStandaloneConnectionInfo(): Promise<EngineConnectionInfo> {
  const state = getRuntimeState();
  if (!state.endpointUrl || !state.token) {
    return {
      service: 'metasploit-framework',
      status: 'not_configured',
      version: null,
      canReconnect: Boolean(state.endpointUrl && state.credentials),
      profile: state.profile,
    };
  }

  const probe = await callMsgpackRpc(
    state.endpointUrl,
    ['core.version', state.token],
    Math.min(state.timeoutMs, 8_000),
  );
  if (!probe.ok) {
    return {
      service: 'metasploit-framework',
      status: probe.status,
      version: null,
      canReconnect: Boolean(state.credentials),
      profile: state.profile,
    };
  }

  return {
    service: 'metasploit-framework',
    status: 'connected',
    version: probe.value,
    canReconnect: Boolean(state.credentials),
    profile: state.profile,
  };
}

export async function testStandaloneConnection(
  input: RpcConnectInput,
  url: string,
): Promise<EngineTestResult> {
  const startedAt = Date.now();
  const result = await authenticateAndVerify(url, input);
  if (!result.ok) {
    return {
      ok: false,
      status: result.status,
      latencyMs: Math.max(1, Date.now() - startedAt),
      version: null,
      message: result.message,
    };
  }

  if (result.ephemeral) {
    await callMsgpackRpc(url, ['auth.logout', result.token, result.token], 5_000);
  }

  return {
    ok: true,
    status: 'connected',
    latencyMs: Math.max(1, Date.now() - startedAt),
    version: result.version,
    message: 'Verified Framework RPC handshake and core.version response.',
  };
}

export async function connectStandalone(
  input: RpcConnectInput,
  url: string,
): Promise<
  | { ok: true; connection: EngineConnectionInfo }
  | { ok: false; status: EngineStatusKind; error: string }
> {
  const result = await authenticateAndVerify(url, input);
  if (!result.ok) {
    return { ok: false, status: result.status, error: result.message };
  }

  const state = getRuntimeState();
  const prevUrl = state.endpointUrl;
  const prevToken = state.token;
  const prevHadCreds = Boolean(state.credentials);

  const now = Math.floor(Date.now() / 1000);
  const profile: RpcConnectionProfile = {
    host: input.host,
    port: input.port,
    transport: input.transport,
    servicePath: input.servicePath,
    protocol: 'msgpack',
    timeoutMs: input.timeoutMs,
    username: input.username,
    connectionMode: input.connectionMode,
    autoReconnect: input.autoReconnect,
    retryIntervalSec: input.retryIntervalSec,
    authMode: input.token ? 'token' : 'credentials',
    source: 'runtime',
    connectedAt: now,
    updatedAt: now,
  };

  state.endpointUrl = url;
  state.timeoutMs = input.timeoutMs;
  state.token = result.token;
  state.credentials = input.token
    ? null
    : { username: input.username, password: input.password };
  state.profile = profile;

  if (prevUrl && prevToken && prevHadCreds) {
    void callMsgpackRpc(prevUrl, ['auth.logout', prevToken, prevToken], 5_000);
  }

  return {
    ok: true,
    connection: {
      service: 'metasploit-framework',
      status: 'connected',
      version: result.version,
      canReconnect: Boolean(state.credentials),
      profile,
    },
  };
}

export async function disconnectStandalone(): Promise<EngineConnectionInfo> {
  const state = getRuntimeState();
  const prevUrl = state.endpointUrl;
  const prevToken = state.token;
  const prevHadCreds = Boolean(state.credentials);

  state.endpointUrl = null;
  state.token = null;
  state.credentials = null;
  if (state.profile) {
    state.profile = { ...state.profile, connectedAt: null };
  }

  if (prevUrl && prevToken && prevHadCreds) {
    await callMsgpackRpc(prevUrl, ['auth.logout', prevToken, prevToken], 5_000);
  }

  return {
    service: 'metasploit-framework',
    status: 'not_configured',
    version: null,
    canReconnect: false,
    profile: state.profile,
  };
}

export async function reconnectStandalone(): Promise<{
  service: 'metasploit-framework';
  status: EngineStatusKind;
  version: Record<string, unknown> | null;
}> {
  const state = getRuntimeState();
  if (!state.endpointUrl || !state.credentials) {
    return {
      service: 'metasploit-framework',
      status: state.endpointUrl ? 'unauthenticated' : 'not_configured',
      version: null,
    };
  }

  const loginRes = await callMsgpackRpc(
    state.endpointUrl,
    ['auth.login', state.credentials.username, state.credentials.password],
    state.timeoutMs,
  );
  if (!loginRes.ok || loginRes.value.result !== 'success' || typeof loginRes.value.token !== 'string') {
    return {
      service: 'metasploit-framework',
      status: 'unavailable',
      version: null,
    };
  }

  state.token = loginRes.value.token;
  const versionRes = await callMsgpackRpc(
    state.endpointUrl,
    ['core.version', state.token],
    state.timeoutMs,
  );
  if (!versionRes.ok) {
    return {
      service: 'metasploit-framework',
      status: 'unavailable',
      version: null,
    };
  }

  if (state.profile) {
    state.profile = { ...state.profile, connectedAt: Math.floor(Date.now() / 1000) };
  }

  return {
    service: 'metasploit-framework',
    status: 'connected',
    version: versionRes.value,
  };
}

/**
 * Return whether an authenticated standalone runtime RPC session is currently active.
 */
export function isStandaloneRpcConfigured(): boolean {
  const state = getRuntimeState();
  return Boolean(state.endpointUrl && state.token);
}

/**
 * Dispatch an authenticated MessagePack RPC call against the active runtime
 * Metasploit endpoint (if connected). Token stays strictly server-side.
 */
export async function callActiveStandaloneRpc(
  method: string,
  params: MsgpackRpcArg[] = [],
  timeoutOverrideMs?: number,
): Promise<
  | { ok: true; value: Record<string, unknown> }
  | { ok: false; status: EngineStatusKind; message: string }
> {
  const state = getRuntimeState();
  if (!state.endpointUrl || !state.token) {
    return {
      ok: false,
      status: 'not_configured',
      message: 'Framework RPC is not connected.',
    };
  }
  return callMsgpackRpc(
    state.endpointUrl,
    [method, state.token, ...params],
    timeoutOverrideMs ?? state.timeoutMs,
  );
}
