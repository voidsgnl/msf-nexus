import 'server-only';

export type MsfRpcProtocol = 'msgpack' | 'json';

export interface MsfRpcConfig {
  endpoint: URL;
  protocol: MsfRpcProtocol;
  timeoutMs: number;
}

export class MsfRpcConfigurationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'MsfRpcConfigurationError';
  }
}

function parseTimeout(raw: string | undefined): number {
  if (!raw) return 15_000;
  const value = Number(raw);
  if (!Number.isInteger(value) || value < 1_000 || value > 120_000) {
    throw new MsfRpcConfigurationError('MSF_RPC_TIMEOUT_MS must be an integer between 1000 and 120000.');
  }
  return value;
}

/**
 * Read and validate server-only Framework RPC configuration.
 * This deliberately requires an explicit protocol; the adapter must never
 * guess MessagePack vs JSON from a URL or HTTP response.
 */
export function getMsfRpcConfig(
  env: NodeJS.ProcessEnv = process.env
): MsfRpcConfig {
  const protocol = env.MSF_RPC_PROTOCOL;
  if (protocol !== 'msgpack' && protocol !== 'json') {
    throw new MsfRpcConfigurationError('Set MSF_RPC_PROTOCOL explicitly to "msgpack" or "json".');
  }

  const rawEndpoint = env.MSF_RPC_URL;
  if (!rawEndpoint) {
    throw new MsfRpcConfigurationError('MSF_RPC_URL is required.');
  }

  let endpoint: URL;
  try {
    endpoint = new URL(rawEndpoint);
  } catch {
    throw new MsfRpcConfigurationError('MSF_RPC_URL must be a valid absolute URL.');
  }

  if (endpoint.protocol !== 'https:' && endpoint.protocol !== 'http:') {
    throw new MsfRpcConfigurationError('MSF_RPC_URL must use HTTPS, or HTTP for loopback development only.');
  }
  if (endpoint.username || endpoint.password || endpoint.search || endpoint.hash) {
    throw new MsfRpcConfigurationError('MSF_RPC_URL must not contain credentials, query parameters or fragments.');
  }

  const loopbackHosts = new Set(['localhost', '127.0.0.1', '[::1]']);
  if (endpoint.protocol === 'http:' && !loopbackHosts.has(endpoint.hostname)) {
    throw new MsfRpcConfigurationError('HTTP is allowed only for a loopback Framework RPC endpoint. Use HTTPS remotely.');
  }

  if (!endpoint.pathname || endpoint.pathname === '/') {
    throw new MsfRpcConfigurationError('MSF_RPC_URL must include the RPC endpoint path.');
  }

  return {
    endpoint,
    protocol,
    timeoutMs: parseTimeout(env.MSF_RPC_TIMEOUT_MS),
  };
}
