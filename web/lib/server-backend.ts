import 'server-only';

const DEFAULT_BACKEND_URL = 'http://127.0.0.1:8081';

export function backendEndpoint(path: string): URL {
  const base = new URL(process.env.NEXUS_BACKEND_URL ?? DEFAULT_BACKEND_URL);
  const loopback =
    base.hostname === 'localhost' ||
    base.hostname === '127.0.0.1' ||
    base.hostname === '[::1]' ||
    base.hostname === '::1';

  if (
    (base.protocol !== 'https:' && !(base.protocol === 'http:' && loopback)) ||
    base.username ||
    base.password ||
    base.search ||
    base.hash
  ) {
    throw new Error('NEXUS_BACKEND_URL must use HTTPS, or HTTP on loopback, without credentials or query parameters.');
  }

  const prefix = base.pathname.replace(/\/$/, '');
  base.pathname = `${prefix}${path.startsWith('/') ? path : `/${path}`}`;
  return base;
}

export function noStoreHeaders(): HeadersInit {
  return { 'Cache-Control': 'no-store' };
}
