import { NextRequest, NextResponse } from 'next/server';
import { backendEndpoint, noStoreHeaders } from '@/lib/server-backend';

export const dynamic = 'force-dynamic';

const validId = (value: string) => /^[a-zA-Z0-9._-]{1,128}$/.test(value) && !value.includes('..');

async function proxy(request: NextRequest, workspaceId: string, method: 'GET' | 'POST', body?: unknown) {
  const requireAuth = process.env.NEXUS_REQUIRE_AUTH === 'true';
  const cookie = request.headers.get('cookie');
  const csrf = request.headers.get('x-csrf-token');
  if (requireAuth && (!cookie || (method === 'POST' && !csrf))) {
    return NextResponse.json({ error: 'An authenticated session and CSRF token are required.' }, {
      status: 401, headers: noStoreHeaders(),
    });
  }
  if (method === 'POST' && !requireAuth && request.headers.get('origin') !== request.nextUrl.origin) {
    return NextResponse.json({ error: 'Cross-origin requests are not permitted.' }, {
      status: 403, headers: noStoreHeaders(),
    });
  }
  try {
    const upstream = await fetch(backendEndpoint(`/api/v1/workspaces/${encodeURIComponent(workspaceId)}/pivots`), {
      method,
      headers: {
        ...(cookie ? { Cookie: cookie } : {}),
        ...(csrf ? { 'x-csrf-token': csrf } : {}),
        ...(method === 'POST' ? { 'Content-Type': 'application/json' } : {}),
        Origin: request.nextUrl.origin,
      },
      ...(method === 'POST' ? { body: JSON.stringify(body) } : {}),
      cache: 'no-store',
      redirect: 'manual',
      signal: AbortSignal.timeout(method === 'POST' ? 15_000 : 10_000),
    });
    return new NextResponse(await upstream.text(), {
      status: upstream.status,
      headers: { 'Content-Type': upstream.headers.get('content-type') ?? 'application/json', ...noStoreHeaders() },
    });
  } catch {
    return NextResponse.json({ error: 'The Rust pivots service is unavailable.' }, {
      status: 502, headers: noStoreHeaders(),
    });
  }
}

export async function GET(request: NextRequest, context: { params: Promise<{ workspaceId: string }> }) {
  const { workspaceId } = await context.params;
  if (!validId(workspaceId)) return NextResponse.json({ error: 'Invalid workspace identifier.' }, { status: 400, headers: noStoreHeaders() });
  return proxy(request, workspaceId, 'GET');
}

export async function POST(request: NextRequest, context: { params: Promise<{ workspaceId: string }> }) {
  const { workspaceId } = await context.params;
  if (!validId(workspaceId)) return NextResponse.json({ error: 'Invalid workspace identifier.' }, { status: 400, headers: noStoreHeaders() });
  let body: unknown;
  try { body = await request.json(); } catch {
    return NextResponse.json({ error: 'Invalid JSON request payload.' }, { status: 400, headers: noStoreHeaders() });
  }
  return proxy(request, workspaceId, 'POST', body);
}
