import { NextRequest, NextResponse } from 'next/server';
import { backendEndpoint, noStoreHeaders } from '@/lib/server-backend';

export const dynamic = 'force-dynamic';

type RouteContext = { params: Promise<{ sessionId: string; action: string }> };

async function proxy(request: NextRequest, context: RouteContext, method: 'GET' | 'POST') {
  const { sessionId, action } = await context.params;
  if (!/^\d+$/.test(sessionId) || !['read', 'write'].includes(action) ||
      (method === 'GET' && action !== 'read') || (method === 'POST' && action !== 'write')) {
    return NextResponse.json({ error: 'Invalid session operation.' }, { status: 400, headers: noStoreHeaders() });
  }

  const cookie = request.headers.get('cookie');
  const csrf = request.headers.get('x-csrf-token');
  const requireAuth = process.env.NEXUS_REQUIRE_AUTH === 'true';
  if (requireAuth && (!cookie || (method === 'POST' && !csrf))) {
    return NextResponse.json({ error: 'An authenticated session and CSRF token are required.' }, { status: 401, headers: noStoreHeaders() });
  }
  if (method === 'POST' && !requireAuth && request.headers.get('origin') !== request.nextUrl.origin) {
    return NextResponse.json({ error: 'Cross-origin requests are not permitted.' }, { status: 403, headers: noStoreHeaders() });
  }

  let body: string | undefined;
  if (method === 'POST') body = await request.text();
  try {
    const upstream = await fetch(backendEndpoint(`/api/v1/engine/sessions/${encodeURIComponent(sessionId)}/${action}`), {
      method,
      headers: {
        ...(cookie ? { Cookie: cookie } : {}),
        ...(csrf ? { 'x-csrf-token': csrf } : {}),
        ...(method === 'POST' ? { 'Content-Type': 'application/json' } : {}),
        Origin: request.nextUrl.origin,
      },
      body,
      cache: 'no-store',
      redirect: 'manual',
      signal: AbortSignal.timeout(15_000),
    });
    return new NextResponse(await upstream.text(), {
      status: upstream.status,
      headers: { 'Content-Type': upstream.headers.get('content-type') ?? 'application/json', ...noStoreHeaders() },
    });
  } catch {
    return NextResponse.json({ error: 'The Rust Framework session service is unavailable.' }, { status: 502, headers: noStoreHeaders() });
  }
}

export async function GET(request: NextRequest, context: RouteContext) {
  return proxy(request, context, 'GET');
}

export async function POST(request: NextRequest, context: RouteContext) {
  return proxy(request, context, 'POST');
}
