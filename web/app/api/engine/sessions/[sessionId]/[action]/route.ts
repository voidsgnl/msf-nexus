import { NextRequest, NextResponse } from 'next/server';
import { backendEndpoint, noStoreHeaders } from '@/lib/server-backend';

export const dynamic = 'force-dynamic';

type RouteContext = { params: Promise<{ sessionId: string; action: string }> };

async function proxy(request: NextRequest, context: RouteContext, method: 'GET' | 'POST') {
  const cookie = request.headers.get('cookie');
  if (!cookie) {
    return NextResponse.json({ error: 'Authentication required.' }, { status: 401, headers: noStoreHeaders() });
  }
  const { sessionId, action } = await context.params;
  if (!/^\d+$/.test(sessionId) || !['read', 'write'].includes(action) || (method === 'GET' && action !== 'read') || (method === 'POST' && action !== 'write')) {
    return NextResponse.json({ error: 'Invalid session operation.' }, { status: 400, headers: noStoreHeaders() });
  }
  const headers: Record<string, string> = { Cookie: cookie };
  let body: string | undefined;
  if (method === 'POST') {
    const csrf = request.headers.get('x-csrf-token');
    if (!csrf) {
      return NextResponse.json({ error: 'CSRF validation required.' }, { status: 403, headers: noStoreHeaders() });
    }
    headers['X-CSRF-Token'] = csrf;
    headers['Content-Type'] = 'application/json';
    body = await request.text();
  }
  try {
    const upstream = await fetch(backendEndpoint(`/api/v1/engine/sessions/${encodeURIComponent(sessionId)}/${action}`), {
      method,
      headers,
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
    return NextResponse.json({ error: 'The Framework session service is unavailable.' }, { status: 502, headers: noStoreHeaders() });
  }
}

export async function GET(request: NextRequest, context: RouteContext) {
  return proxy(request, context, 'GET');
}

export async function POST(request: NextRequest, context: RouteContext) {
  return proxy(request, context, 'POST');
}
