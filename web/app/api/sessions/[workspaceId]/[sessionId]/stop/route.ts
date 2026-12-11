import { NextRequest, NextResponse } from 'next/server';
import { backendEndpoint, noStoreHeaders } from '@/lib/server-backend';

export const dynamic = 'force-dynamic';

export async function POST(request: NextRequest, context: { params: Promise<{ workspaceId: string; sessionId: string }> }) {
  const { workspaceId, sessionId } = await context.params;
  const validId = (value: string) => /^[a-zA-Z0-9._-]{1,128}$/.test(value) && !value.includes('..');
  if (!validId(workspaceId) || !/^\d+$/.test(sessionId)) {
    return NextResponse.json({ error: 'Invalid workspace or session identifier.' }, { status: 400, headers: noStoreHeaders() });
  }
  const cookie = request.headers.get('cookie');
  const csrf = request.headers.get('x-csrf-token');
  const requireAuth = process.env.NEXUS_REQUIRE_AUTH === 'true';
  if (requireAuth && (!cookie || !csrf)) {
    return NextResponse.json({ error: 'An authenticated session and CSRF token are required.' }, { status: 401, headers: noStoreHeaders() });
  }
  if (!requireAuth && request.headers.get('origin') !== request.nextUrl.origin) {
    return NextResponse.json({ error: 'Cross-origin requests are not permitted.' }, { status: 403, headers: noStoreHeaders() });
  }
  try {
    const upstream = await fetch(backendEndpoint(`/api/v1/workspaces/${encodeURIComponent(workspaceId)}/sessions/${encodeURIComponent(sessionId)}/stop`), {
      method: 'POST',
      headers: { ...(cookie ? { Cookie: cookie } : {}), ...(csrf ? { 'x-csrf-token': csrf } : {}), Origin: request.nextUrl.origin },
      cache: 'no-store',
      redirect: 'manual',
      signal: AbortSignal.timeout(10_000),
    });
    return new NextResponse(await upstream.text(), {
      status: upstream.status,
      headers: { 'Content-Type': upstream.headers.get('content-type') ?? 'application/json', ...noStoreHeaders() },
    });
  } catch {
    return NextResponse.json({ error: 'The session service is unavailable.' }, { status: 502, headers: noStoreHeaders() });
  }
}
