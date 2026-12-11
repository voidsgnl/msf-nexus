import { NextRequest, NextResponse } from 'next/server';
import { backendEndpoint, noStoreHeaders } from '@/lib/server-backend';
import { reconnectStandalone, verifySameOriginRequest } from '@/lib/server-rpc-runtime';

export const dynamic = 'force-dynamic';

export async function POST(request: NextRequest) {
  const requireAuth = process.env.NEXUS_REQUIRE_AUTH === 'true';
  const cookie = request.headers.get('cookie');
  const csrfToken = request.headers.get('x-csrf-token');

  if (requireAuth && (!cookie || !csrfToken)) {
    return NextResponse.json(
      { error: 'An authenticated session and CSRF token are required.' },
      { status: 401, headers: noStoreHeaders() },
    );
  }

  if (!requireAuth && !verifySameOriginRequest(request)) {
    return NextResponse.json(
      { error: 'Cross-origin requests are not permitted.' },
      { status: 403, headers: noStoreHeaders() },
    );
  }

  if (cookie && csrfToken) {
    try {
      const upstream = await fetch(backendEndpoint('/api/v1/engine/reconnect'), {
        method: 'POST',
        headers: {
          Cookie: cookie,
          'x-csrf-token': csrfToken,
        },
        cache: 'no-store',
        redirect: 'manual',
        signal: AbortSignal.timeout(30_000),
      });
      const payload = await upstream.text();

      return new NextResponse(payload, {
        status: upstream.status,
        headers: {
          'Content-Type': upstream.headers.get('content-type') ?? 'application/json',
          ...noStoreHeaders(),
        },
      });
    } catch {
      if (requireAuth) {
        return NextResponse.json(
          { error: 'The Framework session recovery service is unavailable.' },
          { status: 502, headers: noStoreHeaders() },
        );
      }
    }
  }

  const result = await reconnectStandalone();
  return NextResponse.json(result, { status: 200, headers: noStoreHeaders() });
}
