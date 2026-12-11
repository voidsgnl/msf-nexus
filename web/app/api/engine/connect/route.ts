import { NextRequest, NextResponse } from 'next/server';
import { backendEndpoint, noStoreHeaders } from '@/lib/server-backend';

export const dynamic = 'force-dynamic';

export async function POST(request: NextRequest) {
  const requireAuth = process.env.NEXUS_REQUIRE_AUTH === 'true';
  const cookie = request.headers.get('cookie');
  const csrfToken = request.headers.get('x-csrf-token');

  if (requireAuth && (!cookie || !csrfToken)) {
    return NextResponse.json({ error: 'An authenticated session and CSRF token are required.' }, {
      status: 401,
      headers: noStoreHeaders(),
    });
  }
  if (!requireAuth && request.headers.get('origin') !== request.nextUrl.origin) {
    return NextResponse.json({ error: 'Cross-origin requests are not permitted.' }, {
      status: 403,
      headers: noStoreHeaders(),
    });
  }

  let body: unknown;
  try { body = await request.json(); } catch {
    return NextResponse.json({ error: 'Invalid JSON request payload.' }, {
      status: 400,
      headers: noStoreHeaders(),
    });
  }

  try {
    const upstream = await fetch(backendEndpoint('/api/v1/engine/connect'), {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(cookie ? { Cookie: cookie } : {}),
        ...(csrfToken ? { 'x-csrf-token': csrfToken } : {}),
        Origin: request.nextUrl.origin,
      },
      body: JSON.stringify(body),
      cache: 'no-store',
      redirect: 'manual',
      signal: AbortSignal.timeout(30000),
    });
    return new NextResponse(await upstream.text(), {
      status: upstream.status,
      headers: {
        'Content-Type': upstream.headers.get('content-type') ?? 'application/json',
        ...noStoreHeaders(),
      },
    });
  } catch {
    return NextResponse.json({ error: 'The Rust Framework RPC runtime is unavailable.' }, {
      status: 502,
      headers: noStoreHeaders(),
    });
  }
}
