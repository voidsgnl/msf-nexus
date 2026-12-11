import { NextRequest, NextResponse } from 'next/server';
import { backendEndpoint, noStoreHeaders } from '@/lib/server-backend';

export const dynamic = 'force-dynamic';

export async function GET(request: NextRequest) {
  if (process.env.NEXUS_REQUIRE_AUTH !== 'true') {
    return NextResponse.json(
      { authenticated: false, auth_disabled: true },
      { status: 200, headers: noStoreHeaders() }
    );
  }

  const cookie = request.headers.get('cookie');
  if (!cookie) {
    return NextResponse.json({ authenticated: false }, { status: 401, headers: noStoreHeaders() });
  }

  try {
    const upstream = await fetch(backendEndpoint('/api/v1/auth/session'), {
      headers: { Cookie: cookie },
      cache: 'no-store',
      redirect: 'manual',
      signal: AbortSignal.timeout(10_000),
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
    return NextResponse.json(
      { error: 'The Nexus authentication service is unavailable.' },
      { status: 502, headers: noStoreHeaders() }
    );
  }
}
