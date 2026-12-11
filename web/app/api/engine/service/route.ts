import { NextRequest, NextResponse } from 'next/server';
import { backendEndpoint, noStoreHeaders } from '@/lib/server-backend';

export const dynamic = 'force-dynamic';

export async function GET(request: NextRequest) {
  const cookie = request.headers.get('cookie');
  const requireAuth = process.env.NEXUS_REQUIRE_AUTH === 'true';
  if (requireAuth && !cookie) {
    return NextResponse.json({ error: 'An authenticated operator session is required.' }, {
      status: 401,
      headers: noStoreHeaders(),
    });
  }

  const port = request.nextUrl.searchParams.get('port') ?? '55553';
  if (!/^\d{1,5}$/.test(port) || Number(port) < 1 || Number(port) > 65535) {
    return NextResponse.json({ error: 'Invalid RPC port.' }, { status: 400, headers: noStoreHeaders() });
  }

  try {
    const upstream = await fetch(backendEndpoint(`/api/v1/engine/service?port=${port}`), {
      headers: { ...(cookie ? { Cookie: cookie } : {}), Origin: request.nextUrl.origin },
      cache: 'no-store',
      redirect: 'manual',
      signal: AbortSignal.timeout(10_000),
    });
    return new NextResponse(await upstream.text(), {
      status: upstream.status,
      headers: {
        'Content-Type': upstream.headers.get('content-type') ?? 'application/json',
        ...noStoreHeaders(),
      },
    });
  } catch {
    return NextResponse.json({ error: 'The Framework service manager is unavailable.' }, {
      status: 502,
      headers: noStoreHeaders(),
    });
  }
}
