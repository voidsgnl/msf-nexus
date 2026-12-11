import { NextRequest, NextResponse } from 'next/server';
import { backendEndpoint, noStoreHeaders } from '@/lib/server-backend';

export const dynamic = 'force-dynamic';

export async function GET(request: NextRequest) {
  const cookie = request.headers.get('cookie');
  if (process.env.NEXUS_REQUIRE_AUTH === 'true' && !cookie) {
    return NextResponse.json({ error: 'Authentication required.' }, { status: 401, headers: noStoreHeaders() });
  }
  try {
    const upstream = await fetch(backendEndpoint('/api/v1/engine/credentials'), {
      headers: { ...(cookie ? { Cookie: cookie } : {}), Origin: request.nextUrl.origin },
      cache: 'no-store',
      redirect: 'manual',
      signal: AbortSignal.timeout(10_000),
    });
    return new NextResponse(await upstream.text(), {
      status: upstream.status,
      headers: { 'Content-Type': upstream.headers.get('content-type') ?? 'application/json', ...noStoreHeaders() },
    });
  } catch {
    return NextResponse.json({ error: 'The Framework credentials inventory service is unavailable.' }, { status: 502, headers: noStoreHeaders() });
  }
}
