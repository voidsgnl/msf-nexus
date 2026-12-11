import { NextRequest, NextResponse } from 'next/server';
import { backendEndpoint, noStoreHeaders } from '@/lib/server-backend';
import { getStandaloneConnectionInfo } from '@/lib/server-rpc-runtime';

export const dynamic = 'force-dynamic';

export async function GET(request: NextRequest) {
  const requireAuth = process.env.NEXUS_REQUIRE_AUTH === 'true';
  const cookie = request.headers.get('cookie');

  if (requireAuth && !cookie) {
    return NextResponse.json(
      { error: 'Authentication required.' },
      { status: 401, headers: noStoreHeaders() },
    );
  }

  if (cookie) {
    try {
      const upstream = await fetch(backendEndpoint('/api/v1/engine/status'), {
        headers: { Cookie: cookie },
        cache: 'no-store',
        redirect: 'manual',
        signal: AbortSignal.timeout(requireAuth ? 10_000 : 1_500),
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
          { error: 'The Framework connection service is unavailable.' },
          { status: 502, headers: noStoreHeaders() },
        );
      }
    }
  }

  const info = await getStandaloneConnectionInfo();
  return NextResponse.json(
    {
      service: info.service,
      status: info.status,
      version: info.version,
    },
    { status: 200, headers: noStoreHeaders() },
  );
}
