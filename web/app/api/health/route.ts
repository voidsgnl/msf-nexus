import { NextResponse } from 'next/server';
import { backendEndpoint, noStoreHeaders } from '@/lib/server-backend';

export const dynamic = 'force-dynamic';

export async function GET() {
  try {
    const upstream = await fetch(backendEndpoint('/healthz'), {
      cache: 'no-store',
      redirect: 'manual',
      signal: AbortSignal.timeout(5000),
    });
    return new NextResponse(await upstream.text(), {
      status: upstream.status,
      headers: {
        'Content-Type': upstream.headers.get('content-type') ?? 'application/json',
        ...noStoreHeaders(),
      },
    });
  } catch {
    return NextResponse.json(
      { error: 'Backend process telemetry is unavailable.' },
      { status: 502, headers: noStoreHeaders() }
    );
  }
}
