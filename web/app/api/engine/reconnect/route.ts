import { NextRequest, NextResponse } from 'next/server';
import { backendEndpoint, noStoreHeaders } from '@/lib/server-backend';

export const dynamic = 'force-dynamic';

export async function POST(request: NextRequest) {
  const cookie = request.headers.get('cookie');
  const csrfToken = request.headers.get('x-csrf-token');

  if (!cookie || !csrfToken) {
    return NextResponse.json(
      { error: 'An authenticated session and CSRF token are required.' },
      { status: 401, headers: noStoreHeaders() }
    );
  }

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
    return NextResponse.json(
      { error: 'The Framework session recovery service is unavailable.' },
      { status: 502, headers: noStoreHeaders() }
    );
  }
}
