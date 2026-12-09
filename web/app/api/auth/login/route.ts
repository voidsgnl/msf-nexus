import { NextRequest, NextResponse } from 'next/server';
import { backendEndpoint, noStoreHeaders } from '@/lib/server-backend';

export const dynamic = 'force-dynamic';

export async function POST(request: NextRequest) {
  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return NextResponse.json({ error: 'Invalid request.' }, { status: 400, headers: noStoreHeaders() });
  }

  if (
    typeof body !== 'object' ||
    body === null ||
    Array.isArray(body) ||
    typeof (body as Record<string, unknown>).username !== 'string' ||
    typeof (body as Record<string, unknown>).password !== 'string'
  ) {
    return NextResponse.json({ error: 'Enter your Nexus operator username and password.' }, { status: 400, headers: noStoreHeaders() });
  }

  try {
    const upstream = await fetch(backendEndpoint('/api/v1/auth/login'), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: (body as { username: string }).username,
        password: (body as { password: string }).password,
      }),
      cache: 'no-store',
      redirect: 'manual',
      signal: AbortSignal.timeout(10_000),
    });

    const payload = await upstream.text();
    const response = new NextResponse(payload, {
      status: upstream.status,
      headers: {
        'Content-Type': upstream.headers.get('content-type') ?? 'application/json',
        ...noStoreHeaders(),
      },
    });
    const cookie = upstream.headers.get('set-cookie');
    if (cookie) response.headers.set('set-cookie', cookie);
    return response;
  } catch {
    return NextResponse.json(
      { error: 'The Nexus authentication service is unavailable.' },
      { status: 502, headers: noStoreHeaders() }
    );
  }
}
