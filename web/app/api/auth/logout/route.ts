import { NextRequest, NextResponse } from 'next/server';
import { backendEndpoint, noStoreHeaders } from '@/lib/server-backend';

export const dynamic = 'force-dynamic';

export async function POST(request: NextRequest) {
  const cookie = request.headers.get('cookie');
  const csrfToken = request.headers.get('x-csrf-token');
  if (!cookie || !csrfToken) {
    return NextResponse.json({ error: 'Authentication and CSRF token are required.' }, { status: 401, headers: noStoreHeaders() });
  }

  try {
    const upstream = await fetch(backendEndpoint('/api/v1/auth/logout'), {
      method: 'POST',
      headers: { Cookie: cookie, 'X-CSRF-Token': csrfToken },
      cache: 'no-store',
      redirect: 'manual',
      signal: AbortSignal.timeout(10_000),
    });
    const payload = await upstream.text();
    const response = new NextResponse(payload || null, {
      status: upstream.status,
      headers: {
        'Content-Type': upstream.headers.get('content-type') ?? 'application/json',
        ...noStoreHeaders(),
      },
    });
    const setCookie = upstream.headers.get('set-cookie');
    if (setCookie) response.headers.set('set-cookie', setCookie);
    return response;
  } catch {
    return NextResponse.json(
      { error: 'The Nexus authentication service is unavailable.' },
      { status: 502, headers: noStoreHeaders() }
    );
  }
}
