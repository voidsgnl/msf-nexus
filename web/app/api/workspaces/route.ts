import { NextRequest, NextResponse } from 'next/server';
import { backendEndpoint, noStoreHeaders } from '@/lib/server-backend';

export const dynamic = 'force-dynamic';

export async function GET(request: NextRequest) {
  const cookie = request.headers.get('cookie');
  if (!cookie) {
    return NextResponse.json(
      { error: 'Authentication required.' },
      { status: 401, headers: noStoreHeaders() }
    );
  }

  try {
    const upstream = await fetch(backendEndpoint('/api/v1/workspaces'), {
      headers: { Cookie: cookie },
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
    return NextResponse.json(
      { error: 'The workspace service is unavailable.' },
      { status: 502, headers: noStoreHeaders() }
    );
  }
}

export async function POST(request: NextRequest) {
  const cookie = request.headers.get('cookie');
  const csrfToken = request.headers.get('x-csrf-token');
  if (!cookie) {
    return NextResponse.json(
      { error: 'Authentication required.' },
      { status: 401, headers: noStoreHeaders() }
    );
  }
  if (!csrfToken) {
    return NextResponse.json(
      { error: 'CSRF validation failed.' },
      { status: 403, headers: noStoreHeaders() }
    );
  }

  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return NextResponse.json(
      { error: 'Invalid request.' },
      { status: 400, headers: noStoreHeaders() }
    );
  }

  try {
    const upstream = await fetch(backendEndpoint('/api/v1/workspaces'), {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Cookie: cookie,
        'X-CSRF-Token': csrfToken,
      },
      body: JSON.stringify(body),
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
    return NextResponse.json(
      { error: 'The workspace service is unavailable.' },
      { status: 502, headers: noStoreHeaders() }
    );
  }
}
