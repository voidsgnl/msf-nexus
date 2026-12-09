import { NextRequest, NextResponse } from 'next/server';
import { backendEndpoint, noStoreHeaders } from '@/lib/server-backend';

export const dynamic = 'force-dynamic';

function validOperationPath(parts: string[]): boolean {
  if (parts.length === 2 && parts[1] === 'operations') return true;
  if (parts.length === 3 &&
      parts[1] === 'operations' &&
      (parts[2] === 'reconcile' || /^op-[a-zA-Z0-9-]+$/.test(parts[2]))) return true;
  if (parts.length === 4 &&
      parts[1] === 'operations' &&
      ['approve', 'dispatch', 'cancel', 'reconcile'].includes(parts[3])) return true;
  return false;
}

async function proxy(request: NextRequest, parts: string[]) {
  const cookie = request.headers.get('cookie');
  if (!cookie) {
    return NextResponse.json(
      { error: 'Authentication required.' },
      { status: 401, headers: noStoreHeaders() }
    );
  }
  if (!validOperationPath(parts) || !parts[0]) {
    return NextResponse.json(
      { error: 'Invalid operation route.' },
      { status: 400, headers: noStoreHeaders() }
    );
  }

  const suffix = parts.slice(1).map((part) => encodeURIComponent(part)).join('/');
  const workspaceId = encodeURIComponent(parts[0]);
  const requiresCsrf = request.method !== 'GET';
  const csrfToken = request.headers.get('x-csrf-token');
  if (requiresCsrf && !csrfToken) {
    return NextResponse.json(
      { error: 'CSRF validation failed.' },
      { status: 403, headers: noStoreHeaders() }
    );
  }

  let body: string | undefined;
  if (requiresCsrf) {
    try {
      body = await request.text();
    } catch {
      return NextResponse.json(
        { error: 'Invalid request.' },
        { status: 400, headers: noStoreHeaders() }
      );
    }
  }

  try {
    const upstream = await fetch(
      backendEndpoint(`/api/v1/workspaces/${workspaceId}/${suffix}`),
      {
        method: request.method,
        headers: {
          Cookie: cookie,
          ...(requiresCsrf ? {
            'Content-Type': 'application/json',
            'X-CSRF-Token': csrfToken!,
          } : {}),
        },
        ...(body ? { body } : {}),
        cache: 'no-store',
        redirect: 'manual',
        signal: AbortSignal.timeout(10_000),
      }
    );
    return new NextResponse(await upstream.text(), {
      status: upstream.status,
      headers: {
        'Content-Type': upstream.headers.get('content-type') ?? 'application/json',
        ...noStoreHeaders(),
      },
    });
  } catch {
    return NextResponse.json(
      { error: 'The operation service is unavailable.' },
      { status: 502, headers: noStoreHeaders() }
    );
  }
}

export async function GET(
  request: NextRequest,
  context: { params: Promise<{ path: string[] }> }
) {
  return proxy(request, (await context.params).path);
}

export async function POST(
  request: NextRequest,
  context: { params: Promise<{ path: string[] }> }
) {
  return proxy(request, (await context.params).path);
}
