import { NextRequest, NextResponse } from 'next/server';
import { backendEndpoint, noStoreHeaders } from '@/lib/server-backend';

export const dynamic = 'force-dynamic';

async function proxy(request: NextRequest, workspaceId: string) {
  const cookie = request.headers.get('cookie');
  if (!cookie) {
    return NextResponse.json(
      { error: 'Authentication required.' },
      { status: 401, headers: noStoreHeaders() }
    );
  }
  const csrf = request.headers.get('x-csrf-token');
  if (request.method !== 'GET' && !csrf) {
    return NextResponse.json(
      { error: 'CSRF validation failed.' },
      { status: 403, headers: noStoreHeaders() }
    );
  }
  try {
    const upstream = await fetch(
      backendEndpoint(`/api/v1/workspaces/${encodeURIComponent(workspaceId)}/notifications${request.method === 'POST' ? '/read' : ''}`),
      {
        method: request.method,
        headers: {
          Cookie: cookie,
          ...(csrf ? { 'X-CSRF-Token': csrf } : {}),
        },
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
      { error: 'The notification service is unavailable.' },
      { status: 502, headers: noStoreHeaders() }
    );
  }
}

export async function GET(
  request: NextRequest,
  context: { params: Promise<{ workspaceId: string }> }
) {
  return proxy(request, (await context.params).workspaceId);
}

export async function POST(
  request: NextRequest,
  context: { params: Promise<{ workspaceId: string }> }
) {
  return proxy(request, (await context.params).workspaceId);
}
