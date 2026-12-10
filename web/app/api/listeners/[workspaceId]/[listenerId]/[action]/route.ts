import { NextRequest, NextResponse } from 'next/server';
import { backendEndpoint, noStoreHeaders } from '@/lib/server-backend';

export const dynamic = 'force-dynamic';

export async function POST(
  request: NextRequest,
  context: { params: Promise<{ workspaceId: string; listenerId: string; action: string }> }
) {
  const cookie = request.headers.get('cookie');
  const csrf = request.headers.get('x-csrf-token');
  if (!cookie) {
    return NextResponse.json(
      { error: 'Authentication required.' },
      { status: 401, headers: noStoreHeaders() }
    );
  }
  if (!csrf) {
    return NextResponse.json(
      { error: 'CSRF validation failed.' },
      { status: 403, headers: noStoreHeaders() }
    );
  }
  const { workspaceId, listenerId, action } = await context.params;
  if (action !== 'start' && action !== 'stop') {
    return NextResponse.json(
      { error: 'Invalid listener action.' },
      { status: 400, headers: noStoreHeaders() }
    );
  }
  try {
    const upstream = await fetch(
      backendEndpoint(
        `/api/v1/workspaces/${encodeURIComponent(workspaceId)}/listeners/${encodeURIComponent(listenerId)}/${action}`
      ),
      {
        method: 'POST',
        headers: { Cookie: cookie, 'X-CSRF-Token': csrf },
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
      { error: 'The listener service is unavailable.' },
      { status: 502, headers: noStoreHeaders() }
    );
  }
}
