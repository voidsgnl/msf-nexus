import { NextRequest, NextResponse } from 'next/server';
import { backendEndpoint, noStoreHeaders } from '@/lib/server-backend';

export const dynamic = 'force-dynamic';

export async function POST(
  request: NextRequest,
  context: { params: Promise<{ workspaceId: string; sessionId: string }> }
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
  const { workspaceId, sessionId } = await context.params;
  try {
    const upstream = await fetch(
      backendEndpoint(
        `/api/v1/workspaces/${encodeURIComponent(workspaceId)}/sessions/${encodeURIComponent(sessionId)}/stop`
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
      { error: 'The session service is unavailable.' },
      { status: 502, headers: noStoreHeaders() }
    );
  }
}
