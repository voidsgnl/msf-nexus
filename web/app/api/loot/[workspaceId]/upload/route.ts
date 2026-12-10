import { NextRequest, NextResponse } from 'next/server';
import { backendEndpoint, noStoreHeaders } from '@/lib/server-backend';

export const dynamic = 'force-dynamic';

export async function POST(
  request: NextRequest,
  context: { params: Promise<{ workspaceId: string }> }
) {
  const cookie = request.headers.get('cookie');
  const csrf = request.headers.get('x-csrf-token');
  if (!cookie || !csrf) {
    return NextResponse.json(
      { error: !cookie ? 'Authentication required.' : 'CSRF validation failed.' },
      { status: !cookie ? 401 : 403, headers: noStoreHeaders() }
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
  const { workspaceId } = await context.params;
  try {
    const upstream = await fetch(
      backendEndpoint(`/api/v1/workspaces/${encodeURIComponent(workspaceId)}/loot/upload`),
      {
        method: 'POST',
        headers: {
          Cookie: cookie,
          'X-CSRF-Token': csrf,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(body),
        cache: 'no-store',
        redirect: 'manual',
        signal: AbortSignal.timeout(30_000),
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
      { error: 'The loot upload service is unavailable.' },
      { status: 502, headers: noStoreHeaders() }
    );
  }
}
