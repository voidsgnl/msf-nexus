import { NextRequest, NextResponse } from 'next/server';
import { backendEndpoint, noStoreHeaders } from '@/lib/server-backend';

export const dynamic = 'force-dynamic';

export async function GET(
  request: NextRequest,
  context: { params: Promise<{ workspaceId: string; lootId: string }> }
) {
  const cookie = request.headers.get('cookie');
  if (!cookie) {
    return NextResponse.json(
      { error: 'Authentication required.' },
      { status: 401, headers: noStoreHeaders() }
    );
  }
  const { workspaceId, lootId } = await context.params;
  try {
    const upstream = await fetch(
      backendEndpoint(
        `/api/v1/workspaces/${encodeURIComponent(workspaceId)}/loot/${encodeURIComponent(lootId)}`
      ),
      {
        headers: { Cookie: cookie },
        cache: 'no-store',
        redirect: 'manual',
        signal: AbortSignal.timeout(30_000),
      }
    );
    return new NextResponse(upstream.body, {
      status: upstream.status,
      headers: {
        'Content-Type': upstream.headers.get('content-type') ?? 'application/octet-stream',
        'Content-Disposition':
          upstream.headers.get('content-disposition') ?? 'attachment',
        ...noStoreHeaders(),
      },
    });
  } catch {
    return NextResponse.json(
      { error: 'The loot download service is unavailable.' },
      { status: 502, headers: noStoreHeaders() }
    );
  }
}
