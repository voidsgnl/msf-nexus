import { NextRequest, NextResponse } from 'next/server';
import { backendEndpoint, noStoreHeaders } from '@/lib/server-backend';

export const dynamic = 'force-dynamic';

export async function GET(
  request: NextRequest,
  context: { params: Promise<{ workspaceId: string }> }
) {
  const cookie = request.headers.get('cookie');
  if (!cookie) {
    return NextResponse.json(
      { error: 'Authentication required.' },
      { status: 401, headers: noStoreHeaders() }
    );
  }
  const { workspaceId } = await context.params;
  try {
    const upstream = await fetch(
      backendEndpoint(`/api/v1/workspaces/${encodeURIComponent(workspaceId)}/findings`),
      {
        headers: { Cookie: cookie },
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
      { error: 'The findings service is unavailable.' },
      { status: 502, headers: noStoreHeaders() }
    );
  }
}
