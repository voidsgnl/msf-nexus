import { NextRequest, NextResponse } from 'next/server';
import { backendEndpoint, noStoreHeaders } from '@/lib/server-backend';
import { isValidIdentifier, removeStandalonePivot } from '@/lib/server-pivots-runtime';
import { verifySameOriginRequest } from '@/lib/server-rpc-runtime';

export const dynamic = 'force-dynamic';

export async function DELETE(
  request: NextRequest,
  context: { params: Promise<{ workspaceId: string; pivotId: string }> },
) {
  const { workspaceId, pivotId } = await context.params;
  if (!isValidIdentifier(workspaceId) || !isValidIdentifier(pivotId)) {
    return NextResponse.json(
      { error: 'Invalid workspace or pivot identifier.' },
      { status: 400, headers: noStoreHeaders() },
    );
  }

  const requireAuth = process.env.NEXUS_REQUIRE_AUTH === 'true';
  const cookie = request.headers.get('cookie');
  const csrf = request.headers.get('x-csrf-token');

  if (requireAuth && (!cookie || !csrf)) {
    return NextResponse.json(
      { error: 'An authenticated session and CSRF token are required.' },
      { status: 401, headers: noStoreHeaders() },
    );
  }

  if (!requireAuth && !verifySameOriginRequest(request)) {
    return NextResponse.json(
      { error: 'Cross-origin requests are not permitted.' },
      { status: 403, headers: noStoreHeaders() },
    );
  }

  if (cookie && csrf) {
    try {
      const upstream = await fetch(
        backendEndpoint(
          `/api/v1/workspaces/${encodeURIComponent(workspaceId)}/pivots/${encodeURIComponent(pivotId)}`,
        ),
        {
          method: 'DELETE',
          headers: {
            Cookie: cookie,
            'X-CSRF-Token': csrf,
          },
          cache: 'no-store',
          redirect: 'manual',
          signal: AbortSignal.timeout(requireAuth ? 15_000 : 2_000),
        },
      );
      return new NextResponse(await upstream.text(), {
        status: upstream.status,
        headers: {
          'Content-Type': upstream.headers.get('content-type') ?? 'application/json',
          ...noStoreHeaders(),
        },
      });
    } catch {
      if (requireAuth) {
        return NextResponse.json(
          { error: 'The pivots and routing service is unavailable.' },
          { status: 502, headers: noStoreHeaders() },
        );
      }
    }
  }

  const result = await removeStandalonePivot(workspaceId, pivotId);
  if (!result.ok) {
    return NextResponse.json(
      { error: result.error },
      { status: result.status, headers: noStoreHeaders() },
    );
  }
  return NextResponse.json(
    {
      removed: true,
      engineConnected: result.engineConnected,
      pivot: result.pivot,
    },
    { status: 200, headers: noStoreHeaders() },
  );
}
