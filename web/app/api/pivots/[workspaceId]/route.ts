import { NextRequest, NextResponse } from 'next/server';
import { backendEndpoint, noStoreHeaders } from '@/lib/server-backend';
import {
  createStandalonePivot,
  isValidIdentifier,
  listStandalonePivots,
} from '@/lib/server-pivots-runtime';
import { verifySameOriginRequest } from '@/lib/server-rpc-runtime';

export const dynamic = 'force-dynamic';

export async function GET(
  request: NextRequest,
  context: { params: Promise<{ workspaceId: string }> },
) {
  const { workspaceId } = await context.params;
  if (!isValidIdentifier(workspaceId)) {
    return NextResponse.json(
      { error: 'Invalid workspace identifier.' },
      { status: 400, headers: noStoreHeaders() },
    );
  }

  const requireAuth = process.env.NEXUS_REQUIRE_AUTH === 'true';
  const cookie = request.headers.get('cookie');

  if (requireAuth && !cookie) {
    return NextResponse.json(
      { error: 'Authentication required.' },
      { status: 401, headers: noStoreHeaders() },
    );
  }

  if (cookie) {
    try {
      const upstream = await fetch(
        backendEndpoint(`/api/v1/workspaces/${encodeURIComponent(workspaceId)}/pivots`),
        {
          headers: { Cookie: cookie },
          cache: 'no-store',
          redirect: 'manual',
          signal: AbortSignal.timeout(requireAuth ? 10_000 : 1_500),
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

  const payload = await listStandalonePivots(workspaceId);
  return NextResponse.json(payload, { status: 200, headers: noStoreHeaders() });
}

export async function POST(
  request: NextRequest,
  context: { params: Promise<{ workspaceId: string }> },
) {
  const { workspaceId } = await context.params;
  if (!isValidIdentifier(workspaceId)) {
    return NextResponse.json(
      { error: 'Invalid workspace identifier.' },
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

  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return NextResponse.json(
      { error: 'Invalid JSON request payload.' },
      { status: 400, headers: noStoreHeaders() },
    );
  }

  if (cookie && csrf) {
    try {
      const upstream = await fetch(
        backendEndpoint(`/api/v1/workspaces/${encodeURIComponent(workspaceId)}/pivots`),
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

  const result = await createStandalonePivot(workspaceId, body);
  if (!result.ok) {
    return NextResponse.json(
      { error: result.error },
      { status: result.status, headers: noStoreHeaders() },
    );
  }
  return NextResponse.json(result.payload, { status: result.status, headers: noStoreHeaders() });
}
