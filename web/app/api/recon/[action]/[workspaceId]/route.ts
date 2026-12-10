import { NextRequest, NextResponse } from 'next/server';
import { backendEndpoint, noStoreHeaders } from '@/lib/server-backend';

export const dynamic = 'force-dynamic';

const routes: Record<string, (workspaceId: string) => string> = {
  tasks: (id) => `/api/v1/workspaces/${id}/recon/tasks`,
  hosts: (id) => `/api/v1/workspaces/${id}/recon/hosts`,
  'match-modules': (id) => `/api/v1/workspaces/${id}/recon/match-modules`,
};

export async function GET(request: NextRequest, context: { params: Promise<{ action: string; workspaceId: string }> }) {
  const { action, workspaceId } = await context.params;
  const route = routes[action];
  const cookie = request.headers.get('cookie');
  if (!route) return NextResponse.json({ error: 'Unknown reconnaissance resource.' }, { status: 404, headers: noStoreHeaders() });
  if (!cookie) return NextResponse.json({ error: 'Authentication required.' }, { status: 401, headers: noStoreHeaders() });
  try {
    const upstream = await fetch(backendEndpoint(route(encodeURIComponent(workspaceId))), {
      headers: { Cookie: cookie },
      cache: 'no-store',
      redirect: 'manual',
      signal: AbortSignal.timeout(10_000),
    });
    return new NextResponse(await upstream.text(), {
      status: upstream.status,
      headers: { 'Content-Type': upstream.headers.get('content-type') ?? 'application/json', ...noStoreHeaders() },
    });
  } catch {
    return NextResponse.json({ error: 'The reconnaissance resource is unavailable.' }, { status: 502, headers: noStoreHeaders() });
  }
}
