import { NextRequest, NextResponse } from 'next/server';
import { backendEndpoint, noStoreHeaders } from '@/lib/server-backend';

export const dynamic = 'force-dynamic';

export async function POST(request: NextRequest, context: { params: Promise<{ jobId: string }> }) {
  const cookie = request.headers.get('cookie');
  const csrf = request.headers.get('x-csrf-token');
  const { jobId } = await context.params;
  const workspaceId = request.nextUrl.searchParams.get('workspace_id');
  if (!cookie) return NextResponse.json({ error: 'Authentication required.' }, { status: 401, headers: noStoreHeaders() });
  if (!csrf) return NextResponse.json({ error: 'CSRF validation failed.' }, { status: 403, headers: noStoreHeaders() });
  if (!workspaceId || !/^\d+$/.test(jobId)) return NextResponse.json({ error: 'A workspace and valid job identifier are required.' }, { status: 400, headers: noStoreHeaders() });
  try {
    const upstream = await fetch(backendEndpoint(`/api/v1/workspaces/${encodeURIComponent(workspaceId)}/engine/jobs/${encodeURIComponent(jobId)}/stop`), {
      method: 'POST', headers: { Cookie: cookie, 'X-CSRF-Token': csrf }, cache: 'no-store', redirect: 'manual', signal: AbortSignal.timeout(10_000),
    });
    return new NextResponse(await upstream.text(), { status: upstream.status, headers: { 'Content-Type': upstream.headers.get('content-type') ?? 'application/json', ...noStoreHeaders() } });
  } catch {
    return NextResponse.json({ error: 'The Framework job control service is unavailable.' }, { status: 502, headers: noStoreHeaders() });
  }
}
