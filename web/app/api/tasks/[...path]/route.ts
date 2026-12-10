import { NextRequest, NextResponse } from 'next/server';
import { backendEndpoint, noStoreHeaders } from '@/lib/server-backend';

export const dynamic = 'force-dynamic';

function validTaskPath(parts: string[]): boolean {
  if (parts.length === 2 && parts[1] === 'tasks') return true;
  if (parts.length === 3 && parts[1] === 'tasks' && ['schedule', 'triggers', 'controls', 'settings'].includes(parts[2])) return true;
  if (parts.length === 4 && parts[1] === 'tasks' && /^task-[a-f0-9-]+$/.test(parts[2]) && parts[3] === 'action') return true;
  return false;
}

async function proxy(request: NextRequest, parts: string[]) {
  const cookie = request.headers.get('cookie');
  if (!cookie) return NextResponse.json({ error: 'Authentication required.' }, { status: 401, headers: noStoreHeaders() });
  if (!validTaskPath(parts) || !parts[0]) return NextResponse.json({ error: 'Invalid task route.' }, { status: 400, headers: noStoreHeaders() });

  const workspaceId = encodeURIComponent(parts[0]);
  const suffix = parts.slice(1).map(encodeURIComponent).join('/');
  const requiresCsrf = request.method !== 'GET';
  const csrf = request.headers.get('x-csrf-token');
  if (requiresCsrf && !csrf) return NextResponse.json({ error: 'CSRF validation failed.' }, { status: 403, headers: noStoreHeaders() });

  let body: string | undefined;
  if (requiresCsrf) {
    try { body = await request.text(); }
    catch { return NextResponse.json({ error: 'Invalid request.' }, { status: 400, headers: noStoreHeaders() }); }
  }

  try {
    const upstream = await fetch(backendEndpoint(`/api/v1/workspaces/${workspaceId}/${suffix}`), {
      method: request.method,
      headers: { Cookie: cookie, ...(requiresCsrf ? { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf! } : {}) },
      ...(body ? { body } : {}),
      cache: 'no-store',
      redirect: 'manual',
      signal: AbortSignal.timeout(15_000),
    });
    return new NextResponse(await upstream.text(), {
      status: upstream.status,
      headers: { 'Content-Type': upstream.headers.get('content-type') ?? 'application/json', ...noStoreHeaders() },
    });
  } catch {
    return NextResponse.json({ error: 'The task service is unavailable.' }, { status: 502, headers: noStoreHeaders() });
  }
}

export async function GET(request: NextRequest, context: { params: Promise<{ path: string[] }> }) {
  return proxy(request, (await context.params).path);
}
export async function POST(request: NextRequest, context: { params: Promise<{ path: string[] }> }) {
  return proxy(request, (await context.params).path);
}
