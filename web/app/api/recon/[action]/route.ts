import { NextRequest, NextResponse } from 'next/server';
import { backendEndpoint, noStoreHeaders } from '@/lib/server-backend';

export const dynamic = 'force-dynamic';

const routes: Record<string, string> = {
  'validate-scope': '/api/v1/recon/validate-scope',
  preview: '/api/v1/recon/preview',
  execute: '/api/v1/recon/execute',
};

export async function POST(request: NextRequest, context: { params: Promise<{ action: string }> }) {
  const { action } = await context.params;
  const path = routes[action];
  const cookie = request.headers.get('cookie');
  const csrf = request.headers.get('x-csrf-token');
  if (!path) return NextResponse.json({ error: 'Unknown reconnaissance action.' }, { status: 404, headers: noStoreHeaders() });
  if (!cookie) return NextResponse.json({ error: 'Authentication required.' }, { status: 401, headers: noStoreHeaders() });
  if (!csrf) return NextResponse.json({ error: 'CSRF validation failed.' }, { status: 403, headers: noStoreHeaders() });

  let body: string;
  try { body = await request.text(); } catch {
    return NextResponse.json({ error: 'Invalid request.' }, { status: 400, headers: noStoreHeaders() });
  }
  try {
    const upstream = await fetch(backendEndpoint(path), {
      method: 'POST',
      headers: { Cookie: cookie, 'X-CSRF-Token': csrf, 'Content-Type': 'application/json' },
      body,
      cache: 'no-store',
      redirect: 'manual',
      signal: AbortSignal.timeout(15_000),
    });
    return new NextResponse(await upstream.text(), {
      status: upstream.status,
      headers: { 'Content-Type': upstream.headers.get('content-type') ?? 'application/json', ...noStoreHeaders() },
    });
  } catch {
    return NextResponse.json({ error: 'The reconnaissance service is unavailable.' }, { status: 502, headers: noStoreHeaders() });
  }
}
