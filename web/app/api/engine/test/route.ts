import { NextRequest, NextResponse } from 'next/server';
import { backendEndpoint, noStoreHeaders } from '@/lib/server-backend';
import {
  parseAndValidateConnectBody,
  testStandaloneConnection,
  verifySameOriginRequest,
} from '@/lib/server-rpc-runtime';

export const dynamic = 'force-dynamic';

export async function POST(request: NextRequest) {
  const requireAuth = process.env.NEXUS_REQUIRE_AUTH === 'true';
  const cookie = request.headers.get('cookie');
  const csrfToken = request.headers.get('x-csrf-token');

  if (requireAuth && (!cookie || !csrfToken)) {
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

  let rawBody: unknown;
  try {
    rawBody = await request.json();
  } catch {
    return NextResponse.json(
      { error: 'Invalid JSON request payload.' },
      { status: 400, headers: noStoreHeaders() },
    );
  }

  const validated = parseAndValidateConnectBody(rawBody, 15_000);
  if (!validated.ok) {
    return NextResponse.json(
      {
        ok: false,
        status: 'invalid_config',
        latencyMs: 0,
        version: null,
        message: validated.error,
      },
      { status: 400, headers: noStoreHeaders() },
    );
  }

  if (cookie && csrfToken) {
    try {
      const upstream = await fetch(backendEndpoint('/api/v1/engine/test'), {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Cookie: cookie,
          'x-csrf-token': csrfToken,
        },
        body: JSON.stringify(validated.input),
        cache: 'no-store',
        redirect: 'manual',
        signal: AbortSignal.timeout(20_000),
      });
      const payload = await upstream.text();
      return new NextResponse(payload, {
        status: upstream.status,
        headers: {
          'Content-Type': upstream.headers.get('content-type') ?? 'application/json',
          ...noStoreHeaders(),
        },
      });
    } catch {
      if (requireAuth) {
        return NextResponse.json(
          { error: 'The Framework connection service is unavailable.' },
          { status: 502, headers: noStoreHeaders() },
        );
      }
    }
  }

  const result = await testStandaloneConnection(validated.input, validated.url);
  return NextResponse.json(result, { status: 200, headers: noStoreHeaders() });
}
