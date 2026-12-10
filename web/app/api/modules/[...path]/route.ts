import { NextRequest, NextResponse } from 'next/server';
import { backendEndpoint, noStoreHeaders } from '@/lib/server-backend';

export const dynamic = 'force-dynamic';

const moduleTypes = new Set(['auxiliary', 'exploit', 'post', 'payload', 'encoder', 'nop', 'evasion']);
const actions = new Set(['info', 'options', 'check', 'execute', 'results', 'ack', 'compatible-payloads']);

async function proxy(request: NextRequest, path: string[]) {
  const cookie = request.headers.get('cookie');
  if (!cookie) {
    return NextResponse.json({ error: 'Authentication required.' }, {
      status: 401, headers: noStoreHeaders(),
    });
  }

  const isCatalog = request.method === 'GET' && path.length === 1 && moduleTypes.has(path[0]);
  const isAction = request.method === 'POST' && path.length === 1 && actions.has(path[0]);
  if (!isCatalog && !isAction) {
    return NextResponse.json({ error: 'Invalid module route.' }, {
      status: 400, headers: noStoreHeaders(),
    });
  }

  const csrfToken = request.headers.get('x-csrf-token');
  if (request.method !== 'GET' && !csrfToken) {
    return NextResponse.json({ error: 'CSRF validation failed.' }, {
      status: 403, headers: noStoreHeaders(),
    });
  }

  let body: string | undefined;
  if (request.method !== 'GET') {
    try {
      body = await request.text();
    } catch {
      return NextResponse.json({ error: 'Invalid request.' }, {
        status: 400, headers: noStoreHeaders(),
      });
    }
  }

  try {
    const upstream = await fetch(
      backendEndpoint(`/api/v1/modules/${path.map(encodeURIComponent).join('/')}`),
      {
        method: request.method,
        headers: {
          Cookie: cookie,
          ...(body ? {
            'Content-Type': 'application/json',
            'X-CSRF-Token': csrfToken!,
          } : {}),
        },
        ...(body ? { body } : {}),
        cache: 'no-store',
        redirect: 'manual',
        signal: AbortSignal.timeout(60_000),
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
    return NextResponse.json({ error: 'The Framework module service is unavailable.' }, {
      status: 502, headers: noStoreHeaders(),
    });
  }
}

export async function GET(
  request: NextRequest,
  context: { params: Promise<{ path: string[] }> }
) {
  return proxy(request, (await context.params).path);
}

export async function POST(
  request: NextRequest,
  context: { params: Promise<{ path: string[] }> }
) {
  return proxy(request, (await context.params).path);
}
