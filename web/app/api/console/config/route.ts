import { NextRequest, NextResponse } from 'next/server';
import { backendEndpoint, noStoreHeaders } from '@/lib/server-backend';

export const dynamic = 'force-dynamic';

export async function GET(request: NextRequest) {
  if (!request.headers.get('cookie')) {
    return NextResponse.json(
      { error: 'Authentication required.' },
      { status: 401, headers: noStoreHeaders() }
    );
  }
  try {
    const endpoint = backendEndpoint('/ws/console');
    endpoint.protocol = endpoint.protocol === 'https:' ? 'wss:' : 'ws:';
    return NextResponse.json(
      { url: endpoint.toString() },
      { headers: noStoreHeaders() }
    );
  } catch {
    return NextResponse.json(
      { error: 'The Framework console endpoint is not configured.' },
      { status: 503, headers: noStoreHeaders() }
    );
  }
}
