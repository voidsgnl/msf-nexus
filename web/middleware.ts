import { NextRequest, NextResponse } from 'next/server';
import { backendEndpoint } from '@/lib/server-backend';

export async function middleware(request: NextRequest) {
  const path = request.nextUrl.pathname;
  const requireAuth = process.env.NEXUS_REQUIRE_AUTH === 'true';

  if (!requireAuth) {
    if (path === '/login') {
      return NextResponse.redirect(new URL('/', request.url));
    }
    return NextResponse.next();
  }

  if (
    path === '/login' ||
    path.startsWith('/api/auth/') ||
    path.startsWith('/_next/') ||
    path === '/favicon.ico' ||
    path === '/robots.txt'
  ) {
    return NextResponse.next();
  }

  const cookie = request.headers.get('cookie');
  if (!cookie) {
    return NextResponse.redirect(new URL('/login', request.url));
  }

  try {
    const response = await fetch(backendEndpoint('/api/v1/auth/session'), {
      headers: { Cookie: cookie },
      cache: 'no-store',
      redirect: 'manual',
      signal: AbortSignal.timeout(3_000),
    });

    if (response.ok) return NextResponse.next();
  } catch {
    // Fail closed when the backend cannot validate the operator session.
  }

  return NextResponse.redirect(new URL('/login', request.url));
}

export const config = {
  matcher: ['/((?!_next/static|_next/image|favicon.ico|robots.txt).*)'],
};
