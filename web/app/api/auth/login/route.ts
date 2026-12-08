import { NextRequest, NextResponse } from 'next/server';

interface RpcLoginResponse {
  result?: string;
  token?: string;
  error?: boolean;
  error_message?: string;
}

function isLoginRequest(value: unknown): value is {
  username?: unknown;
  password?: unknown;
  keepSession?: unknown;
} {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export async function POST(request: NextRequest) {
  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return NextResponse.json({ error: 'Invalid request.' }, { status: 400 });
  }

  if (!isLoginRequest(body)) {
    return NextResponse.json({ error: 'Invalid request.' }, { status: 400 });
  }

  if (
    typeof body.username !== 'string' ||
    !body.username.trim() ||
    typeof body.password !== 'string' ||
    !body.password
  ) {
    return NextResponse.json(
      { error: 'Enter your Metasploit RPC username and password.' },
      { status: 400 }
    );
  }

  let rpcUrl: URL;
  try {
    rpcUrl = new URL(process.env.MSF_RPC_URL ?? 'https://127.0.0.1:55553/api/');
  } catch {
    return NextResponse.json(
      { error: 'The configured Metasploit RPC URL is invalid.' },
      { status: 500 }
    );
  }

  if (rpcUrl.protocol !== 'https:' || rpcUrl.username || rpcUrl.password) {
    return NextResponse.json(
      { error: 'Configure MSF_RPC_URL with an HTTPS address and no embedded credentials.' },
      { status: 500 }
    );
  }

  let rpcResponse: Response;
  try {
    rpcResponse = await fetch(rpcUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        method: 'auth.login',
        params: [body.username.trim(), body.password],
      }),
      cache: 'no-store',
      signal: AbortSignal.timeout(10_000),
    });
  } catch {
    return NextResponse.json(
      { error: 'Could not connect to Metasploit RPC. Check MSF_RPC_URL and server availability.' },
      { status: 502 }
    );
  }

  if (!rpcResponse.ok) {
    return NextResponse.json(
      { error: 'Metasploit RPC returned an HTTP error. Check the RPC service configuration.' },
      { status: 502 }
    );
  }

  let rpcResult: RpcLoginResponse;
  try {
    rpcResult = (await rpcResponse.json()) as RpcLoginResponse;
  } catch {
    return NextResponse.json(
      { error: 'Metasploit RPC returned an invalid response.' },
      { status: 502 }
    );
  }

  if (rpcResult.result !== 'success' || typeof rpcResult.token !== 'string' || !rpcResult.token) {
    return NextResponse.json(
      { error: rpcResult.error_message ?? 'Invalid Metasploit RPC username or password.' },
      { status: 401 }
    );
  }

  const response = NextResponse.json({ authenticated: true });
  response.cookies.set('metasploit_rpc_token', rpcResult.token, {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'strict',
    path: '/',
    ...(body.keepSession === true ? { maxAge: 8 * 60 * 60 } : {}),
  });
  return response;
}
