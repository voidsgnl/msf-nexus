import { NextRequest, NextResponse } from 'next/server';
import { backendEndpoint, noStoreHeaders } from '@/lib/server-backend';
import {
  evaluateCopilotRules,
  RULE_ENGINE_MODEL,
  type CopilotHostContext,
  type CopilotInventorySummary,
} from '@/lib/copilot-rules';

export const dynamic = 'force-dynamic';

const MAX_MESSAGE_LEN = 4_000;

interface CopilotRequestBody {
  message?: unknown;
  workspaceName?: unknown;
  safeMode?: unknown;
  reasoningDepth?: unknown;
  activeHost?: unknown;
  inventorySummary?: unknown;
}

function toStringList(value: unknown, limit = 64): string[] {
  if (!Array.isArray(value)) return [];
  return value
    .filter((item): item is string => typeof item === 'string')
    .map((item) => item.trim().slice(0, 128))
    .filter(Boolean)
    .slice(0, limit);
}

function normalizeHostContext(raw: unknown): CopilotHostContext | null {
  if (!raw || typeof raw !== 'object') return null;
  const obj = raw as Record<string, unknown>;
  if (typeof obj.ip !== 'string' || !obj.ip.trim()) return null;
  return {
    ip: obj.ip.trim().slice(0, 64),
    hostname: typeof obj.hostname === 'string' ? obj.hostname.trim().slice(0, 128) : undefined,
    os: typeof obj.os === 'string' ? obj.os.trim().slice(0, 128) : undefined,
    ports: toStringList(obj.ports, 128),
    services: toStringList(obj.services, 128),
    status: typeof obj.status === 'string' ? obj.status.trim().slice(0, 32) : undefined,
  };
}

function normalizeInventorySummary(raw: unknown): CopilotInventorySummary {
  if (!raw || typeof raw !== 'object') return {};
  const obj = raw as Record<string, unknown>;
  const safeCount = (v: unknown) =>
    typeof v === 'number' && Number.isFinite(v) && v >= 0 ? Math.min(Math.floor(v), 100_000) : 0;
  const rawSessions = Array.isArray(obj.sessions) ? obj.sessions.slice(0, 64) : [];
  const sessions = rawSessions
    .filter((s): s is Record<string, unknown> => Boolean(s && typeof s === 'object'))
    .filter((s) => typeof s.id === 'string' && typeof s.ip === 'string')
    .map((s) => ({
      id: (s.id as string).trim().slice(0, 32),
      ip: (s.ip as string).trim().slice(0, 64),
      hostname: typeof s.hostname === 'string' ? s.hostname.trim().slice(0, 128) : undefined,
      sessionType: typeof s.sessionType === 'string' ? s.sessionType.trim().slice(0, 64) : undefined,
      user: typeof s.user === 'string' ? s.user.trim().slice(0, 64) : undefined,
    }));

  return {
    hostCount: safeCount(obj.hostCount),
    openPortCount: safeCount(obj.openPortCount),
    sessionCount: safeCount(obj.sessionCount),
    vulnerabilityCount: safeCount(obj.vulnerabilityCount),
    sessions,
  };
}

export async function GET(request: NextRequest) {
  const cookie = request.headers.get('cookie');
  if (cookie) {
    try {
      const upstream = await fetch(backendEndpoint('/api/v1/copilot/status'), {
        headers: { Cookie: cookie },
        cache: 'no-store',
        redirect: 'manual',
        signal: AbortSignal.timeout(800),
      });
      if (upstream.ok) {
        const payload = await upstream.json();
        return NextResponse.json(payload, { status: 200, headers: noStoreHeaders() });
      }
    } catch {
      // Fall back cleanly to the embedded Next.js server rule engine.
    }
  }

  return NextResponse.json(
    {
      configured: true,
      model: RULE_ENGINE_MODEL,
      engineMode: 'rule-based',
      source: 'node-rule-engine',
    },
    { status: 200, headers: noStoreHeaders() },
  );
}

export async function POST(request: NextRequest) {
  let body: CopilotRequestBody;
  try {
    const parsed: unknown = await request.json();
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return NextResponse.json(
        { error: 'Request payload must be a JSON object.' },
        { status: 400, headers: noStoreHeaders() },
      );
    }
    body = parsed as CopilotRequestBody;
  } catch {
    return NextResponse.json(
      { error: 'Invalid JSON request payload.' },
      { status: 400, headers: noStoreHeaders() },
    );
  }

  const userMessage = typeof body.message === 'string' ? body.message.trim() : '';
  if (!userMessage) {
    return NextResponse.json(
      { error: 'Enter a prompt or slash command before sending.' },
      { status: 400, headers: noStoreHeaders() },
    );
  }
  if (userMessage.length > MAX_MESSAGE_LEN) {
    return NextResponse.json(
      { error: `Prompt exceeds maximum length of ${MAX_MESSAGE_LEN} characters.` },
      { status: 400, headers: noStoreHeaders() },
    );
  }

  const normalizedDepth: 'low' | 'medium' | 'high' =
    body.reasoningDepth === 'low' || body.reasoningDepth === 'high' ? body.reasoningDepth : 'medium';

  const payloadForEngine = {
    message: userMessage,
    workspaceName:
      typeof body.workspaceName === 'string' ? body.workspaceName.trim().slice(0, 128) : undefined,
    safeMode: Boolean(body.safeMode),
    reasoningDepth: normalizedDepth,
    activeHost: normalizeHostContext(body.activeHost),
    inventorySummary: normalizeInventorySummary(body.inventorySummary),
  };

  // Prefer the Rust backend rule engine when an authenticated backend is reachable.
  const cookie = request.headers.get('cookie');
  if (cookie) {
    try {
      const upstream = await fetch(backendEndpoint('/api/v1/copilot/analyze'), {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Cookie: cookie,
        },
        body: JSON.stringify(payloadForEngine),
        cache: 'no-store',
        redirect: 'manual',
        signal: AbortSignal.timeout(1_500),
      });
      if (upstream.ok) {
        const result = await upstream.json();
        return NextResponse.json(result, { status: 200, headers: noStoreHeaders() });
      }
    } catch {
      // Fall back to the embedded server-side deterministic rule engine.
    }
  }

  const result = evaluateCopilotRules(payloadForEngine);
  return NextResponse.json(result, { status: 200, headers: noStoreHeaders() });
}
