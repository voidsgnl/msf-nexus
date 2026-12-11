import { NextRequest, NextResponse } from 'next/server';
import { ThinkingLevel, Type } from '@google/genai';
import { COPILOT_MODEL, createGeminiClient, hasGeminiApiKey } from '@/lib/server-gemini';
import { noStoreHeaders } from '@/lib/server-backend';

export const dynamic = 'force-dynamic';

interface CopilotMessageInput {
  role: 'user' | 'assistant';
  content: string;
}

interface CopilotHostContext {
  ip: string;
  hostname?: string;
  os?: string;
  ports?: string[];
  services?: string[];
  status?: string;
}

interface CopilotSessionContext {
  id: string;
  ip: string;
  hostname?: string;
  sessionType?: string;
  user?: string;
  status?: string;
}

interface CopilotRequestBody {
  message?: string;
  history?: CopilotMessageInput[];
  workspaceName?: string;
  safeMode?: boolean;
  reasoningDepth?: 'low' | 'medium' | 'high';
  activeHost?: CopilotHostContext | null;
  inventorySummary?: {
    hostCount?: number;
    sessionCount?: number;
    vulnerabilityCount?: number;
    openPortCount?: number;
    hosts?: CopilotHostContext[];
    sessions?: CopilotSessionContext[];
  };
}

function resolveThinkingLevel(depth?: string): ThinkingLevel {
  if (depth === 'low') return ThinkingLevel.LOW;
  if (depth === 'high') return ThinkingLevel.HIGH;
  return ThinkingLevel.MEDIUM;
}

function sanitizeErrorText(raw: string): string {
  const redacted = raw.replace(/AIza[0-9A-Za-z_-]{20,}/g, '[REDACTED_KEY]');
  try {
    const parsed = JSON.parse(redacted) as { error?: { message?: string } };
    if (parsed?.error?.message) {
      return parsed.error.message;
    }
  } catch {
    // Keep plain-text error when not JSON.
  }
  return redacted;
}

function classifyGeminiError(error: unknown): { status: number; message: string } {
  const raw = sanitizeErrorText(
    error instanceof Error ? error.message : String(error ?? 'Unknown Gemini API error'),
  );
  const upper = raw.toUpperCase();
  const fullRaw = error instanceof Error ? error.message.toUpperCase() : '';

  if (
    upper.includes('PERMISSION_DENIED') ||
    upper.includes('API_KEY_INVALID') ||
    upper.includes('API KEY NOT VALID') ||
    fullRaw.includes('API_KEY_INVALID') ||
    fullRaw.includes('PERMISSION_DENIED') ||
    upper.includes('403')
  ) {
    return {
      status: 403,
      message: `Gemini API key was rejected or lacks permission. Verify your key in Settings > Secrets. (${raw})`,
    };
  }
  if (upper.includes('RESOURCE_EXHAUSTED') || fullRaw.includes('RESOURCE_EXHAUSTED') || upper.includes('429')) {
    return {
      status: 429,
      message: `Gemini API rate or quota limit reached. Retry shortly or check quota in Settings > Secrets. (${raw})`,
    };
  }
  if (upper.includes('NOT_FOUND') || fullRaw.includes('NOT_FOUND') || upper.includes('404')) {
    return {
      status: 404,
      message: `Requested Gemini model (${COPILOT_MODEL}) was not found or is unavailable. (${raw})`,
    };
  }
  return {
    status: 502,
    message: `Gemini API request failed: ${raw}`,
  };
}

async function generateWithRetry<T>(operation: () => Promise<T>): Promise<T> {
  let attempt = 0;
  let lastError: unknown;
  while (attempt < 3) {
    try {
      return await operation();
    } catch (error) {
      lastError = error;
      const msg = (error instanceof Error ? error.message : String(error)).toUpperCase();
      const isTransient =
        msg.includes('503') ||
        msg.includes('500') ||
        msg.includes('UNAVAILABLE') ||
        msg.includes('ETIMEDOUT') ||
        msg.includes('ECONNRESET');
      if (!isTransient || attempt === 2) break;
      await new Promise((resolve) => setTimeout(resolve, 400 * Math.pow(2, attempt)));
      attempt += 1;
    }
  }
  throw lastError;
}

export async function GET() {
  return NextResponse.json(
    {
      configured: hasGeminiApiKey(),
      model: COPILOT_MODEL,
    },
    { status: 200, headers: noStoreHeaders() },
  );
}

export async function POST(request: NextRequest) {
  if (!hasGeminiApiKey()) {
    return NextResponse.json(
      {
        error:
          'GEMINI_API_KEY is not configured in the server environment. Add it in Settings > Secrets to use AI Copilot.',
      },
      { status: 503, headers: noStoreHeaders() },
    );
  }

  let body: CopilotRequestBody;
  try {
    body = (await request.json()) as CopilotRequestBody;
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

  const safeMode = Boolean(body.safeMode);
  const workspaceName = body.workspaceName?.trim() || 'No active workspace selected';
  const summary = body.inventorySummary ?? {};
  const activeHost = body.activeHost ?? null;
  const history = Array.isArray(body.history) ? body.history.slice(-10) : [];

  const contextLines = [
    `Workspace: ${workspaceName}`,
    `Safe Mode: ${safeMode ? 'ENFORCED (only read-only enumeration, scanner, or explicit `check` verification commands; NEVER suggest destructive auto-exploitation or blind `run`/`exploit` on exploit modules)' : 'STANDARD (require explicit operator confirmation before active exploitation)'}`,
    `Inventory counts: ${summary.hostCount ?? 0} hosts, ${summary.openPortCount ?? 0} open ports, ${summary.sessionCount ?? 0} sessions, ${summary.vulnerabilityCount ?? 0} findings.`,
    activeHost
      ? `Selected target host: ${activeHost.ip} (${activeHost.hostname ?? 'unknown'}) · OS: ${activeHost.os ?? 'unknown'} · Ports: ${(activeHost.ports ?? []).join(', ') || 'none reported'} · Services: ${(activeHost.services ?? []).join(', ') || 'none reported'}`
      : 'Selected target host: None selected.',
    Array.isArray(summary.hosts) && summary.hosts.length > 0
      ? `Workspace hosts sample: ${summary.hosts
          .slice(0, 8)
          .map((h) => `${h.ip} (${h.os ?? 'unknown'}; ports: ${(h.ports ?? []).join(',') || 'none'})`)
          .join(' | ')}`
      : 'Workspace hosts sample: Empty.',
    Array.isArray(summary.sessions) && summary.sessions.length > 0
      ? `Active sessions: ${summary.sessions
          .slice(0, 6)
          .map((s) => `#${s.id} ${s.ip} (${s.sessionType ?? 'session'} as ${s.user ?? 'unknown'})`)
          .join(' | ')}`
      : 'Active sessions: None.',
  ].join('\n');

  const conversationTranscript =
    history.length > 0
      ? history
          .map((m) => `${m.role === 'user' ? 'Operator' : 'Copilot'}: ${m.content}`)
          .join('\n\n')
      : 'No prior messages.';

  const prompt = [
    '=== WORKSPACE TELEMETRY ===',
    contextLines,
    '',
    '=== RECENT CONVERSATION ===',
    conversationTranscript,
    '',
    '=== OPERATOR REQUEST ===',
    userMessage,
  ].join('\n');

  const systemInstruction = [
    'You are Nexus AI Copilot inside Metasploit Nexus, assisting authorized security operators with context-aware Metasploit module selection, log triage, and safe msfconsole command drafting.',
    'Rules:',
    '1. Ground every observation strictly in the WORKSPACE TELEMETRY provided. Never fabricate hosts, ports, CVEs, or session IDs that are not present in telemetry.',
    '2. If the workspace has zero hosts or no target is selected, explicitly explain that no live host telemetry is present yet and provide clear next steps or operator-parameterized templates (e.g., <TARGET_IP>).',
    '3. Respect Safe Mode: when Safe Mode is ENFORCED, prioritize non-destructive auxiliary/scanner modules and `check` verification rather than `exploit`/`run` on exploit modules, and label exploit suggestions as CHECK ONLY.',
    '4. Keep reply concise, structured, and easy for an operator to scan (numbered sections and short bullets, max ~250 words).',
    '5. Populate suggestedModules (up to 4 relevant Metasploit modules), consoleDraft (clean multi-line msfconsole commands ready to stage), and quickFollowUps (up to 3 short action labels + prompts).',
  ].join('\n');

  const startedAt = Date.now();
  try {
    const ai = createGeminiClient();
    const response = await generateWithRetry(() =>
      ai.models.generateContent({
        model: COPILOT_MODEL,
        contents: prompt,
        config: {
          systemInstruction,
          thinkingConfig: {
            thinkingLevel: resolveThinkingLevel(body.reasoningDepth),
          },
          responseMimeType: 'application/json',
          responseSchema: {
            type: Type.OBJECT,
            properties: {
              reply: {
                type: Type.STRING,
                description: 'Concise operator response grounded in workspace telemetry.',
              },
              consoleDraft: {
                type: Type.STRING,
                description: 'Multi-line msfconsole command sequence ready to preview or stage.',
              },
              suggestedModules: {
                type: Type.ARRAY,
                items: {
                  type: Type.OBJECT,
                  properties: {
                    modulePath: { type: Type.STRING },
                    rank: { type: Type.STRING },
                    guardrailNote: { type: Type.STRING },
                    actionLabel: { type: Type.STRING },
                    commandDraft: { type: Type.STRING },
                  },
                  required: ['modulePath', 'rank', 'actionLabel', 'commandDraft'],
                },
              },
              quickFollowUps: {
                type: Type.ARRAY,
                items: {
                  type: Type.OBJECT,
                  properties: {
                    label: { type: Type.STRING },
                    prompt: { type: Type.STRING },
                  },
                  required: ['label', 'prompt'],
                },
              },
            },
            required: ['reply', 'consoleDraft', 'suggestedModules', 'quickFollowUps'],
          },
        },
      }),
    );

    const rawText = (response.text ?? '{}').trim();
    const parsed = JSON.parse(rawText) as {
      reply?: string;
      consoleDraft?: string;
      suggestedModules?: Array<{
        modulePath: string;
        rank: string;
        guardrailNote?: string;
        actionLabel: string;
        commandDraft: string;
      }>;
      quickFollowUps?: Array<{ label: string; prompt: string }>;
    };

    const latencyMs = Date.now() - startedAt;
    return NextResponse.json(
      {
        model: COPILOT_MODEL,
        latencyMs,
        reply: parsed.reply ?? '',
        consoleDraft: parsed.consoleDraft ?? '',
        suggestedModules: Array.isArray(parsed.suggestedModules) ? parsed.suggestedModules : [],
        quickFollowUps: Array.isArray(parsed.quickFollowUps) ? parsed.quickFollowUps : [],
      },
      { status: 200, headers: noStoreHeaders() },
    );
  } catch (error) {
    const classified = classifyGeminiError(error);
    return NextResponse.json(
      { error: classified.message },
      { status: classified.status, headers: noStoreHeaders() },
    );
  }
}
