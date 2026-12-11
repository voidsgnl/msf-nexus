'use client';

import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Bot,
  CheckCircle2,
  Copy,
  Cpu,
  ListPlus,
  Play,
  RotateCcw,
  Send,
  ShieldCheck,
  SlidersHorizontal,
  Sparkles,
  Terminal,
  User,
  Zap,
} from 'lucide-react';
import { useNexus } from '@/lib/nexus-store';
import {
  cx,
  PageHeader,
  Panel,
  StatCard,
  StatusPill,
  Switch,
  ToolButton,
} from './ui/primitives';

interface SuggestedModuleItem {
  modulePath: string;
  rank: string;
  guardrailNote?: string;
  actionLabel: string;
  commandDraft: string;
}

interface QuickFollowUpItem {
  label: string;
  prompt: string;
}

interface ChatMessage {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  createdAt: string;
  followUps?: QuickFollowUpItem[];
  consoleDraft?: string;
}

const SLASH_STARTERS = [
  {
    label: 'Analyze Active Host',
    prompt: '/analyze target — Recommend safe enumeration and verification steps for the selected host.',
  },
  {
    label: 'Suggest Modules',
    prompt: '/suggest modules — Map open ports and services in this workspace to safe Metasploit scanners.',
  },
  {
    label: 'Review Active Sessions',
    prompt: '/triage sessions — Summarize active sessions and suggest read-only post-enumeration checks.',
  },
  {
    label: 'Draft Resource Script',
    prompt: '/draft rc — Draft a clean msfconsole resource command sequence with Safe Mode checks.',
  },
];

function emitCopilotConsole(line: string) {
  window.dispatchEvent(new CustomEvent('nexus-task-stream', { detail: { line } }));
}

function buildChatMessage(
  role: 'user' | 'assistant',
  content: string,
  extra?: Pick<ChatMessage, 'followUps' | 'consoleDraft'>,
): ChatMessage {
  return {
    id: `${role}-${crypto.randomUUID()}`,
    role,
    content,
    createdAt: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
    ...extra,
  };
}

export function CopilotView() {
  const {
    workspace,
    workspaces,
    hosts,
    selectedHostIp,
    setSelectedHostIp,
    sessions,
    vulnerabilities,
    safeMode,
    setSafeMode,
    addTask,
    pushActivity,
  } = useNexus();

  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [input, setInput] = useState('');
  const [sending, setSending] = useState(false);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);
  const [statusNotice, setStatusNotice] = useState<string | null>(null);

  const [suggestedModules, setSuggestedModules] = useState<SuggestedModuleItem[]>([]);
  const [consoleDraft, setConsoleDraft] = useState('');
  const [activeDraftModule, setActiveDraftModule] = useState<string | null>(null);

  const [modelConfigured, setModelConfigured] = useState<boolean | null>(null);
  const [modelName, setModelName] = useState('gemini-4-hydrogen');
  const [reasoningDepth, setReasoningDepth] = useState<'low' | 'medium' | 'high'>('medium');
  const [includeInventoryContext, setIncludeInventoryContext] = useState(true);
  const [settingsOpen, setSettingsOpen] = useState(false);

  const [latencyHistoryMs, setLatencyHistoryMs] = useState<number[]>([]);
  const [copiedChat, setCopiedChat] = useState(false);

  const chatScrollRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    let active = true;
    const probeCopilotHealth = async () => {
      try {
        const res = await fetch('/api/copilot', { cache: 'no-store' });
        if (!res.ok) return;
        const payload = (await res.json()) as { configured?: boolean; model?: string };
        if (!active) return;
        setModelConfigured(Boolean(payload.configured));
        if (payload.model) setModelName(payload.model);
      } catch {
        if (active) setModelConfigured(null);
      }
    };
    void probeCopilotHealth();
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    chatScrollRef.current?.scrollTo({
      top: chatScrollRef.current.scrollHeight,
      behavior: 'smooth',
    });
  }, [messages, sending]);

  const activeWorkspace = useMemo(
    () => workspaces.find((item) => item.id === workspace) ?? null,
    [workspaces, workspace],
  );
  const activeWorkspaceName = activeWorkspace?.name ?? 'No workspace selected';

  const activeHost = useMemo(() => {
    if (hosts.length === 0) return null;
    return hosts.find((h) => h.ip === selectedHostIp) ?? hosts[0];
  }, [hosts, selectedHostIp]);

  const activeHostSessions = useMemo(() => {
    if (!activeHost) return [];
    return sessions.filter((s) => s.ip === activeHost.ip && s.status !== 'Closed');
  }, [sessions, activeHost]);

  const activeSessions = useMemo(
    () => sessions.filter((s) => s.status !== 'Closed'),
    [sessions],
  );

  const totalOpenPorts = useMemo(
    () => hosts.reduce((acc, h) => acc + h.ports.length, 0),
    [hosts],
  );

  const avgLatencyLabel = useMemo(() => {
    if (latencyHistoryMs.length === 0) return null;
    const avg = latencyHistoryMs.reduce((a, b) => a + b, 0) / latencyHistoryMs.length;
    return `${(avg / 1000).toFixed(1)}s`;
  }, [latencyHistoryMs]);

  const userTurnCount = useMemo(
    () => messages.filter((m) => m.role === 'user').length,
    [messages],
  );

  const sendPrompt = async (promptText: string) => {
    const trimmed = promptText.trim();
    if (!trimmed || sending) return;

    setErrorBanner(null);
    setStatusNotice(null);

    const userMsg = buildChatMessage('user', trimmed);
    const nextHistory = [...messages, userMsg].map((m) => ({
      role: m.role,
      content: m.content,
    }));

    setMessages((prev) => [...prev, userMsg]);
    setInput('');
    setSending(true);

    try {
      const response = await fetch('/api/copilot', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        cache: 'no-store',
        body: JSON.stringify({
          message: trimmed,
          history: nextHistory.slice(0, -1),
          workspaceName: activeWorkspaceName,
          safeMode,
          reasoningDepth,
          activeHost:
            includeInventoryContext && activeHost
              ? {
                  ip: activeHost.ip,
                  hostname: activeHost.hostname,
                  os: activeHost.os,
                  ports: activeHost.ports,
                  services: activeHost.services,
                  status: activeHost.status,
                }
              : null,
          inventorySummary: includeInventoryContext
            ? {
                hostCount: hosts.length,
                openPortCount: totalOpenPorts,
                sessionCount: activeSessions.length,
                vulnerabilityCount: vulnerabilities.length,
                hosts: hosts.slice(0, 8).map((h) => ({
                  ip: h.ip,
                  hostname: h.hostname,
                  os: h.os,
                  ports: h.ports,
                  status: h.status,
                })),
                sessions: activeSessions.slice(0, 6).map((s) => ({
                  id: s.id,
                  ip: s.ip,
                  hostname: s.hostname,
                  sessionType: s.sessionType,
                  user: s.user,
                  status: s.status,
                })),
              }
            : {
                hostCount: 0,
                openPortCount: 0,
                sessionCount: 0,
                vulnerabilityCount: 0,
                hosts: [],
                sessions: [],
              },
        }),
      });

      const payload = (await response.json().catch(() => ({}))) as {
        error?: string;
        model?: string;
        latencyMs?: number;
        reply?: string;
        consoleDraft?: string;
        suggestedModules?: SuggestedModuleItem[];
        quickFollowUps?: QuickFollowUpItem[];
      };

      if (!response.ok) {
        throw new Error(payload.error || `Copilot request failed (HTTP ${response.status}).`);
      }

      if (typeof payload.latencyMs === 'number') {
        setLatencyHistoryMs((prev) => [...prev, payload.latencyMs as number]);
      }
      if (payload.model) setModelName(payload.model);
      setModelConfigured(true);

      const assistantMsg = buildChatMessage(
        'assistant',
        payload.reply?.trim() || 'No response body returned by the model.',
        {
          followUps: Array.isArray(payload.quickFollowUps) ? payload.quickFollowUps : [],
          consoleDraft: payload.consoleDraft?.trim() || '',
        },
      );

      setMessages((prev) => [...prev, assistantMsg]);

      if (Array.isArray(payload.suggestedModules)) {
        setSuggestedModules(payload.suggestedModules);
      }
      if (payload.consoleDraft?.trim()) {
        setConsoleDraft(payload.consoleDraft.trim());
        setActiveDraftModule(payload.suggestedModules?.[0]?.modulePath ?? null);
      }
    } catch (error) {
      const msg =
        error instanceof Error ? error.message : 'Unable to reach the AI Copilot endpoint.';
      setErrorBanner(msg);
      emitCopilotConsole(`[!] AI Copilot error: ${msg}`);
    } finally {
      setSending(false);
    }
  };

  const handleResetChat = () => {
    setMessages([]);
    setSuggestedModules([]);
    setConsoleDraft('');
    setActiveDraftModule(null);
    setLatencyHistoryMs([]);
    setErrorBanner(null);
    setStatusNotice('Cleared Copilot conversation and staged command draft.');
  };

  const handleCopyConversation = async () => {
    if (messages.length === 0 && !consoleDraft.trim()) {
      setStatusNotice('No conversation or command draft to copy yet.');
      return;
    }
    const lines = messages.map(
      (m) => `[${m.createdAt}] ${m.role === 'user' ? 'Operator' : 'Nexus AI'}: ${m.content}`,
    );
    if (consoleDraft.trim()) {
      lines.push('', '--- Console Command Draft ---', consoleDraft.trim());
    }
    try {
      await navigator.clipboard.writeText(lines.join('\n\n'));
      setCopiedChat(true);
      setStatusNotice('Copied Copilot conversation to clipboard.');
      window.setTimeout(() => setCopiedChat(false), 1800);
    } catch {
      setErrorBanner('Clipboard access was denied by the browser.');
    }
  };

  const handleStageModule = (mod: SuggestedModuleItem) => {
    setConsoleDraft(mod.commandDraft);
    setActiveDraftModule(mod.modulePath);
    setStatusNotice(`Staged ${mod.modulePath} into Console Command Draft Preview.`);
    emitCopilotConsole(`[*] AI Copilot staged module draft: ${mod.modulePath}`);
  };

  const handleSendToConsole = () => {
    const lines = consoleDraft
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean);
    if (lines.length === 0) {
      setStatusNotice('Console draft is empty. Ask AI Copilot or stage a module first.');
      return;
    }
    lines.forEach((line) => {
      emitCopilotConsole(line.startsWith('msf6') ? line : `msf6 > ${line}`);
    });
    pushActivity({
      tag: '[*]',
      tone: 'primary',
      text: `Staged ${lines.length} AI-drafted console line(s)${activeDraftModule ? ` for ${activeDraftModule}` : ''}`,
    });
    setStatusNotice(`Sent ${lines.length} staged line(s) to msfconsole output log.`);
  };

  const handleAddTaskQueue = () => {
    const draftLines = consoleDraft
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean);
    if (draftLines.length === 0) {
      setStatusNotice('Stage a command draft before adding a task to the queue.');
      return;
    }
    const moduleName = activeDraftModule ?? 'AI Copilot Staged Task';
    const scopeTarget = activeHost?.ip || activeWorkspaceName || 'Workspace Scope';
    const taskId = addTask({
      name: moduleName,
      command: draftLines.join(' && '),
      scope: scopeTarget,
      priority: 'Normal',
      progress: 0,
      status: 'Queued',
      summary: safeMode
        ? 'Staged from AI Copilot (Safe Mode verification draft)'
        : 'Staged from AI Copilot',
      ipsScanned: activeHost ? '1' : '0',
      portsFound: activeHost ? String(activeHost.ports.length) : '0',
      workers: 1,
    });
    emitCopilotConsole(`[+] Queued Task #${taskId} (${moduleName}) targeting ${scopeTarget}.`);
    setStatusNotice(`Added Task #${taskId} (${moduleName}) to the Tasks queue.`);
  };

  return (
    <main className="flex-1 px-gutter-lg pt-gutter-md pb-gutter-md flex flex-col gap-gutter-md bg-dark-background min-w-0">
      <PageHeader
        title="AI Copilot"
        subtitle="Built-in LLM assistance for context-aware module suggestion, log analysis, and safe command drafting"
        actions={
          <>
            <ToolButton
              icon={<RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />}
              onClick={handleResetChat}
            >
              Reset Chat
            </ToolButton>
            <ToolButton
              icon={<SlidersHorizontal className="w-3.5 h-3.5" aria-hidden="true" />}
              onClick={() => setSettingsOpen((prev) => !prev)}
            >
              Model Settings
            </ToolButton>
            <ToolButton
              icon={<Copy className="w-3.5 h-3.5" aria-hidden="true" />}
              onClick={() => void handleCopyConversation()}
            >
              {copiedChat ? 'Copied' : 'Copy Conversation'}
            </ToolButton>
          </>
        }
      />

      {settingsOpen && (
        <Panel
          title="Copilot Model & Context Controls"
          icon={<SlidersHorizontal className="w-4 h-4 text-dark-primary" aria-hidden="true" />}
          headerRight={
            <button
              type="button"
              onClick={() => setSettingsOpen(false)}
              className="font-label text-label-sm text-dark-on-surface-variant hover:text-dark-on-surface cursor-pointer"
            >
              Close
            </button>
          }
        >
          <div className="grid grid-cols-1 md:grid-cols-3 gap-gutter-md pt-1">
            <label className="flex flex-col gap-1">
              <span className="font-label text-label-sm text-dark-on-surface-variant">
                Reasoning Depth ({modelName})
              </span>
              <select
                value={reasoningDepth}
                onChange={(e) =>
                  setReasoningDepth(e.target.value as 'low' | 'medium' | 'high')
                }
                className="rounded bg-dark-surface-container border border-dark-outline-variant px-2.5 py-1.5 font-body text-body-sm text-dark-on-surface outline-none focus:border-dark-primary"
              >
                <option value="low">Low Latency (Quick Suggestions)</option>
                <option value="medium">Balanced Reasoning (Default)</option>
                <option value="high">Deep Reasoning (Multi-Step Analysis)</option>
              </select>
            </label>

            <div className="flex items-center justify-between rounded bg-dark-surface-container border border-dark-outline-variant px-3 py-2">
              <div className="min-w-0 pr-3">
                <div className="font-label text-label-sm text-dark-on-surface">
                  Workspace Telemetry Context
                </div>
                <div className="font-body text-[12px] text-dark-on-surface-variant">
                  Attach live host, port, and session summaries
                </div>
              </div>
              <Switch
                checked={includeInventoryContext}
                onChange={setIncludeInventoryContext}
                label="Include workspace telemetry context"
              />
            </div>

            <div className="flex items-center justify-between rounded bg-dark-surface-container border border-dark-outline-variant px-3 py-2">
              <div className="min-w-0 pr-3">
                <div className="font-label text-label-sm text-dark-on-surface">
                  Safe Mode Guardrails
                </div>
                <div className="font-body text-[12px] text-dark-on-surface-variant">
                  Restrict suggestions to checks &amp; non-destructive scanners
                </div>
              </div>
              <Switch
                checked={safeMode}
                onChange={setSafeMode}
                label="Toggle Safe Mode guardrails"
              />
            </div>
          </div>
        </Panel>
      )}

      {statusNotice && (
        <div
          role="status"
          className="rounded-md bg-success-container/40 border border-success/40 px-gutter-md py-gutter-xs flex items-center justify-between gap-2 font-body text-body-sm text-on-success-container"
        >
          <div className="flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 shrink-0" aria-hidden="true" />
            <span>{statusNotice}</span>
          </div>
          <button
            type="button"
            onClick={() => setStatusNotice(null)}
            className="font-label text-label-sm hover:underline cursor-pointer"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* 4-Column KPI Row */}
      <section className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-gutter-md">
        <StatCard
          title="Context-Aware Model"
          icon={<Cpu className="w-4 h-4 text-dark-primary shrink-0" aria-hidden="true" />}
          value={modelName}
          badge={
            <StatusPill
              tone={
                modelConfigured === null
                  ? 'neutral'
                  : modelConfigured
                    ? 'success'
                    : 'warning'
              }
            >
              {modelConfigured === null
                ? 'Checking'
                : modelConfigured
                  ? 'Ready'
                  : 'Key Missing'}
            </StatusPill>
          }
          caption={`Context: ${hosts.length} hosts, ${activeSessions.length} sessions`}
        />

        <StatCard
          title="Exploit & Module Recommendations"
          icon={<Sparkles className="w-4 h-4 text-dark-primary shrink-0" aria-hidden="true" />}
          value={
            suggestedModules.length === 0
              ? '0 Matches'
              : `${suggestedModules.length} Staged ${
                  suggestedModules.length === 1 ? 'Match' : 'Matches'
                }`
          }
          caption={
            activeHost
              ? `Mapped to ${activeHost.ip} (${activeHost.ports.length} ports)`
              : `Workspace: ${activeWorkspaceName}`
          }
        />

        <StatCard
          title="Safe Mode Constraints"
          icon={
            <ShieldCheck
              className={cx('w-4 h-4 shrink-0', safeMode ? 'text-success' : 'text-warning')}
              aria-hidden="true"
            />
          }
          value={safeMode ? 'Enforced (Guardrails Active)' : 'Standard Mode'}
          caption={
            safeMode
              ? 'Blocking unverified destructive commands'
              : 'Manual confirmation required before execution'
          }
        />

        <StatCard
          title="Session Prompt Metrics"
          icon={<Zap className="w-4 h-4 text-dark-primary shrink-0" aria-hidden="true" />}
          value={avgLatencyLabel ? `${avgLatencyLabel} Avg Response` : `${userTurnCount} Turns`}
          caption={
            avgLatencyLabel
              ? `${userTurnCount} prompt${userTurnCount === 1 ? '' : 's'} · Server-side Gemini API`
              : 'No prompts sent in current session yet'
          }
        />
      </section>

      {/* Main Split Workspace (8 cols Chat / 4 cols Contextual Insights) */}
      <div className="grid grid-cols-12 gap-gutter-md flex-1 min-h-0">
        {/* Left: Interactive AI Chat & Command Draftsman */}
        <section className="col-span-12 xl:col-span-8 flex flex-col min-w-0 min-h-[420px]">
          <Panel
            title="Interactive AI Chat & Command Draftsman"
            className="flex-1 min-h-0"
            bodyClassName="flex-1 min-h-0 flex flex-col gap-gutter-sm pt-1"
          >
            {/* Sub-header Bar */}
            <div className="flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-dark-outline-variant shrink-0">
              <div className="flex items-center gap-2">
                <Sparkles className="w-4 h-4 text-dark-primary" aria-hidden="true" />
                <span className="font-headline text-title-sm text-dark-on-surface">
                  Nexus AI Assistant
                </span>
                <span className="font-mono text-[11px] text-dark-on-surface-variant">
                  ({modelName})
                </span>
              </div>
              <StatusPill tone={safeMode ? 'success' : 'warning'}>
                {safeMode ? 'Safe Guardrails Active' : 'Standard Confirmation'}
              </StatusPill>
            </div>

            {errorBanner && (
              <div
                role="alert"
                className="rounded border border-dark-error/40 bg-dark-error-container/50 px-3 py-2 flex items-start gap-2 text-body-sm text-dark-on-error-container shrink-0"
              >
                <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-dark-error" aria-hidden="true" />
                <span className="min-w-0 flex-1">{errorBanner}</span>
              </div>
            )}

            {/* Chat Transcript */}
            <div
              ref={chatScrollRef}
              className="flex-1 min-h-[240px] max-h-[430px] overflow-y-auto flex flex-col gap-gutter-sm pr-1"
            >
              {messages.length === 0 ? (
                <div className="rounded-md bg-dark-surface-container border border-dark-outline-variant p-gutter-md flex flex-col gap-gutter-md">
                  <div className="flex items-start gap-3">
                    <div className="w-7 h-7 rounded-full bg-dark-secondary-container border border-dark-primary/40 flex items-center justify-center shrink-0 text-dark-primary">
                      <Bot className="w-4 h-4" aria-hidden="true" />
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="font-headline text-title-sm text-dark-on-surface">
                        Ready for workspace analysis
                      </div>
                      <p className="font-body text-body-sm text-dark-on-surface-variant mt-1">
                        {hosts.length > 0
                          ? `Grounded in ${hosts.length} live host(s), ${totalOpenPorts} open port(s), and ${activeSessions.length} active session(s) in ${activeWorkspaceName}.`
                          : `No live hosts discovered in ${activeWorkspaceName} yet. Ask a question or pick a starter prompt to draft safe Metasploit workflows.`}
                      </p>
                      {modelConfigured === false && (
                        <p className="font-body text-body-sm text-warning mt-1.5">
                          Server API key is not set yet. Configure <span className="font-mono">GEMINI_API_KEY</span> in{' '}
                          <span className="font-semibold">Settings &gt; Secrets</span> to enable responses.
                        </p>
                      )}
                    </div>
                  </div>

                  <div className="flex flex-wrap gap-2">
                    {SLASH_STARTERS.map((starter) => (
                      <button
                        key={starter.label}
                        type="button"
                        disabled={sending}
                        onClick={() => void sendPrompt(starter.prompt)}
                        className="rounded border border-dark-outline-variant bg-dark-surface-container-high hover:border-dark-primary px-2.5 py-1.5 font-label text-label-sm text-dark-on-surface transition-colors cursor-pointer disabled:opacity-50 text-left"
                      >
                        {starter.label}
                      </button>
                    ))}
                  </div>
                </div>
              ) : (
                messages.map((msg) => (
                  <div
                    key={msg.id}
                    className={cx(
                      'rounded-md border p-gutter-md flex items-start gap-3',
                      msg.role === 'user'
                        ? 'bg-dark-surface-container-high/50 border-dark-outline-variant'
                        : 'bg-dark-surface-container border-dark-outline-variant',
                    )}
                  >
                    <div
                      className={cx(
                        'w-7 h-7 rounded-full border flex items-center justify-center shrink-0',
                        msg.role === 'user'
                          ? 'bg-dark-surface-container-highest border-dark-outline-variant text-dark-on-surface'
                          : 'bg-dark-secondary-container border-dark-primary/40 text-dark-primary',
                      )}
                    >
                      {msg.role === 'user' ? (
                        <User className="w-3.5 h-3.5" aria-hidden="true" />
                      ) : (
                        <Bot className="w-4 h-4" aria-hidden="true" />
                      )}
                    </div>

                    <div className="min-w-0 flex-1 flex flex-col gap-2">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-label text-label-sm text-dark-on-surface-variant">
                          {msg.role === 'user' ? 'Operator' : 'Nexus AI Assistant'}
                        </span>
                        <span className="font-mono text-[11px] text-dark-on-surface-variant tabular-nums">
                          {msg.createdAt}
                        </span>
                      </div>

                      <div className="font-body text-body-sm text-dark-on-surface whitespace-pre-wrap leading-relaxed">
                        {msg.content}
                      </div>

                      {msg.role === 'assistant' &&
                        ((msg.followUps && msg.followUps.length > 0) || msg.consoleDraft) && (
                          <div className="flex flex-wrap items-center gap-2 pt-1">
                            {msg.followUps?.map((chip) => (
                              <button
                                key={chip.label}
                                type="button"
                                disabled={sending}
                                onClick={() => void sendPrompt(chip.prompt)}
                                className="inline-flex items-center gap-1 rounded border border-dark-outline-variant bg-dark-surface-container-high hover:border-dark-primary px-2.5 py-1 font-label text-label-sm text-dark-on-surface transition-colors cursor-pointer disabled:opacity-50"
                              >
                                <Zap className="w-3 h-3 text-warning" aria-hidden="true" />
                                <span>{chip.label}</span>
                              </button>
                            ))}
                            {msg.consoleDraft && (
                              <button
                                type="button"
                                onClick={() => {
                                  setConsoleDraft(msg.consoleDraft ?? '');
                                  setStatusNotice('Loaded message draft into Console Command Draft Preview.');
                                }}
                                className="inline-flex items-center gap-1 rounded border border-dark-outline-variant bg-dark-surface-container-high hover:border-dark-primary px-2.5 py-1 font-label text-label-sm text-dark-primary transition-colors cursor-pointer"
                              >
                                <Terminal className="w-3 h-3" aria-hidden="true" />
                                <span>Terminal Preview</span>
                              </button>
                            )}
                          </div>
                        )}
                    </div>
                  </div>
                ))
              )}

              {sending && (
                <div className="rounded-md border border-dark-outline-variant bg-dark-surface-container p-gutter-md flex items-center gap-3 text-body-sm text-dark-on-surface-variant">
                  <Sparkles className="w-4 h-4 text-dark-primary animate-pulse shrink-0" aria-hidden="true" />
                  <span>Analyzing workspace telemetry with {modelName}…</span>
                </div>
              )}
            </div>

            {/* Composer Bar */}
            <form
              onSubmit={(e) => {
                e.preventDefault();
                void sendPrompt(input);
              }}
              className="mt-auto pt-2 border-t border-dark-outline-variant flex flex-wrap sm:flex-nowrap items-center gap-2 shrink-0"
            >
              <input
                type="text"
                value={input}
                onChange={(e) => setInput(e.target.value)}
                disabled={sending}
                placeholder="Ask Nexus AI or type '/' for commands (e.g. /suggest modules for active host)..."
                className="min-w-0 flex-1 rounded bg-dark-surface-container-lowest border border-dark-outline-variant px-3 py-2 font-body text-body-sm text-dark-on-surface placeholder:text-dark-on-surface-variant focus:border-dark-primary outline-none disabled:opacity-60"
              />
              <select
                aria-label="Reasoning depth"
                value={reasoningDepth}
                onChange={(e) =>
                  setReasoningDepth(e.target.value as 'low' | 'medium' | 'high')
                }
                className="rounded bg-dark-surface-container border border-dark-outline-variant px-2.5 py-2 font-mono text-mono-sm text-dark-on-surface outline-none focus:border-dark-primary"
              >
                <option value="low">{modelName} · Fast</option>
                <option value="medium">{modelName} · Balanced</option>
                <option value="high">{modelName} · Deep</option>
              </select>
              <ToolButton
                type="submit"
                variant="primary"
                disabled={sending || !input.trim()}
                icon={<Send className="w-3.5 h-3.5" aria-hidden="true" />}
              >
                {sending ? 'Sending…' : 'Send'}
              </ToolButton>
            </form>
          </Panel>
        </section>

        {/* Right: Contextual Insights & Staged Actions */}
        <aside className="col-span-12 xl:col-span-4 flex flex-col gap-gutter-md min-w-0">
          <Panel
            title="Contextual Insights & Staged Actions"
            className="flex-1"
            bodyClassName="flex flex-col gap-gutter-md pt-1"
          >
            {/* Active Target Context */}
            <div className="rounded-md bg-dark-surface-container border border-dark-outline-variant p-gutter-sm flex flex-col gap-2">
              <div className="flex items-center justify-between gap-2">
                <span className="font-headline text-title-sm text-dark-on-surface">
                  {activeHost ? `Active Target Context (${activeHost.ip})` : 'Active Target Context'}
                </span>
                {hosts.length > 1 && (
                  <select
                    aria-label="Select target host context"
                    value={activeHost?.ip ?? ''}
                    onChange={(e) => setSelectedHostIp(e.target.value)}
                    className="rounded bg-dark-surface-container-high border border-dark-outline-variant px-2 py-0.5 font-mono text-[11px] text-dark-on-surface outline-none"
                  >
                    {hosts.map((h) => (
                      <option key={h.ip} value={h.ip}>
                        {h.ip}
                      </option>
                    ))}
                  </select>
                )}
              </div>

              {activeHost ? (
                <div className="flex flex-col gap-1 font-body text-body-sm text-dark-on-surface-variant">
                  <div>
                    <span className="text-dark-on-surface font-medium">Host:</span>{' '}
                    <span className="font-mono text-dark-on-surface">{activeHost.hostname}</span>
                    {' | '}
                    <span>OS: {activeHost.os}</span>
                  </div>
                  <div>
                    <span className="text-dark-on-surface font-medium">Ports:</span>{' '}
                    <span className="font-mono text-dark-on-surface">
                      {activeHost.services && activeHost.services.length > 0
                        ? activeHost.services.join(', ')
                        : activeHost.ports.length > 0
                          ? activeHost.ports.join(', ')
                          : 'No open ports recorded'}
                    </span>
                  </div>
                  <div>
                    <span className="text-dark-on-surface font-medium">Existing Sessions:</span>{' '}
                    {activeHostSessions.length > 0
                      ? activeHostSessions
                          .map((s) => `Session #${s.id} (${s.sessionType})`)
                          .join(', ')
                      : 'None attached to host'}
                  </div>
                </div>
              ) : (
                <p className="font-body text-body-sm text-dark-on-surface-variant">
                  No hosts in active workspace yet. Discover hosts in Scan &amp; Recon or select a workspace with inventory.
                </p>
              )}
            </div>

            {/* Suggested Modules (Ready to Stage) */}
            <div className="flex flex-col gap-2">
              <div className="font-headline text-title-sm text-dark-on-surface">
                Suggested Modules (Ready to Stage)
              </div>

              {suggestedModules.length === 0 ? (
                <div className="rounded-md bg-dark-surface-container border border-dark-outline-variant p-gutter-sm font-body text-body-sm text-dark-on-surface-variant">
                  Ask Nexus AI Copilot to analyze a target or service to populate stageable Metasploit modules.
                </div>
              ) : (
                <div className="flex flex-col gap-2">
                  {suggestedModules.map((mod) => (
                    <div
                      key={mod.modulePath}
                      className="rounded-md bg-dark-surface-container border border-dark-outline-variant px-3 py-2 flex items-center justify-between gap-2"
                    >
                      <div className="min-w-0 flex-1">
                        <div className="font-mono text-mono-sm text-dark-primary truncate">
                          {mod.modulePath}
                        </div>
                        <div className="font-body text-[12px] text-dark-on-surface-variant truncate">
                          Rank: {mod.rank}
                          {mod.guardrailNote ? ` | ${mod.guardrailNote}` : ''}
                        </div>
                      </div>
                      <ToolButton
                        onClick={() => handleStageModule(mod)}
                        className="py-1 px-2.5 text-label-sm shrink-0"
                      >
                        {mod.actionLabel || 'Stage Module'}
                      </ToolButton>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* Console Command Draft Preview */}
            <div className="flex flex-col gap-2 mt-auto">
              <div className="flex items-center justify-between gap-2">
                <span className="font-headline text-title-sm text-dark-on-surface">
                  Console Command Draft Preview
                </span>
                {activeDraftModule && (
                  <span className="font-mono text-[11px] text-dark-primary truncate max-w-[160px]">
                    {activeDraftModule}
                  </span>
                )}
              </div>

              <textarea
                rows={5}
                value={consoleDraft}
                onChange={(e) => setConsoleDraft(e.target.value)}
                placeholder={'# Staged msfconsole commands will appear here\n# Click Stage Module or ask AI Copilot to draft a sequence'}
                className="w-full rounded bg-dark-surface-container-lowest border border-dark-outline-variant p-2.5 font-mono text-mono-sm text-dark-on-surface placeholder:text-dark-on-surface-variant focus:border-dark-primary outline-none resize-y"
              />

              <div className="grid grid-cols-2 gap-gutter-sm">
                <ToolButton
                  variant="primary"
                  onClick={handleSendToConsole}
                  disabled={!consoleDraft.trim()}
                  icon={<Play className="w-3.5 h-3.5" aria-hidden="true" />}
                  className="justify-center"
                >
                  Send to msfconsole
                </ToolButton>
                <ToolButton
                  onClick={handleAddTaskQueue}
                  disabled={!consoleDraft.trim()}
                  icon={<ListPlus className="w-3.5 h-3.5" aria-hidden="true" />}
                  className="justify-center"
                >
                  Add to Task Queue
                </ToolButton>
              </div>
            </div>
          </Panel>
        </aside>
      </div>
    </main>
  );
}
