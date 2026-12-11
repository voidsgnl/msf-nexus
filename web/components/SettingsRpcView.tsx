'use client';

import React, { useEffect, useMemo, useState } from 'react';
import {
  Bell,
  CheckCircle2,
  Database,
  Eye,
  EyeOff,
  Link2,
  Radio,
  RefreshCw,
  RotateCcw,
  Save,
  Server,
  ShieldCheck,
  SlidersHorizontal,
} from 'lucide-react';
import { useNexus } from '@/lib/nexus-store';
import { DEFAULT_TASK_SETTINGS } from '@/lib/nexus-data';
import {
  cx,
  PageHeader,
  Panel,
  StatCard,
  Switch,
  ToolButton,
} from './ui/primitives';

type EngineStatusKind =
  | 'checking'
  | 'connected'
  | 'not_configured'
  | 'unauthenticated'
  | 'unsupported_protocol'
  | 'unavailable';

interface RpcFormState {
  host: string;
  port: string;
  transport: 'https' | 'http';
  rpcUser: string;
  rpcToken: string;
  connectionMode: 'websocket' | 'polling';
  autoReconnect: boolean;
  retryIntervalSec: string;
}

interface DbFormState {
  host: string;
  name: string;
  user: string;
  password: string;
  poolSize: string;
  sslMode: 'prefer' | 'require' | 'verify-ca' | 'disable';
}

interface GuardrailFormState {
  globalRateLimiter: boolean;
  packetRateLimit: string;
  nmapTiming: 'T1' | 'T2' | 'T3' | 'T4' | 'T5';
  exploitPreCheck: boolean;
  keepaliveSec: string;
  maxConcurrency: string;
}

interface IntegrationsFormState {
  slackWebhook: string;
  notifyNewSession: boolean;
  notifyVulnVerified: boolean;
  notifyTaskCompleted: boolean;
  notifyTaskStarted: boolean;
  siemEnabled: boolean;
  siemTarget: string;
  siemFormat: 'JSON CEF' | 'RFC 5424 Syslog';
  webhookPayloadFormat: 'json_msf' | 'cef';
}

interface UiDefaultsState {
  defaultWorkspace: string;
  defaultPlatform: 'Windows / Linux / Multi' | 'Windows' | 'Linux';
  defaultListenerPort: string;
  consoleBufferLines: string;
  autoSyncLoot: boolean;
}

const SETTINGS_STORAGE_KEY = 'metasploit_nexus_rpc_settings_v1';

const DEFAULT_RPC_FORM: RpcFormState = {
  host: '',
  port: '55553',
  transport: 'https',
  rpcUser: '',
  rpcToken: '',
  connectionMode: 'websocket',
  autoReconnect: true,
  retryIntervalSec: '5',
};

const DEFAULT_DB_FORM: DbFormState = {
  host: '',
  name: '',
  user: '',
  password: '',
  poolSize: '20',
  sslMode: 'verify-ca',
};

const DEFAULT_INTEGRATIONS: IntegrationsFormState = {
  slackWebhook: '',
  notifyNewSession: true,
  notifyVulnVerified: true,
  notifyTaskCompleted: true,
  notifyTaskStarted: false,
  siemEnabled: false,
  siemTarget: '',
  siemFormat: 'JSON CEF',
  webhookPayloadFormat: 'json_msf',
};

const DEFAULT_UI_DEFAULTS: UiDefaultsState = {
  defaultWorkspace: '',
  defaultPlatform: 'Windows / Linux / Multi',
  defaultListenerPort: '4444',
  consoleBufferLines: '500',
  autoSyncLoot: true,
};

function emitSettingsConsole(line: string) {
  window.dispatchEvent(new CustomEvent('nexus-task-stream', { detail: { line } }));
}

export function SettingsRpcView() {
  const {
    workspace,
    workspaces,
    themeMode,
    setThemeMode,
    safeMode,
    setSafeMode,
    taskSettings,
    setTaskSettings,
    resetTaskSettings,
    pushActivity,
  } = useNexus();

  const [engineStatus, setEngineStatus] = useState<EngineStatusKind>('checking');
  const [engineVersion, setEngineVersion] = useState<string | null>(null);
  const [dbConnected, setDbConnected] = useState<boolean | null>(null);
  const [dbDriver, setDbDriver] = useState<string | null>(null);
  const [testingConnections, setTestingConnections] = useState(false);
  const [showRpcSecret, setShowRpcSecret] = useState(false);
  const [feedback, setFeedback] = useState<string | null>(null);

  const [rpcForm, setRpcForm] = useState<RpcFormState>(DEFAULT_RPC_FORM);
  const [dbForm, setDbForm] = useState<DbFormState>(DEFAULT_DB_FORM);
  const [guardrails, setGuardrails] = useState<GuardrailFormState>({
    globalRateLimiter: true,
    packetRateLimit: String(taskSettings.packetRateLimit),
    nmapTiming: 'T3',
    exploitPreCheck: true,
    keepaliveSec: '30',
    maxConcurrency: String(taskSettings.maxConcurrentJobs),
  });
  const [integrations, setIntegrations] = useState<IntegrationsFormState>(DEFAULT_INTEGRATIONS);
  const [uiDefaults, setUiDefaults] = useState<UiDefaultsState>({
    ...DEFAULT_UI_DEFAULTS,
    defaultWorkspace: workspace,
  });

  const probeLiveStatus = async (emitToConsole = false) => {
    setTestingConnections(true);
    try {
      const [statusRes, wsRes] = await Promise.all([
        fetch('/api/engine/status', { cache: 'no-store' }),
        fetch('/api/workspaces', { cache: 'no-store' }),
      ]);

      if (statusRes.ok) {
        const payload = (await statusRes.json()) as {
          status?: string;
          version?: { version?: string } | null;
        };
        const st = payload.status;
        const resolved: EngineStatusKind =
          st === 'connected' ||
          st === 'not_configured' ||
          st === 'unauthenticated' ||
          st === 'unsupported_protocol'
            ? st
            : 'unavailable';
        setEngineStatus(resolved);
        setEngineVersion(payload.version?.version ?? null);
        if (emitToConsole) {
          emitSettingsConsole(
            resolved === 'connected'
              ? `[+] Connected to msfrpcd${payload.version?.version ? ` v${payload.version.version}` : ''}.`
              : `[!] Framework RPC status: ${resolved.replace('_', ' ')}.`,
          );
        }
      } else {
        setEngineStatus('unavailable');
        setEngineVersion(null);
        if (emitToConsole) {
          emitSettingsConsole('[!] Framework RPC bridge is unavailable.');
        }
      }

      if (wsRes.ok) {
        const wsPayload = (await wsRes.json()) as {
          database_connected?: boolean;
          database_driver?: string | null;
        };
        setDbConnected(Boolean(wsPayload.database_connected));
        setDbDriver(wsPayload.database_driver ?? null);
        if (emitToConsole) {
          emitSettingsConsole(
            wsPayload.database_connected
              ? `[+] Database connection verified (${wsPayload.database_driver ?? 'configured'}).`
              : '[!] Backend database connection is not active.',
          );
        }
      } else {
        setDbConnected(false);
        setDbDriver(null);
        if (emitToConsole) {
          emitSettingsConsole('[!] Database telemetry endpoint is unavailable.');
        }
      }
    } catch {
      setEngineStatus('unavailable');
      setDbConnected(false);
      if (emitToConsole) {
        emitSettingsConsole('[!] Connection probe failed. Check backend availability.');
      }
    } finally {
      setTestingConnections(false);
    }
  };

  useEffect(() => {
    let active = true;
    const loadInitialStatus = async () => {
      try {
        const [statusRes, wsRes] = await Promise.all([
          fetch('/api/engine/status', { cache: 'no-store' }),
          fetch('/api/workspaces', { cache: 'no-store' }),
        ]);
        if (!active) return;

        if (statusRes.ok) {
          const payload = (await statusRes.json()) as {
            status?: string;
            version?: { version?: string } | null;
          };
          const st = payload.status;
          const resolved: EngineStatusKind =
            st === 'connected' ||
            st === 'not_configured' ||
            st === 'unauthenticated' ||
            st === 'unsupported_protocol'
              ? st
              : 'unavailable';
          setEngineStatus(resolved);
          setEngineVersion(payload.version?.version ?? null);
        } else {
          setEngineStatus('unavailable');
          setEngineVersion(null);
        }

        if (wsRes.ok) {
          const wsPayload = (await wsRes.json()) as {
            database_connected?: boolean;
            database_driver?: string | null;
          };
          setDbConnected(Boolean(wsPayload.database_connected));
          setDbDriver(wsPayload.database_driver ?? null);
        } else {
          setDbConnected(false);
          setDbDriver(null);
        }
      } catch {
        if (active) {
          setEngineStatus('unavailable');
          setDbConnected(false);
        }
      }
    };
    void loadInitialStatus();
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    let active = true;
    const timer = window.setTimeout(() => {
      if (!active) return;
      try {
        const raw = window.localStorage.getItem(SETTINGS_STORAGE_KEY);
        if (!raw) return;
        const parsed = JSON.parse(raw) as Partial<{
          rpcForm: Partial<RpcFormState>;
          dbForm: Partial<DbFormState>;
          guardrails: Partial<GuardrailFormState>;
          integrations: Partial<IntegrationsFormState>;
          uiDefaults: Partial<UiDefaultsState>;
        }>;
        if (parsed.rpcForm) setRpcForm((prev) => ({ ...prev, ...parsed.rpcForm }));
        if (parsed.dbForm) setDbForm((prev) => ({ ...prev, ...parsed.dbForm }));
        if (parsed.guardrails) setGuardrails((prev) => ({ ...prev, ...parsed.guardrails }));
        if (parsed.integrations) setIntegrations((prev) => ({ ...prev, ...parsed.integrations }));
        if (parsed.uiDefaults) setUiDefaults((prev) => ({ ...prev, ...parsed.uiDefaults }));
      } catch {
        // Ignore malformed stored preferences.
      }
    }, 0);
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, []);

  const activeIntegrationsCount = useMemo(() => {
    let count = 0;
    if (integrations.slackWebhook.trim()) count += 1;
    if (integrations.siemEnabled && integrations.siemTarget.trim()) count += 1;
    return count;
  }, [integrations]);

  const handleSaveAll = () => {
    const parsedRate = Math.max(10, Math.min(10000, Number(guardrails.packetRateLimit) || 100));
    const parsedConcurrency = Math.max(1, Math.min(64, Number(guardrails.maxConcurrency) || 8));

    setTaskSettings({
      ...taskSettings,
      packetRateLimit: parsedRate,
      maxConcurrentJobs: parsedConcurrency,
      enforceSafeMode: safeMode,
    });

    try {
      // Persist only non-secret configuration fields in local browser storage.
      window.localStorage.setItem(
        SETTINGS_STORAGE_KEY,
        JSON.stringify({
          rpcForm: { ...rpcForm, rpcToken: '' },
          dbForm: { ...dbForm, password: '' },
          guardrails,
          integrations,
          uiDefaults,
        }),
      );
    } catch {
      // Ignore storage quota errors.
    }

    setFeedback(
      'Settings saved locally. Server-side RPC and database credentials remain configured via environment variables.',
    );
    emitSettingsConsole(
      `[+] Updated Nexus configuration (Rate cap: ${parsedRate} pkt/s, Max jobs: ${parsedConcurrency}).`,
    );
    pushActivity({
      tag: '[+]',
      tone: 'success',
      text: `Saved Settings & RPC preferences (Safe Mode: ${safeMode ? 'Enforced' : 'Standard'})`,
    });
  };

  const handleResetDefaults = () => {
    resetTaskSettings();
    setRpcForm(DEFAULT_RPC_FORM);
    setDbForm(DEFAULT_DB_FORM);
    setGuardrails({
      globalRateLimiter: true,
      packetRateLimit: String(DEFAULT_TASK_SETTINGS.packetRateLimit),
      nmapTiming: 'T3',
      exploitPreCheck: true,
      keepaliveSec: '30',
      maxConcurrency: String(DEFAULT_TASK_SETTINGS.maxConcurrentJobs),
    });
    setIntegrations(DEFAULT_INTEGRATIONS);
    setUiDefaults({ ...DEFAULT_UI_DEFAULTS, defaultWorkspace: workspace });
    try {
      window.localStorage.removeItem(SETTINGS_STORAGE_KEY);
    } catch {
      // Ignore storage errors.
    }
    setFeedback('Restored local configuration fields to workspace defaults.');
    emitSettingsConsole('[*] Restored Settings & RPC preferences to defaults.');
  };

  const handleTestWebhook = () => {
    const url = integrations.slackWebhook.trim();
    if (!url) {
      setFeedback('Enter a webhook endpoint URL before running a webhook test.');
      emitSettingsConsole('[!] No Slack webhook URL configured.');
      return;
    }
    try {
      const parsed = new URL(url);
      if (parsed.protocol !== 'https:') {
        setFeedback('Webhook URLs must use HTTPS.');
        emitSettingsConsole('[!] Rejected non-HTTPS webhook endpoint.');
        return;
      }
      setFeedback(
        'Webhook endpoint format validated. Outbound webhook delivery requires an active backend relay.',
      );
      emitSettingsConsole(`[*] Validated HTTPS webhook target (${parsed.hostname}).`);
    } catch {
      setFeedback('Enter a valid HTTPS webhook URL.');
      emitSettingsConsole('[!] Invalid webhook URL syntax.');
    }
  };

  const rpcLabel =
    engineStatus === 'connected'
      ? 'Connected (msfrpcd)'
      : engineStatus === 'checking'
        ? 'Checking…'
        : engineStatus === 'not_configured'
          ? 'Not Configured'
          : engineStatus === 'unauthenticated'
            ? 'Auth Required'
            : engineStatus === 'unsupported_protocol'
              ? 'Unsupported Protocol'
              : 'Unavailable';

  return (
    <main className="flex-1 px-gutter-lg pt-gutter-md pb-gutter-md flex flex-col gap-gutter-md bg-dark-background min-w-0">
      <PageHeader
        title="Settings & RPC Configuration"
        subtitle="Configure RPC connections, database endpoints, Safe Mode constraints, third-party integrations, and system defaults"
        actions={
          <>
            <ToolButton
              variant="primary"
              icon={<Save className="w-3.5 h-3.5" aria-hidden="true" />}
              onClick={handleSaveAll}
            >
              Save All Changes
            </ToolButton>
            <ToolButton
              icon={<RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />}
              onClick={handleResetDefaults}
            >
              Reset to Defaults
            </ToolButton>
            <ToolButton
              icon={
                <RefreshCw
                  className={cx('w-3.5 h-3.5', testingConnections && 'animate-spin')}
                  aria-hidden="true"
                />
              }
              onClick={() => void probeLiveStatus(true)}
              disabled={testingConnections}
            >
              Test All Connections
            </ToolButton>
          </>
        }
      />

      {feedback && (
        <div
          role="status"
          className="rounded-md bg-success-container/50 border border-success/40 px-gutter-md py-gutter-xs flex items-center justify-between gap-2 font-body text-body-sm text-on-success-container"
        >
          <div className="flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 shrink-0" aria-hidden="true" />
            <span>{feedback}</span>
          </div>
          <button
            type="button"
            onClick={() => setFeedback(null)}
            className="font-label text-label-sm hover:underline cursor-pointer"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* 4-Column KPI Row */}
      <section className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-gutter-md">
        <StatCard
          title="RPC Bridge Status"
          icon={
            <Radio
              className={cx(
                'w-4 h-4 shrink-0',
                engineStatus === 'connected' ? 'text-success' : 'text-warning',
              )}
              aria-hidden="true"
            />
          }
          value={rpcLabel}
          caption={
            engineVersion
              ? `msfrpcd v${engineVersion} · Server-side RPC`
              : 'Configured via server environment (.env)'
          }
        />
        <StatCard
          title="Database Status"
          icon={<Database className="w-4 h-4 text-dark-primary shrink-0" aria-hidden="true" />}
          value={
            dbConnected === null
              ? 'Checking…'
              : dbConnected
                ? `${dbDriver ?? 'Database'} Active`
                : 'Not Connected'
          }
          caption={workspace ? `Workspace: ${workspace}` : 'No active workspace selected'}
        />
        <StatCard
          title="Safe Mode Policy"
          icon={
            <ShieldCheck
              className={cx('w-4 h-4 shrink-0', safeMode ? 'text-dark-primary' : 'text-warning')}
              aria-hidden="true"
            />
          }
          value={safeMode ? 'Enforced' : 'Standard'}
          caption={`Rate Cap: ${guardrails.packetRateLimit || 100} pkt/s · ${
            safeMode ? 'No Auto-Exploit' : 'Manual Confirmation'
          }`}
        />
        <StatCard
          title="External Integrations"
          icon={<Link2 className="w-4 h-4 text-dark-primary shrink-0" aria-hidden="true" />}
          value={`${activeIntegrationsCount} Active`}
          caption={
            activeIntegrationsCount > 0
              ? [
                  integrations.slackWebhook.trim() ? 'Slack' : null,
                  integrations.siemEnabled && integrations.siemTarget.trim() ? 'SIEM' : null,
                ]
                  .filter(Boolean)
                  .join(', ') + ' configured'
              : 'No webhooks or syslog targets configured'
          }
        />
      </section>

      {/* Main Split Configuration Layout */}
      <div className="grid grid-cols-12 gap-gutter-md flex-1 min-h-0">
        {/* Left: System Configuration Modules (8 cols) */}
        <div className="col-span-12 xl:col-span-8 flex flex-col min-w-0">
          <Panel title="System Configuration Modules" className="flex-1">
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-gutter-lg pt-1">
              {/* Sub-column 1: Metasploit RPC Daemon */}
              <div className="flex flex-col gap-gutter-md">
                <div className="flex items-center gap-2 font-headline text-title-sm text-dark-on-surface border-b border-dark-outline-variant pb-1.5">
                  <Server className="w-4 h-4 text-dark-primary" aria-hidden="true" />
                  <span>Metasploit RPC Daemon (msfrpcd)</span>
                </div>

                <div className="grid grid-cols-12 gap-gutter-sm">
                  <label className="col-span-8 flex flex-col gap-1">
                    <span className="font-label text-label-sm text-dark-on-surface-variant">
                      Host / IP
                    </span>
                    <input
                      type="text"
                      placeholder="127.0.0.1"
                      value={rpcForm.host}
                      onChange={(e) => setRpcForm((p) => ({ ...p, host: e.target.value }))}
                      className="rounded bg-dark-surface-container border border-dark-outline-variant px-2.5 py-1.5 font-mono text-mono-sm text-dark-on-surface placeholder:text-dark-on-surface-variant focus:border-dark-primary outline-none"
                    />
                  </label>
                  <label className="col-span-4 flex flex-col gap-1">
                    <span className="font-label text-label-sm text-dark-on-surface-variant">
                      Port
                    </span>
                    <input
                      type="number"
                      min={1}
                      max={65535}
                      value={rpcForm.port}
                      onChange={(e) => setRpcForm((p) => ({ ...p, port: e.target.value }))}
                      className="rounded bg-dark-surface-container border border-dark-outline-variant px-2.5 py-1.5 font-mono text-mono-sm text-dark-on-surface tabular-nums focus:border-dark-primary outline-none"
                    />
                  </label>
                </div>

                <label className="flex flex-col gap-1">
                  <span className="font-label text-label-sm text-dark-on-surface-variant">
                    Transport
                  </span>
                  <select
                    value={rpcForm.transport}
                    onChange={(e) =>
                      setRpcForm((p) => ({ ...p, transport: e.target.value as 'https' | 'http' }))
                    }
                    className="rounded bg-dark-surface-container border border-dark-outline-variant px-2.5 py-1.5 font-body text-body-sm text-dark-on-surface focus:border-dark-primary outline-none"
                  >
                    <option value="https">HTTPS (Encrypted / TLS)</option>
                    <option value="http">HTTP (Loopback Only)</option>
                  </select>
                </label>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-gutter-sm">
                  <label className="flex flex-col gap-1">
                    <span className="font-label text-label-sm text-dark-on-surface-variant">
                      RPC User
                    </span>
                    <input
                      type="text"
                      placeholder="Configured via MSF_RPC_USERNAME"
                      value={rpcForm.rpcUser}
                      onChange={(e) => setRpcForm((p) => ({ ...p, rpcUser: e.target.value }))}
                      className="rounded bg-dark-surface-container border border-dark-outline-variant px-2.5 py-1.5 font-mono text-mono-sm text-dark-on-surface placeholder:text-dark-on-surface-variant focus:border-dark-primary outline-none"
                    />
                  </label>
                  <label className="flex flex-col gap-1">
                    <span className="font-label text-label-sm text-dark-on-surface-variant">
                      Auth Token / Secret
                    </span>
                    <div className="flex items-center rounded bg-dark-surface-container border border-dark-outline-variant focus-within:border-dark-primary pr-1">
                      <input
                        type={showRpcSecret ? 'text' : 'password'}
                        placeholder="Server-side MSF_RPC_TOKEN"
                        value={rpcForm.rpcToken}
                        onChange={(e) => setRpcForm((p) => ({ ...p, rpcToken: e.target.value }))}
                        className="min-w-0 flex-1 bg-transparent px-2.5 py-1.5 font-mono text-mono-sm text-dark-on-surface placeholder:text-dark-on-surface-variant outline-none"
                      />
                      <button
                        type="button"
                        onClick={() => setShowRpcSecret((v) => !v)}
                        aria-label={showRpcSecret ? 'Hide token' : 'Show token'}
                        className="px-1.5 py-0.5 rounded bg-dark-surface-container-high font-label text-[11px] text-dark-on-surface-variant hover:text-dark-on-surface cursor-pointer inline-flex items-center gap-1"
                      >
                        {showRpcSecret ? (
                          <EyeOff className="w-3 h-3" aria-hidden="true" />
                        ) : (
                          <Eye className="w-3 h-3" aria-hidden="true" />
                        )}
                        <span>{showRpcSecret ? 'Hide' : 'Show'}</span>
                      </button>
                    </div>
                  </label>
                </div>

                <div className="flex flex-col gap-1.5">
                  <span className="font-label text-label-sm text-dark-on-surface-variant">
                    Connection Mode
                  </span>
                  <label className="flex items-center gap-2 font-body text-body-sm text-dark-on-surface cursor-pointer">
                    <input
                      type="radio"
                      name="rpc-connection-mode"
                      checked={rpcForm.connectionMode === 'websocket'}
                      onChange={() =>
                        setRpcForm((p) => ({ ...p, connectionMode: 'websocket' }))
                      }
                      className="accent-dark-primary-container"
                    />
                    <span>Persistent WebSocket Bridge (Low Latency)</span>
                  </label>
                  <label className="flex items-center gap-2 font-body text-body-sm text-dark-on-surface cursor-pointer">
                    <input
                      type="radio"
                      name="rpc-connection-mode"
                      checked={rpcForm.connectionMode === 'polling'}
                      onChange={() => setRpcForm((p) => ({ ...p, connectionMode: 'polling' }))}
                      className="accent-dark-primary-container"
                    />
                    <span>Polling (HTTP)</span>
                  </label>
                </div>

                <div className="flex items-center justify-between gap-3">
                  <div className="flex items-center gap-2.5">
                    <Switch
                      checked={rpcForm.autoReconnect}
                      onChange={(v) => setRpcForm((p) => ({ ...p, autoReconnect: v }))}
                      label="Auto-reconnect"
                    />
                    <span className="font-body text-body-sm text-dark-on-surface">
                      Auto-reconnect
                    </span>
                    <span className="font-mono text-mono-sm text-dark-on-surface-variant">
                      (retry interval: {rpcForm.retryIntervalSec}s)
                    </span>
                  </div>
                </div>

                <div
                  className={cx(
                    'mt-auto rounded border px-gutter-sm py-2 flex items-center justify-between gap-2',
                    engineStatus === 'connected'
                      ? 'bg-success-container/35 border-success/40 text-on-success-container'
                      : 'bg-dark-surface-container border-dark-outline-variant text-dark-on-surface-variant',
                  )}
                >
                  <span className="font-body text-body-sm">
                    {engineStatus === 'connected'
                      ? `Connected successfully${engineVersion ? ` (msfrpcd v${engineVersion})` : ''}`
                      : `RPC Bridge: ${rpcLabel}`}
                  </span>
                  <ToolButton
                    onClick={() => void probeLiveStatus(true)}
                    disabled={testingConnections}
                    className="py-1 px-2.5 text-label-sm"
                  >
                    Test RPC
                  </ToolButton>
                </div>
              </div>

              {/* Sub-column 2: Database Configuration + Safe Mode Guardrails */}
              <div className="flex flex-col gap-gutter-md">
                <div className="flex items-center gap-2 font-headline text-title-sm text-dark-on-surface border-b border-dark-outline-variant pb-1.5">
                  <Database className="w-4 h-4 text-dark-primary" aria-hidden="true" />
                  <span>Database Configuration</span>
                </div>

                <div className="grid grid-cols-2 gap-gutter-sm">
                  <label className="flex flex-col gap-1">
                    <span className="font-label text-label-sm text-dark-on-surface-variant">
                      Database Host
                    </span>
                    <input
                      type="text"
                      placeholder="Local or PostgreSQL DSN"
                      value={dbForm.host}
                      onChange={(e) => setDbForm((p) => ({ ...p, host: e.target.value }))}
                      className="rounded bg-dark-surface-container border border-dark-outline-variant px-2.5 py-1.5 font-mono text-mono-sm text-dark-on-surface placeholder:text-dark-on-surface-variant focus:border-dark-primary outline-none"
                    />
                  </label>
                  <label className="flex flex-col gap-1">
                    <span className="font-label text-label-sm text-dark-on-surface-variant">
                      Database Name
                    </span>
                    <input
                      type="text"
                      placeholder="nexus.db / msf_nexus_db"
                      value={dbForm.name}
                      onChange={(e) => setDbForm((p) => ({ ...p, name: e.target.value }))}
                      className="rounded bg-dark-surface-container border border-dark-outline-variant px-2.5 py-1.5 font-mono text-mono-sm text-dark-on-surface placeholder:text-dark-on-surface-variant focus:border-dark-primary outline-none"
                    />
                  </label>
                  <label className="flex flex-col gap-1">
                    <span className="font-label text-label-sm text-dark-on-surface-variant">
                      Database User
                    </span>
                    <input
                      type="text"
                      placeholder="Operator DB user"
                      value={dbForm.user}
                      onChange={(e) => setDbForm((p) => ({ ...p, user: e.target.value }))}
                      className="rounded bg-dark-surface-container border border-dark-outline-variant px-2.5 py-1.5 font-mono text-mono-sm text-dark-on-surface placeholder:text-dark-on-surface-variant focus:border-dark-primary outline-none"
                    />
                  </label>
                  <label className="flex flex-col gap-1">
                    <span className="font-label text-label-sm text-dark-on-surface-variant">
                      Password
                    </span>
                    <input
                      type="password"
                      placeholder="Server-managed"
                      value={dbForm.password}
                      onChange={(e) => setDbForm((p) => ({ ...p, password: e.target.value }))}
                      className="rounded bg-dark-surface-container border border-dark-outline-variant px-2.5 py-1.5 font-mono text-mono-sm text-dark-on-surface placeholder:text-dark-on-surface-variant focus:border-dark-primary outline-none"
                    />
                  </label>
                  <label className="flex flex-col gap-1">
                    <span className="font-label text-label-sm text-dark-on-surface-variant">
                      Connection Pool
                    </span>
                    <input
                      type="number"
                      min={1}
                      max={200}
                      value={dbForm.poolSize}
                      onChange={(e) => setDbForm((p) => ({ ...p, poolSize: e.target.value }))}
                      className="rounded bg-dark-surface-container border border-dark-outline-variant px-2.5 py-1.5 font-mono text-mono-sm text-dark-on-surface tabular-nums focus:border-dark-primary outline-none"
                    />
                  </label>
                  <label className="flex flex-col gap-1">
                    <span className="font-label text-label-sm text-dark-on-surface-variant">
                      SSL Mode
                    </span>
                    <select
                      value={dbForm.sslMode}
                      onChange={(e) =>
                        setDbForm((p) => ({
                          ...p,
                          sslMode: e.target.value as DbFormState['sslMode'],
                        }))
                      }
                      className="rounded bg-dark-surface-container border border-dark-outline-variant px-2.5 py-1.5 font-body text-body-sm text-dark-on-surface focus:border-dark-primary outline-none"
                    >
                      <option value="verify-ca">Prefer / Verify-CA</option>
                      <option value="require">Require TLS</option>
                      <option value="prefer">Prefer</option>
                      <option value="disable">Disable (Local)</option>
                    </select>
                  </label>
                </div>

                <div
                  className={cx(
                    'rounded border px-gutter-sm py-2 flex items-center justify-between gap-2',
                    dbConnected
                      ? 'bg-success-container/35 border-success/40 text-on-success-container'
                      : 'bg-dark-surface-container border-dark-outline-variant text-dark-on-surface-variant',
                  )}
                >
                  <span className="font-body text-body-sm">
                    {dbConnected
                      ? `Connected (${dbDriver ?? 'Active'})`
                      : dbConnected === null
                        ? 'Checking database connection…'
                        : 'Database telemetry unavailable'}
                  </span>
                  <ToolButton
                    onClick={() => void probeLiveStatus(true)}
                    disabled={testingConnections}
                    className="py-1 px-2.5 text-label-sm"
                  >
                    Test DB Connection
                  </ToolButton>
                </div>

                {/* Safe Mode & Operational Guardrails */}
                <div className="flex items-center gap-2 font-headline text-title-sm text-dark-on-surface border-b border-dark-outline-variant pb-1.5 pt-1">
                  <ShieldCheck className="w-4 h-4 text-dark-primary" aria-hidden="true" />
                  <span>Safe Mode &amp; Operational Guardrails</span>
                </div>

                <div className="flex flex-col gap-2.5 text-body-sm">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-dark-on-surface-variant">Global Rate Limiter</span>
                    <div className="flex items-center gap-2">
                      <Switch
                        checked={guardrails.globalRateLimiter}
                        onChange={(v) => setGuardrails((p) => ({ ...p, globalRateLimiter: v }))}
                        label="Global Rate Limiter"
                      />
                      <span className="text-dark-on-surface-variant">Max:</span>
                      <input
                        type="number"
                        min={10}
                        max={10000}
                        disabled={!guardrails.globalRateLimiter}
                        value={guardrails.packetRateLimit}
                        onChange={(e) =>
                          setGuardrails((p) => ({ ...p, packetRateLimit: e.target.value }))
                        }
                        className="w-16 rounded bg-dark-surface-container border border-dark-outline-variant px-2 py-1 font-mono text-mono-sm text-dark-on-surface tabular-nums outline-none disabled:opacity-50"
                      />
                      <span className="font-mono text-mono-sm text-dark-on-surface-variant">
                        pkt/s
                      </span>
                    </div>
                  </div>

                  <div className="flex items-center justify-between gap-2">
                    <span className="text-dark-on-surface-variant">Default Nmap Timing</span>
                    <select
                      value={guardrails.nmapTiming}
                      onChange={(e) =>
                        setGuardrails((p) => ({
                          ...p,
                          nmapTiming: e.target.value as GuardrailFormState['nmapTiming'],
                        }))
                      }
                      className="rounded bg-dark-surface-container border border-dark-outline-variant px-2.5 py-1 font-body text-body-sm text-dark-on-surface outline-none"
                    >
                      <option value="T3">T3 - Normal (Recommended for Safe Mode)</option>
                      <option value="T2">T2 - Polite</option>
                      <option value="T1">T1 - Sneaky</option>
                      <option value="T4">T4 - Aggressive</option>
                      <option value="T5">T5 - Insane</option>
                    </select>
                  </div>

                  <div className="flex items-center justify-between gap-2">
                    <span className="text-dark-on-surface-variant">Auto-Exploitation Block</span>
                    <div className="flex items-center gap-2">
                      <Switch
                        checked={safeMode}
                        onChange={(v) => setSafeMode(v)}
                        label="Auto-Exploitation Block"
                      />
                      <span className="text-dark-on-surface-variant text-[12px]">
                        Prevent blind mass exploitation
                      </span>
                    </div>
                  </div>

                  <div className="flex items-center justify-between gap-2">
                    <span className="text-dark-on-surface-variant">Exploit Pre-Check Requirement</span>
                    <div className="flex items-center gap-2">
                      <Switch
                        checked={guardrails.exploitPreCheck}
                        onChange={(v) => setGuardrails((p) => ({ ...p, exploitPreCheck: v }))}
                        label="Exploit Pre-Check Requirement"
                      />
                      <span className="text-dark-on-surface-variant text-[12px]">
                        Run check before launch
                      </span>
                    </div>
                  </div>

                  <div className="grid grid-cols-2 gap-gutter-sm pt-0.5">
                    <label className="flex flex-col gap-1">
                      <span className="font-label text-label-sm text-dark-on-surface-variant">
                        Session Keepalive (sec)
                      </span>
                      <input
                        type="number"
                        min={5}
                        max={300}
                        value={guardrails.keepaliveSec}
                        onChange={(e) =>
                          setGuardrails((p) => ({ ...p, keepaliveSec: e.target.value }))
                        }
                        className="rounded bg-dark-surface-container border border-dark-outline-variant px-2.5 py-1 font-mono text-mono-sm text-dark-on-surface tabular-nums outline-none"
                      />
                    </label>
                    <label className="flex flex-col gap-1">
                      <span className="font-label text-label-sm text-dark-on-surface-variant">
                        Max Concurrency Cap
                      </span>
                      <input
                        type="number"
                        min={1}
                        max={64}
                        value={guardrails.maxConcurrency}
                        onChange={(e) =>
                          setGuardrails((p) => ({ ...p, maxConcurrency: e.target.value }))
                        }
                        className="rounded bg-dark-surface-container border border-dark-outline-variant px-2.5 py-1 font-mono text-mono-sm text-dark-on-surface tabular-nums outline-none"
                      />
                    </label>
                  </div>
                </div>
              </div>
            </div>
          </Panel>
        </div>

        {/* Right: Integrations & Advanced System Rules (4 cols) */}
        <aside className="col-span-12 xl:col-span-4 flex flex-col min-w-0">
          <Panel
            title="Integrations & Advanced System Rules"
            className="flex-1"
            bodyClassName="flex flex-col gap-gutter-md flex-1 justify-between"
          >
            {/* External Webhooks & Log Forwarding */}
            <div className="flex flex-col gap-gutter-sm">
              <div className="flex items-center gap-2 font-headline text-title-sm text-dark-on-surface border-b border-dark-outline-variant pb-1.5">
                <Bell className="w-4 h-4 text-dark-primary" aria-hidden="true" />
                <span>External Webhooks &amp; Log Forwarding</span>
              </div>

              <label className="flex flex-col gap-1">
                <span className="font-label text-label-sm text-dark-on-surface-variant">
                  Slack Notification Webhook
                </span>
                <input
                  type="url"
                  placeholder="https://hooks.slack.com/services/..."
                  value={integrations.slackWebhook}
                  onChange={(e) =>
                    setIntegrations((p) => ({ ...p, slackWebhook: e.target.value }))
                  }
                  className="rounded bg-dark-surface-container border border-dark-outline-variant px-2.5 py-1.5 font-mono text-mono-sm text-dark-on-surface placeholder:text-dark-on-surface-variant focus:border-dark-primary outline-none"
                />
              </label>

              <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5 font-body text-body-sm text-dark-on-surface">
                <label className="inline-flex items-center gap-1.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={integrations.notifyNewSession}
                    onChange={(e) =>
                      setIntegrations((p) => ({ ...p, notifyNewSession: e.target.checked }))
                    }
                    className="accent-dark-primary-container"
                  />
                  <span>New Session</span>
                </label>
                <label className="inline-flex items-center gap-1.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={integrations.notifyVulnVerified}
                    onChange={(e) =>
                      setIntegrations((p) => ({ ...p, notifyVulnVerified: e.target.checked }))
                    }
                    className="accent-dark-primary-container"
                  />
                  <span>Vulnerability Verified</span>
                </label>
                <label className="inline-flex items-center gap-1.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={integrations.notifyTaskCompleted}
                    onChange={(e) =>
                      setIntegrations((p) => ({ ...p, notifyTaskCompleted: e.target.checked }))
                    }
                    className="accent-dark-primary-container"
                  />
                  <span>Task Completed</span>
                </label>
                <label className="inline-flex items-center gap-1.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={integrations.notifyTaskStarted}
                    onChange={(e) =>
                      setIntegrations((p) => ({ ...p, notifyTaskStarted: e.target.checked }))
                    }
                    className="accent-dark-primary-container"
                  />
                  <span>Task Started</span>
                </label>
              </div>

              <div>
                <ToolButton onClick={handleTestWebhook}>Test Webhook</ToolButton>
              </div>

              <div className="pt-1 border-t border-dark-outline-variant flex flex-col gap-1.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-label text-label-sm text-dark-on-surface">
                    Splunk / SIEM Syslog Export
                  </span>
                  <Switch
                    checked={integrations.siemEnabled}
                    onChange={(v) => setIntegrations((p) => ({ ...p, siemEnabled: v }))}
                    label="Splunk / SIEM Syslog Export"
                  />
                </div>
                <div className="grid grid-cols-12 gap-gutter-xs">
                  <input
                    type="text"
                    placeholder="Target host:port (UDP)"
                    value={integrations.siemTarget}
                    onChange={(e) =>
                      setIntegrations((p) => ({ ...p, siemTarget: e.target.value }))
                    }
                    className="col-span-7 rounded bg-dark-surface-container border border-dark-outline-variant px-2.5 py-1.5 font-mono text-mono-sm text-dark-on-surface placeholder:text-dark-on-surface-variant outline-none"
                  />
                  <select
                    value={integrations.siemFormat}
                    onChange={(e) =>
                      setIntegrations((p) => ({
                        ...p,
                        siemFormat: e.target.value as IntegrationsFormState['siemFormat'],
                      }))
                    }
                    className="col-span-5 rounded bg-dark-surface-container border border-dark-outline-variant px-2 py-1.5 font-body text-body-sm text-dark-on-surface outline-none"
                  >
                    <option value="JSON CEF">JSON CEF</option>
                    <option value="RFC 5424 Syslog">RFC 5424 Syslog</option>
                  </select>
                </div>
              </div>

              <label className="flex flex-col gap-1">
                <span className="font-label text-label-sm text-dark-on-surface-variant">
                  Webhook Payload Format
                </span>
                <select
                  value={integrations.webhookPayloadFormat}
                  onChange={(e) =>
                    setIntegrations((p) => ({
                      ...p,
                      webhookPayloadFormat: e.target
                        .value as IntegrationsFormState['webhookPayloadFormat'],
                    }))
                  }
                  className="rounded bg-dark-surface-container border border-dark-outline-variant px-2.5 py-1.5 font-body text-body-sm text-dark-on-surface outline-none"
                >
                  <option value="json_msf">JSON / Metasploit Event Schema</option>
                  <option value="cef">Common Event Format (CEF)</option>
                </select>
              </label>
            </div>

            {/* UI & Workspace Defaults */}
            <div className="flex flex-col gap-gutter-sm pt-2 border-t border-dark-outline-variant">
              <div className="flex items-center gap-2 font-headline text-title-sm text-dark-on-surface">
                <SlidersHorizontal className="w-4 h-4 text-dark-primary" aria-hidden="true" />
                <span>UI &amp; Workspace Defaults</span>
              </div>

              <div className="grid grid-cols-2 gap-gutter-sm">
                <label className="flex flex-col gap-1">
                  <span className="font-label text-label-sm text-dark-on-surface-variant">
                    Default Workspace on Startup
                  </span>
                  <select
                    value={uiDefaults.defaultWorkspace}
                    onChange={(e) =>
                      setUiDefaults((p) => ({ ...p, defaultWorkspace: e.target.value }))
                    }
                    className="rounded bg-dark-surface-container border border-dark-outline-variant px-2 py-1.5 font-mono text-mono-sm text-dark-on-surface outline-none"
                  >
                    {workspaces.length === 0 ? (
                      <option value="">No workspace selected</option>
                    ) : (
                      workspaces.map((ws) => (
                        <option key={ws.id} value={ws.id}>
                          {ws.slug || ws.name}
                        </option>
                      ))
                    )}
                  </select>
                </label>

                <label className="flex flex-col gap-1">
                  <span className="font-label text-label-sm text-dark-on-surface-variant">
                    Default Payload Platform
                  </span>
                  <select
                    value={uiDefaults.defaultPlatform}
                    onChange={(e) =>
                      setUiDefaults((p) => ({
                        ...p,
                        defaultPlatform: e.target.value as UiDefaultsState['defaultPlatform'],
                      }))
                    }
                    className="rounded bg-dark-surface-container border border-dark-outline-variant px-2 py-1.5 font-body text-body-sm text-dark-on-surface outline-none"
                  >
                    <option value="Windows / Linux / Multi">Windows / Linux / Multi</option>
                    <option value="Windows">Windows</option>
                    <option value="Linux">Linux</option>
                  </select>
                </label>

                <label className="flex flex-col gap-1">
                  <span className="font-label text-label-sm text-dark-on-surface-variant">
                    Default Listener Port
                  </span>
                  <input
                    type="number"
                    min={1}
                    max={65535}
                    value={uiDefaults.defaultListenerPort}
                    onChange={(e) =>
                      setUiDefaults((p) => ({ ...p, defaultListenerPort: e.target.value }))
                    }
                    className="rounded bg-dark-surface-container border border-dark-outline-variant px-2.5 py-1.5 font-mono text-mono-sm text-dark-on-surface tabular-nums outline-none"
                  />
                </label>

                <label className="flex flex-col gap-1">
                  <span className="font-label text-label-sm text-dark-on-surface-variant">
                    Interface Theme
                  </span>
                  <select
                    value={themeMode}
                    onChange={(e) => setThemeMode(e.target.value as 'dark' | 'light')}
                    className="rounded bg-dark-surface-container border border-dark-outline-variant px-2 py-1.5 font-body text-body-sm text-dark-on-surface outline-none"
                  >
                    <option value="dark">Obsidian Cyber (Dark)</option>
                    <option value="light">Slate Clinical (Light)</option>
                  </select>
                </label>

                <label className="flex flex-col gap-1">
                  <span className="font-label text-label-sm text-dark-on-surface-variant">
                    Live Console Buffer Size
                  </span>
                  <input
                    type="number"
                    min={100}
                    max={5000}
                    value={uiDefaults.consoleBufferLines}
                    onChange={(e) =>
                      setUiDefaults((p) => ({ ...p, consoleBufferLines: e.target.value }))
                    }
                    className="rounded bg-dark-surface-container border border-dark-outline-variant px-2.5 py-1.5 font-mono text-mono-sm text-dark-on-surface tabular-nums outline-none"
                  />
                </label>

                <div className="flex flex-col justify-end gap-1 pb-1">
                  <span className="font-label text-label-sm text-dark-on-surface-variant">
                    Auto-sync db_loot
                  </span>
                  <Switch
                    checked={uiDefaults.autoSyncLoot}
                    onChange={(v) => setUiDefaults((p) => ({ ...p, autoSyncLoot: v }))}
                    label="Auto-sync db_loot"
                  />
                </div>
              </div>
            </div>
          </Panel>
        </aside>
      </div>
    </main>
  );
}
