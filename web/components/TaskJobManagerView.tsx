'use client';

import React, { useCallback, useEffect, useState } from 'react';
import {
  CalendarPlus,
  Pause,
  Play,
  RefreshCw,
  Settings,
  ShieldCheck,
  Square,
  Trash2,
  X,
} from 'lucide-react';
import { useNexus } from '@/lib/nexus-store';
import { PageHeader, Panel, StatusPill, Switch, ToolButton } from './ui/primitives';

type TaskStatus =
  | 'Running'
  | 'Completed'
  | 'Queued'
  | 'Scheduled'
  | 'Paused'
  | 'Failed'
  | 'Terminated'
  | 'Cancelled';

type TaskRow = {
  id: string;
  name: string;
  task_type: string;
  target_scope: string;
  command: string;
  priority: 'High' | 'Normal' | 'Low';
  status: TaskStatus;
  scheduled_at?: number | null;
  created_at?: number;
  started_at?: number | null;
  finished_at?: number | null;
  framework_job_id?: string | null;
  output?: string;
  error?: string | null;
  progress?: number;
  external?: boolean;
};

type TriggerState = {
  smb_version_on_445: boolean;
  http_version_on_80_443: boolean;
  local_exploit_suggester_on_shell: boolean;
};

type SettingsState = {
  concurrency_cap: number;
  retry_limit: number;
  worker_threads: number;
  paused?: boolean;
};

const STATUS_MAP: Record<string, TaskStatus> = {
  running: 'Running',
  completed: 'Completed',
  queued: 'Queued',
  scheduled: 'Scheduled',
  paused: 'Paused',
  failed: 'Failed',
  terminated: 'Terminated',
  cancelled: 'Cancelled',
};

const EMPTY_TRIGGERS: TriggerState = {
  smb_version_on_445: false,
  http_version_on_80_443: false,
  local_exploit_suggester_on_shell: false,
};

const stamp = (v?: number | null) => (v ? new Date(v * 1000).toLocaleString() : '—');

const elapsed = (a?: number | null, b?: number | null) => {
  if (!a) return '—';
  const s = Math.max(0, (b ?? Math.floor(Date.now() / 1000)) - a);
  return s < 60 ? `${s}s` : `${Math.floor(s / 60)}m ${s % 60}s`;
};

function priorityTone(priority: TaskRow['priority']) {
  if (priority === 'High') return 'critical';
  if (priority === 'Normal') return 'success';
  return 'neutral';
}

function statusTone(status: TaskStatus) {
  if (status === 'Running') return 'info';
  if (status === 'Completed') return 'success';
  if (status === 'Paused') return 'warning';
  if (status === 'Failed' || status === 'Terminated') return 'critical';
  return 'neutral';
}

export function TaskJobManagerView() {
  const { workspace, safeMode } = useNexus();
  const [rows, setRows] = useState<TaskRow[]>([]);
  const [selectedId, setSelectedId] = useState('');
  const [jobInfo, setJobInfo] = useState<Record<string, unknown> | null>(null);
  const [notice, setNotice] = useState('');
  const [busy, setBusy] = useState(false);
  const [newOpen, setNewOpen] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [taskType, setTaskType] = useState('db_nmap');
  const [scope, setScope] = useState('');
  const [priority, setPriority] = useState<'High' | 'Normal' | 'Low'>('Normal');
  const [scheduledAt, setScheduledAt] = useState('');
  const [triggers, setTriggers] = useState<TriggerState>(EMPTY_TRIGGERS);
  const [settings, setSettings] = useState<SettingsState>({
    concurrency_cap: 4,
    retry_limit: 0,
    worker_threads: 4,
  });

  const emitConsole = useCallback(
    (detail: { taskId?: string; selected?: boolean; data?: string; line?: string; jobs_l?: unknown }) => {
      window.dispatchEvent(new CustomEvent('nexus-task-stream', { detail }));
    },
    [],
  );

  const csrf = useCallback(async () => {
    let token = sessionStorage.getItem('nexus_csrf_token');
    if (!token) {
      const response = await fetch('/api/auth/session', { cache: 'no-store' });
      if (!response.ok) throw new Error('Operator session could not be verified.');
      const data = (await response.json()) as { csrf_token?: string };
      token = data.csrf_token ?? null;
    }
    if (!token) throw new Error('CSRF token is unavailable.');
    return token;
  }, []);

  const post = useCallback(
    async (url: string, body: unknown) => {
      const response = await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': await csrf() },
        body: JSON.stringify(body),
        cache: 'no-store',
      });
      const data = (await response.json().catch(() => ({}))) as {
        error?: string;
        items?: { jobs?: unknown };
      };
      if (!response.ok) throw new Error(data.error ?? 'Task action was rejected.');
      return data;
    },
    [csrf],
  );

  const refresh = useCallback(async () => {
    if (!workspace) return;
    const response = await fetch(`/api/tasks/${encodeURIComponent(workspace)}/tasks`, {
      cache: 'no-store',
    });
    if (!response.ok) throw new Error('Task inventory could not be loaded.');
    const data = (await response.json()) as {
      tasks?: Array<Record<string, unknown>>;
      framework_jobs?: Record<string, unknown>;
    };
    const persisted: TaskRow[] = (data.tasks ?? []).map((item) => ({
      id: String(item.id ?? ''),
      name: String(item.name ?? 'Scheduled task'),
      task_type: String(item.task_type ?? ''),
      target_scope: String(item.target_scope ?? 'Not reported'),
      command: String(item.command ?? ''),
      priority: (['High', 'Normal', 'Low'].includes(String(item.priority))
        ? item.priority
        : 'Normal') as TaskRow['priority'],
      status: STATUS_MAP[String(item.status)] ?? 'Queued',
      scheduled_at: typeof item.scheduled_at === 'number' ? item.scheduled_at : null,
      created_at: typeof item.created_at === 'number' ? item.created_at : undefined,
      started_at: typeof item.started_at === 'number' ? item.started_at : null,
      finished_at: typeof item.finished_at === 'number' ? item.finished_at : null,
      framework_job_id: typeof item.framework_job_id === 'string' ? item.framework_job_id : null,
      output: String(item.output ?? ''),
      error: typeof item.error === 'string' ? item.error : null,
      progress: typeof item.progress === 'number' ? item.progress : -1,
    }));
    const raw =
      data.framework_jobs?.jobs && typeof data.framework_jobs.jobs === 'object'
        ? (data.framework_jobs.jobs as Record<string, unknown>)
        : data.framework_jobs ?? {};
    const live: TaskRow[] = Object.entries(raw).map(([id, name]) => ({
      id: `msf:${id.replace(/^job_/, '')}`,
      name: typeof name === 'string' ? name : `Framework Job ${id}`,
      task_type: 'framework_job',
      target_scope: 'Not reported by job.list',
      command: 'Metasploit background job (inspect with job.info)',
      priority: 'Normal',
      status: 'Running',
      framework_job_id: id.replace(/^job_/, ''),
      external: true,
    }));
    setRows(persisted.concat(live));
  }, [workspace]);

  const loadConfig = useCallback(async () => {
    if (!workspace) return;
    const base = `/api/tasks/${encodeURIComponent(workspace)}/tasks/`;
    const [a, b] = await Promise.all([
      fetch(`${base}triggers`, { cache: 'no-store' }),
      fetch(`${base}settings`, { cache: 'no-store' }),
    ]);
    if (a.ok) {
      const value = (await a.json()) as { triggers?: Partial<TriggerState> };
      setTriggers({ ...EMPTY_TRIGGERS, ...(value.triggers ?? {}) });
    }
    if (b.ok) setSettings((await b.json()) as SettingsState);
  }, [workspace]);

  useEffect(() => {
    const initial = window.setTimeout(() => {
      void refresh().catch((e: unknown) =>
        setNotice(e instanceof Error ? e.message : 'Task refresh failed.'),
      );
      void loadConfig();
    }, 0);
    const timer = window.setInterval(() => {
      void refresh().catch(() => undefined);
    }, 4000);
    return () => {
      window.clearTimeout(initial);
      window.clearInterval(timer);
    };
  }, [refresh, loadConfig]);

  useEffect(() => {
    if (!workspace) return;
    let closed = false;
    let socket: WebSocket | null = null;
    let retry: ReturnType<typeof setTimeout> | undefined;
    const connect = async () => {
      try {
        const response = await fetch('/api/console/config', { cache: 'no-store' });
        const config = (await response.json()) as { url?: string };
        if (!response.ok || !config.url || closed) return;
        const url = new URL(config.url);
        url.hostname = window.location.hostname;
        url.protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
        url.pathname = '/ws/tasks/stream';
        url.search = new URLSearchParams({ workspace_id: workspace }).toString();
        socket = new WebSocket(url.toString());
        socket.onmessage = (event) => {
          if (closed || typeof event.data !== 'string') return;
          try {
            const msg = JSON.parse(event.data) as {
              event?: string;
              task_id?: string;
              data?: string;
              jobs_l?: unknown;
            };
            if (msg.event === 'task.output' && msg.data) {
              emitConsole({ taskId: msg.task_id, data: msg.data });
            } else if (msg.event === 'resync_required') {
              void refresh();
            } else if (msg.event?.startsWith('task.')) {
              emitConsole({
                taskId: msg.task_id,
                line: `[*] ${msg.event}`,
                jobs_l: msg.jobs_l,
              });
              void refresh();
            }
          } catch {
            emitConsole({ line: String(event.data) });
          }
        };
        socket.onclose = () => {
          if (!closed) retry = setTimeout(() => void connect(), 3000);
        };
        socket.onerror = () => socket?.close();
      } catch {
        if (!closed) retry = setTimeout(() => void connect(), 4000);
      }
    };
    void connect();
    return () => {
      closed = true;
      if (retry) clearTimeout(retry);
      socket?.close();
    };
  }, [workspace, refresh, emitConsole]);

  const selected = rows.find((r) => r.id === selectedId) ?? rows[0] ?? null;
  const active = rows.filter((r) => r.status === 'Running').length;
  const queued = rows.filter((r) => r.status === 'Queued' || r.status === 'Scheduled').length;
  const midnight = Math.floor(new Date().setHours(0, 0, 0, 0) / 1000);
  const completed = rows.filter(
    (r) => r.status === 'Completed' && (r.finished_at ?? 0) >= midnight,
  ).length;
  const failed = rows.filter((r) => r.status === 'Failed' || r.status === 'Terminated').length;
  const queueState = settings.paused ? 'Paused' : safeMode ? 'Safe Mode' : 'Optimal';

  const inspect = async (row: TaskRow) => {
    setSelectedId(row.id);
    setJobInfo(null);
    emitConsole({ taskId: row.id, selected: true, data: row.output ?? '' });
    if (row.framework_job_id) {
      try {
        const response = await fetch(`/api/engine/jobs/${encodeURIComponent(row.framework_job_id)}`, {
          cache: 'no-store',
        });
        if (response.ok) {
          const value = (await response.json()) as { items?: Record<string, unknown> };
          setJobInfo(value.items ?? null);
        }
      } catch {
        setNotice('Job inspector could not reach Framework RPC.');
      }
    }
  };

  const action = async (row: TaskRow, name: string) => {
    if (!workspace) return;
    setBusy(true);
    try {
      if (row.external && name === 'stop' && row.framework_job_id) {
        const result = await post(
          `/api/engine/jobs/${encodeURIComponent(row.framework_job_id)}/stop?workspace_id=${encodeURIComponent(workspace)}`,
          {},
        );
        emitConsole({
          taskId: row.id,
          line: `[+] job.stop ${row.framework_job_id} accepted`,
          jobs_l: result.items?.jobs,
        });
      } else if (!row.external) {
        await post(
          `/api/tasks/${encodeURIComponent(workspace)}/tasks/${encodeURIComponent(row.id)}/action`,
          { action: name },
        );
      }
      await refresh();
    } catch (e) {
      setNotice(e instanceof Error ? e.message : 'Task action failed.');
    } finally {
      setBusy(false);
    }
  };

  const schedule = async (event: React.FormEvent) => {
    event.preventDefault();
    if (!workspace || !scope.trim()) return;
    setBusy(true);
    try {
      const at = scheduledAt
        ? Math.floor(new Date(scheduledAt).getTime() / 1000)
        : Math.floor(Date.now() / 1000);
      await post(`/api/tasks/${encodeURIComponent(workspace)}/tasks/schedule`, {
        task_type: taskType,
        target_scope: scope.trim(),
        priority,
        scheduled_at: at,
      });
      setNewOpen(false);
      setScope('');
      setScheduledAt('');
      emitConsole({ line: `[+] Scheduled ${taskType} for ${scope.trim()}` });
      await refresh();
    } catch (e) {
      setNotice(e instanceof Error ? e.message : 'Task could not be scheduled.');
    } finally {
      setBusy(false);
    }
  };

  const saveTriggers = async (next: TriggerState) => {
    if (!workspace) return;
    setTriggers(next);
    try {
      await post(`/api/tasks/${encodeURIComponent(workspace)}/tasks/triggers`, {
        triggers: Object.entries(next).map(([key, enabled]) => ({ key, enabled })),
      });
      setNotice('Workspace automation rules saved.');
    } catch (e) {
      setNotice(e instanceof Error ? e.message : 'Trigger rules could not be saved.');
      void loadConfig();
    }
  };

  const saveSettings = async () => {
    if (!workspace) return;
    try {
      await post(`/api/tasks/${encodeURIComponent(workspace)}/tasks/settings`, {
        concurrency_cap: settings.concurrency_cap,
        retry_limit: settings.retry_limit,
        worker_threads: settings.worker_threads,
      });
      setSettingsOpen(false);
      setNotice('Scheduler settings saved.');
    } catch (e) {
      setNotice(e instanceof Error ? e.message : 'Settings could not be saved.');
    }
  };

  const control = async (name: string) => {
    if (!workspace) return;
    try {
      await post(`/api/tasks/${encodeURIComponent(workspace)}/tasks/controls`, { action: name });
      await refresh();
      await loadConfig();
    } catch (e) {
      setNotice(e instanceof Error ? e.message : 'Queue control failed.');
    }
  };

  const showOutput = (row: TaskRow) => {
    setSelectedId(row.id);
    emitConsole({
      taskId: row.id,
      selected: true,
      data: row.output || `[!] No captured output is available for ${row.name}.`,
    });
  };

  return (
    <main className="flex-1 min-w-0 bg-dark-background px-gutter-lg pt-gutter-md pb-gutter-md flex flex-col gap-gutter-md">
      <PageHeader
        title="Task & Job Manager"
        subtitle="Monitor, Schedule, and Manage Background Jobs, Automated Scans, and Post-Exploitation Tasks"
      />

      {notice && (
        <div className="flex items-center justify-between gap-2 rounded border border-dark-outline-variant bg-dark-surface-container px-3 py-2 text-body-sm text-dark-on-surface">
          <span>{notice}</span>
          <button type="button" onClick={() => setNotice('')} aria-label="Dismiss" className="cursor-pointer">
            <X className="w-4 h-4" />
          </button>
        </div>
      )}

      {/* Summary & Action Toolbar */}
      <section className="rounded-md bg-dark-surface-container-low border border-dark-outline-variant px-gutter-md py-2.5 flex flex-wrap items-center justify-between gap-gutter-sm">
        <div className="flex flex-wrap items-center gap-x-5 gap-y-1 font-label text-label-md text-dark-on-surface-variant tabular-nums">
          <span>
            Active Jobs: <strong className="text-success">{active} Running</strong>
          </span>
          <span>
            Scheduled Tasks: <strong className="text-dark-on-surface">{queued}</strong>
          </span>
          <span>
            Completed Today: <strong className="text-dark-primary">{completed}</strong>
          </span>
          <span>
            Failed / Terminated: <strong className="text-dark-error">{failed}</strong>
          </span>
          <span>
            Queue Status:{' '}
            <strong
              className={
                settings.paused
                  ? 'text-warning'
                  : safeMode
                    ? 'text-dark-primary'
                    : 'text-success'
              }
            >
              {queueState}
            </strong>
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-gutter-xs">
          <ToolButton
            variant="primary"
            icon={<CalendarPlus className="w-3.5 h-3.5" aria-hidden="true" />}
            onClick={() => setNewOpen(true)}
          >
            New Scheduled Task
          </ToolButton>
          <ToolButton
            icon={settings.paused ? <Play className="w-3.5 h-3.5" /> : <Pause className="w-3.5 h-3.5" />}
            onClick={() => void control(settings.paused ? 'resume_all' : 'pause_all')}
          >
            {settings.paused ? 'Resume Queue' : 'Pause All Jobs'}
          </ToolButton>
          <ToolButton
            icon={<Trash2 className="w-3.5 h-3.5" aria-hidden="true" />}
            onClick={() => void control('clear_completed')}
          >
            Clear Completed
          </ToolButton>
          <ToolButton
            icon={<Settings className="w-3.5 h-3.5 text-dark-primary" aria-hidden="true" />}
            onClick={() => setSettingsOpen(true)}
          >
            Task Settings
          </ToolButton>
        </div>
      </section>

      {/* Main Split: Active & Scheduled Task Queue (8 cols) | Task Inspector & Triggers (4 cols) */}
      <div className="grid grid-cols-12 gap-gutter-md flex-1 min-h-0">
        <Panel
          title="Active & Scheduled Task Queue"
          headerRight={
            <button
              type="button"
              onClick={() => void refresh()}
              className="inline-flex items-center gap-1 text-dark-primary font-label text-label-sm hover:underline cursor-pointer"
            >
              <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" /> Refresh
            </button>
          }
          className="col-span-12 xl:col-span-8"
          bodyClassName="px-0 pb-0"
        >
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="bg-dark-surface-container-high border-y border-dark-outline-variant font-label text-label-sm text-dark-on-surface-variant">
                  <th className="py-2 pl-gutter-md pr-2">Task ID</th>
                  <th className="py-2 px-2">Job Name</th>
                  <th className="py-2 px-2">Target / Scope</th>
                  <th className="py-2 px-2">Priority</th>
                  <th className="py-2 px-2">Progress</th>
                  <th className="py-2 px-2">Started / Scheduled</th>
                  <th className="py-2 px-2">Status</th>
                  <th className="py-2 pl-2 pr-gutter-md">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-dark-outline-variant/60 font-mono text-mono-sm">
                {!rows.length ? (
                  <tr>
                    <td colSpan={8} className="py-12 px-gutter-md text-center font-body text-body-sm text-dark-on-surface-variant">
                      No scheduled tasks or active Framework jobs are reported.
                    </td>
                  </tr>
                ) : (
                  rows.map((row) => {
                    const isSelected = selected?.id === row.id;
                    const pct =
                      row.status === 'Completed'
                        ? 100
                        : typeof row.progress === 'number' && row.progress >= 0
                          ? Math.round(Math.max(0, Math.min(100, row.progress)))
                          : null;
                    return (
                      <tr
                        key={row.id}
                        onClick={() => void inspect(row)}
                        className={`cursor-pointer transition-colors ${
                          isSelected
                            ? 'bg-dark-secondary-container/35 shadow-[inset_3px_0_0_var(--nexus-accent-rail)]'
                            : 'hover:bg-dark-surface-container/70'
                        }`}
                      >
                        <td className="py-2 pl-gutter-md pr-2 text-dark-primary whitespace-nowrap tabular-nums">
                          {row.framework_job_id ? `#${row.framework_job_id}` : `#${row.id.slice(0, 8)}`}
                        </td>
                        <td className="py-2 px-2 text-dark-on-surface max-w-[200px] truncate">{row.name}</td>
                        <td className="py-2 px-2 text-dark-on-surface-variant max-w-[160px] truncate">
                          {row.target_scope}
                        </td>
                        <td className="py-2 px-2">
                          <StatusPill tone={priorityTone(row.priority)}>{row.priority}</StatusPill>
                        </td>
                        <td className="py-2 px-2">
                          {pct !== null ? (
                            <div className="flex items-center gap-2">
                              <div className="h-1.5 w-20 rounded-full bg-dark-surface-container-highest overflow-hidden">
                                <div
                                  className={`h-full rounded-full ${
                                    row.status === 'Completed' ? 'bg-success' : 'bg-dark-primary-container'
                                  }`}
                                  style={{ width: `${pct}%` }}
                                />
                              </div>
                              <span className="text-dark-on-surface-variant tabular-nums">{pct}%</span>
                            </div>
                          ) : (
                            <span className="text-dark-on-surface-variant">
                              {row.status === 'Running' ? 'Running' : '—'}
                            </span>
                          )}
                        </td>
                        <td className="py-2 px-2 text-dark-on-surface-variant whitespace-nowrap tabular-nums">
                          {stamp(row.started_at ?? row.scheduled_at ?? row.created_at)}
                        </td>
                        <td className="py-2 px-2">
                          <StatusPill tone={statusTone(row.status)}>{row.status}</StatusPill>
                        </td>
                        <td className="py-2 pl-2 pr-gutter-md">
                          <div className="flex items-center gap-1">
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                showOutput(row);
                              }}
                              className="px-1.5 py-0.5 rounded bg-dark-surface-container border border-dark-outline-variant font-label text-[10px] text-dark-on-surface hover:border-dark-primary cursor-pointer whitespace-nowrap"
                            >
                              View Output
                            </button>
                            {row.external || (row.status === 'Running' && !!row.framework_job_id) ? (
                              <button
                                type="button"
                                disabled={busy}
                                onClick={(e) => {
                                  e.stopPropagation();
                                  void action(row, 'stop');
                                }}
                                className="px-1.5 py-0.5 rounded bg-dark-error-container/50 border border-dark-error/40 font-label text-[10px] text-dark-error hover:brightness-110 disabled:opacity-40 cursor-pointer inline-flex items-center gap-1"
                              >
                                <Square className="w-2.5 h-2.5" aria-hidden="true" />
                                Stop
                              </button>
                            ) : (
                              <>
                                {(row.status === 'Queued' || row.status === 'Scheduled') && (
                                  <button
                                    type="button"
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      void action(row, 'pause');
                                    }}
                                    className="px-1.5 py-0.5 rounded bg-dark-surface-container border border-dark-outline-variant font-label text-[10px] text-dark-on-surface hover:border-dark-primary cursor-pointer"
                                  >
                                    Pause
                                  </button>
                                )}
                                {row.status === 'Paused' && (
                                  <button
                                    type="button"
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      void action(row, 'resume');
                                    }}
                                    className="px-1.5 py-0.5 rounded bg-dark-surface-container border border-dark-outline-variant font-label text-[10px] text-success hover:border-success cursor-pointer"
                                  >
                                    Resume
                                  </button>
                                )}
                                {row.status === 'Scheduled' && (
                                  <button
                                    type="button"
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      void action(row, 'start_now');
                                    }}
                                    className="px-1.5 py-0.5 rounded bg-dark-surface-container border border-dark-outline-variant font-label text-[10px] text-dark-primary hover:border-dark-primary cursor-pointer"
                                  >
                                    Start Now
                                  </button>
                                )}
                                {['Completed', 'Failed', 'Terminated'].includes(row.status) && (
                                  <button
                                    type="button"
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      void action(row, 'rerun');
                                    }}
                                    className="px-1.5 py-0.5 rounded bg-dark-surface-container border border-dark-outline-variant font-label text-[10px] text-dark-primary hover:border-dark-primary cursor-pointer"
                                  >
                                    Re-run
                                  </button>
                                )}
                                {['Queued', 'Scheduled', 'Paused'].includes(row.status) && (
                                  <button
                                    type="button"
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      void action(row, 'cancel');
                                    }}
                                    className="px-1.5 py-0.5 rounded bg-dark-surface-container border border-dark-outline-variant font-label text-[10px] text-warning hover:border-warning cursor-pointer"
                                  >
                                    Cancel
                                  </button>
                                )}
                              </>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </Panel>

        <Panel
          title="Task Inspector & Automation Triggers"
          className="col-span-12 xl:col-span-4"
          bodyClassName="flex flex-col gap-3 flex-1"
        >
          {selected ? (
            <div className="rounded border border-dark-outline-variant bg-dark-surface-container p-3 space-y-2.5">
              <div className="font-label text-label-md text-dark-on-surface">
                Task Details - {selected.framework_job_id ? `Job #${selected.framework_job_id}` : selected.id.slice(0, 12)}: {selected.name}
              </div>
              <div className="rounded bg-dark-surface-container-lowest border border-dark-outline-variant/60 px-2.5 py-2 font-mono text-mono-sm text-dark-on-surface break-all">
                {selected.command}
              </div>
              <div className="grid grid-cols-2 gap-2 text-body-sm text-dark-on-surface-variant">
                <div>
                  <span className="text-[11px] block">Started</span>
                  <strong className="font-mono text-mono-sm text-dark-on-surface">
                    {stamp(selected.started_at)}
                  </strong>
                </div>
                <div>
                  <span className="text-[11px] block">Elapsed</span>
                  <strong className="font-mono text-mono-sm text-dark-on-surface tabular-nums">
                    {elapsed(selected.started_at, selected.finished_at)}
                  </strong>
                </div>
                <div>
                  <span className="text-[11px] block">Owner</span>
                  <strong className="font-mono text-mono-sm text-dark-on-surface">Operator (console-rpc)</strong>
                </div>
                <div>
                  <span className="text-[11px] block">Output Destination</span>
                  <strong className="font-mono text-mono-sm text-dark-on-surface">workspace.hosts / services</strong>
                </div>
              </div>
              {selected.error && <div className="text-warning text-body-sm">{selected.error}</div>}
              {jobInfo && (
                <pre className="max-h-36 overflow-auto rounded bg-dark-surface-container-lowest p-2 font-mono text-mono-sm text-dark-on-surface">
                  {JSON.stringify(jobInfo, null, 2)}
                </pre>
              )}
            </div>
          ) : (
            <div className="rounded border border-dark-outline-variant bg-dark-surface-container/50 p-4 text-body-sm text-dark-on-surface-variant">
              Select a task or Framework job to inspect its command, timing, and RPC metadata.
            </div>
          )}

          <div className="border-t border-dark-outline-variant pt-3 space-y-3 mt-auto">
            <div className="flex items-center gap-2 font-label text-label-md text-dark-on-surface">
              <ShieldCheck className="w-4 h-4 text-success shrink-0" aria-hidden="true" />
              <span>Post-Scan Automation Triggers</span>
            </div>

            {([
              ['smb_version_on_445', 'Auto-run smb_version on port 445 discovery'],
              ['http_version_on_80_443', 'Auto-run http_version on port 80/443 discovery'],
              ['local_exploit_suggester_on_shell', 'Run local exploit suggester on active shells'],
            ] as const).map(([key, label]) => {
              const disabled = key === 'local_exploit_suggester_on_shell' && safeMode;
              return (
                <div key={key} className="flex items-center justify-between gap-3">
                  <div className="min-w-0">
                    <div className="font-body text-body-sm text-dark-on-surface">{label}</div>
                    {disabled && (
                      <div className="font-body text-[11px] text-warning">Blocked while Safe Mode is active</div>
                    )}
                  </div>
                  <Switch
                    checked={triggers[key]}
                    disabled={disabled}
                    label={label}
                    onChange={(next) => void saveTriggers({ ...triggers, [key]: next })}
                  />
                </div>
              );
            })}

            <p className="font-body text-[11px] text-dark-on-surface-variant">
              Trigger toggles persist immediately per workspace. Safe Mode enforces sequential dispatch.
            </p>
          </div>
        </Panel>
      </div>

      {newOpen && (
        <div className="fixed inset-0 z-50 bg-black/70 flex items-center justify-center p-4">
          <form
            onSubmit={schedule}
            className="w-full max-w-lg rounded-md border border-dark-outline-variant bg-dark-surface-container-low p-4 space-y-3 shadow-2xl"
          >
            <header className="flex items-center justify-between">
              <h3 className="font-headline text-title-md text-dark-on-surface">New Scheduled Task</h3>
              <button type="button" onClick={() => setNewOpen(false)} className="cursor-pointer">
                <X className="w-4 h-4" />
              </button>
            </header>
            <label className="block text-label-sm text-dark-on-surface-variant">
              Enumeration task
              <select
                value={taskType}
                onChange={(e) => setTaskType(e.target.value)}
                className="mt-1 w-full rounded border border-dark-outline-variant bg-dark-surface-container px-3 py-2 text-dark-on-surface"
              >
                <option value="db_nmap">db_nmap Service Scan</option>
                <option value="smb_version">SMB Version Scanner</option>
                <option value="http_version">HTTP Version Scanner</option>
              </select>
            </label>
            <label className="block text-label-sm text-dark-on-surface-variant">
              Target / Scope
              <input
                required
                value={scope}
                onChange={(e) => setScope(e.target.value)}
                placeholder="10.0.4.0/24 or 10.0.4.12"
                className="mt-1 w-full rounded border border-dark-outline-variant bg-dark-surface-container px-3 py-2 font-mono text-dark-on-surface"
              />
            </label>
            <div className="grid grid-cols-2 gap-3">
              <label className="block text-label-sm text-dark-on-surface-variant">
                Priority
                <select
                  value={priority}
                  onChange={(e) => setPriority(e.target.value as typeof priority)}
                  className="mt-1 w-full rounded border border-dark-outline-variant bg-dark-surface-container px-3 py-2 text-dark-on-surface"
                >
                  <option>High</option>
                  <option>Normal</option>
                  <option>Low</option>
                </select>
              </label>
              <label className="block text-label-sm text-dark-on-surface-variant">
                Schedule time
                <input
                  type="datetime-local"
                  value={scheduledAt}
                  onChange={(e) => setScheduledAt(e.target.value)}
                  className="mt-1 w-full rounded border border-dark-outline-variant bg-dark-surface-container px-3 py-2 text-dark-on-surface"
                />
              </label>
            </div>
            <div className="rounded bg-dark-surface-container p-2 text-body-sm text-dark-on-surface-variant">
              Targets are selected by the operator. Safe Mode, when enabled, applies conservative scheduling and scan settings.
            </div>
            <footer className="flex justify-end gap-2">
              <ToolButton onClick={() => setNewOpen(false)}>Cancel</ToolButton>
              <ToolButton type="submit" variant="primary" disabled={busy}>
                Save &amp; Schedule
              </ToolButton>
            </footer>
          </form>
        </div>
      )}

      {settingsOpen && (
        <div className="fixed inset-0 z-50 bg-black/70 flex items-center justify-center p-4">
          <section className="w-full max-w-md rounded-md border border-dark-outline-variant bg-dark-surface-container-low p-4 space-y-3 shadow-2xl">
            <header className="flex items-center justify-between">
              <h3 className="font-headline text-title-md text-dark-on-surface">Task Scheduler Settings</h3>
              <button type="button" onClick={() => setSettingsOpen(false)} className="cursor-pointer">
                <X className="w-4 h-4" />
              </button>
            </header>
            <label className="block text-label-sm text-dark-on-surface-variant">
              Workspace concurrency cap
              <input
                type="number"
                min={1}
                max={32}
                value={settings.concurrency_cap}
                onChange={(e) => setSettings({ ...settings, concurrency_cap: Number(e.target.value) })}
                className="mt-1 w-full rounded border border-dark-outline-variant bg-dark-surface-container px-3 py-2 text-dark-on-surface"
              />
            </label>
            <label className="block text-label-sm text-dark-on-surface-variant">
              Default retry attempts
              <input
                type="number"
                min={0}
                max={5}
                value={settings.retry_limit}
                onChange={(e) => setSettings({ ...settings, retry_limit: Number(e.target.value) })}
                className="mt-1 w-full rounded border border-dark-outline-variant bg-dark-surface-container px-3 py-2 text-dark-on-surface"
              />
            </label>
            <label className="block text-label-sm text-dark-on-surface-variant">
              Worker thread ceiling
              <input
                type="number"
                min={1}
                max={64}
                value={settings.worker_threads}
                onChange={(e) => setSettings({ ...settings, worker_threads: Number(e.target.value) })}
                className="mt-1 w-full rounded border border-dark-outline-variant bg-dark-surface-container px-3 py-2 text-dark-on-surface"
              />
            </label>
            <p className="text-body-sm text-dark-on-surface-variant">
              Safe Mode overrides concurrency to one. Retry policy is persisted; failed commands are not blindly retried.
            </p>
            <footer className="flex justify-end gap-2">
              <ToolButton onClick={() => setSettingsOpen(false)}>Cancel</ToolButton>
              <ToolButton variant="primary" onClick={() => void saveSettings()}>
                Save Settings
              </ToolButton>
            </footer>
          </section>
        </div>
      )}
    </main>
  );
}
