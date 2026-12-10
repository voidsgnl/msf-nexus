'use client';

import React, { useCallback, useEffect, useState } from 'react';
import { CalendarPlus, Settings, Terminal, RefreshCw, Pause, Play, Square, Eye, FileText, Trash2, X, ShieldCheck } from 'lucide-react';
import { useNexus } from '@/lib/nexus-store';

type TaskStatus = 'Running' | 'Completed' | 'Queued' | 'Scheduled' | 'Paused' | 'Failed' | 'Terminated' | 'Cancelled';
type TaskRow = {
  id: string; name: string; task_type: string; target_scope: string; command: string;
  priority: 'High' | 'Normal' | 'Low'; status: TaskStatus; scheduled_at?: number | null;
  created_at?: number; started_at?: number | null; finished_at?: number | null;
  framework_job_id?: string | null; output?: string; error?: string | null; progress?: number; external?: boolean;
};
type TriggerState = { smb_version_on_445: boolean; http_version_on_80_443: boolean; local_exploit_suggester_on_shell: boolean };
type SettingsState = { concurrency_cap: number; retry_limit: number; worker_threads: number; paused?: boolean };
const STATUS_MAP: Record<string, TaskStatus> = { running: 'Running', completed: 'Completed', queued: 'Queued', scheduled: 'Scheduled', paused: 'Paused', failed: 'Failed', terminated: 'Terminated', cancelled: 'Cancelled' };
const EMPTY_TRIGGERS: TriggerState = { smb_version_on_445: false, http_version_on_80_443: false, local_exploit_suggester_on_shell: false };
const stamp = (v?: number | null) => v ? new Date(v * 1000).toLocaleString() : '—';
const elapsed = (a?: number | null, b?: number | null) => {
  if (!a) return '—';
  const s = Math.max(0, (b ?? Math.floor(Date.now() / 1000)) - a);
  return s < 60 ? s + 's' : Math.floor(s / 60) + 'm ' + (s % 60) + 's';
};

export function TaskJobManagerView() {
  const { workspace, safeMode } = useNexus();
  const [rows, setRows] = useState<TaskRow[]>([]);
  const [selectedId, setSelectedId] = useState('');
  const [stream, setStream] = useState<string[]>([]);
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
  const [settings, setSettings] = useState<SettingsState>({ concurrency_cap: 4, retry_limit: 0, worker_threads: 4 });

  const csrf = useCallback(async () => {
    let token = sessionStorage.getItem('nexus_csrf_token');
    if (!token) {
      const response = await fetch('/api/auth/session', { cache: 'no-store' });
      if (!response.ok) throw new Error('Operator session could not be verified.');
      const data = await response.json() as { csrf_token?: string };
      token = data.csrf_token ?? null;
    }
    if (!token) throw new Error('CSRF token is unavailable.');
    return token;
  }, []);

  const post = useCallback(async (url: string, body: unknown) => {
    const response = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': await csrf() },
      body: JSON.stringify(body), cache: 'no-store',
    });
    const data = await response.json().catch(() => ({})) as { error?: string; items?: { jobs?: unknown } };
    if (!response.ok) throw new Error(data.error ?? 'Task action was rejected.');
    return data;
  }, [csrf]);

  const refresh = useCallback(async () => {
    if (!workspace) return;
    const response = await fetch('/api/tasks/' + encodeURIComponent(workspace) + '/tasks', { cache: 'no-store' });
    if (!response.ok) throw new Error('Task inventory could not be loaded.');
    const data = await response.json() as { tasks?: Array<Record<string, unknown>>; framework_jobs?: Record<string, unknown> };
    const persisted: TaskRow[] = (data.tasks ?? []).map((item) => ({
      id: String(item.id ?? ''),
      name: String(item.name ?? 'Scheduled task'),
      task_type: String(item.task_type ?? ''),
      target_scope: String(item.target_scope ?? 'Not reported'),
      command: String(item.command ?? ''),
      priority: (['High', 'Normal', 'Low'].includes(String(item.priority)) ? item.priority : 'Normal') as TaskRow['priority'],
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
    const raw = data.framework_jobs?.jobs && typeof data.framework_jobs.jobs === 'object'
      ? data.framework_jobs.jobs as Record<string, unknown> : data.framework_jobs ?? {};
    const live: TaskRow[] = Object.entries(raw).map(([id, name]) => ({
      id: 'msf:' + id.replace(/^job_/, ''), name: typeof name === 'string' ? name : 'Framework Job ' + id,
      task_type: 'framework_job', target_scope: 'Not reported by job.list',
      command: 'Metasploit background job (inspect with job.info)', priority: 'Normal',
      status: 'Running', framework_job_id: id.replace(/^job_/, ''), external: true,
    }));
    setRows(persisted.concat(live));
  }, [workspace]);

  const loadConfig = useCallback(async () => {
    if (!workspace) return;
    const base = '/api/tasks/' + encodeURIComponent(workspace) + '/tasks/';
    const [a, b] = await Promise.all([
      fetch(base + 'triggers', { cache: 'no-store' }),
      fetch(base + 'settings', { cache: 'no-store' }),
    ]);
    if (a.ok) {
      const value = await a.json() as { triggers?: Partial<TriggerState> };
      setTriggers({ ...EMPTY_TRIGGERS, ...(value.triggers ?? {}) });
    }
    if (b.ok) setSettings(await b.json() as SettingsState);
  }, [workspace]);

  useEffect(() => {
    const initial = window.setTimeout(() => {
      void refresh().catch((e: unknown) => setNotice(e instanceof Error ? e.message : 'Task refresh failed.'));
      void loadConfig();
    }, 0);
    const timer = window.setInterval(() => { void refresh().catch(() => undefined); }, 4000);
    return () => { window.clearTimeout(initial); window.clearInterval(timer); };
  }, [refresh, loadConfig]);

  useEffect(() => {
    if (!workspace) return;
    let closed = false;
    let socket: WebSocket | null = null;
    let retry: ReturnType<typeof setTimeout> | undefined;
    const connect = async () => {
      try {
        const response = await fetch('/api/console/config', { cache: 'no-store' });
        const config = await response.json() as { url?: string };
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
            const msg = JSON.parse(event.data) as { event?: string; task_id?: string; data?: string; jobs_l?: unknown };
            if (msg.event === 'task.output' && msg.data) {
              setStream((v) => v.concat(msg.data!.split(/\r?\n/).filter(Boolean)).slice(-500));
              window.dispatchEvent(new CustomEvent('nexus-task-stream', { detail: { taskId: msg.task_id, data: msg.data } }));
            }
            else if (msg.event === 'resync_required') void refresh();
            else if (msg.event?.startsWith('task.')) {
              setStream((v) => v.concat('[*] ' + msg.event + ' ' + (msg.task_id ?? ''), ...(msg.jobs_l ? ['msf6 > jobs -l', JSON.stringify(msg.jobs_l)] : [])).slice(-500));
              window.dispatchEvent(new CustomEvent('nexus-task-stream', { detail: { taskId: msg.task_id, line: '[*] ' + msg.event, jobs_l: msg.jobs_l } }));
              void refresh();
            }
          } catch { setStream((v) => v.concat(String(event.data)).slice(-500)); }
        };
        socket.onclose = () => { if (!closed) retry = setTimeout(() => void connect(), 3000); };
        socket.onerror = () => socket?.close();
      } catch { if (!closed) retry = setTimeout(() => void connect(), 4000); }
    };
    void connect();
    return () => { closed = true; if (retry) clearTimeout(retry); socket?.close(); };
  }, [workspace, refresh]);

  const selected = rows.find((r) => r.id === selectedId) ?? rows[0] ?? null;
  const active = rows.filter((r) => r.status === 'Running').length;
  const queued = rows.filter((r) => r.status === 'Queued' || r.status === 'Scheduled').length;
  const midnight = Math.floor(new Date().setHours(0, 0, 0, 0) / 1000);
  const completed = rows.filter((r) => r.status === 'Completed' && (r.finished_at ?? 0) >= midnight).length;
  const failed = rows.filter((r) => r.status === 'Failed' || r.status === 'Terminated').length;
  const queueState = settings.paused ? 'Paused' : safeMode ? 'Throttled by Safe Mode' : 'Optimal';

  const inspect = async (row: TaskRow) => {
    setSelectedId(row.id); setJobInfo(null);
    setStream((v) => v.concat('[*] Selected ' + row.name + ' · ' + row.id).slice(-500));
    if (row.framework_job_id) {
      try {
        const response = await fetch('/api/engine/jobs/' + encodeURIComponent(row.framework_job_id), { cache: 'no-store' });
        if (response.ok) { const value = await response.json() as { items?: Record<string, unknown> }; setJobInfo(value.items ?? null); }
      } catch { setNotice('Job inspector could not reach Framework RPC.'); }
    }
  };

  const action = async (row: TaskRow, name: string) => {
    if (!workspace) return;
    setBusy(true);
    try {
      if (row.external && name === 'stop' && row.framework_job_id) {
        const result = await post('/api/engine/jobs/' + encodeURIComponent(row.framework_job_id) + '/stop?workspace_id=' + encodeURIComponent(workspace), {});
        setStream((v) => v.concat('[+] job.stop ' + row.framework_job_id + ' accepted', 'msf6 > jobs -l', JSON.stringify(result.items?.jobs ?? {})).slice(-500));
        window.dispatchEvent(new CustomEvent('nexus-task-stream', { detail: { taskId: row.id, line: '[+] job.stop ' + row.framework_job_id + ' accepted', jobs_l: result.items?.jobs } }));
      } else if (!row.external) {
        await post('/api/tasks/' + encodeURIComponent(workspace) + '/tasks/' + encodeURIComponent(row.id) + '/action', { action: name });
      }
      await refresh();
    } catch (e) { setNotice(e instanceof Error ? e.message : 'Task action failed.'); }
    finally { setBusy(false); }
  };

  const schedule = async (event: React.FormEvent) => {
    event.preventDefault();
    if (!workspace || !scope.trim()) return;
    setBusy(true);
    try {
      const at = scheduledAt ? Math.floor(new Date(scheduledAt).getTime() / 1000) : Math.floor(Date.now() / 1000);
      await post('/api/tasks/' + encodeURIComponent(workspace) + '/tasks/schedule', {
        task_type: taskType, target_scope: scope.trim(), priority, scheduled_at: at,
      });
      setNewOpen(false); setScope(''); setScheduledAt('');
      setStream((v) => v.concat('[+] Scheduled ' + taskType + ' for ' + scope.trim()).slice(-500));
      await refresh();
    } catch (e) { setNotice(e instanceof Error ? e.message : 'Task could not be scheduled.'); }
    finally { setBusy(false); }
  };

  const saveTriggers = async (next: TriggerState) => {
    if (!workspace) return;
    setTriggers(next);
    try {
      await post('/api/tasks/' + encodeURIComponent(workspace) + '/tasks/triggers', {
        triggers: Object.entries(next).map(([key, enabled]) => ({ key, enabled })),
      });
      setNotice('Workspace automation rules saved.');
    } catch (e) { setNotice(e instanceof Error ? e.message : 'Trigger rules could not be saved.'); void loadConfig(); }
  };

  const saveSettings = async () => {
    if (!workspace) return;
    try {
      await post('/api/tasks/' + encodeURIComponent(workspace) + '/tasks/settings', {
        concurrency_cap: settings.concurrency_cap, retry_limit: settings.retry_limit, worker_threads: settings.worker_threads,
      });
      setSettingsOpen(false); setNotice('Scheduler settings saved.');
    } catch (e) { setNotice(e instanceof Error ? e.message : 'Settings could not be saved.'); }
  };

  const control = async (name: string) => {
    if (!workspace) return;
    try {
      await post('/api/tasks/' + encodeURIComponent(workspace) + '/tasks/controls', { action: name });
      await refresh(); await loadConfig();
    } catch (e) { setNotice(e instanceof Error ? e.message : 'Queue control failed.'); }
  };

  const showOutput = (row: TaskRow) => {
    setSelectedId(row.id);
    window.dispatchEvent(new CustomEvent('nexus-task-stream', { detail: { taskId: row.id, selected: true, data: row.output ?? '' } }));
    setStream((row.output ?? '').split(/\r?\n/).filter(Boolean).slice(-500).length
      ? (row.output ?? '').split(/\r?\n/).filter(Boolean).slice(-500)
      : ['[!] No captured output is available for ' + row.name + '.']);
  };

  return (
    <main className="flex-1 min-w-0 bg-dark-background p-gutter-md flex flex-col gap-gutter-sm">
      <header className="flex flex-wrap items-end justify-between gap-3">
        <div><h1 className="font-headline text-headline-lg text-dark-on-surface">Task &amp; Job Manager</h1><p className="font-body text-body-sm text-dark-on-surface-variant">Live Metasploit jobs, durable scheduling, and deterministic post-scan automation.</p></div>
        <div className="flex flex-wrap gap-2">
          <button onClick={() => setNewOpen(true)} className="inline-flex items-center gap-1.5 px-3 py-2 rounded bg-dark-primary-container text-dark-on-primary-container font-label text-label-sm cursor-pointer"><CalendarPlus className="w-4 h-4"/> New Scheduled Task</button>
          <button onClick={() => void control(settings.paused ? 'resume_all' : 'pause_all')} className="inline-flex items-center gap-1.5 px-3 py-2 rounded bg-dark-surface-container border border-dark-outline-variant text-dark-on-surface font-label text-label-sm cursor-pointer">{settings.paused ? <Play className="w-4 h-4"/> : <Pause className="w-4 h-4"/>}{settings.paused ? 'Resume Queue' : 'Pause All Jobs'}</button>
          <button onClick={() => void control('clear_completed')} className="inline-flex items-center gap-1.5 px-3 py-2 rounded bg-dark-surface-container border border-dark-outline-variant text-dark-on-surface font-label text-label-sm cursor-pointer"><Trash2 className="w-4 h-4"/> Clear Completed</button>
          <button onClick={() => setSettingsOpen(true)} className="inline-flex items-center gap-1.5 px-3 py-2 rounded bg-dark-surface-container border border-dark-outline-variant text-dark-primary font-label text-label-sm cursor-pointer"><Settings className="w-4 h-4"/> Task Settings</button>
        </div>
      </header>

      {notice && <div className="flex items-center justify-between gap-2 rounded border border-dark-outline-variant bg-dark-surface-container px-3 py-2 text-body-sm text-dark-on-surface"><span>{notice}</span><button onClick={() => setNotice('')} aria-label="Dismiss" className="cursor-pointer"><X className="w-4 h-4"/></button></div>}

      <section className="grid grid-cols-2 md:grid-cols-5 gap-2">
        {[['Active Jobs',active],['Scheduled Tasks',queued],['Completed Today',completed],['Failed / Terminated',failed],['Queue Status',queueState]].map(([label,value]) =>
          <div key={String(label)} className="rounded border border-dark-outline-variant bg-dark-surface-container-low px-3 py-2"><div className="font-label text-label-sm text-dark-on-surface-variant">{label}</div><div className="mt-1 font-mono text-title-sm text-dark-on-surface tabular-nums">{value}</div></div>)}
      </section>

      <p className="text-body-xs text-dark-on-surface-variant">Pause All Jobs pauses new queue dispatch; already-running Metasploit jobs continue until individually stopped. Running jobs cannot be paused through the Framework job RPC.</p>
      <div className="grid grid-cols-12 gap-gutter-sm flex-1 min-h-0">
        <section className="col-span-12 xl:col-span-8 rounded-md border border-dark-outline-variant bg-dark-surface-container-low overflow-hidden min-w-0">
          <header className="flex items-center justify-between px-3 py-2 border-b border-dark-outline-variant"><h2 className="font-headline text-title-sm text-dark-on-surface">Active &amp; Scheduled Task Queue</h2><button onClick={() => void refresh()} className="inline-flex items-center gap-1 text-dark-primary text-label-sm cursor-pointer"><RefreshCw className="w-3.5 h-3.5"/> Refresh</button></header>
          <div className="overflow-auto"><table className="w-full text-left border-collapse min-w-[1050px]">
            <thead><tr className="bg-dark-surface-container font-label text-label-sm text-dark-on-surface-variant border-b border-dark-outline-variant">{['Task ID','Job Name','Target / Scope','Priority','Progress','Execution Speed','Started / Scheduled','Status','Actions'].map((h)=><th key={h} className="p-2">{h}</th>)}</tr></thead>
            <tbody className="divide-y divide-dark-outline-variant/60 font-mono text-mono-sm">
              {!rows.length ? <tr><td colSpan={9} className="p-8 text-center text-dark-on-surface-variant">No scheduled tasks or active Framework jobs are reported.</td></tr> : rows.map((row)=>
                <tr key={row.id} onClick={() => void inspect(row)} className={'cursor-pointer ' + (selected?.id===row.id ? 'bg-dark-secondary-container/30' : 'hover:bg-dark-surface-container')}>
                  <td className="p-2 text-dark-primary whitespace-nowrap">{row.framework_job_id ? '#' + row.framework_job_id : row.id.slice(0,15)}</td>
                  <td className="p-2 text-dark-on-surface max-w-[210px] truncate">{row.name}</td><td className="p-2 text-dark-on-surface-variant max-w-[180px] truncate">{row.target_scope}</td><td className="p-2">{row.priority}</td>
                  <td className="p-2"><div className="flex items-center gap-2">{row.status==='Completed'||(row.progress ?? -1)>=0 ? <><div className="h-1.5 w-16 rounded bg-dark-surface-container-high overflow-hidden"><div className="h-full bg-dark-primary" style={{width: String(row.status==='Completed'?100:Math.max(0,Math.min(100,row.progress ?? 0)))+'%'}}/></div><span className="text-dark-on-surface-variant">{row.status==='Completed'?100:Math.round(row.progress ?? 0)}%</span></> : <span className="text-dark-on-surface-variant">{row.status==='Running'?'Running':'—'}</span>}</div></td><td className="p-2 text-dark-on-surface-variant">Not reported</td>
                  <td className="p-2 text-dark-on-surface-variant whitespace-nowrap">{stamp(row.started_at ?? row.scheduled_at ?? row.created_at)}</td>
                  <td className="p-2"><span className="px-1.5 py-0.5 rounded-sm text-label-sm whitespace-nowrap bg-dark-surface-container-high text-dark-on-surface-variant">{row.status}</span></td>
                  <td className="p-2"><div className="flex items-center gap-1">
                    <button title="View output" onClick={(e)=>{e.stopPropagation();showOutput(row);}} className="p-1 rounded border border-dark-outline-variant text-dark-on-surface-variant cursor-pointer"><Eye className="w-3.5 h-3.5"/></button>
                    <button title="Log / inspect" onClick={(e)=>{e.stopPropagation();void inspect(row);}} className="p-1 rounded border border-dark-outline-variant text-dark-on-surface-variant cursor-pointer"><FileText className="w-3.5 h-3.5"/></button>
                    {row.external || (row.status==='Running' && !!row.framework_job_id) ? <button title="Stop Framework job" disabled={busy} onClick={(e)=>{e.stopPropagation();void action(row,'stop');}} className="p-1 rounded border border-dark-outline-variant text-warning disabled:opacity-40 cursor-pointer"><Square className="w-3.5 h-3.5"/></button> : <>
                      {(row.status==='Queued'||row.status==='Scheduled')&&<button title="Pause" onClick={(e)=>{e.stopPropagation();void action(row,'pause');}} className="p-1 rounded border border-dark-outline-variant cursor-pointer"><Pause className="w-3.5 h-3.5"/></button>}
                      {row.status==='Paused'&&<button title="Resume" onClick={(e)=>{e.stopPropagation();void action(row,'resume');}} className="p-1 rounded border border-dark-outline-variant text-success cursor-pointer"><Play className="w-3.5 h-3.5"/></button>}
                      {row.status==='Scheduled'&&<button title="Start now" onClick={(e)=>{e.stopPropagation();void action(row,'start_now');}} className="p-1 rounded border border-dark-outline-variant text-dark-primary cursor-pointer"><Play className="w-3.5 h-3.5"/></button>}
                      {row.status==='Scheduled'&&<button title="Disable scheduled task" onClick={(e)=>{e.stopPropagation();void action(row,'disable');}} className="p-1 rounded border border-dark-outline-variant text-warning cursor-pointer"><X className="w-3.5 h-3.5"/></button>}
                      {['Completed','Failed','Terminated'].includes(row.status)&&<button title="Re-run" onClick={(e)=>{e.stopPropagation();void action(row,'rerun');}} className="p-1 rounded border border-dark-outline-variant text-dark-primary cursor-pointer"><RefreshCw className="w-3.5 h-3.5"/></button>}
                      {['Queued','Scheduled','Paused'].includes(row.status)&&<button title="Cancel" onClick={(e)=>{e.stopPropagation();void action(row,'cancel');}} className="p-1 rounded border border-dark-outline-variant text-warning cursor-pointer"><X className="w-3.5 h-3.5"/></button>}
                    </>}
                  </div></td>
                </tr>)}
            </tbody>
          </table></div>
        </section>

        <aside className="col-span-12 xl:col-span-4 rounded-md border border-dark-outline-variant bg-dark-surface-container-low p-gutter-md flex flex-col gap-3 min-w-0">
          <h2 className="font-headline text-title-sm text-dark-on-surface">Task Inspector &amp; Automation Triggers</h2>
          {selected ? <div className="rounded border border-dark-outline-variant bg-dark-surface-container p-3 space-y-2">
            <div className="font-mono text-dark-primary text-mono-sm">{selected.name}</div>
            <div className="font-mono text-mono-xs text-dark-on-surface-variant break-all">{selected.command}</div>
            <div className="grid grid-cols-2 gap-2 text-body-xs text-dark-on-surface-variant">
              <div>Task ID<strong className="block text-dark-on-surface">{selected.id}</strong></div><div>Owner<strong className="block text-dark-on-surface">Operator (console-rpc)</strong></div>
              <div>Started<strong className="block text-dark-on-surface">{stamp(selected.started_at)}</strong></div><div>Elapsed<strong className="block text-dark-on-surface">{elapsed(selected.started_at,selected.finished_at)}</strong></div>
              <div>Database<strong className="block text-dark-on-surface">workspace.hosts / workspace.services</strong></div><div>Threads<strong className="block text-dark-on-surface">Not reported by RPC</strong></div>
            </div>
            {selected.error && <div className="text-warning text-body-xs">{selected.error}</div>}
            {jobInfo && <pre className="max-h-36 overflow-auto rounded bg-dark-surface-container-lowest p-2 text-mono-xs text-dark-on-surface">{JSON.stringify(jobInfo,null,2)}</pre>}
          </div> : <p className="text-body-sm text-dark-on-surface-variant">Select a task or Framework job to inspect.</p>}
          <div className="border-t border-dark-outline-variant pt-3 space-y-2">
            <div className="flex items-center gap-2 font-label text-label-md text-dark-on-surface"><ShieldCheck className="w-4 h-4 text-success"/> Post-Scan Automation Triggers</div>
            {([
              ['smb_version_on_445','Auto-run smb_version on port 445 discovery'],
              ['http_version_on_80_443','Auto-run http_version on port 80/443 discovery'],
              ['local_exploit_suggester_on_shell','Run local exploit suggester on active Meterpreter sessions'],
            ] as const).map(([key,label])=><label key={key} className="flex items-center justify-between gap-2 text-body-sm text-dark-on-surface"><span>{label}{key==='local_exploit_suggester_on_shell'&&safeMode&&<small className="block text-warning">Blocked while Safe Mode is active</small>}</span><input type="checkbox" checked={triggers[key]} disabled={key==='local_exploit_suggester_on_shell'&&safeMode} onChange={(e)=>void saveTriggers({...triggers,[key]:e.target.checked})} className="accent-[var(--nexus-accent)]"/></label>)}
            <p className="text-body-xs text-dark-on-surface-variant">Enumeration follow-ups are queued sequentially under Safe Mode. Rules persist per workspace.</p>
          </div>
        </aside>

        <section className="col-span-12 rounded-md border border-dark-outline-variant bg-dark-surface-container-low overflow-hidden">
          <header className="flex items-center justify-between px-3 py-2 border-b border-dark-outline-variant"><div className="flex items-center gap-2 font-mono text-mono-sm text-dark-on-surface"><Terminal className="w-4 h-4 text-dark-primary"/> Live Worker Stream — Task {selected?.id ?? '—'}</div><span className="font-label text-label-xs text-dark-on-surface-variant">RPC output / scheduler events</span></header>
          <div className="h-44 overflow-auto bg-dark-surface-container-lowest p-3 font-mono text-mono-xs text-dark-on-surface whitespace-pre-wrap">{stream.length ? stream.map((line,i)=><div key={i}>{line}</div>) : <span className="text-dark-on-surface-variant">Waiting for task events and worker output…</span>}</div>
        </section>
      </div>

      {newOpen && <div className="fixed inset-0 z-50 bg-black/70 flex items-center justify-center p-4"><form onSubmit={schedule} className="w-full max-w-lg rounded-md border border-dark-outline-variant bg-dark-surface-container-low p-4 space-y-3 shadow-2xl">
        <header className="flex items-center justify-between"><h3 className="font-headline text-title-md text-dark-on-surface">New Scheduled Task</h3><button type="button" onClick={()=>setNewOpen(false)} className="cursor-pointer"><X className="w-4 h-4"/></button></header>
        <label className="block text-label-sm text-dark-on-surface-variant">Enumeration task<select value={taskType} onChange={(e)=>setTaskType(e.target.value)} className="mt-1 w-full rounded border border-dark-outline-variant bg-dark-surface-container px-3 py-2 text-dark-on-surface"><option value="db_nmap">db_nmap Service Scan</option><option value="smb_version">SMB Version Scanner</option><option value="http_version">HTTP Version Scanner</option></select></label>
        <label className="block text-label-sm text-dark-on-surface-variant">Target / Scope<input required value={scope} onChange={(e)=>setScope(e.target.value)} placeholder="10.0.4.0/24 or 10.0.4.12" className="mt-1 w-full rounded border border-dark-outline-variant bg-dark-surface-container px-3 py-2 font-mono text-dark-on-surface"/></label>
        <div className="grid grid-cols-2 gap-3"><label className="block text-label-sm text-dark-on-surface-variant">Priority<select value={priority} onChange={(e)=>setPriority(e.target.value as typeof priority)} className="mt-1 w-full rounded border border-dark-outline-variant bg-dark-surface-container px-3 py-2 text-dark-on-surface"><option>High</option><option>Normal</option><option>Low</option></select></label><label className="block text-label-sm text-dark-on-surface-variant">Schedule time<input type="datetime-local" value={scheduledAt} onChange={(e)=>setScheduledAt(e.target.value)} className="mt-1 w-full rounded border border-dark-outline-variant bg-dark-surface-container px-3 py-2 text-dark-on-surface"/></label></div>
        <div className="rounded bg-dark-surface-container p-2 text-body-xs text-dark-on-surface-variant">Targets are selected by the operator. Safe Mode, when enabled, applies conservative scheduling and scan settings.</div>
        <footer className="flex justify-end gap-2"><button type="button" onClick={()=>setNewOpen(false)} className="px-3 py-2 rounded border border-dark-outline-variant text-dark-on-surface cursor-pointer">Cancel</button><button disabled={busy} className="px-3 py-2 rounded bg-dark-primary-container text-dark-on-primary-container disabled:opacity-50 cursor-pointer">Save &amp; Schedule</button></footer>
      </form></div>}

      {settingsOpen && <div className="fixed inset-0 z-50 bg-black/70 flex items-center justify-center p-4"><section className="w-full max-w-md rounded-md border border-dark-outline-variant bg-dark-surface-container-low p-4 space-y-3 shadow-2xl">
        <header className="flex items-center justify-between"><h3 className="font-headline text-title-md text-dark-on-surface">Task Scheduler Settings</h3><button onClick={()=>setSettingsOpen(false)} className="cursor-pointer"><X className="w-4 h-4"/></button></header>
        <label className="block text-label-sm text-dark-on-surface-variant">Workspace concurrency cap<input type="number" min={1} max={32} value={settings.concurrency_cap} onChange={(e)=>setSettings({...settings,concurrency_cap:Number(e.target.value)})} className="mt-1 w-full rounded border border-dark-outline-variant bg-dark-surface-container px-3 py-2 text-dark-on-surface"/></label>
        <label className="block text-label-sm text-dark-on-surface-variant">Default retry attempts<input type="number" min={0} max={5} value={settings.retry_limit} onChange={(e)=>setSettings({...settings,retry_limit:Number(e.target.value)})} className="mt-1 w-full rounded border border-dark-outline-variant bg-dark-surface-container px-3 py-2 text-dark-on-surface"/></label>
        <label className="block text-label-sm text-dark-on-surface-variant">Worker thread ceiling<input type="number" min={1} max={64} value={settings.worker_threads} onChange={(e)=>setSettings({...settings,worker_threads:Number(e.target.value)})} className="mt-1 w-full rounded border border-dark-outline-variant bg-dark-surface-container px-3 py-2 text-dark-on-surface"/></label>
        <p className="text-body-xs text-dark-on-surface-variant">Safe Mode overrides concurrency to one. Retry policy is persisted; failed commands are not blindly retried.</p>
        <footer className="flex justify-end gap-2"><button onClick={()=>setSettingsOpen(false)} className="px-3 py-2 rounded border border-dark-outline-variant text-dark-on-surface cursor-pointer">Cancel</button><button onClick={()=>void saveSettings()} className="px-3 py-2 rounded bg-dark-primary-container text-dark-on-primary-container cursor-pointer">Save Settings</button></footer>
      </section></div>}
    </main>
  );
}
