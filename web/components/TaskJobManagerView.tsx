'use client';

import React, { useEffect, useMemo, useState } from 'react';
import Link from 'next/link';
import { CalendarPlus, PauseCircle, Settings, Terminal, Trash2, X } from 'lucide-react';
import { useNexus } from '@/lib/nexus-store';

export function TaskJobManagerView() {
  const {
    tasks,
    toggleTaskStatus,
    pauseAllTasks,
    clearCompletedTasks,
    taskSettings,
    setTaskSettings,
    operations,
    refreshOperations,
    createOperation,
    approveOperation,
    dispatchOperation,
  } = useNexus();

  const [selectedTaskId, setSelectedTaskId] = useState<number>(tasks[0]?.id || 0);
  const [newTaskOpen, setNewTaskOpen] = useState(false);
  const [taskName, setTaskName] = useState('');
  const [taskScope, setTaskScope] = useState('');
  const [taskPriority, setTaskPriority] = useState<'High' | 'Medium' | 'Normal' | 'Low'>('Normal');
  const [triggerSavedMsg, setTriggerSavedMsg] = useState<string | null>(null);
  const [streamExtras, setStreamExtras] = useState<string[]>([]);

  const selectedTask = tasks.find((t) => t.id === selectedTaskId) || tasks[0];

  const runningCount = useMemo(() => tasks.filter((t) => t.status === 'Running').length, [tasks]);
  const completedCount = useMemo(() => tasks.filter((t) => t.status === 'Completed').length, [tasks]);

  useEffect(() => {
    void refreshOperations().catch((error: unknown) => {
      setStreamExtras((current) => [
        ...current,
        `[!] ${error instanceof Error ? error.message : 'Could not load operations.'}`,
      ]);
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleCreateTask = async (e: React.FormEvent) => {
    e.preventDefault();
    const target = taskScope.trim();
    if (!target) {
      setStreamExtras((prev) => [...prev, '[!] Enter an IPv4 target within the workspace scope.']);
      return;
    }
    try {
      setStreamExtras((prev) => [...prev, `[*] Creating approved operation for ${target}`]);
      let operation = await createOperation(target, 445, 4);
      operation = await approveOperation(operation.id);
      operation = await dispatchOperation(operation.id);
      setStreamExtras((prev) => [
        ...prev,
        `[+] Operation ${operation.id} dispatched with persisted status ${operation.status}.`,
      ]);
      setNewTaskOpen(false);
    } catch (error) {
      setStreamExtras((prev) => [
        ...prev,
        `[!] ${error instanceof Error ? error.message : 'Operation could not be created.'}`,
      ]);
    }
  };

  return (
    <main className="flex-1 p-gutter-md flex flex-col gap-gutter-sm bg-dark-background min-w-0">
      <div>
        <h1 className="font-headline text-headline-lg text-dark-on-surface">Task &amp; Job Manager</h1>
        <p className="font-body text-body-sm text-dark-on-surface-variant">
          Monitor, schedule, and manage background jobs, automated scans, and posture tasks.
        </p>
      </div>

      {/* Summary & Toolbar */}
      <div className="rounded-md bg-dark-surface-container-low border border-dark-outline-variant px-gutter-md py-gutter-sm flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 font-label text-label-md text-dark-on-surface-variant tabular-nums">
          <span>
            Running Records: <strong className="text-success">{runningCount}</strong>
          </span>
          <span className="text-dark-outline-variant" aria-hidden="true">|</span>
          <span>
            Scheduled Tasks: <strong className="text-dark-on-surface">{tasks.length}</strong>
          </span>
          <span className="text-dark-outline-variant" aria-hidden="true">|</span>
          <span>
            Completed Records: <strong className="text-dark-on-surface">{completedCount}</strong>
          </span>
          <span className="text-dark-outline-variant" aria-hidden="true">|</span>
          <span>
            Persisted Operations: <strong className="text-dark-primary">{operations.length}</strong>
          </span>
          <span className="text-dark-outline-variant" aria-hidden="true">|</span>
          <span>
            Queue Status:{' '}
            <strong className={runningCount > 0 ? 'text-success' : 'text-warning'}>
              Persisted operation queue
            </strong>
          </span>
        </div>
        <div className="flex flex-wrap items-center gap-gutter-xs">
          <button
            type="button"
            onClick={() => setNewTaskOpen(true)}
            className="inline-flex items-center gap-1.5 px-gutter-sm py-1 rounded bg-dark-surface-container border border-dark-outline-variant font-label text-label-sm text-dark-on-surface hover:border-dark-primary cursor-pointer whitespace-nowrap shrink-0"
          >
            <CalendarPlus className="w-3.5 h-3.5 text-dark-primary" aria-hidden="true" />
            <span>New Scheduled Task</span>
          </button>
          <button
            type="button"
            onClick={() => {
              pauseAllTasks();
              setStreamExtras((prev) => [...prev, '[DEMO] Local task records updated. No background workers are connected.']);
            }}
            className="inline-flex items-center gap-1.5 px-gutter-sm py-1 rounded bg-dark-surface-container border border-dark-outline-variant font-label text-label-sm text-dark-on-surface hover:border-dark-primary cursor-pointer whitespace-nowrap shrink-0"
          >
            <PauseCircle className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Pause All Jobs</span>
          </button>
          <button
            type="button"
            onClick={() => {
              clearCompletedTasks();
              setStreamExtras((prev) => [...prev, '[DEMO] Completed local task records cleared.']);
            }}
            className="inline-flex items-center gap-1.5 px-gutter-sm py-1 rounded bg-dark-surface-container border border-dark-outline-variant font-label text-label-sm text-dark-on-surface hover:border-dark-primary cursor-pointer whitespace-nowrap shrink-0"
          >
            <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Clear Completed</span>
          </button>
          <Link
            href="/tasks/settings"
            className="inline-flex items-center gap-1.5 px-gutter-sm py-1 rounded bg-dark-surface-container border border-dark-outline-variant font-label text-label-sm text-dark-primary hover:bg-dark-surface-container-high whitespace-nowrap shrink-0"
          >
            <Settings className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Task Settings</span>
          </Link>
        </div>
      </div>

      <div className="grid grid-cols-12 gap-gutter-sm flex-1 min-h-0">
        <div className="col-span-12 xl:col-span-8 flex flex-col gap-gutter-sm min-w-0">
          {/* Task Queue Table */}
          <section className="rounded-md bg-dark-surface-container-low border border-dark-outline-variant overflow-hidden">
            <header className="px-gutter-md py-gutter-sm border-b border-dark-outline-variant flex items-center justify-between gap-2">
              <h2 className="font-headline text-title-sm text-dark-on-surface">
                Active &amp; Scheduled Task Queue
              </h2>
              <span className="font-mono text-mono-sm text-dark-on-surface-variant">
                Click row to inspect · click status to toggle
              </span>
            </header>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-dark-outline-variant font-label text-label-sm text-dark-on-surface-variant bg-dark-surface-container">
                    <th className="p-2">Task ID</th>
                    <th className="p-2">Job Name</th>
                    <th className="p-2">Target / Scope</th>
                    <th className="p-2">Priority</th>
                    <th className="p-2">Progress</th>
                    <th className="p-2">Execution Speed</th>
                    <th className="p-2">Status</th>
                    <th className="p-2">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-dark-outline-variant/60 font-mono text-mono-sm">
                  {tasks.length === 0 ? (
                    <tr>
                      <td colSpan={8} className="p-4 text-center text-dark-on-surface-variant font-body">
                        Queue is empty. Schedule a new task to begin scanning.
                      </td>
                    </tr>
                  ) : (
                    tasks.map((t) => {
                      const selected = selectedTask && t.id === selectedTask.id;
                      const speedLabel = t.status === 'Queued' ? 'Waiting' : '—';
                      return (
                        <tr
                          key={t.id}
                          onClick={() => setSelectedTaskId(t.id)}
                          className={`cursor-pointer transition-colors ${
                            selected
                              ? 'bg-dark-secondary-container/40 shadow-[inset_3px_0_0_var(--nexus-accent-rail)]'
                              : 'hover:bg-dark-surface-container'
                          }`}
                        >
                          <td className={`p-2 tabular-nums ${selected ? 'text-dark-primary font-semibold' : 'text-dark-on-surface-variant'}`}>
                            #{t.id}
                          </td>
                          <td className="p-2 text-dark-on-surface">{t.name}</td>
                          <td className="p-2 text-dark-on-surface-variant whitespace-nowrap">{t.scope}</td>
                          <td className="p-2">
                            <span
                              className={`px-1.5 py-0.5 rounded-sm font-label text-label-sm ${
                                t.priority === 'High'
                                  ? 'bg-dark-error-container text-dark-on-error-container'
                                  : t.priority === 'Medium'
                                  ? 'bg-warning-container text-on-warning-container'
                                  : t.priority === 'Normal'
                                  ? 'bg-success-container text-on-success-container'
                                  : 'bg-dark-surface-container-high text-dark-on-surface-variant'
                              }`}
                            >
                              {t.priority}
                            </span>
                          </td>
                          <td className="p-2 min-w-[120px]">
                            <div className="flex items-center gap-2 tabular-nums">
                              <div className="flex-1 h-1.5 rounded-full bg-dark-surface-container-highest overflow-hidden">
                                <div
                                  className={`h-full transition-all ${
                                    t.progress === 100 ? 'bg-success' : 'bg-dark-primary-container'
                                  }`}
                                  style={{ width: `${t.progress}%` }}
                                />
                              </div>
                              <span className={t.progress === 100 ? 'text-success' : 'text-dark-on-surface'}>
                                {t.progress}%
                              </span>
                            </div>
                          </td>
                          <td className="p-2 text-dark-on-surface-variant whitespace-nowrap tabular-nums">
                            {speedLabel}
                          </td>
                          <td className="p-2">
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                toggleTaskStatus(t.id);
                              }}
                              className={`px-1.5 py-0.5 rounded-sm font-label text-label-sm cursor-pointer whitespace-nowrap ${
                                t.status === 'Running'
                                  ? 'bg-dark-secondary-container text-dark-on-secondary-container'
                                  : t.status === 'Completed'
                                  ? 'bg-success-container text-on-success-container'
                                  : t.status === 'Paused'
                                  ? 'bg-warning-container text-on-warning-container'
                                  : 'bg-dark-surface-container-high text-dark-on-surface-variant'
                              }`}
                            >
                              {t.status}
                            </button>
                          </td>
                          <td className="p-2">
                            <div className="flex items-center gap-1">
                              {t.status !== 'Completed' && (
                                <button
                                  type="button"
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    toggleTaskStatus(t.id);
                                  }}
                                  className="px-1.5 py-0.5 rounded-sm bg-dark-surface-container border border-dark-outline-variant font-label text-[10px] text-dark-on-surface-variant hover:text-dark-primary hover:border-dark-primary cursor-pointer whitespace-nowrap"
                                >
                                  {t.status === 'Running' ? 'Mark paused' : 'Resume task'}
                                </button>
                              )}
                              <button
                                type="button"
                                onClick={(e) => {
                                  e.stopPropagation();
                                  setSelectedTaskId(t.id);
                                  setStreamExtras((prev) => [
                                    ...prev,
                                    `[*] [Task #${t.id}] Inspecting output stream for ${t.name}`,
                                  ]);
                                }}
                                className="px-1.5 py-0.5 rounded-sm bg-dark-surface-container border border-dark-outline-variant font-label text-[10px] text-dark-on-surface-variant hover:text-dark-primary hover:border-dark-primary cursor-pointer whitespace-nowrap"
                              >
                                View
                              </button>
                            </div>
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
          </section>

          {/* Worker Output */}
          <section className="flex-1 min-h-[210px] rounded-md bg-dark-surface-container-low border border-dark-outline-variant flex flex-col overflow-hidden">
            <header className="px-gutter-md py-gutter-xs border-b border-dark-outline-variant flex items-center gap-1.5">
              <Terminal className="w-3.5 h-3.5 text-dark-primary" aria-hidden="true" />
              <span className="font-mono text-mono-md text-dark-on-surface">
                {selectedTask
                  ? `Worker Output — Task #${selectedTask.id} (${selectedTask.name})`
                  : 'Worker Output'}
              </span>
            </header>
            <div className="flex-1 p-gutter-sm bg-dark-surface-container-lowest font-mono text-mono-sm text-dark-on-surface-variant space-y-0.5 overflow-y-auto whitespace-pre">
              {streamExtras.length === 0 && (
                <div className="text-dark-on-surface-variant">No worker output received.</div>
              )}
              {streamExtras.map((line, idx) => (
                <div
                  key={`${idx}-${line.slice(0, 12)}`}
                  className={line.startsWith('[!]') ? 'text-warning' : 'text-dark-primary'}
                >
                  {line}
                </div>
              ))}
            </div>
          </section>
        </div>

        {/* Right Task Inspector */}
        <aside className="col-span-12 xl:col-span-4 rounded-md bg-dark-surface-container-low border border-dark-outline-variant p-gutter-md flex flex-col gap-gutter-md">
          <h2 className="font-headline text-title-sm text-dark-on-surface">
            Task Inspector &amp; Automation Triggers
          </h2>
          {selectedTask ? (
            <>
              <div className="rounded bg-dark-surface-container border border-dark-outline-variant p-gutter-sm space-y-1.5">
                <div className="font-mono text-mono-sm text-dark-primary">
                  Task Details - Job #{selectedTask.id}: {selectedTask.name}
                </div>
                <div className="p-1.5 rounded bg-dark-surface-container-lowest border border-dark-outline-variant font-mono text-mono-sm text-dark-on-surface break-all">
                  {selectedTask.command}
                </div>
                <div className="font-body text-body-sm text-dark-on-surface-variant">
                  Owner: <span className="text-dark-on-surface">Operator (console-rpc)</span>
                </div>
                <div className="font-mono text-mono-sm text-dark-on-surface-variant">
                  Output: workspace.hosts, workspace.services
                </div>
              </div>
              <div className="grid grid-cols-3 gap-gutter-xs font-mono tabular-nums">
                <div className="p-2 rounded bg-dark-surface-container border border-dark-outline-variant">
                  <div className="font-label text-label-sm text-dark-on-surface-variant">IPs Scanned</div>
                  <div className="text-title-sm text-dark-on-surface mt-0.5">{selectedTask.ipsScanned}</div>
                </div>
                <div className="p-2 rounded bg-dark-surface-container border border-dark-outline-variant">
                  <div className="font-label text-label-sm text-dark-on-surface-variant">Ports Found</div>
                  <div className="text-title-sm text-dark-on-surface mt-0.5">{selectedTask.portsFound}</div>
                </div>
                <div className="p-2 rounded bg-dark-surface-container border border-dark-outline-variant">
                  <div className="font-label text-label-sm text-dark-on-surface-variant">Workers</div>
                  <div className="text-title-sm text-dark-on-surface mt-0.5">{selectedTask.workers} workers</div>
                </div>
              </div>
            </>
          ) : (
            <div className="text-body-sm text-dark-on-surface-variant">Select a task to inspect.</div>
          )}

          <div className="flex flex-col gap-2">
            <div className="font-label text-label-md text-dark-on-surface">
              Post-Scan Automation Triggers
            </div>
            {[
              {
                label: 'Auto-run smb_version on port 445 discovery',
                checked: taskSettings.autoRunSmb,
                onToggle: () =>
                  setTaskSettings({ ...taskSettings, autoRunSmb: !taskSettings.autoRunSmb }),
              },
              {
                label: 'Auto-run http_version on port 80/443 discovery',
                checked: taskSettings.autoRunHttp,
                onToggle: () =>
                  setTaskSettings({ ...taskSettings, autoRunHttp: !taskSettings.autoRunHttp }),
              },
              {
                label: 'Pause queue on high RTT latency (>180ms)',
                checked: taskSettings.pauseOnHighRtt,
                onToggle: () =>
                  setTaskSettings({ ...taskSettings, pauseOnHighRtt: !taskSettings.pauseOnHighRtt }),
              },
            ].map((item) => (
              <div key={item.label} className="flex items-center justify-between gap-2 text-body-sm text-dark-on-surface">
                <button
                  type="button"
                  role="switch"
                  aria-checked={item.checked}
                  onClick={item.onToggle}
                  className={`relative inline-flex h-4 w-8 shrink-0 cursor-pointer rounded-full transition-colors items-center px-0.5 ${
                    item.checked ? 'bg-dark-primary-container' : 'bg-dark-surface-container-highest'
                  }`}
                >
                  <span
                    className={`inline-block h-3 w-3 rounded-full transition-transform ${
                      item.checked ? 'bg-dark-on-primary-container translate-x-4' : 'bg-dark-on-surface-variant translate-x-0'
                    }`}
                  />
                </button>
                <span className="flex-1 text-left">{item.label}</span>
              </div>
            ))}
            {triggerSavedMsg && (
              <div className="font-label text-label-sm text-success pt-1">{triggerSavedMsg}</div>
            )}
          </div>

          <button
            type="button"
            onClick={() => {
              setTriggerSavedMsg('Automation preferences saved locally. They are not active until an engine is connected.');
              window.setTimeout(() => setTriggerSavedMsg(null), 3000);
            }}
            className="mt-auto w-full py-2 rounded bg-dark-primary-container text-dark-on-primary-container font-label text-label-sm font-medium hover:brightness-110 cursor-pointer"
          >
            Save Workflow Trigger
          </button>
        </aside>
      </div>

      {/* New Scheduled Task Modal */}
      {newTaskOpen && (
        <div className="fixed inset-0 z-50 bg-black/70 flex items-center justify-center p-4">
          <form
            onSubmit={handleCreateTask}
            className="w-full max-w-md rounded-md bg-dark-surface-container-low border border-dark-outline-variant p-gutter-md flex flex-col gap-gutter-sm shadow-2xl"
          >
            <header className="flex items-center justify-between border-b border-dark-outline-variant pb-2">
              <h3 className="font-headline text-title-sm text-dark-on-surface">New Scheduled Task</h3>
              <button
                type="button"
                onClick={() => setNewTaskOpen(false)}
                className="text-dark-on-surface-variant hover:text-dark-on-surface cursor-pointer"
              >
                <X className="w-4 h-4" aria-hidden="true" />
              </button>
            </header>
            <label className="flex flex-col gap-1">
              <span className="font-label text-label-sm text-dark-on-surface-variant">Module / Job Name</span>
              <input
                type="text"
                value={taskName}
                onChange={(e) => setTaskName(e.target.value)}
                className="rounded bg-dark-surface-container border border-dark-outline-variant px-2.5 py-1.5 font-mono text-mono-sm text-dark-on-surface outline-none focus:border-dark-primary"
              />
            </label>
            <label className="flex flex-col gap-1">
              <span className="font-label text-label-sm text-dark-on-surface-variant">Target Scope</span>
              <input
                type="text"
                value={taskScope}
                onChange={(e) => setTaskScope(e.target.value)}
                className="rounded bg-dark-surface-container border border-dark-outline-variant px-2.5 py-1.5 font-mono text-mono-sm text-dark-on-surface outline-none focus:border-dark-primary"
              />
            </label>
            <label className="flex flex-col gap-1">
              <span className="font-label text-label-sm text-dark-on-surface-variant">Priority</span>
              <select
                value={taskPriority}
                onChange={(e) => setTaskPriority(e.target.value as typeof taskPriority)}
                className="rounded bg-dark-surface-container border border-dark-outline-variant px-2.5 py-1.5 font-label text-label-sm text-dark-on-surface outline-none"
              >
                <option value="High">High</option>
                <option value="Medium">Medium</option>
                <option value="Normal">Normal</option>
                <option value="Low">Low</option>
              </select>
            </label>
            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setNewTaskOpen(false)}
                className="px-3 py-1.5 rounded bg-dark-surface-container border border-dark-outline-variant font-label text-label-sm text-dark-on-surface cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="submit"
                className="px-3 py-1.5 rounded bg-dark-primary-container text-dark-on-primary-container font-label text-label-sm cursor-pointer"
              >
                Queue Job
              </button>
            </div>
          </form>
        </div>
      )}
    </main>
  );
}
