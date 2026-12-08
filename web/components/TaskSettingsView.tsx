'use client';

import React, { useState } from 'react';
import Link from 'next/link';
import {
  ArrowLeft,
  CheckCircle2,
  Cpu,
  RefreshCw,
  Clock,
  Shield,
  SlidersHorizontal,
  X,
} from 'lucide-react';
import { useNexus } from '@/lib/nexus-store';
import { DEFAULT_TASK_SETTINGS, TaskEngineSettings } from '@/lib/nexus-data';

export function TaskSettingsView() {
  const {
    workspace,
    taskSettings,
    setTaskSettings,
    resetTaskSettings,
    clearCompletedTasks,
    pushActivity,
  } = useNexus();

  const [draft, setDraft] = useState<TaskEngineSettings>(taskSettings);
  const [bannerMessage, setBannerMessage] = useState<string | null>(null);

  const handleSave = () => {
    setTaskSettings(draft);
    setBannerMessage('Task engine configuration saved and applied to msfrpcd worker pool.');
    pushActivity({
      tag: '[+]',
      tone: 'success',
      text: `Updated task engine settings (Max jobs: ${draft.maxConcurrentJobs}, Rate: ${draft.packetRateLimit} pkt/s)`,
    });
  };

  const handleReset = () => {
    resetTaskSettings();
    setDraft(DEFAULT_TASK_SETTINGS);
    setBannerMessage('All task settings restored to workspace defaults.');
  };

  const handlePurge = () => {
    clearCompletedTasks();
    setBannerMessage('Archived completed job logs purged from PostgreSQL task history.');
  };

  return (
    <main className="flex-1 p-gutter-md flex flex-col gap-gutter-md bg-dark-background min-w-0">
      {/* Page Header with Contextual Back Navigation */}
      <div className="flex flex-wrap items-center justify-between gap-gutter-sm">
        <div className="flex flex-col gap-1">
          <Link
            href="/tasks"
            className="inline-flex items-center gap-1 font-label text-label-sm text-dark-primary hover:underline w-fit"
          >
            <ArrowLeft className="w-4 h-4" aria-hidden="true" />
            <span>Back to Task &amp; Job Manager</span>
          </Link>
          <h1 className="font-headline text-headline-lg text-dark-on-surface">
            Task &amp; Engine Settings
          </h1>
          <p className="font-body text-body-sm text-dark-on-surface-variant text-pretty">
            Configure worker pool concurrency, safe-mode rate ceilings, retry policies, and post-scan automation defaults.
          </p>
        </div>
        <div className="flex items-center gap-gutter-xs">
          <button
            type="button"
            onClick={handleReset}
            className="px-gutter-sm py-1.5 rounded bg-dark-surface-container border border-dark-outline-variant font-label text-label-sm text-dark-on-surface hover:border-dark-primary cursor-pointer whitespace-nowrap shrink-0"
          >
            Reset to Defaults
          </button>
          <button
            type="button"
            onClick={handleSave}
            className="px-gutter-md py-1.5 rounded bg-dark-primary-container text-dark-on-primary-container font-label text-label-sm font-medium hover:brightness-110 cursor-pointer whitespace-nowrap shrink-0"
          >
            Save Task Settings
          </button>
        </div>
      </div>

      {/* Live Status Feedback Banner */}
      {bannerMessage && (
        <div className="rounded-md bg-success-container border border-success/40 px-gutter-md py-gutter-xs flex items-center justify-between gap-gutter-sm">
          <div className="flex items-center gap-gutter-xs text-on-success-container font-label text-label-md">
            <CheckCircle2 className="w-4 h-4 shrink-0" aria-hidden="true" />
            <span>{bannerMessage}</span>
          </div>
          <button
            type="button"
            aria-label="Dismiss status message"
            onClick={() => setBannerMessage(null)}
            className="text-on-success-container hover:opacity-80 cursor-pointer"
          >
            <X className="w-4 h-4" aria-hidden="true" />
          </button>
        </div>
      )}

      {/* Identity / Engine Summary Strip */}
      <section className="rounded-md bg-dark-surface-container-low border border-dark-outline-variant px-gutter-md py-gutter-sm flex flex-wrap items-center justify-between gap-gutter-md">
        <div className="flex items-center gap-gutter-sm">
          <div className="w-9 h-9 rounded bg-dark-surface-container border border-dark-outline-variant flex items-center justify-center text-dark-primary">
            <SlidersHorizontal className="w-5 h-5" aria-hidden="true" />
          </div>
          <div>
            <div className="font-headline text-title-sm text-dark-on-surface">
              Workspace Task Profile: <span className="font-mono text-dark-primary">{workspace}</span>
            </div>
            <div className="font-mono text-mono-sm text-dark-on-surface-variant">
              RPC Worker Pool v3.0 • PostgreSQL Job Queue • Last synced 2m ago
            </div>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-gutter-md font-mono text-mono-sm tabular-nums">
          <span
            className={`px-2 py-0.5 rounded-sm font-label text-label-sm ${
              draft.enforceSafeMode
                ? 'bg-success-container text-on-success-container'
                : 'bg-warning-container text-on-warning-container'
            }`}
          >
            Safe Mode: {draft.enforceSafeMode ? 'Enforced' : 'Paused'}
          </span>
          <span className="text-dark-on-surface-variant">
            Active Workers: <strong className="text-dark-on-surface">4 / {draft.maxConcurrentJobs}</strong>
          </span>
          <span className="text-dark-on-surface-variant">
            Rate Ceiling: <strong className="text-dark-on-surface">{draft.packetRateLimit} pkt/s</strong>
          </span>
        </div>
      </section>

      {/* Grouped Settings Sections Grid */}
      <div className="grid grid-cols-12 gap-gutter-md">
        {/* Left Column */}
        <div className="col-span-12 xl:col-span-6 flex flex-col gap-gutter-md">
          {/* Worker Pool & Concurrency */}
          <section className="rounded-md bg-dark-surface-container-low border border-dark-outline-variant p-gutter-md flex flex-col gap-gutter-sm">
            <div className="flex items-center justify-between border-b border-dark-outline-variant pb-gutter-xs">
              <div>
                <h2 className="font-headline text-title-sm text-dark-on-surface">
                  Worker Pool &amp; Concurrency
                </h2>
                <p className="font-body text-body-sm text-dark-on-surface-variant">
                  Control parallel job execution limits and per-module threading.
                </p>
              </div>
              <Cpu className="w-5 h-5 text-dark-primary" aria-hidden="true" />
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-gutter-sm">
              <label className="flex flex-col gap-1">
                <span className="font-label text-label-md text-dark-on-surface">Max Concurrent Jobs</span>
                <input
                  type="number"
                  min={1}
                  max={32}
                  value={draft.maxConcurrentJobs}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      maxConcurrentJobs: Math.max(1, Math.min(32, Number(e.target.value) || 8)),
                    })
                  }
                  className="rounded bg-dark-surface-container border border-dark-outline-variant px-gutter-sm py-1.5 font-mono text-mono-sm text-dark-on-surface focus:border-dark-primary outline-none tabular-nums"
                />
                <span className="font-body text-body-sm text-dark-on-surface-variant">
                  Queued jobs wait until a slot opens.
                </span>
              </label>

              <label className="flex flex-col gap-1">
                <span className="font-label text-label-md text-dark-on-surface">
                  Threads Per Scanner Module
                </span>
                <input
                  type="number"
                  min={1}
                  max={64}
                  value={draft.threadsPerModule}
                  onChange={(e) =>
                    setDraft({ ...draft, threadsPerModule: Number(e.target.value) || 16 })
                  }
                  className="rounded bg-dark-surface-container border border-dark-outline-variant px-gutter-sm py-1.5 font-mono text-mono-sm text-dark-on-surface focus:border-dark-primary outline-none tabular-nums"
                />
                <span className="font-body text-body-sm text-dark-on-surface-variant">
                  Default THREADS option for auxiliary modules.
                </span>
              </label>

              <label className="flex flex-col gap-1">
                <span className="font-label text-label-md text-dark-on-surface">
                  Queue Scheduling Policy
                </span>
                <select
                  value={draft.queuePolicy}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      queuePolicy: e.target.value as TaskEngineSettings['queuePolicy'],
                    })
                  }
                  className="rounded bg-dark-surface-container border border-dark-outline-variant px-gutter-sm py-1.5 font-body text-body-sm text-dark-on-surface focus:border-dark-primary outline-none"
                >
                  <option value="priority">Priority-Weighted (High → Low)</option>
                  <option value="fifo">Strict FIFO (First In, First Out)</option>
                  <option value="fair">Fair-Share Per Scope Subnet</option>
                </select>
              </label>

              <label className="flex flex-col gap-1">
                <span className="font-label text-label-md text-dark-on-surface">Worker Memory Cap (MB)</span>
                <input
                  type="number"
                  min={256}
                  max={8192}
                  step={256}
                  value={draft.workerMemoryCapMb}
                  onChange={(e) =>
                    setDraft({ ...draft, workerMemoryCapMb: Number(e.target.value) || 2048 })
                  }
                  className="rounded bg-dark-surface-container border border-dark-outline-variant px-gutter-sm py-1.5 font-mono text-mono-sm text-dark-on-surface focus:border-dark-primary outline-none tabular-nums"
                />
              </label>
            </div>
          </section>

          {/* Safe Mode & Rate-Limiting */}
          <section className="rounded-md bg-dark-surface-container-low border border-dark-outline-variant p-gutter-md flex flex-col gap-gutter-sm">
            <div className="flex items-center justify-between border-b border-dark-outline-variant pb-gutter-xs">
              <div>
                <h2 className="font-headline text-title-sm text-dark-on-surface">
                  Safe Mode &amp; Rate-Limiting
                </h2>
                <p className="font-body text-body-sm text-dark-on-surface-variant">
                  Protect target subnets from saturation during automated diagnostics.
                </p>
              </div>
              <Shield className="w-5 h-5 text-success" aria-hidden="true" />
            </div>

            <div className="flex flex-col gap-gutter-sm">
              <div className="flex items-center justify-between gap-gutter-sm">
                <div>
                  <div className="font-label text-label-md text-dark-on-surface">
                    Enforce Safe Mode Guardrails
                  </div>
                  <div className="font-body text-body-sm text-dark-on-surface-variant">
                    Blocks disruptive modules and caps probe rate automatically.
                  </div>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-checked={draft.enforceSafeMode}
                  aria-label="Enforce Safe Mode Guardrails"
                  onClick={() => setDraft({ ...draft, enforceSafeMode: !draft.enforceSafeMode })}
                  className={`relative inline-flex h-5 w-9 shrink-0 cursor-pointer rounded-full transition-colors items-center px-0.5 ${
                    draft.enforceSafeMode ? 'bg-dark-primary-container' : 'bg-dark-surface-container-highest'
                  }`}
                >
                  <span
                    className={`inline-block h-4 w-4 rounded-full transition-transform ${
                      draft.enforceSafeMode
                        ? 'bg-dark-on-primary-container translate-x-4'
                        : 'bg-dark-on-surface-variant translate-x-0'
                    }`}
                  />
                </button>
              </div>

              <label className="flex flex-col gap-1">
                <div className="flex items-center justify-between">
                  <span className="font-label text-label-md text-dark-on-surface">
                    Packet Rate Ceiling (
                    <span className="font-mono text-dark-primary tabular-nums">
                      {draft.packetRateLimit} pkt/s
                    </span>
                    )
                  </span>
                  <span className="font-mono text-mono-sm text-dark-on-surface-variant tabular-nums">
                    25 — 500 pkt/s
                  </span>
                </div>
                <input
                  type="range"
                  min={25}
                  max={500}
                  step={25}
                  value={draft.packetRateLimit}
                  onChange={(e) =>
                    setDraft({ ...draft, packetRateLimit: Number(e.target.value) })
                  }
                  className="w-full accent-dark-primary-container bg-dark-surface-container rounded outline-none"
                />
              </label>

              <label className="flex flex-col gap-1">
                <span className="font-label text-label-md text-dark-on-surface">
                  Excluded Target CIDRs (Never Scan)
                </span>
                <textarea
                  rows={2}
                  value={draft.excludedCidrs}
                  onChange={(e) => setDraft({ ...draft, excludedCidrs: e.target.value })}
                  className="rounded bg-dark-surface-container border border-dark-outline-variant px-gutter-sm py-1.5 font-mono text-mono-sm text-dark-on-surface focus:border-dark-primary outline-none"
                />
                <span className="font-body text-body-sm text-dark-on-surface-variant">
                  Comma-separated gateways, domain controllers, or out-of-scope ranges.
                </span>
              </label>
            </div>
          </section>
        </div>

        {/* Right Column */}
        <div className="col-span-12 xl:col-span-6 flex flex-col gap-gutter-md">
          {/* Execution, Timeouts & Retries */}
          <section className="rounded-md bg-dark-surface-container-low border border-dark-outline-variant p-gutter-md flex flex-col gap-gutter-sm">
            <div className="flex items-center justify-between border-b border-dark-outline-variant pb-gutter-xs">
              <div>
                <h2 className="font-headline text-title-sm text-dark-on-surface">
                  Execution, Timeouts &amp; Retries
                </h2>
                <p className="font-body text-body-sm text-dark-on-surface-variant">
                  Default lifecycle thresholds for stalled or unreachable tasks.
                </p>
              </div>
              <Clock className="w-5 h-5 text-dark-primary" aria-hidden="true" />
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-gutter-sm">
              <label className="flex flex-col gap-1">
                <span className="font-label text-label-md text-dark-on-surface">Job Timeout (min)</span>
                <input
                  type="number"
                  min={5}
                  max={240}
                  value={draft.jobTimeoutMin}
                  onChange={(e) =>
                    setDraft({ ...draft, jobTimeoutMin: Number(e.target.value) || 45 })
                  }
                  className="rounded bg-dark-surface-container border border-dark-outline-variant px-gutter-sm py-1.5 font-mono text-mono-sm text-dark-on-surface focus:border-dark-primary outline-none tabular-nums"
                />
              </label>

              <label className="flex flex-col gap-1">
                <span className="font-label text-label-md text-dark-on-surface">Max Auto-Retries</span>
                <input
                  type="number"
                  min={0}
                  max={5}
                  value={draft.maxAutoRetries}
                  onChange={(e) =>
                    setDraft({ ...draft, maxAutoRetries: Number(e.target.value) || 0 })
                  }
                  className="rounded bg-dark-surface-container border border-dark-outline-variant px-gutter-sm py-1.5 font-mono text-mono-sm text-dark-on-surface focus:border-dark-primary outline-none tabular-nums"
                />
              </label>

              <label className="flex flex-col gap-1">
                <span className="font-label text-label-md text-dark-on-surface">Backoff Strategy</span>
                <select
                  value={draft.backoffStrategy}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      backoffStrategy: e.target.value as TaskEngineSettings['backoffStrategy'],
                    })
                  }
                  className="rounded bg-dark-surface-container border border-dark-outline-variant px-gutter-sm py-1.5 font-body text-body-sm text-dark-on-surface focus:border-dark-primary outline-none"
                >
                  <option value="exponential">Exponential (15s, 45s)</option>
                  <option value="linear">Linear (30s)</option>
                  <option value="none">Immediate</option>
                </select>
              </label>
            </div>
          </section>

          {/* Post-Scan Automation & Retention */}
          <section className="rounded-md bg-dark-surface-container-low border border-dark-outline-variant p-gutter-md flex flex-col gap-gutter-sm">
            <div className="flex items-center justify-between border-b border-dark-outline-variant pb-gutter-xs">
              <div>
                <h2 className="font-headline text-title-sm text-dark-on-surface">
                  Post-Scan Automation &amp; Retention
                </h2>
                <p className="font-body text-body-sm text-dark-on-surface-variant">
                  Default follow-up triggers and worker stream log retention.
                </p>
              </div>
              <RefreshCw className="w-5 h-5 text-dark-primary" aria-hidden="true" />
            </div>

            <div className="flex flex-col gap-gutter-xs">
              <div className="flex items-center justify-between gap-gutter-sm py-1">
                <span className="font-body text-body-sm text-dark-on-surface">
                  Auto-run <span className="font-mono text-dark-primary">smb_version</span> when TCP/445 is discovered
                </span>
                <button
                  type="button"
                  role="switch"
                  aria-checked={draft.autoRunSmb}
                  aria-label="Auto-run smb_version when TCP 445 is discovered"
                  onClick={() => setDraft({ ...draft, autoRunSmb: !draft.autoRunSmb })}
                  className={`relative inline-flex h-5 w-9 shrink-0 cursor-pointer rounded-full transition-colors items-center px-0.5 ${
                    draft.autoRunSmb ? 'bg-dark-primary-container' : 'bg-dark-surface-container-highest'
                  }`}
                >
                  <span
                    className={`inline-block h-4 w-4 rounded-full transition-transform ${
                      draft.autoRunSmb
                        ? 'bg-dark-on-primary-container translate-x-4'
                        : 'bg-dark-on-surface-variant translate-x-0'
                    }`}
                  />
                </button>
              </div>
              <div className="flex items-center justify-between gap-gutter-sm py-1">
                <span className="font-body text-body-sm text-dark-on-surface">
                  Auto-run <span className="font-mono text-dark-primary">http_version</span> when TCP/80 or 443 is discovered
                </span>
                <button
                  type="button"
                  role="switch"
                  aria-checked={draft.autoRunHttp}
                  aria-label="Auto-run http_version when TCP 80 or 443 is discovered"
                  onClick={() => setDraft({ ...draft, autoRunHttp: !draft.autoRunHttp })}
                  className={`relative inline-flex h-5 w-9 shrink-0 cursor-pointer rounded-full transition-colors items-center px-0.5 ${
                    draft.autoRunHttp ? 'bg-dark-primary-container' : 'bg-dark-surface-container-highest'
                  }`}
                >
                  <span
                    className={`inline-block h-4 w-4 rounded-full transition-transform ${
                      draft.autoRunHttp
                        ? 'bg-dark-on-primary-container translate-x-4'
                        : 'bg-dark-on-surface-variant translate-x-0'
                    }`}
                  />
                </button>
              </div>
              <div className="flex items-center justify-between gap-gutter-sm py-1">
                <span className="font-body text-body-sm text-dark-on-surface">
                  Pause scheduled queue if target RTT exceeds 350ms
                </span>
                <button
                  type="button"
                  role="switch"
                  aria-checked={draft.pauseOnHighRtt}
                  aria-label="Pause scheduled queue if target RTT exceeds 350ms"
                  onClick={() => setDraft({ ...draft, pauseOnHighRtt: !draft.pauseOnHighRtt })}
                  className={`relative inline-flex h-5 w-9 shrink-0 cursor-pointer rounded-full transition-colors items-center px-0.5 ${
                    draft.pauseOnHighRtt ? 'bg-dark-primary-container' : 'bg-dark-surface-container-highest'
                  }`}
                >
                  <span
                    className={`inline-block h-4 w-4 rounded-full transition-transform ${
                      draft.pauseOnHighRtt
                        ? 'bg-dark-on-primary-container translate-x-4'
                        : 'bg-dark-on-surface-variant translate-x-0'
                    }`}
                  />
                </button>
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-gutter-sm pt-1">
              <label className="flex flex-col gap-1">
                <span className="font-label text-label-md text-dark-on-surface">
                  Completed Job Retention
                </span>
                <select
                  value={draft.retentionDays}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      retentionDays: e.target.value as TaskEngineSettings['retentionDays'],
                    })
                  }
                  className="rounded bg-dark-surface-container border border-dark-outline-variant px-gutter-sm py-1.5 font-body text-body-sm text-dark-on-surface outline-none"
                >
                  <option value="7d">7 Days</option>
                  <option value="30d">30 Days (Workspace Default)</option>
                  <option value="90d">90 Days</option>
                </select>
              </label>

              <label className="flex flex-col gap-1">
                <span className="font-label text-label-md text-dark-on-surface">Worker Log Verbosity</span>
                <select
                  value={draft.logVerbosity}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      logVerbosity: e.target.value as TaskEngineSettings['logVerbosity'],
                    })
                  }
                  className="rounded bg-dark-surface-container border border-dark-outline-variant px-gutter-sm py-1.5 font-body text-body-sm text-dark-on-surface outline-none"
                >
                  <option value="info">Standard ([*] / [+] Events)</option>
                  <option value="verbose">Verbose (Include RPC Payloads)</option>
                  <option value="warn">Warnings &amp; Errors Only</option>
                </select>
              </label>
            </div>
          </section>

          {/* Isolated Maintenance / Destructive Actions */}
          <section className="rounded-md bg-dark-surface-container-low border border-dark-error/40 p-gutter-md flex flex-wrap items-center justify-between gap-gutter-sm">
            <div>
              <h2 className="font-headline text-title-sm text-dark-error">Queue Maintenance</h2>
              <p className="font-body text-body-sm text-dark-on-surface-variant">
                Clear archived job logs from PostgreSQL without affecting active sessions.
              </p>
            </div>
            <button
              type="button"
              onClick={handlePurge}
              className="px-gutter-sm py-1.5 rounded bg-dark-error-container text-dark-on-error-container font-label text-label-sm hover:opacity-90 cursor-pointer"
            >
              Purge Completed History
            </button>
          </section>
        </div>
      </div>
    </main>
  );
}
