'use client';

import React, { useEffect, useMemo, useState } from 'react';
import { Braces, CheckCircle2, Eye, EyeOff, FileDown, FileText, X } from 'lucide-react';
import { motion } from 'motion/react';
import { useNexus } from '@/lib/nexus-store';
import {
  buildSecurityOpsReport,
  downloadJsonReport,
  downloadPdfReport,
  getReportFilename,
  type ReportExportOptions,
} from '@/lib/report-exporter';

interface ExportReportModalProps {
  onClose: () => void;
  defaultOnlyActiveSessions?: boolean;
  onExported?: (format: 'pdf' | 'json', filename: string) => void;
}

export function ExportReportModal({
  onClose,
  defaultOnlyActiveSessions = true,
  onExported,
}: ExportReportModalProps) {
  const {
    workspace,
    safeMode,
    cpuPercent,
    ramGb,
    hosts,
    sessions,
    credentials,
    tasks,
    activityLog,
    pushActivity,
  } = useNexus();

  const [format, setFormat] = useState<'pdf' | 'json'>('pdf');
  const [onlyActiveSessions, setOnlyActiveSessions] = useState<boolean>(defaultOnlyActiveSessions);
  const [includeHosts, setIncludeHosts] = useState<boolean>(true);
  const [includeCredentials, setIncludeCredentials] = useState<boolean>(true);
  const [includeTasks, setIncludeTasks] = useState<boolean>(true);
  const [includeActivity, setIncludeActivity] = useState<boolean>(true);
  const [showJsonPreview, setShowJsonPreview] = useState<boolean>(false);
  const [exportedFile, setExportedFile] = useState<string | null>(null);

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        onClose();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [onClose]);

  const options: ReportExportOptions = useMemo(
    () => ({
      includeHosts,
      includeCredentials,
      includeTasks,
      includeActivity,
      onlyActiveSessions,
    }),
    [includeHosts, includeCredentials, includeTasks, includeActivity, onlyActiveSessions]
  );

  const activeSessionCount = useMemo(
    () => sessions.filter((s) => s.status !== 'Closed').length,
    [sessions]
  );
  const exportedSessionCount = onlyActiveSessions ? activeSessionCount : sessions.length;

  const previewReport = useMemo(
    () =>
      buildSecurityOpsReport(
        {
          workspace,
          safeMode,
          cpuPercent,
          ramGb,
          hosts,
          sessions,
          credentials,
          tasks,
          activityLog,
        },
        options
      ),
    [workspace, safeMode, cpuPercent, ramGb, hosts, sessions, credentials, tasks, activityLog, options]
  );

  const filename = getReportFilename(workspace, format);

  const handleDownload = () => {
    const freshReport = buildSecurityOpsReport(
      {
        workspace,
        safeMode,
        cpuPercent,
        ramGb,
        hosts,
        sessions,
        credentials,
        tasks,
        activityLog,
      },
      options
    );
    const outName = getReportFilename(workspace, format);

    if (format === 'pdf') {
      downloadPdfReport(freshReport, outName);
    } else {
      downloadJsonReport(freshReport, outName);
    }

    pushActivity({
      tag: '[+]',
      tone: 'success',
      text: `Exported ${format.toUpperCase()} security operations report (${outName})`,
    });
    onExported?.(format, outName);
    setExportedFile(outName);
  };

  return (
    <div
      className="fixed inset-0 z-50 bg-black/70 backdrop-blur-[2px] flex items-center justify-center p-gutter-md"
      role="dialog"
      aria-modal="true"
      aria-labelledby="export-report-title"
      onClick={onClose}
    >
      <motion.div
        initial={{ opacity: 0, scale: 0.98 }}
        animate={{ opacity: 1, scale: 1 }}
        transition={{ duration: 0.16, ease: 'easeOut' }}
        onClick={(e) => e.stopPropagation()}
        className="w-full max-w-2xl rounded-md bg-dark-surface-container-low border border-dark-outline-variant shadow-2xl overflow-hidden flex flex-col max-h-[90vh]"
      >
        {/* Header */}
        <header className="px-gutter-lg py-gutter-md border-b border-dark-outline-variant bg-dark-surface-container flex items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 min-w-0">
            <div className="w-8 h-8 rounded bg-dark-secondary-container flex items-center justify-center shrink-0">
              <FileDown className="w-4 h-4 text-dark-primary" aria-hidden="true" />
            </div>
            <div className="min-w-0">
              <h2
                id="export-report-title"
                className="font-headline text-title-md text-dark-on-surface truncate"
              >
                Export Security Operations Report
              </h2>
              <p className="font-mono text-mono-sm text-dark-on-surface-variant truncate">
                Workspace: {workspace} · Safe Mode: {safeMode ? 'Active' : 'Paused'}
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close export modal"
            className="p-1.5 rounded hover:bg-dark-surface-container-high text-dark-on-surface-variant hover:text-dark-on-surface transition-colors cursor-pointer shrink-0"
          >
            <X className="w-4 h-4" aria-hidden="true" />
          </button>
        </header>

        {/* Body */}
        <div className="p-gutter-lg overflow-y-auto flex flex-col gap-gutter-md">
          {/* Format Selection */}
          <div className="flex flex-col gap-gutter-xs">
            <span className="font-label text-label-md text-dark-on-surface">Output Format</span>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-gutter-sm">
              <button
                type="button"
                onClick={() => {
                  setFormat('pdf');
                  setExportedFile(null);
                }}
                className={`p-gutter-sm rounded border text-left transition-colors cursor-pointer flex items-start gap-2.5 ${
                  format === 'pdf'
                    ? 'bg-dark-secondary-container/40 border-dark-primary text-dark-on-surface'
                    : 'bg-dark-surface-container border-dark-outline-variant text-dark-on-surface-variant hover:border-dark-outline'
                }`}
              >
                <FileText
                  className={`w-4 h-4 mt-0.5 shrink-0 ${
                    format === 'pdf' ? 'text-dark-primary' : 'text-dark-on-surface-variant'
                  }`}
                  aria-hidden="true"
                />
                <div className="min-w-0">
                  <div className="font-label text-label-md text-dark-on-surface whitespace-nowrap">
                    Formatted PDF Report (.pdf)
                  </div>
                  <div className="font-body text-body-sm text-dark-on-surface-variant">
                    Executive KPI summary, session tables &amp; paginated audit layout
                  </div>
                </div>
              </button>

              <button
                type="button"
                onClick={() => {
                  setFormat('json');
                  setExportedFile(null);
                }}
                className={`p-gutter-sm rounded border text-left transition-colors cursor-pointer flex items-start gap-2.5 ${
                  format === 'json'
                    ? 'bg-dark-secondary-container/40 border-dark-primary text-dark-on-surface'
                    : 'bg-dark-surface-container border-dark-outline-variant text-dark-on-surface-variant hover:border-dark-outline'
                }`}
              >
                <Braces
                  className={`w-4 h-4 mt-0.5 shrink-0 ${
                    format === 'json' ? 'text-dark-primary' : 'text-dark-on-surface-variant'
                  }`}
                  aria-hidden="true"
                />
                <div className="min-w-0">
                  <div className="font-label text-label-md text-dark-on-surface whitespace-nowrap">
                    Structured JSON (.json)
                  </div>
                  <div className="font-body text-body-sm text-dark-on-surface-variant">
                    Machine-readable operations snapshot for SIEM or pipeline ingest
                  </div>
                </div>
              </button>
            </div>
          </div>

          {/* Scope & Included Sections */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-gutter-md">
            <div className="rounded bg-dark-surface-container border border-dark-outline-variant p-gutter-sm flex flex-col gap-2">
              <div className="font-label text-label-md text-dark-on-surface">Session Scope</div>
              <label className="flex items-start gap-2 cursor-pointer font-body text-body-sm text-dark-on-surface">
                <input
                  type="radio"
                  name="session-scope"
                  checked={onlyActiveSessions}
                  onChange={() => {
                    setOnlyActiveSessions(true);
                    setExportedFile(null);
                  }}
                  className="mt-1 accent-dark-primary-container"
                />
                <span>
                  Active &amp; idle sessions only{' '}
                  <span className="font-mono text-mono-sm text-success tabular-nums">
                    ({activeSessionCount})
                  </span>
                </span>
              </label>
              <label className="flex items-start gap-2 cursor-pointer font-body text-body-sm text-dark-on-surface">
                <input
                  type="radio"
                  name="session-scope"
                  checked={!onlyActiveSessions}
                  onChange={() => {
                    setOnlyActiveSessions(false);
                    setExportedFile(null);
                  }}
                  className="mt-1 accent-dark-primary-container"
                />
                <span>
                  All workspace sessions incl. closed{' '}
                  <span className="font-mono text-mono-sm text-dark-on-surface-variant tabular-nums">
                    ({sessions.length})
                  </span>
                </span>
              </label>
            </div>

            <div className="rounded bg-dark-surface-container border border-dark-outline-variant p-gutter-sm flex flex-col gap-1.5">
              <div className="font-label text-label-md text-dark-on-surface">Included Sections</div>
              {[
                {
                  label: `Discovered Hosts & Services (${hosts.length})`,
                  checked: includeHosts,
                  onChange: setIncludeHosts,
                },
                {
                  label: `Credentials & Loot Summary (${credentials.length})`,
                  checked: includeCredentials,
                  onChange: setIncludeCredentials,
                },
                {
                  label: `Background Tasks & Scans (${tasks.length})`,
                  checked: includeTasks,
                  onChange: setIncludeTasks,
                },
                {
                  label: `Recent Activity Log (${activityLog.length})`,
                  checked: includeActivity,
                  onChange: setIncludeActivity,
                },
              ].map((item) => (
                <label
                  key={item.label}
                  className="flex items-center gap-2 cursor-pointer font-body text-body-sm text-dark-on-surface"
                >
                  <input
                    type="checkbox"
                    checked={item.checked}
                    onChange={(e) => {
                      item.onChange(e.target.checked);
                      setExportedFile(null);
                    }}
                    className="rounded accent-dark-primary-container"
                  />
                  <span className="tabular-nums">{item.label}</span>
                </label>
              ))}
            </div>
          </div>

          {/* Summary Bar + Optional JSON Preview */}
          <div className="rounded bg-dark-surface-container-lowest border border-dark-outline-variant p-gutter-sm flex flex-col gap-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="font-mono text-mono-sm text-dark-on-surface-variant tabular-nums">
                Target file: <span className="text-dark-primary">{filename}</span>
              </div>
              <button
                type="button"
                onClick={() => setShowJsonPreview((v) => !v)}
                className="inline-flex items-center gap-1.5 px-2 py-1 rounded bg-dark-surface-container border border-dark-outline-variant font-label text-label-sm text-dark-on-surface-variant hover:text-dark-primary hover:border-dark-primary transition-colors cursor-pointer whitespace-nowrap shrink-0"
              >
                {showJsonPreview ? (
                  <>
                    <EyeOff className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Hide Payload Preview</span>
                  </>
                ) : (
                  <>
                    <Eye className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Inspect Payload</span>
                  </>
                )}
              </button>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 pt-1 border-t border-dark-outline-variant/60 font-mono text-mono-sm tabular-nums">
              <div>
                <div className="text-dark-on-surface-variant">Sessions</div>
                <div className="text-dark-on-surface font-medium">{exportedSessionCount} exported</div>
              </div>
              <div>
                <div className="text-dark-on-surface-variant">Hosts</div>
                <div className="text-dark-on-surface font-medium">
                  {includeHosts ? `${hosts.length} entries` : 'Omitted'}
                </div>
              </div>
              <div>
                <div className="text-dark-on-surface-variant">Credentials</div>
                <div className="text-dark-on-surface font-medium">
                  {includeCredentials ? `${credentials.length} masked` : 'Omitted'}
                </div>
              </div>
              <div>
                <div className="text-dark-on-surface-variant">Tasks / Logs</div>
                <div className="text-dark-on-surface font-medium">
                  {includeTasks ? tasks.length : 0} / {includeActivity ? activityLog.length : 0}
                </div>
              </div>
            </div>

            {showJsonPreview && (
              <pre className="mt-1 max-h-48 overflow-auto rounded bg-dark-background border border-dark-outline-variant p-2 font-mono text-[11px] leading-relaxed text-dark-on-surface-variant">
                {JSON.stringify(previewReport, null, 2)}
              </pre>
            )}
          </div>

          {/* Inline Export Confirmation */}
          {exportedFile && (
            <div className="rounded bg-success-container/30 border border-success/50 px-gutter-sm py-2 flex items-center gap-2 text-success font-body text-body-sm">
              <CheckCircle2 className="w-4 h-4 shrink-0" aria-hidden="true" />
              <span>
                Report generated and downloaded as{' '}
                <strong className="font-mono text-mono-sm">{exportedFile}</strong>.
              </span>
            </div>
          )}
        </div>

        {/* Footer Actions */}
        <footer className="px-gutter-lg py-gutter-sm border-t border-dark-outline-variant bg-dark-surface-container flex items-center justify-end gap-gutter-xs">
          <button
            type="button"
            onClick={onClose}
            className="px-gutter-md py-1.5 rounded bg-dark-surface-container-high border border-dark-outline-variant font-label text-label-md text-dark-on-surface hover:border-dark-outline cursor-pointer whitespace-nowrap shrink-0"
          >
            Close
          </button>
          <button
            type="button"
            onClick={handleDownload}
            className="inline-flex items-center gap-1.5 px-gutter-md py-1.5 rounded bg-dark-primary-container text-dark-on-primary-container font-label text-label-md font-medium hover:brightness-110 transition-all cursor-pointer whitespace-nowrap shrink-0"
          >
            <FileDown className="w-4 h-4" aria-hidden="true" />
            <span>Download {format.toUpperCase()} Report</span>
          </button>
        </footer>
      </motion.div>
    </div>
  );
}
