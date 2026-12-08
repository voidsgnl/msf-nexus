'use client';

import React, { useEffect, useMemo, useState } from 'react';
import { useRouter } from 'next/navigation';
import {
  AlertTriangle,
  ArrowUpRight,
  Check,
  CheckCircle2,
  Copy,
  ExternalLink,
  Layers,
  Plus,
  Shield,
  ShieldAlert,
  Tag,
  Wrench,
  X,
} from 'lucide-react';
import { motion } from 'motion/react';
import type { TargetHost, ThreatCveEntry, ThreatSeverity } from '@/lib/nexus-data';
import { useNexus } from '@/lib/nexus-store';

interface CveDetailModalProps {
  cve: ThreatCveEntry;
  onClose: () => void;
}

type ModalTab = 'all' | 'cvss' | 'remediation' | 'patches';

interface ParsedCvssMetric {
  key: string;
  label: string;
  code: string;
  valueLabel: string;
  riskTone: 'high' | 'medium' | 'low';
  explanation: string;
}

const CVSS_METRIC_MAP: Record<
  string,
  {
    label: string;
    values: Record<string, { valueLabel: string; riskTone: 'high' | 'medium' | 'low'; explanation: string }>;
  }
> = {
  AV: {
    label: 'Attack Vector',
    values: {
      N: {
        valueLabel: 'Network (AV:N)',
        riskTone: 'high',
        explanation: 'Remotely exploitable across OSI Layer 3/4 networks without local or physical access.',
      },
      A: {
        valueLabel: 'Adjacent (AV:A)',
        riskTone: 'medium',
        explanation: 'Requires shared broadcast domain, VLAN, or adjacent physical network link.',
      },
      L: {
        valueLabel: 'Local (AV:L)',
        riskTone: 'low',
        explanation: 'Requires local shell access, authenticated session, or local file interaction.',
      },
      P: {
        valueLabel: 'Physical (AV:P)',
        riskTone: 'low',
        explanation: 'Requires direct physical hardware interaction or console access.',
      },
    },
  },
  AC: {
    label: 'Attack Complexity',
    values: {
      L: {
        valueLabel: 'Low (AC:L)',
        riskTone: 'high',
        explanation: 'No specialized preconditions or race conditions required; reliably repeatable.',
      },
      H: {
        valueLabel: 'High (AC:H)',
        riskTone: 'medium',
        explanation: 'Exploitation depends on target-specific timing, race conditions, or non-default configuration.',
      },
    },
  },
  PR: {
    label: 'Privileges Required',
    values: {
      N: {
        valueLabel: 'None (PR:N)',
        riskTone: 'high',
        explanation: 'Pre-authentication exposure; attacker needs zero credentials prior to exploitation.',
      },
      L: {
        valueLabel: 'Low (PR:L)',
        riskTone: 'medium',
        explanation: 'Requires basic user-level credentials or unprivileged account permissions.',
      },
      H: {
        valueLabel: 'High (PR:H)',
        riskTone: 'low',
        explanation: 'Requires administrative or elevated service account privileges.',
      },
    },
  },
  UI: {
    label: 'User Interaction',
    values: {
      N: {
        valueLabel: 'None (UI:N)',
        riskTone: 'high',
        explanation: 'Zero-click trigger; succeeds purely via network service interaction.',
      },
      R: {
        valueLabel: 'Required (UI:R)',
        riskTone: 'medium',
        explanation: 'Requires a user to open a crafted file, link, or prompt.',
      },
    },
  },
  S: {
    label: 'Scope',
    values: {
      C: {
        valueLabel: 'Changed (S:C)',
        riskTone: 'high',
        explanation: 'Impacts resources or security authorities beyond the vulnerable component boundary.',
      },
      U: {
        valueLabel: 'Unchanged (S:U)',
        riskTone: 'medium',
        explanation: 'Impact stays contained within the vulnerable component or host boundary.',
      },
    },
  },
  C: {
    label: 'Confidentiality',
    values: {
      H: {
        valueLabel: 'High (C:H)',
        riskTone: 'high',
        explanation: 'Total disclosure of restricted host memory, secrets, or stored credentials.',
      },
      L: {
        valueLabel: 'Low (C:L)',
        riskTone: 'medium',
        explanation: 'Partial or constrained information disclosure without full data read access.',
      },
      N: {
        valueLabel: 'None (C:N)',
        riskTone: 'low',
        explanation: 'No direct confidentiality loss.',
      },
    },
  },
  I: {
    label: 'Integrity',
    values: {
      H: {
        valueLabel: 'High (I:H)',
        riskTone: 'high',
        explanation: 'Arbitrary file write, code execution, or full modification of protected system state.',
      },
      L: {
        valueLabel: 'Low (I:L)',
        riskTone: 'medium',
        explanation: 'Limited ability to tamper with specific non-critical data.',
      },
      N: {
        valueLabel: 'None (I:N)',
        riskTone: 'low',
        explanation: 'No integrity modification.',
      },
    },
  },
  A: {
    label: 'Availability',
    values: {
      H: {
        valueLabel: 'High (A:H)',
        riskTone: 'high',
        explanation: 'Sustained service crash, daemon hang, or full host denial of service.',
      },
      L: {
        valueLabel: 'Low (A:L)',
        riskTone: 'medium',
        explanation: 'Degraded throughput or intermittent service disruption.',
      },
      N: {
        valueLabel: 'None (A:N)',
        riskTone: 'low',
        explanation: 'No availability impact.',
      },
    },
  },
};

function parseCvssVector(vector: string): ParsedCvssMetric[] {
  const parts = vector.split('/').filter((segment) => segment.includes(':') && !segment.startsWith('CVSS'));
  const parsed: ParsedCvssMetric[] = [];
  for (const part of parts) {
    const [key, code] = part.split(':');
    const def = CVSS_METRIC_MAP[key];
    if (!def) continue;
    const val = def.values[code];
    if (!val) continue;
    parsed.push({
      key,
      label: def.label,
      code: `${key}:${code}`,
      valueLabel: val.valueLabel,
      riskTone: val.riskTone,
      explanation: val.explanation,
    });
  }
  return parsed;
}

function severityTagClass(severity: ThreatSeverity): string {
  switch (severity) {
    case 'Critical':
      return 'bg-dark-error-container text-dark-on-error-container';
    case 'High':
      return 'bg-warning-container text-on-warning-container';
    case 'Medium':
      return 'bg-dark-secondary-container text-dark-on-secondary-container';
    case 'Low':
      return 'bg-dark-surface-container border border-dark-outline-variant text-dark-on-surface-variant';
  }
}

function matchesHostService(host: TargetHost, service?: string): boolean {
  if (!service) return false;
  const hay = `${host.banners} ${host.ports.join(' ')}`.toLowerCase();
  if (service === 'SMB') return hay.includes('445') || hay.includes('smb');
  if (service === 'HTTP') return hay.includes('80') || hay.includes('443') || hay.includes('http');
  if (service === 'SSH') return hay.includes('22') || hay.includes('ssh');
  if (service === 'RDP') return hay.includes('3389') || hay.includes('rdp');
  return false;
}

export function CveDetailModal({ cve, onClose }: CveDetailModalProps) {
  const router = useRouter();
  const { hosts, pushActivity, threatTags, addThreatTag, removeThreatTag } = useNexus();

  const [activeTab, setActiveTab] = useState<ModalTab>('all');
  const [selectedMetricKey, setSelectedMetricKey] = useState<string>('AV');
  const [copiedTarget, setCopiedTarget] = useState<'vector' | 'remediation' | null>(null);
  const [tagInput, setTagInput] = useState<string>('');

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        onClose();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [onClose]);

  const metrics = useMemo(() => parseCvssVector(cve.cvssVector), [cve.cvssVector]);

  const selectedMetric = useMemo(
    () => metrics.find((m) => m.key === selectedMetricKey) ?? metrics[0] ?? null,
    [metrics, selectedMetricKey]
  );

  const matchingHosts = useMemo(
    () => hosts.filter((h) => matchesHostService(h, cve.correlatedService)),
    [hosts, cve.correlatedService]
  );

  const handleCopy = (kind: 'vector' | 'remediation', value: string) => {
    if (typeof navigator !== 'undefined' && navigator.clipboard) {
      navigator.clipboard.writeText(value).catch(() => {});
    }
    setCopiedTarget(kind);
    window.setTimeout(() => setCopiedTarget((prev) => (prev === kind ? null : prev)), 1500);
  };

  const handleCorrelateAction = () => {
    pushActivity({
      tag: matchingHosts.length > 0 ? '[!]' : '[*]',
      tone: matchingHosts.length > 0 ? 'warning' : 'primary',
      text: `Correlated ${cve.cve} (${cve.cvssVector}) — ${matchingHosts.length} matching workspace host(s)`,
    });
    onClose();
    router.push('/vulnerabilities');
  };

  const showCvss = activeTab === 'all' || activeTab === 'cvss';
  const showRemediation = activeTab === 'all' || activeTab === 'remediation';
  const showPatches = activeTab === 'all' || activeTab === 'patches';

  return (
    <div
      className="fixed inset-0 z-50 bg-black/70 backdrop-blur-[2px] flex items-center justify-center p-gutter-md"
      role="dialog"
      aria-modal="true"
      aria-labelledby="cve-detail-modal-title"
      onClick={onClose}
    >
      <motion.div
        initial={{ opacity: 0, scale: 0.98 }}
        animate={{ opacity: 1, scale: 1 }}
        transition={{ duration: 0.16, ease: 'easeOut' }}
        onClick={(e) => e.stopPropagation()}
        className="w-full max-w-3xl rounded-md bg-dark-surface-container-low border border-dark-outline-variant shadow-2xl overflow-hidden flex flex-col max-h-[90vh]"
      >
        {/* Header */}
        <header className="px-gutter-lg py-gutter-md border-b border-dark-outline-variant bg-dark-surface-container flex items-start justify-between gap-3 shrink-0">
          <div className="flex items-start gap-3 min-w-0">
            <div className="w-9 h-9 rounded bg-dark-error-container/50 border border-dark-error/40 flex items-center justify-center shrink-0 mt-0.5">
              <ShieldAlert className="w-4 h-4 text-dark-error" aria-hidden="true" />
            </div>
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-mono text-title-md font-bold text-dark-primary tabular-nums">
                  {cve.cve}
                </span>
                <span
                  className={`px-1.5 py-0.5 rounded-sm font-label text-label-sm ${severityTagClass(
                    cve.severity
                  )}`}
                >
                  {cve.severity}
                </span>
                <span className="font-mono text-mono-sm text-dark-on-surface-variant tabular-nums">
                  CVSS {cve.cvss} · EPSS {cve.epss}
                  {cve.kevListed ? ' · CISA KEV' : ''}
                  {cve.ransomwareUse === 'Known' ? ' · Known Ransomware' : ''}
                </span>
              </div>
              <h2
                id="cve-detail-modal-title"
                className="font-headline text-title-md text-dark-on-surface mt-1"
              >
                {cve.title}
              </h2>
              <p className="font-body text-body-sm text-dark-on-surface-variant mt-0.5">
                {cve.vendor} · {cve.cwe} · Published {cve.published}
                {cve.dueDate ? ` · Remediation Due ${cve.dueDate}` : ''}
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={onClose}
            aria-label="Close CVE advisory modal"
            className="p-1.5 rounded hover:bg-dark-surface-container-high text-dark-on-surface-variant hover:text-dark-on-surface transition-colors cursor-pointer shrink-0"
          >
            <X className="w-4 h-4" aria-hidden="true" />
          </button>
        </header>

        {/* Interactive Focus Bar */}
        <div className="px-gutter-lg py-2 bg-dark-surface border-b border-dark-outline-variant flex flex-wrap items-center justify-between gap-2 shrink-0">
          <div className="flex items-center p-0.5 rounded bg-dark-surface-container border border-dark-outline-variant">
            {(
              [
                { id: 'all', label: 'All Details' },
                { id: 'cvss', label: 'CVSS Vector' },
                { id: 'remediation', label: 'Remediation' },
                { id: 'patches', label: `Vendor Patches (${cve.affectedPatches.length})` },
              ] as const
            ).map((tabItem) => (
              <button
                key={tabItem.id}
                type="button"
                onClick={() => setActiveTab(tabItem.id)}
                className={`px-2.5 py-1 rounded-sm font-label text-label-sm transition-colors cursor-pointer whitespace-nowrap shrink-0 tabular-nums ${
                  activeTab === tabItem.id
                    ? 'bg-dark-secondary-container text-dark-primary'
                    : 'text-dark-on-surface-variant hover:text-dark-on-surface'
                }`}
              >
                {tabItem.label}
              </button>
            ))}
          </div>

          <div className="flex items-center gap-3 text-label-sm font-label">
            <a
              href={`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve.cve)}`}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1 text-dark-primary hover:underline whitespace-nowrap"
            >
              <span>NVD Record</span>
              <ExternalLink className="w-3 h-3" aria-hidden="true" />
            </a>
            <a
              href={`https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=${encodeURIComponent(
                cve.cve
              )}`}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1 text-dark-on-surface-variant hover:text-dark-primary hover:underline whitespace-nowrap"
            >
              <span>CISA KEV</span>
              <ExternalLink className="w-3 h-3" aria-hidden="true" />
            </a>
          </div>
        </div>

        {/* Scrollable Content */}
        <div className="p-gutter-lg overflow-y-auto flex flex-col gap-gutter-md">
          {/* Technical Advisory Summary + Workspace Exposure Match */}
          <div className="flex flex-col gap-2">
            <p className="font-body text-body-md text-dark-on-surface leading-relaxed">
              {cve.description}
            </p>
            {matchingHosts.length > 0 && (
              <div className="rounded bg-dark-error-container/25 border border-dark-error/40 px-3 py-2 flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 min-w-0">
                  <AlertTriangle className="w-4 h-4 text-dark-error shrink-0" aria-hidden="true" />
                  <span className="font-body text-body-sm text-dark-on-surface">
                    Potential {cve.correlatedService} exposure on{' '}
                    <span className="font-mono font-semibold text-dark-on-surface">
                      {matchingHosts.map((h) => `${h.ip} (${h.hostname})`).join(', ')}
                    </span>
                  </span>
                </div>
                <span className="font-mono text-mono-sm text-dark-error tabular-nums shrink-0">
                  {matchingHosts.length} host{matchingHosts.length === 1 ? '' : 's'} matched
                </span>
              </div>
            )}

            {/* Triage Tags Bar */}
            <div className="rounded bg-dark-surface-container border border-dark-outline-variant px-3 py-2 flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="inline-flex items-center gap-1 font-label text-label-sm text-dark-on-surface-variant mr-1">
                  <Tag className="w-3.5 h-3.5 text-dark-primary" aria-hidden="true" />
                  <span>Triage Tags:</span>
                </span>
                {(threatTags[cve.cve] ?? []).length === 0 ? (
                  <span className="font-body text-body-sm text-dark-on-surface-variant">
                    None assigned
                  </span>
                ) : (
                  (threatTags[cve.cve] ?? []).map((tag) => (
                    <span
                      key={tag}
                      className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-dark-secondary-container border border-dark-primary/30 font-mono text-mono-sm text-dark-on-secondary-container"
                    >
                      <span>#{tag}</span>
                      <button
                        type="button"
                        aria-label={`Remove tag ${tag}`}
                        onClick={() => removeThreatTag(cve.cve, tag)}
                        className="hover:text-dark-error cursor-pointer"
                      >
                        <X className="w-3 h-3" aria-hidden="true" />
                      </button>
                    </span>
                  ))
                )}
              </div>

              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  if (!tagInput.trim()) return;
                  addThreatTag(cve.cve, tagInput);
                  setTagInput('');
                }}
                className="flex items-center gap-1.5"
              >
                <input
                  type="text"
                  value={tagInput}
                  onChange={(e) => setTagInput(e.target.value)}
                  placeholder="Add triage tag..."
                  className="w-36 px-2 py-1 rounded bg-dark-surface-container-lowest border border-dark-outline-variant font-mono text-mono-sm text-dark-on-surface focus:border-dark-primary outline-none"
                />
                <button
                  type="submit"
                  disabled={!tagInput.trim()}
                  className="inline-flex items-center gap-1 px-2 py-1 rounded bg-dark-primary-container text-dark-on-primary-container font-label text-label-sm font-medium disabled:opacity-50 cursor-pointer"
                >
                  <Plus className="w-3 h-3" aria-hidden="true" />
                  <span>Add</span>
                </button>
              </form>
            </div>
          </div>

          {/* 1. In-Depth CVSS v3.1 Vector Breakdown */}
          {showCvss && (
            <section
              aria-label="CVSS Vector Breakdown"
              className="rounded bg-dark-surface-container-lowest border border-dark-outline-variant p-gutter-md flex flex-col gap-gutter-sm"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Layers className="w-4 h-4 text-dark-primary shrink-0" aria-hidden="true" />
                  <h3 className="font-headline text-title-sm text-dark-on-surface">
                    CVSS v3.1 Vector Breakdown
                  </h3>
                </div>
                <div className="flex items-center gap-2">
                  <code className="px-2 py-0.5 rounded bg-dark-surface-container border border-dark-outline-variant font-mono text-mono-sm text-dark-primary">
                    {cve.cvssVector}
                  </code>
                  <button
                    type="button"
                    onClick={() => handleCopy('vector', cve.cvssVector)}
                    className="inline-flex items-center gap-1 px-2 py-1 rounded bg-dark-surface-container border border-dark-outline-variant font-label text-label-sm text-dark-on-surface hover:border-dark-primary transition-colors cursor-pointer whitespace-nowrap shrink-0"
                  >
                    {copiedTarget === 'vector' ? (
                      <>
                        <Check className="w-3.5 h-3.5 text-success" aria-hidden="true" />
                        <span>Copied</span>
                      </>
                    ) : (
                      <>
                        <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                        <span>Copy Vector</span>
                      </>
                    )}
                  </button>
                </div>
              </div>

              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
                {metrics.map((m) => {
                  const isSelected = selectedMetric?.key === m.key;
                  const toneBorder =
                    m.riskTone === 'high'
                      ? 'text-dark-error'
                      : m.riskTone === 'medium'
                      ? 'text-warning'
                      : 'text-dark-on-surface-variant';
                  return (
                    <button
                      key={m.key}
                      type="button"
                      onClick={() => setSelectedMetricKey(m.key)}
                      aria-pressed={isSelected}
                      className={`p-2 rounded border text-left transition-colors cursor-pointer ${
                        isSelected
                          ? 'bg-dark-secondary-container/50 border-dark-primary'
                          : 'bg-dark-surface-container border-dark-outline-variant hover:border-dark-primary/50'
                      }`}
                    >
                      <div className="font-label text-label-sm text-dark-on-surface-variant truncate">
                        {m.label}
                      </div>
                      <div className={`font-mono text-mono-sm font-semibold mt-0.5 truncate ${toneBorder}`}>
                        {m.valueLabel}
                      </div>
                    </button>
                  );
                })}
              </div>

              {selectedMetric && (
                <div className="rounded bg-dark-surface-container border border-dark-outline-variant px-3 py-2 flex items-start justify-between gap-2">
                  <div className="font-body text-body-sm text-dark-on-surface">
                    <span className="font-mono font-semibold text-dark-primary mr-2">
                      {selectedMetric.code}
                    </span>
                    <span className="font-medium text-dark-on-surface">
                      {selectedMetric.label}:
                    </span>{' '}
                    <span className="text-dark-on-surface-variant">
                      {selectedMetric.explanation}
                    </span>
                  </div>
                </div>
              )}
            </section>
          )}

          {/* 2. Remediation Advice & Compensating Controls */}
          {showRemediation && (
            <section
              aria-label="Remediation Advice"
              className="rounded bg-dark-surface-container-lowest border border-dark-outline-variant p-gutter-md flex flex-col gap-gutter-sm"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Wrench className="w-4 h-4 text-success shrink-0" aria-hidden="true" />
                  <h3 className="font-headline text-title-sm text-dark-on-surface">
                    Remediation Advice &amp; Compensating Controls
                  </h3>
                </div>
                <button
                  type="button"
                  onClick={() =>
                    handleCopy(
                      'remediation',
                      `${cve.cve} Remediation:\n${cve.remediation}\n\nCompensating Controls:\n${cve.compensatingControls
                        .map((c) => `- ${c}`)
                        .join('\n')}`
                    )
                  }
                  className="inline-flex items-center gap-1 px-2 py-1 rounded bg-dark-surface-container border border-dark-outline-variant font-label text-label-sm text-dark-on-surface hover:border-dark-primary transition-colors cursor-pointer whitespace-nowrap shrink-0"
                >
                  {copiedTarget === 'remediation' ? (
                    <>
                      <Check className="w-3.5 h-3.5 text-success" aria-hidden="true" />
                      <span>Copied Playbook</span>
                    </>
                  ) : (
                    <>
                      <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                      <span>Copy Advice</span>
                    </>
                  )}
                </button>
              </div>

              <div className="rounded bg-success-container/25 border border-success/30 px-3 py-2.5 font-body text-body-sm text-dark-on-surface">
                <div className="font-label text-label-sm text-success mb-0.5">
                  Primary Remediation Action
                </div>
                {cve.remediation}
              </div>

              <div className="flex flex-col gap-1.5">
                <div className="font-label text-label-sm text-dark-on-surface-variant">
                  Compensating Controls &amp; Hardening Steps
                </div>
                <ul className="space-y-1.5">
                  {cve.compensatingControls.map((control, idx) => (
                    <li
                      key={`${cve.id}-ctrl-${idx}`}
                      className="flex items-start gap-2 font-body text-body-sm text-dark-on-surface"
                    >
                      <CheckCircle2
                        className="w-3.5 h-3.5 text-dark-primary shrink-0 mt-0.5"
                        aria-hidden="true"
                      />
                      <span>{control}</span>
                    </li>
                  ))}
                </ul>
              </div>
            </section>
          )}

          {/* 3. Affected Versions & Vendor Patches */}
          {showPatches && (
            <section
              aria-label="Affected Vendor Patches"
              className="rounded bg-dark-surface-container-lowest border border-dark-outline-variant p-gutter-md flex flex-col gap-gutter-sm"
            >
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Shield className="w-4 h-4 text-dark-primary shrink-0" aria-hidden="true" />
                  <h3 className="font-headline text-title-sm text-dark-on-surface">
                    Affected Products &amp; Vendor Patches
                  </h3>
                </div>
                <span className="font-mono text-mono-sm text-dark-on-surface-variant tabular-nums">
                  {cve.affectedPatches.length} patch release{cve.affectedPatches.length === 1 ? '' : 's'}
                </span>
              </div>

              <div className="rounded border border-dark-outline-variant overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="bg-dark-surface-container border-b border-dark-outline-variant font-label text-label-sm text-dark-on-surface-variant">
                      <th className="py-1.5 px-2.5">Product / Platform</th>
                      <th className="py-1.5 px-2.5">Affected Versions</th>
                      <th className="py-1.5 px-2.5">Patched / Fixed Build</th>
                      <th className="py-1.5 px-2.5">Advisory</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-dark-outline-variant/60 font-mono text-mono-sm">
                    {cve.affectedPatches.map((patch, idx) => (
                      <tr key={`${cve.id}-patch-${idx}`} className="hover:bg-dark-surface-container/50">
                        <td className="py-2 px-2.5 font-body text-body-sm font-medium text-dark-on-surface">
                          {patch.product}
                        </td>
                        <td className="py-2 px-2.5 text-dark-error whitespace-nowrap">
                          {patch.affectedVersions}
                        </td>
                        <td className="py-2 px-2.5 text-success font-medium whitespace-nowrap">
                          {patch.fixedVersion}
                        </td>
                        <td className="py-2 px-2.5 whitespace-nowrap">
                          <a
                            href={patch.advisoryUrl}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="inline-flex items-center gap-1 text-dark-primary hover:underline"
                          >
                            <span>{patch.patchId}</span>
                            <ExternalLink className="w-3 h-3" aria-hidden="true" />
                          </a>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          )}
        </div>

        {/* Footer */}
        <footer className="px-gutter-lg py-gutter-md border-t border-dark-outline-variant bg-dark-surface-container flex flex-wrap items-center justify-between gap-3 shrink-0">
          <span className="font-mono text-mono-sm text-dark-on-surface-variant">
            Vector: {cve.vector}
          </span>
          <div className="flex items-center gap-gutter-sm">
            <button
              type="button"
              onClick={onClose}
              className="px-3 py-1.5 rounded bg-dark-surface-container-high border border-dark-outline-variant font-label text-label-md text-dark-on-surface hover:border-dark-outline cursor-pointer whitespace-nowrap shrink-0"
            >
              Close
            </button>
            <button
              type="button"
              onClick={handleCorrelateAction}
              className="inline-flex items-center gap-1.5 px-4 py-1.5 rounded bg-dark-primary-container text-dark-on-primary-container font-label text-label-md font-medium hover:brightness-110 transition-all cursor-pointer whitespace-nowrap shrink-0"
            >
              <span>Correlate in Vulnerabilities</span>
              <ArrowUpRight className="w-4 h-4" aria-hidden="true" />
            </button>
          </div>
        </footer>
      </motion.div>
    </div>
  );
}
