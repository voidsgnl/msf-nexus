'use client';

import React, { useMemo, useState } from 'react';
import { useRouter } from 'next/navigation';
import {
  AlertTriangle,
  Blocks,
  Bug,
  CheckCircle2,
  FileDown,
  Network,
  Search,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { useNexus } from '@/lib/nexus-store';
import { VulnerabilityFinding } from '@/lib/nexus-data';
import { ExportReportModal } from './ExportReportModal';

type SeverityFilter = 'All' | 'Critical' | 'High' | 'Medium';

export function VulnerabilitiesView() {
  const router = useRouter();
  const {
    vulnerabilities,
    updateVulnerabilityStatus,
    modules,
    setSelectedHostIp,
    setSelectedModuleId,
  } = useNexus();

  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>('All');
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedId, setSelectedId] = useState<string>(vulnerabilities[0]?.id || '');
  const [exportOpen, setExportOpen] = useState(false);
  const [auditConsole, setAuditConsole] = useState<string[]>([]);

  const counts = useMemo(() => {
    const critical = vulnerabilities.filter((v) => v.severity === 'Critical').length;
    const high = vulnerabilities.filter((v) => v.severity === 'High').length;
    const medium = vulnerabilities.filter((v) => v.severity === 'Medium').length;
    const mitigated = vulnerabilities.filter((v) => v.status === 'Mitigated').length;
    return { critical, high, medium, mitigated };
  }, [vulnerabilities]);

  const filteredFindings = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return vulnerabilities.filter((v) => {
      const matchesSeverity = severityFilter === 'All' || v.severity === severityFilter;
      const matchesQuery =
        !q ||
        v.cve.toLowerCase().includes(q) ||
        v.title.toLowerCase().includes(q) ||
        v.hostIp.toLowerCase().includes(q) ||
        v.hostname.toLowerCase().includes(q) ||
        v.service.toLowerCase().includes(q);
      return matchesSeverity && matchesQuery;
    });
  }, [vulnerabilities, severityFilter, searchQuery]);

  const selectedFinding =
    vulnerabilities.find((v) => v.id === selectedId) || filteredFindings[0] || vulnerabilities[0];


  if (vulnerabilities.length === 0) {
    return (
      <main className="flex-1 p-gutter-md flex flex-col gap-gutter-sm bg-dark-background min-w-0">
        <div>
          <h1 className="font-headline text-headline-lg text-dark-on-surface">Vulnerabilities &amp; Exposure Findings</h1>
          <p className="font-body text-body-sm text-dark-on-surface-variant">
            Findings and remediation status retrieved from assessment data sources.
          </p>
        </div>
        <section className="flex-1 min-h-64 rounded-md bg-dark-surface-container-low border border-dark-outline-variant flex flex-col items-center justify-center gap-2 p-8 text-center">
          <Bug className="w-8 h-8 text-dark-on-surface-variant" aria-hidden="true" />
          <h2 className="font-headline text-title-md text-dark-on-surface">No findings recorded</h2>
          <p className="max-w-lg font-body text-body-sm text-dark-on-surface-variant">
            Verified findings will appear here after assessment results are imported or retrieved from a connected data source.
          </p>
        </section>
      </main>
    );
  }

  const handleStatusChange = (finding: VulnerabilityFinding, nextStatus: VulnerabilityFinding['status']) => {
    updateVulnerabilityStatus(finding.id, nextStatus);
    setAuditConsole((prev) => [
      ...prev,
      `[*] Updated ${finding.cve} on ${finding.hostIp}:${finding.port} -> ${nextStatus}`,
    ]);
  };

  const handleOpenModule = (modulePath: string) => {
    const matched = modules.find((m) => m.path === modulePath);
    if (matched) {
      setSelectedModuleId(matched.id);
    }
    router.push('/modules');
  };

  return (
    <main className="flex-1 p-gutter-md flex flex-col gap-gutter-sm bg-dark-background min-w-0">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="font-headline text-headline-lg text-dark-on-surface">
            Vulnerabilities &amp; Exposure Findings
          </h1>
          <p className="font-body text-body-sm text-dark-on-surface-variant">
            Verified findings retrieved from the connected Framework and assessment data sources.
          </p>
        </div>
        <button
          type="button"
          onClick={() => setExportOpen(true)}
          className="inline-flex items-center gap-1.5 px-gutter-sm py-1.5 rounded bg-dark-primary-container text-dark-on-primary-container font-label text-label-sm font-medium hover:brightness-110 cursor-pointer whitespace-nowrap shrink-0"
        >
          <FileDown className="w-3.5 h-3.5" aria-hidden="true" />
          <span>Export Findings Report</span>
        </button>
      </div>

      {/* Summary KPI Strip */}
      <section className="grid grid-cols-2 lg:grid-cols-4 gap-gutter-sm">
        <div className="rounded-md bg-dark-surface-container-low border border-dark-outline-variant p-gutter-sm flex items-center justify-between">
          <div>
            <div className="font-label text-label-sm text-dark-on-surface-variant">Total Tracked</div>
            <div className="font-headline text-headline-md text-dark-on-surface tabular-nums">
              {vulnerabilities.length} Findings
            </div>
          </div>
          <Bug className="w-5 h-5 text-dark-primary" aria-hidden="true" />
        </div>
        <div className="rounded-md bg-dark-surface-container-low border border-dark-outline-variant p-gutter-sm flex items-center justify-between">
          <div>
            <div className="font-label text-label-sm text-dark-on-surface-variant">Critical Risk</div>
            <div className="font-headline text-headline-md text-dark-error tabular-nums">
              {counts.critical} Critical
            </div>
          </div>
          <ShieldAlert className="w-5 h-5 text-dark-error" aria-hidden="true" />
        </div>
        <div className="rounded-md bg-dark-surface-container-low border border-dark-outline-variant p-gutter-sm flex items-center justify-between">
          <div>
            <div className="font-label text-label-sm text-dark-on-surface-variant">High / Medium</div>
            <div className="font-headline text-headline-md text-warning tabular-nums">
              {counts.high} High · {counts.medium} Med
            </div>
          </div>
          <AlertTriangle className="w-5 h-5 text-warning" aria-hidden="true" />
        </div>
        <div className="rounded-md bg-dark-surface-container-low border border-dark-outline-variant p-gutter-sm flex items-center justify-between">
          <div>
            <div className="font-label text-label-sm text-dark-on-surface-variant">Marked Mitigated</div>
            <div className="font-headline text-headline-md text-success tabular-nums">
              {counts.mitigated} Closed
            </div>
          </div>
          <ShieldCheck className="w-5 h-5 text-success" aria-hidden="true" />
        </div>
      </section>

      {/* Filter & Search Bar */}
      <div className="rounded-md bg-dark-surface-container-low border border-dark-outline-variant px-gutter-sm py-gutter-xs flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-1.5">
          {(['All', 'Critical', 'High', 'Medium'] as const).map((sev) => (
            <button
              key={sev}
              type="button"
              onClick={() => setSeverityFilter(sev)}
              className={`px-2.5 py-1 rounded font-label text-label-sm transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
                severityFilter === sev
                  ? 'bg-dark-secondary-container border border-dark-primary/50 text-dark-primary'
                  : 'bg-dark-surface-container border border-dark-outline-variant text-dark-on-surface-variant hover:text-dark-on-surface'
              }`}
            >
              {sev}
            </button>
          ))}
        </div>

        <label className="relative flex items-center w-full sm:w-72">
          <span className="sr-only">Filter vulnerability findings</span>
          <Search
            className="w-4 h-4 text-dark-on-surface-variant absolute left-2.5 pointer-events-none"
            aria-hidden="true"
          />
          <input
            type="search"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search CVE, host IP, or service..."
            className="w-full rounded bg-dark-surface-container border border-dark-outline-variant pl-8 pr-2.5 py-1 font-body text-body-sm text-dark-on-surface placeholder:text-dark-on-surface-variant focus:border-dark-primary outline-none"
          />
        </label>
      </div>

      {/* Findings Table + Inspector */}
      <div className="grid grid-cols-12 gap-gutter-sm flex-1 min-h-0">
        <section className="col-span-12 xl:col-span-8 rounded-md bg-dark-surface-container-low border border-dark-outline-variant flex flex-col overflow-hidden">
          <header className="px-gutter-md py-gutter-xs border-b border-dark-outline-variant flex items-center justify-between">
            <span className="font-headline text-title-sm text-dark-on-surface">
              Workspace Vulnerability Ledger
            </span>
            <span className="font-mono text-mono-sm text-dark-on-surface-variant tabular-nums">
              Showing {filteredFindings.length} of {vulnerabilities.length}
            </span>
          </header>

          <div className="overflow-x-auto flex-1">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-dark-outline-variant bg-dark-surface-container font-label text-label-sm text-dark-on-surface-variant">
                  <th className="py-2 px-3">CVE / ID</th>
                  <th className="py-2 px-3">Finding Title</th>
                  <th className="py-2 px-3">Host</th>
                  <th className="py-2 px-3">Port / Service</th>
                  <th className="py-2 px-3">CVSS</th>
                  <th className="py-2 px-3">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-dark-outline-variant font-mono text-mono-sm">
                {filteredFindings.map((finding) => {
                  const isSelected = selectedFinding && finding.id === selectedFinding.id;
                  return (
                    <tr
                      key={finding.id}
                      onClick={() => setSelectedId(finding.id)}
                      className={`cursor-pointer transition-colors ${
                        isSelected
                          ? 'bg-dark-secondary-container/40 shadow-[inset_3px_0_0_var(--nexus-accent-rail)]'
                          : 'hover:bg-dark-surface-container'
                      }`}
                    >
                      <td className="py-2 px-3 text-dark-primary whitespace-nowrap">{finding.cve}</td>
                      <td className="py-2 px-3 font-body text-body-sm text-dark-on-surface min-w-[220px]">
                        <div className="flex items-center gap-2">
                          <span
                            className={`px-1.5 py-0.5 rounded-sm font-label text-label-sm shrink-0 ${
                              finding.severity === 'Critical'
                                ? 'bg-dark-error-container text-dark-on-error-container'
                                : finding.severity === 'High'
                                ? 'bg-warning-container text-on-warning-container'
                                : 'bg-dark-secondary-container text-dark-on-secondary-container'
                            }`}
                          >
                            {finding.severity}
                          </span>
                          <span className="truncate">{finding.title}</span>
                        </div>
                      </td>
                      <td className="py-2 px-3 text-dark-on-surface whitespace-nowrap tabular-nums">
                        {finding.hostIp}
                        <span className="block font-body text-[11px] text-dark-on-surface-variant">
                          {finding.hostname}
                        </span>
                      </td>
                      <td className="py-2 px-3 text-dark-on-surface-variant whitespace-nowrap tabular-nums">
                        {finding.port}/{finding.service}
                      </td>
                      <td className="py-2 px-3 font-semibold text-dark-on-surface tabular-nums">
                        {finding.cvss}
                      </td>
                      <td className="py-2 px-3 whitespace-nowrap">
                        <span
                          className={`px-1.5 py-0.5 rounded-sm font-label text-label-sm ${
                            finding.status === 'Mitigated'
                              ? 'bg-success-container text-on-success-container'
                              : finding.status === 'Investigating'
                              ? 'bg-warning-container text-on-warning-container'
                              : 'bg-dark-error-container text-dark-on-error-container'
                          }`}
                        >
                          {finding.status}
                        </span>
                      </td>
                    </tr>
                  );
                })}
                {filteredFindings.length === 0 && (
                  <tr>
                    <td colSpan={6} className="py-8 text-center font-body text-body-sm text-dark-on-surface-variant">
                      No findings match the active severity filter or search query.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </section>

        {/* Right Finding Inspector */}
        <aside className="col-span-12 xl:col-span-4 rounded-md bg-dark-surface-container-low border border-dark-outline-variant p-gutter-md flex flex-col gap-gutter-sm">
          <header className="flex items-center justify-between border-b border-dark-outline-variant pb-gutter-xs">
            <h2 className="font-headline text-title-sm text-dark-on-surface">Finding Inspector</h2>
            {selectedFinding && (
              <span className="font-mono text-mono-sm text-dark-primary tabular-nums">
                CVSS {selectedFinding.cvss}
              </span>
            )}
          </header>

          {selectedFinding ? (
            <>
              <div>
                <div className="font-mono text-mono-sm text-dark-primary">{selectedFinding.cve}</div>
                <h3 className="font-headline text-title-sm text-dark-on-surface mt-0.5">
                  {selectedFinding.title}
                </h3>
                <p className="font-body text-body-sm text-dark-on-surface-variant mt-1">
                  {selectedFinding.summary}
                </p>
              </div>

              <div className="rounded bg-dark-surface-container-lowest border border-dark-outline-variant p-gutter-sm font-mono text-mono-sm space-y-1">
                <div className="text-dark-on-surface-variant">
                  TARGET:{' '}
                  <span className="text-dark-on-surface">
                    {selectedFinding.hostIp} ({selectedFinding.hostname})
                  </span>
                </div>
                <div className="text-dark-on-surface-variant">
                  ENDPOINT:{' '}
                  <span className="text-dark-on-surface">
                    {selectedFinding.port}/tcp ({selectedFinding.service})
                  </span>
                </div>
                <div className="text-dark-on-surface-variant truncate">
                  MODULE: <span className="text-dark-primary">{selectedFinding.modulePath}</span>
                </div>
              </div>

              <div>
                <div className="font-label text-label-sm text-dark-on-surface-variant mb-1.5">
                  Triage Status
                </div>
                <div className="grid grid-cols-3 gap-1.5">
                  {(['Confirmed', 'Investigating', 'Mitigated'] as const).map((statusOption) => (
                    <button
                      key={statusOption}
                      type="button"
                      onClick={() => handleStatusChange(selectedFinding, statusOption)}
                      className={`py-1.5 px-2 rounded border font-label text-label-sm cursor-pointer transition-colors whitespace-nowrap ${
                        selectedFinding.status === statusOption
                          ? 'bg-dark-primary-container border-dark-primary text-dark-on-primary-container font-medium'
                          : 'bg-dark-surface-container border-dark-outline-variant text-dark-on-surface hover:border-dark-primary'
                      }`}
                    >
                      {statusOption}
                    </button>
                  ))}
                </div>
              </div>

              <div className="mt-auto pt-2 border-t border-dark-outline-variant flex flex-col gap-2">
                <button
                  type="button"
                  onClick={() => {
                    setSelectedHostIp(selectedFinding.hostIp);
                    router.push('/target-map');
                  }}
                  className="w-full py-1.5 px-3 rounded bg-dark-surface-container border border-dark-outline-variant font-label text-label-sm text-dark-on-surface hover:border-dark-primary cursor-pointer inline-flex items-center justify-center gap-1.5"
                >
                  <Network className="w-3.5 h-3.5 text-dark-primary" aria-hidden="true" />
                  <span>Inspect Host in Target Map</span>
                </button>
                <button
                  type="button"
                  onClick={() => handleOpenModule(selectedFinding.modulePath)}
                  className="w-full py-1.5 px-3 rounded bg-dark-primary-container text-dark-on-primary-container font-label text-label-sm font-medium hover:brightness-110 cursor-pointer inline-flex items-center justify-center gap-1.5"
                >
                  <Blocks className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Open Check Module</span>
                </button>
              </div>
            </>
          ) : (
            <div className="font-body text-body-sm text-dark-on-surface-variant">
              Select a vulnerability record to inspect posture metadata.
            </div>
          )}
        </aside>
      </div>

      {/* Bottom Audit Console */}
      <section className="h-32 rounded-md bg-dark-surface-container-low border border-dark-outline-variant flex flex-col overflow-hidden shrink-0">
        <header className="px-gutter-md py-gutter-xs border-b border-dark-outline-variant flex items-center justify-between">
          <span className="font-mono text-mono-md text-dark-on-surface">
            msfconsole (Vulnerability Audit Log)
          </span>
          <span className="inline-flex items-center gap-1 font-mono text-mono-sm text-success">
            <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
            <span>vulns synced</span>
          </span>
        </header>
        <div className="flex-1 p-gutter-sm bg-dark-surface-container-lowest font-mono text-mono-sm space-y-0.5 overflow-y-auto">
          {auditConsole.map((line, i) => (
            <div
              key={`${i}-${line.slice(0, 12)}`}
              className={
                line.startsWith('[+]')
                  ? 'text-success'
                  : line.startsWith('msf6')
                  ? 'text-dark-primary'
                  : 'text-dark-on-surface-variant'
              }
            >
              {line}
            </div>
          ))}
        </div>
      </section>

      {exportOpen && (
        <ExportReportModal
          onClose={() => setExportOpen(false)}
          defaultOnlyActiveSessions={false}
        />
      )}
    </main>
  );
}
