import { jsPDF } from 'jspdf';
import type {
  CredentialRecord,
  NexusSession,
  TargetHost,
  TaskJob,
  WorkspaceName,
} from './nexus-data';
import type { ActivityEntry } from './nexus-store';

export interface ReportExportOptions {
  includeHosts: boolean;
  includeCredentials: boolean;
  includeTasks: boolean;
  includeActivity: boolean;
  onlyActiveSessions: boolean;
}

export interface ReportSourceState {
  workspace: WorkspaceName;
  safeMode: boolean;
  cpuPercent: number;
  ramGb: string;
  hosts: TargetHost[];
  sessions: NexusSession[];
  credentials: CredentialRecord[];
  tasks: TaskJob[];
  activityLog: ActivityEntry[];
}

export interface SecurityOpsReport {
  reportMetadata: {
    title: string;
    generatedAt: string;
    workspace: WorkspaceName;
    safeMode: boolean;
    operator: string;
    rpcDaemon: string;
    database: string;
  };
  operationsSummary: {
    discoveredHosts: number;
    openPorts: number;
    identifiedFindings: number;
    activeSessionsCount: number;
    interactiveSessionsCount: number;
    shellSessionsCount: number;
    storedCredentialsCount: number;
    runningTasksCount: number;
    cpuPercent: number;
    ramGb: string;
  };
  activeSessions: {
    id: string;
    ip: string;
    hostname: string;
    platform: string;
    os: string;
    sessionType: string;
    user: string;
    process: string;
    route: string;
    lastCheckIn: string;
    status: string;
    kind: string;
  }[];
  discoveredHosts?: {
    ip: string;
    subnet: string;
    hostname: string;
    os: string;
    ports: string[];
    banners: string;
    confidence: number;
    status: string;
  }[];
  credentialsSummary?: {
    sourceHost: string;
    account: string;
    realm: string;
    type: string;
    valueMasked: string;
    status: string;
  }[];
  tasksAndJobs?: {
    id: number;
    name: string;
    scope: string;
    priority: string;
    progress: number;
    status: string;
    summary: string;
  }[];
  recentActivity?: {
    tag: string;
    text: string;
    time: string;
  }[];
}

export function buildSecurityOpsReport(
  state: ReportSourceState,
  options: ReportExportOptions
): SecurityOpsReport {
  const activeSessions = state.sessions.filter((s) => s.status !== 'Closed');
  const exportedSessions = options.onlyActiveSessions ? activeSessions : state.sessions;
  const totalOpenPorts = state.hosts.reduce((acc, h) => acc + h.ports.length, 0) + 106;

  const report: SecurityOpsReport = {
    reportMetadata: {
      title: 'Metasploit Nexus — Security Operations Summary & Active Sessions Report',
      generatedAt: new Date().toISOString(),
      workspace: state.workspace,
      safeMode: state.safeMode,
      operator: 'Operator (OP)',
      rpcDaemon: 'msfrpcd (Connected)',
      database: 'PostgreSQL',
    },
    operationsSummary: {
      discoveredHosts: state.hosts.length + 34,
      openPorts: totalOpenPorts,
      identifiedFindings: 18,
      activeSessionsCount: activeSessions.length,
      interactiveSessionsCount: activeSessions.filter((s) => s.kind === 'Interactive').length,
      shellSessionsCount: activeSessions.filter((s) => s.kind === 'Shell').length,
      storedCredentialsCount: state.credentials.length + 10,
      runningTasksCount: state.tasks.filter((t) => t.status === 'Running').length,
      cpuPercent: state.cpuPercent,
      ramGb: state.ramGb,
    },
    activeSessions: exportedSessions.map((s) => ({
      id: s.id,
      ip: s.ip,
      hostname: s.hostname,
      platform: s.platform,
      os: s.os,
      sessionType: s.sessionType,
      user: s.user,
      process: s.process,
      route: s.routeDetail,
      lastCheckIn: s.lastCheckIn,
      status: s.status,
      kind: s.kind,
    })),
  };

  if (options.includeHosts) {
    report.discoveredHosts = state.hosts.map((h) => ({
      ip: h.ip,
      subnet: h.subnet,
      hostname: h.hostname,
      os: h.os,
      ports: h.ports,
      banners: h.banners,
      confidence: h.confidence,
      status: h.status,
    }));
  }

  if (options.includeCredentials) {
    report.credentialsSummary = state.credentials.map((c) => ({
      sourceHost: c.sourceHost,
      account: c.account,
      realm: c.realm,
      type: c.type,
      valueMasked: c.valueMasked,
      status: c.status,
    }));
  }

  if (options.includeTasks) {
    report.tasksAndJobs = state.tasks.map((t) => ({
      id: t.id,
      name: t.name,
      scope: t.scope,
      priority: t.priority,
      progress: t.progress,
      status: t.status,
      summary: t.summary,
    }));
  }

  if (options.includeActivity) {
    report.recentActivity = state.activityLog.map((a) => ({
      tag: a.tag,
      text: a.text,
      time: a.time,
    }));
  }

  return report;
}

export function getReportFilename(workspace: WorkspaceName, ext: 'pdf' | 'json'): string {
  const stamp = new Date().toISOString().slice(0, 10);
  return `metasploit-nexus_${workspace}_${stamp}.${ext}`;
}

export function downloadJsonReport(report: SecurityOpsReport, filename: string) {
  const json = JSON.stringify(report, null, 2);
  const blob = new Blob([json], { type: 'application/json;charset=utf-8;' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.click();
  URL.revokeObjectURL(url);
}

export function downloadPdfReport(report: SecurityOpsReport, filename: string) {
  const doc = new jsPDF({ orientation: 'portrait', unit: 'mm', format: 'a4' });
  const pageWidth = doc.internal.pageSize.getWidth();
  const pageHeight = doc.internal.pageSize.getHeight();
  const margin = 14;
  const contentWidth = pageWidth - margin * 2;
  let y = 0;

  const ensureSpace = (neededMm: number) => {
    if (y + neededMm > pageHeight - 16) {
      doc.addPage();
      y = 16;
    }
  };

  const drawSectionTitle = (title: string) => {
    ensureSpace(12);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(11);
    doc.setTextColor(15, 23, 42);
    doc.text(title, margin, y);
    y += 2;
    doc.setDrawColor(203, 213, 225);
    doc.setLineWidth(0.3);
    doc.line(margin, y, pageWidth - margin, y);
    y += 5;
  };

  // Top Header Band
  doc.setFillColor(11, 17, 26);
  doc.rect(0, 0, pageWidth, 30, 'F');
  doc.setFillColor(56, 189, 248);
  doc.rect(0, 29, pageWidth, 1.2, 'F');

  doc.setTextColor(226, 232, 240);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(15);
  doc.text('METASPLOIT NEXUS', margin, 12);

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9.5);
  doc.setTextColor(142, 213, 255);
  doc.text('Security Operations Summary & Active Sessions Report', margin, 18);

  doc.setFontSize(8);
  doc.setTextColor(148, 163, 184);
  const tsFormatted = report.reportMetadata.generatedAt.replace('T', ' ').slice(0, 19) + ' UTC';
  doc.text(
    `Workspace: ${report.reportMetadata.workspace}   |   Safe Mode: ${
      report.reportMetadata.safeMode ? 'Active' : 'Paused'
    }   |   Generated: ${tsFormatted}`,
    margin,
    24.5
  );

  y = 38;

  // Section 1: Security Operations Summary KPIs
  drawSectionTitle('1. Security Operations Summary');

  const kpis = [
    {
      label: 'Discovered Assets',
      value: `${report.operationsSummary.discoveredHosts} Hosts`,
      sub: `${report.operationsSummary.openPorts} Open Ports`,
    },
    {
      label: 'Active Sessions',
      value: `${report.operationsSummary.activeSessionsCount} Live`,
      sub: `${report.operationsSummary.interactiveSessionsCount} Interactive / ${report.operationsSummary.shellSessionsCount} Shell`,
    },
    {
      label: 'Identified Findings',
      value: `${report.operationsSummary.identifiedFindings} Total`,
      sub: '3 Critical · 6 High · 9 Medium',
    },
    {
      label: 'Credentials & Loot',
      value: `${report.operationsSummary.storedCredentialsCount} Stored`,
      sub: `${report.operationsSummary.runningTasksCount} Running Jobs`,
    },
  ];

  const boxGap = 3;
  const boxW = (contentWidth - boxGap * 3) / 4;
  const boxH = 19;

  kpis.forEach((kpi, idx) => {
    const x = margin + idx * (boxW + boxGap);
    doc.setFillColor(248, 250, 252);
    doc.setDrawColor(203, 213, 225);
    doc.roundedRect(x, y, boxW, boxH, 1.5, 1.5, 'FD');

    doc.setFont('helvetica', 'normal');
    doc.setFontSize(7.5);
    doc.setTextColor(100, 116, 139);
    doc.text(kpi.label, x + 3, y + 5.5);

    doc.setFont('helvetica', 'bold');
    doc.setFontSize(11);
    doc.setTextColor(15, 23, 42);
    doc.text(kpi.value, x + 3, y + 11.5);

    doc.setFont('helvetica', 'normal');
    doc.setFontSize(7);
    doc.setTextColor(71, 85, 105);
    doc.text(kpi.sub, x + 3, y + 16.2);
  });

  y += boxH + 4;

  // Telemetry line
  doc.setFont('courier', 'normal');
  doc.setFontSize(8);
  doc.setTextColor(71, 85, 105);
  doc.text(
    `Daemon: ${report.reportMetadata.rpcDaemon}  |  DB: ${report.reportMetadata.database}  |  CPU: ${report.operationsSummary.cpuPercent}%  |  RAM: ${report.operationsSummary.ramGb}`,
    margin,
    y
  );
  y += 8;

  // Section 2: Active Sessions Report
  drawSectionTitle(`2. Active Sessions Report (${report.activeSessions.length})`);

  const drawTableHeader = (cols: { label: string; width: number }[]) => {
    ensureSpace(8);
    doc.setFillColor(226, 232, 240);
    doc.rect(margin, y, contentWidth, 6.5, 'F');
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(7.5);
    doc.setTextColor(30, 41, 59);
    let cx = margin + 2;
    cols.forEach((col) => {
      doc.text(col.label, cx, y + 4.4);
      cx += col.width;
    });
    y += 6.5;
  };

  const sessionCols = [
    { label: 'ID', width: 10 },
    { label: 'Target IP', width: 26 },
    { label: 'Hostname', width: 28 },
    { label: 'Platform', width: 24 },
    { label: 'Context / User', width: 38 },
    { label: 'Route', width: 34 },
    { label: 'Status', width: 22 },
  ];

  drawTableHeader(sessionCols);

  if (report.activeSessions.length === 0) {
    ensureSpace(8);
    doc.setFont('helvetica', 'italic');
    doc.setFontSize(8.5);
    doc.setTextColor(100, 116, 139);
    doc.text('No sessions matching the selected filter.', margin + 2, y + 5);
    y += 9;
  } else {
    report.activeSessions.forEach((s, idx) => {
      ensureSpace(7);
      if (idx % 2 === 1) {
        doc.setFillColor(248, 250, 252);
        doc.rect(margin, y, contentWidth, 6.5, 'F');
      }
      doc.setFont('courier', 'normal');
      doc.setFontSize(7.5);
      doc.setTextColor(30, 41, 59);

      const vals = [
        `#${s.id}`,
        s.ip,
        s.hostname.slice(0, 15),
        s.platform.slice(0, 13),
        s.user.slice(0, 21),
        s.route.slice(0, 18),
        s.status,
      ];
      let cx = margin + 2;
      vals.forEach((v, cIdx) => {
        if (cIdx === 6) {
          if (s.status === 'Active') doc.setTextColor(16, 185, 129);
          else if (s.status === 'Closed') doc.setTextColor(186, 26, 26);
          else doc.setTextColor(217, 119, 6);
        } else {
          doc.setTextColor(30, 41, 59);
        }
        doc.text(v, cx, y + 4.4);
        cx += sessionCols[cIdx].width;
      });
      y += 6.5;
    });
  }

  y += 6;

  // Section 3: Discovered Hosts (Optional)
  if (report.discoveredHosts && report.discoveredHosts.length > 0) {
    drawSectionTitle(`3. Discovered Hosts & Services (${report.discoveredHosts.length})`);
    const hostCols = [
      { label: 'IP Address', width: 28 },
      { label: 'Hostname', width: 30 },
      { label: 'OS', width: 42 },
      { label: 'Open Ports', width: 42 },
      { label: 'Confidence', width: 20 },
      { label: 'Status', width: 20 },
    ];
    drawTableHeader(hostCols);
    report.discoveredHosts.forEach((h, idx) => {
      ensureSpace(7);
      if (idx % 2 === 1) {
        doc.setFillColor(248, 250, 252);
        doc.rect(margin, y, contentWidth, 6.5, 'F');
      }
      doc.setFont('courier', 'normal');
      doc.setFontSize(7.5);
      doc.setTextColor(30, 41, 59);
      const vals = [
        h.ip,
        h.hostname.slice(0, 16),
        h.os.slice(0, 23),
        h.ports.join(', ').slice(0, 23),
        `${h.confidence}%`,
        h.status,
      ];
      let cx = margin + 2;
      vals.forEach((v, cIdx) => {
        doc.text(v, cx, y + 4.4);
        cx += hostCols[cIdx].width;
      });
      y += 6.5;
    });
    y += 6;
  }

  // Section 4: Credentials Summary (Optional)
  if (report.credentialsSummary && report.credentialsSummary.length > 0) {
    drawSectionTitle(`4. Credentials Summary (${report.credentialsSummary.length})`);
    const credCols = [
      { label: 'Source Host', width: 50 },
      { label: 'Account', width: 32 },
      { label: 'Realm', width: 32 },
      { label: 'Type', width: 34 },
      { label: 'Status', width: 34 },
    ];
    drawTableHeader(credCols);
    report.credentialsSummary.forEach((c, idx) => {
      ensureSpace(7);
      if (idx % 2 === 1) {
        doc.setFillColor(248, 250, 252);
        doc.rect(margin, y, contentWidth, 6.5, 'F');
      }
      doc.setFont('courier', 'normal');
      doc.setFontSize(7.5);
      doc.setTextColor(30, 41, 59);
      const vals = [
        c.sourceHost.slice(0, 28),
        c.account.slice(0, 17),
        c.realm.slice(0, 17),
        c.type,
        c.status,
      ];
      let cx = margin + 2;
      vals.forEach((v, cIdx) => {
        doc.text(v, cx, y + 4.4);
        cx += credCols[cIdx].width;
      });
      y += 6.5;
    });
    y += 6;
  }

  // Section 5: Tasks & Recent Activity (Optional)
  if (report.tasksAndJobs && report.tasksAndJobs.length > 0) {
    drawSectionTitle(`5. Background Tasks & Scan Queue (${report.tasksAndJobs.length})`);
    report.tasksAndJobs.forEach((t) => {
      ensureSpace(6);
      doc.setFont('courier', 'normal');
      doc.setFontSize(7.5);
      doc.setTextColor(30, 41, 59);
      doc.text(
        `#${t.id}  ${t.name.slice(0, 38)}  |  Scope: ${t.scope}  |  ${t.progress}% (${t.status})`,
        margin + 2,
        y + 3.5
      );
      y += 5.5;
    });
    y += 4;
  }

  if (report.recentActivity && report.recentActivity.length > 0) {
    drawSectionTitle('6. Recent Operations Activity Log');
    report.recentActivity.slice(0, 8).forEach((act) => {
      ensureSpace(6);
      doc.setFont('courier', 'normal');
      doc.setFontSize(7.5);
      doc.setTextColor(51, 65, 85);
      doc.text(`${act.tag} ${act.text.slice(0, 82)} (${act.time})`, margin + 2, y + 3.5);
      y += 5.2;
    });
  }

  // Footer across all pages
  const totalPages = doc.getNumberOfPages();
  for (let p = 1; p <= totalPages; p += 1) {
    doc.setPage(p);
    doc.setDrawColor(226, 232, 240);
    doc.setLineWidth(0.25);
    doc.line(margin, pageHeight - 11, pageWidth - margin, pageHeight - 11);
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(7.5);
    doc.setTextColor(100, 116, 139);
    doc.text(
      `Metasploit Nexus · Workspace: ${report.reportMetadata.workspace} · Security Operations Export`,
      margin,
      pageHeight - 6.5
    );
    doc.text(`Page ${p} of ${totalPages}`, pageWidth - margin, pageHeight - 6.5, {
      align: 'right',
    });
  }

  doc.save(filename);
}
