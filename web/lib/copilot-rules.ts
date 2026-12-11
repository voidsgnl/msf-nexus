/**
 * Deterministic, local, rule-based AI Copilot engine for Metasploit Nexus.
 *
 * Operates completely offline with zero external LLM API calls or secrets.
 * Grounded strictly in live workspace telemetry provided by the operator;
 * never invents hosts, open ports, CVEs, or session IDs.
 */

export const RULE_ENGINE_MODEL = 'Nexus-Rules v1 (Local / Offline)';

export interface CopilotHostContext {
  ip: string;
  hostname?: string;
  os?: string;
  ports?: string[];
  services?: string[];
  status?: string;
}

export interface CopilotSessionContext {
  id: string;
  ip: string;
  hostname?: string;
  sessionType?: string;
  user?: string;
  status?: string;
}

export interface CopilotInventorySummary {
  hostCount?: number;
  sessionCount?: number;
  vulnerabilityCount?: number;
  openPortCount?: number;
  hosts?: CopilotHostContext[];
  sessions?: CopilotSessionContext[];
}

export interface CopilotRuleRequest {
  message: string;
  workspaceName?: string;
  safeMode?: boolean;
  reasoningDepth?: 'low' | 'medium' | 'high';
  activeHost?: CopilotHostContext | null;
  inventorySummary?: CopilotInventorySummary;
}

export interface CopilotSuggestedModule {
  modulePath: string;
  rank: string;
  guardrailNote?: string;
  actionLabel: string;
  commandDraft: string;
}

export interface CopilotQuickFollowUp {
  label: string;
  prompt: string;
}

export interface CopilotRuleResponse {
  model: string;
  engineMode: 'rule-based';
  source: 'rust-backend' | 'node-rule-engine';
  latencyMs: number;
  reply: string;
  consoleDraft: string;
  suggestedModules: CopilotSuggestedModule[];
  quickFollowUps: CopilotQuickFollowUp[];
  matchedRules: string[];
}

function sanitizeTarget(raw?: string | null): string {
  const trimmed = (raw ?? '').trim();
  if (!trimmed) return '<TARGET_IP>';
  const clean = trimmed.replace(/[^a-zA-Z0-9.:_-]/g, '').slice(0, 64);
  return clean || '<TARGET_IP>';
}

function sanitizeSessionId(raw?: string | null): string {
  const trimmed = (raw ?? '').trim();
  if (!trimmed) return '<SESSION_ID>';
  const clean = trimmed.replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 24);
  return clean || '<SESSION_ID>';
}

function extractInlineTargetIp(prompt: string): string | null {
  const match = prompt.match(/\b((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})\b/);
  return match ? match[1] : null;
}

function buildScannerDraft(modulePath: string, target: string, safeMode: boolean, extraLines: string[] = []): string {
  const threads = safeMode ? 5 : 10;
  return [
    `use ${modulePath}`,
    `set RHOSTS ${target}`,
    ...extraLines,
    `set THREADS ${threads}`,
    'run',
  ].join('\n');
}

function buildExploitDraft(modulePath: string, target: string, safeMode: boolean): string {
  if (safeMode) {
    return [`use ${modulePath}`, `set RHOSTS ${target}`, 'check'].join('\n');
  }
  return [
    `use ${modulePath}`,
    `set RHOSTS ${target}`,
    'check',
    '# Confirm vulnerable check result before running: run',
  ].join('\n');
}

interface ServiceRuleHit {
  ruleId: string;
  heading: string;
  bullets: string[];
  modules: CopilotSuggestedModule[];
  followUp?: CopilotQuickFollowUp;
}

function detectServiceRules(
  corpus: string,
  target: string,
  safeMode: boolean,
  depth: 'low' | 'medium' | 'high',
): ServiceRuleHit[] {
  const hits: ServiceRuleHit[] = [];

  const hasSmb = /\b(445|139)\b|\bsmb\b|microsoft-ds|netbios|eternalblue/.test(corpus);
  const hasRdp = /\b3389\b|\brdp\b|ms-wbt-server|bluekeep/.test(corpus);
  const hasHttp = /\b(80|443|8080|8443)\b|\bhttps?\b|\bapache\b|\bnginx\b|\biis\b|\bweb\b/.test(corpus);
  const hasSsh = /\b22\b|\bssh\b|\bopenssh\b/.test(corpus);
  const hasFtp = /\b21\b|\bftp\b/.test(corpus);
  const hasWinRm = /\b(5985|5986)\b|\bwinrm\b/.test(corpus);
  const hasPostgres = /\b5432\b|\bpostgres\b|\bpostgresql\b/.test(corpus);
  const hasMysql = /\b3306\b|\bmysql\b|\bmariadb\b/.test(corpus);
  const hasMssql = /\b1433\b|\bmssql\b|\bsql server\b/.test(corpus);
  const hasSnmp = /\b161\b|\bsnmp\b/.test(corpus);
  const hasRedis = /\b6379\b|\bredis\b/.test(corpus);
  const hasLdap = /\b(389|636|88)\b|\bldap\b|\bkerberos\b|\bactive directory\b/.test(corpus);

  if (hasSmb) {
    const mods: CopilotSuggestedModule[] = [
      {
        modulePath: 'auxiliary/scanner/smb/smb_version',
        rank: 'Normal',
        guardrailNote: 'Read-only dialect & signing probe',
        actionLabel: 'Stage Module',
        commandDraft: buildScannerDraft('auxiliary/scanner/smb/smb_version', target, safeMode),
      },
      {
        modulePath: 'auxiliary/scanner/smb/smb_enumshares',
        rank: 'Normal',
        guardrailNote: 'Safe share enumeration',
        actionLabel: 'Stage Module',
        commandDraft: buildScannerDraft('auxiliary/scanner/smb/smb_enumshares', target, safeMode),
      },
    ];
    if (depth !== 'low') {
      mods.push({
        modulePath: 'exploit/windows/smb/ms17_010_eternalblue',
        rank: 'Great',
        guardrailNote: safeMode ? 'Guardrail: CHECK ONLY' : 'Verify patch level with check first',
        actionLabel: 'Run Check',
        commandDraft: buildExploitDraft('exploit/windows/smb/ms17_010_eternalblue', target, safeMode),
      });
    }
    hits.push({
      ruleId: 'service:smb',
      heading: 'SMB Enumeration (Safe & Recommended)',
      bullets: [
        'Check SMB dialect, OS build, and signing requirement first with `auxiliary/scanner/smb/smb_version`.',
        'Enumerate readable shares with `auxiliary/scanner/smb/smb_enumshares`.',
        safeMode
          ? 'Safe Mode enforced: verify MS17-010 posture using `check` only (never blind exploitation).'
          : 'Run `check` on `exploit/windows/smb/ms17_010_eternalblue` to verify patch state before any execution.',
      ],
      modules: mods,
      followUp: {
        label: 'Draft SMB Enum Task',
        prompt: `/draft smb enumeration sequence for ${target}`,
      },
    });
  }

  if (hasRdp) {
    hits.push({
      ruleId: 'service:rdp',
      heading: 'RDP & OS Detection (Port 3389)',
      bullets: [
        'Verify NLA enforcement and certificate metadata safely via `auxiliary/scanner/rdp/rdp_scanner`.',
        'Avoid aggressive credential sprays while Safe Mode rate limits are active.',
      ],
      modules: [
        {
          modulePath: 'auxiliary/scanner/rdp/rdp_scanner',
          rank: 'Normal',
          guardrailNote: 'Read-only NLA & TLS check',
          actionLabel: 'Stage Module',
          commandDraft: buildScannerDraft('auxiliary/scanner/rdp/rdp_scanner', target, safeMode),
        },
      ],
      followUp: {
        label: 'Run rdp_scanner Check',
        prompt: `/draft rdp_scanner check on ${target}`,
      },
    });
  }

  if (hasHttp) {
    const mods: CopilotSuggestedModule[] = [
      {
        modulePath: 'auxiliary/scanner/http/http_version',
        rank: 'Normal',
        guardrailNote: 'Low-impact banner & header probe',
        actionLabel: 'Stage Module',
        commandDraft: buildScannerDraft('auxiliary/scanner/http/http_version', target, safeMode),
      },
    ];
    if (depth === 'high') {
      mods.push({
        modulePath: 'auxiliary/scanner/http/robots_txt',
        rank: 'Normal',
        guardrailNote: 'Passive path discovery',
        actionLabel: 'Stage Module',
        commandDraft: buildScannerDraft('auxiliary/scanner/http/robots_txt', target, safeMode),
      });
    }
    hits.push({
      ruleId: 'service:http',
      heading: 'HTTP Web Application Fingerprinting',
      bullets: [
        'Collect server headers, TLS details, and title fingerprints via `auxiliary/scanner/http/http_version`.',
        'Review `robots.txt` and exposed endpoints before staging heavier directory scanners.',
      ],
      modules: mods,
    });
  }

  if (hasSsh) {
    hits.push({
      ruleId: 'service:ssh',
      heading: 'SSH Service Fingerprinting (Port 22)',
      bullets: [
        'Identify OpenSSH version and key-exchange banners via `auxiliary/scanner/ssh/ssh_version`.',
        'Correlate banner versions against workspace vulnerability findings before credential checks.',
      ],
      modules: [
        {
          modulePath: 'auxiliary/scanner/ssh/ssh_version',
          rank: 'Normal',
          guardrailNote: 'Read-only banner capture',
          actionLabel: 'Stage Module',
          commandDraft: buildScannerDraft('auxiliary/scanner/ssh/ssh_version', target, safeMode),
        },
      ],
    });
  }

  if (hasFtp) {
    hits.push({
      ruleId: 'service:ftp',
      heading: 'FTP Banner & Anonymous Access Check (Port 21)',
      bullets: [
        'Capture FTP daemon version via `auxiliary/scanner/ftp/ftp_version` and verify anonymous login via `auxiliary/scanner/ftp/anonymous`.',
      ],
      modules: [
        {
          modulePath: 'auxiliary/scanner/ftp/anonymous',
          rank: 'Normal',
          guardrailNote: 'Safe anonymous access check',
          actionLabel: 'Stage Module',
          commandDraft: buildScannerDraft('auxiliary/scanner/ftp/anonymous', target, safeMode),
        },
      ],
    });
  }

  if (hasWinRm) {
    hits.push({
      ruleId: 'service:winrm',
      heading: 'WinRM Authentication Methods (5985/5986)',
      bullets: [
        'Inspect supported WinRM authentication schemes (NTLM/Negotiate/Basic) via `auxiliary/scanner/winrm/winrm_auth_methods`.',
      ],
      modules: [
        {
          modulePath: 'auxiliary/scanner/winrm/winrm_auth_methods',
          rank: 'Normal',
          guardrailNote: 'Read-only auth discovery',
          actionLabel: 'Stage Module',
          commandDraft: buildScannerDraft('auxiliary/scanner/winrm/winrm_auth_methods', target, safeMode),
        },
      ],
    });
  }

  if (hasPostgres || hasMysql || hasMssql) {
    const dbModule = hasMssql
      ? 'auxiliary/scanner/mssql/mssql_ping'
      : hasMysql
        ? 'auxiliary/scanner/mysql/mysql_version'
        : 'auxiliary/scanner/postgres/postgres_version';
    hits.push({
      ruleId: 'service:database',
      heading: 'Database Service Fingerprinting',
      bullets: [
        `Enumerate database version and instance metadata with \`${dbModule}\`.`,
      ],
      modules: [
        {
          modulePath: dbModule,
          rank: 'Normal',
          guardrailNote: 'Read-only DB probe',
          actionLabel: 'Stage Module',
          commandDraft: buildScannerDraft(dbModule, target, safeMode),
        },
      ],
    });
  }

  if (hasSnmp) {
    hits.push({
      ruleId: 'service:snmp',
      heading: 'SNMP Read-Only Enumeration (UDP 161)',
      bullets: ['Inspect system MIB details safely via `auxiliary/scanner/snmp/snmp_enum`.'],
      modules: [
        {
          modulePath: 'auxiliary/scanner/snmp/snmp_enum',
          rank: 'Normal',
          guardrailNote: 'Read-only MIB query',
          actionLabel: 'Stage Module',
          commandDraft: buildScannerDraft('auxiliary/scanner/snmp/snmp_enum', target, safeMode),
        },
      ],
    });
  }

  if (hasRedis) {
    hits.push({
      ruleId: 'service:redis',
      heading: 'Redis Exposure Check (Port 6379)',
      bullets: ['Check unauthenticated Redis INFO metadata via `auxiliary/scanner/redis/redis_server`.'],
      modules: [
        {
          modulePath: 'auxiliary/scanner/redis/redis_server',
          rank: 'Normal',
          guardrailNote: 'Read-only INFO check',
          actionLabel: 'Stage Module',
          commandDraft: buildScannerDraft('auxiliary/scanner/redis/redis_server', target, safeMode),
        },
      ],
    });
  }

  if (hasLdap) {
    hits.push({
      ruleId: 'service:directory',
      heading: 'Directory & Kerberos Surface (LDAP / Kerberos)',
      bullets: [
        'Inspect rootDSE and domain naming context with `auxiliary/gather/ldap_query` before authenticated enumeration.',
      ],
      modules: [
        {
          modulePath: 'auxiliary/gather/ldap_query',
          rank: 'Normal',
          guardrailNote: 'Read-only LDAP query',
          actionLabel: 'Stage Module',
          commandDraft: buildScannerDraft('auxiliary/gather/ldap_query', target, safeMode),
        },
      ],
    });
  }

  return hits;
}

export function evaluateCopilotRules(request: CopilotRuleRequest): CopilotRuleResponse {
  const startedAt = Date.now();
  const message = request.message.trim();
  const lower = message.toLowerCase();
  const safeMode = Boolean(request.safeMode);
  const depth = request.reasoningDepth ?? 'medium';
  const maxModules = depth === 'low' ? 2 : depth === 'high' ? 6 : 4;
  const workspaceName = request.workspaceName?.trim() || 'No workspace selected';
  const summary = request.inventorySummary ?? {};
  const activeHost = request.activeHost ?? null;
  const inlineIp = extractInlineTargetIp(message);
  const target = sanitizeTarget(activeHost?.ip ?? inlineIp);

  const matchedRules: string[] = [];
  const suggestedModules: CopilotSuggestedModule[] = [];
  const quickFollowUps: CopilotQuickFollowUp[] = [];
  const sections: string[] = [];

  // 1. /help command
  if (lower.startsWith('/help') || lower === 'help') {
    matchedRules.push('command:help');
    sections.push(
      [
        'Supported local rule-based commands:',
        '1. `/analyze` — Inspect active target host ports/services and generate prioritized enumeration steps.',
        '2. `/suggest` — Map open ports or named services (`smb`, `ssh`, `http`, `rdp`, `ftp`, `winrm`, `mssql`, `mysql`, `postgres`, `snmp`, `redis`, `ldap`) to Metasploit modules.',
        '3. `/draft` — Produce a clean, Safe Mode-aware `msfconsole` resource script ready for staging.',
        '4. `/triage` — Diagnose pasted `msfconsole` / Rex errors (`ConnectionRefused`, `STATUS_LOGON_FAILURE`, `no session was created`, `Bind failed`, `timeout`).',
        '5. `/pivot` — Draft session-aware `autoroute`, `socks_proxy`, and `portfwd` playbooks.',
      ].join('\n'),
    );
    quickFollowUps.push(
      { label: 'Analyze Active Host', prompt: '/analyze target' },
      { label: 'Suggest SMB & RDP Modules', prompt: '/suggest smb rdp modules' },
      { label: 'Pivot Playbook', prompt: '/pivot autoroute and socks5' },
    );
  }
  // 2. /pivot or lateral movement intent
  else if (
    lower.startsWith('/pivot') ||
    /\b(pivot|autoroute|socks|socks5|portfwd|lateral)\b/.test(lower)
  ) {
    matchedRules.push('playbook:pivot');
    const firstSession = summary.sessions?.[0];
    const sid = sanitizeSessionId(firstSession?.id);
    suggestedModules.push(
      {
        modulePath: 'post/multi/manage/autoroute',
        rank: 'Normal',
        guardrailNote: 'Session route registration',
        actionLabel: 'Stage Module',
        commandDraft: `use post/multi/manage/autoroute\nset SESSION ${sid}\nrun`,
      },
      {
        modulePath: 'auxiliary/server/socks_proxy',
        rank: 'Normal',
        guardrailNote: 'Loopback 127.0.0.1 bind',
        actionLabel: 'Stage Module',
        commandDraft: [
          'use auxiliary/server/socks_proxy',
          'set SRVHOST 127.0.0.1',
          'set SRVPORT 1080',
          'set VERSION 5',
          'run -j',
        ].join('\n'),
      },
    );
    if (firstSession) {
      sections.push(
        [
          `Pivot & Routing Playbook grounded in live Session #${sid} (${firstSession.ip}):`,
          `1. Register internal target subnets through Session #${sid} with \`post/multi/manage/autoroute\`.`,
          '2. Start a local SOCKS5 relay (`auxiliary/server/socks_proxy`) bound strictly to `127.0.0.1:1080`.',
          '3. Confirm active kernel routes in msfconsole using `route print` before scanning pivoted subnets.',
        ].join('\n'),
      );
    } else {
      sections.push(
        [
          `No active Framework sessions are currently recorded in \`${workspaceName}\`.`,
          '1. Establish a verified Meterpreter or shell session first before adding pivot routes.',
          '2. Use the staged `post/multi/manage/autoroute` template below and replace `<SESSION_ID>` once a session is open.',
        ].join('\n'),
      );
    }
    quickFollowUps.push(
      { label: 'Draft Route Print Check', prompt: '/draft route print verification' },
      { label: 'Analyze Active Host', prompt: '/analyze target' },
    );
  }
  // 3. /triage or log/session error analysis
  else if (
    lower.startsWith('/triage') ||
    /\b(rex::|connectionrefused|hostunreachable|logon_failure|no session was created|bind failed|timed? ?out|ssl|tls error|error log)\b/.test(
      lower,
    )
  ) {
    matchedRules.push('triage:diagnostics');
    const diagnostics: string[] = [];

    if (/connectionrefused|refused/.test(lower)) {
      matchedRules.push('error:connection_refused');
      diagnostics.push(
        '- **Connection Refused**: Verify the target port is listening (`db_services`), confirm `RPORT`, and check whether a host firewall is resetting connections.',
      );
    }
    if (/logon_failure|access_denied|auth(entication)? fail/.test(lower)) {
      matchedRules.push('error:auth_failure');
      diagnostics.push(
        '- **Authentication Failure**: Check `SMBDomain`/username format, verify password validity in Credentials / Loot, and watch domain account lockout thresholds.',
      );
    }
    if (/no session was created|exploit completed/.test(lower)) {
      matchedRules.push('error:no_session');
      diagnostics.push(
        '- **Exploit Completed, No Session**: Run `check` to confirm vulnerability, verify `LHOST`/`LPORT` egress reachability back to your listener, and test a matching architecture/payload.',
      );
    }
    if (/bind failed|address already in use/.test(lower)) {
      matchedRules.push('error:bind_failed');
      diagnostics.push(
        '- **Handler Bind Failed**: Verify `LHOST` exists on a local interface (`tun0`/`eth0`) and check `jobs -l` for a conflicting listener on `LPORT`.',
      );
    }
    if (/timeout|timed out|unreachable/.test(lower)) {
      matchedRules.push('error:timeout');
      diagnostics.push(
        '- **Timeout / Unreachable**: Check `route print` for missing pivot routes, verify VPN tunnel status, and reduce scan `THREADS`.',
      );
    }
    if (/session/.test(lower) && diagnostics.length === 0) {
      const liveSessions = summary.sessions ?? [];
      if (liveSessions.length > 0) {
        matchedRules.push('triage:sessions');
        const sessionLines = liveSessions.map(
          (s) => `- Session #${s.id} on ${s.ip} (${s.sessionType ?? 'session'} as ${s.user ?? 'unknown'})`,
        );
        diagnostics.push(
          `Active workspace sessions (${liveSessions.length}):`,
          ...sessionLines,
          '- Recommended read-only checks: `sysinfo`, `getuid`, `ipconfig` / `ifconfig`, and `post/multi/recon/local_exploit_suggester`.',
        );
        suggestedModules.push({
          modulePath: 'post/multi/recon/local_exploit_suggester',
          rank: 'Normal',
          guardrailNote: 'Read-only local check',
          actionLabel: 'Stage Module',
          commandDraft: `use post/multi/recon/local_exploit_suggester\nset SESSION ${sanitizeSessionId(liveSessions[0].id)}\nrun`,
        });
      } else {
        matchedRules.push('triage:sessions_empty');
        diagnostics.push(
          `No active sessions are open in \`${workspaceName}\` (0 sessions recorded).`,
          '- Once a session opens, re-run `/triage sessions` for session-grounded post-enumeration checks.',
        );
      }
    }

    if (diagnostics.length === 0) {
      diagnostics.push(
        'Paste a specific `msfconsole` error line (for example `Rex::ConnectionRefused`, `STATUS_LOGON_FAILURE`, `Exploit completed, but no session was created`, or `Bind failed`) and Nexus-Rules will provide targeted remediation steps.',
      );
    }

    sections.push(diagnostics.join('\n'));
    quickFollowUps.push(
      { label: 'Diagnose No Session', prompt: '/triage Exploit completed, but no session was created' },
      { label: 'Diagnose Bind Failed', prompt: '/triage Handler failed to bind LHOST LPORT' },
    );
  }
  // 4. Service / Host Analysis & Module Suggestion (/analyze, /suggest, /draft, or general query)
  else {
    const telemetryCorpus = [
      lower,
      ...(activeHost?.ports ?? []),
      ...(activeHost?.services ?? []),
      activeHost?.os ?? '',
    ]
      .join(' ')
      .toLowerCase();

    const hits = detectServiceRules(telemetryCorpus, target, safeMode, depth);

    if (hits.length > 0) {
      hits.forEach((hit, index) => {
        matchedRules.push(hit.ruleId);
        const bulletText = hit.bullets.map((b) => `  • ${b}`).join('\n');
        sections.push(`${index + 1}. ${hit.heading}:\n${bulletText}`);
        suggestedModules.push(...hit.modules);
        if (hit.followUp) quickFollowUps.push(hit.followUp);
      });
    } else {
      matchedRules.push('discovery:baseline');
      const threads = safeMode ? 5 : 10;
      suggestedModules.push(
        {
          modulePath: 'auxiliary/scanner/portscan/tcp',
          rank: 'Normal',
          guardrailNote: safeMode ? 'Safe Mode: THREADS capped at 5' : 'TCP discovery scanner',
          actionLabel: 'Stage Module',
          commandDraft: [
            'use auxiliary/scanner/portscan/tcp',
            `set RHOSTS ${target}`,
            'set PORTS 21,22,80,139,443,445,3389,5985',
            `set THREADS ${threads}`,
            'run',
          ].join('\n'),
        },
        {
          modulePath: 'auxiliary/scanner/discovery/arp_sweep',
          rank: 'Normal',
          guardrailNote: 'Local subnet host discovery',
          actionLabel: 'Stage Module',
          commandDraft: buildScannerDraft('auxiliary/scanner/discovery/arp_sweep', target, safeMode),
        },
      );

      if (!activeHost && (summary.hostCount ?? 0) === 0) {
        sections.push(
          [
            `No live host telemetry is recorded in \`${workspaceName}\` yet (0 hosts, 0 open ports, 0 sessions).`,
            '1. Run initial discovery in Scan & Recon or stage the parameterized TCP port scan below (replace `<TARGET_IP>`).',
            '2. You can also ask directly for any service playbook (e.g. `/suggest smb rdp http` or `/suggest ssh postgres`) to draft verified modules immediately.',
          ].join('\n'),
        );
      } else {
        sections.push(
          [
            `Selected target \`${target}\` has no matched service ports recorded yet.`,
            '1. Stage `auxiliary/scanner/portscan/tcp` to enumerate open ports safely.',
            '2. Once service banners populate, re-run `/analyze target` for prioritized verification modules.',
          ].join('\n'),
        );
      }
      quickFollowUps.push(
        { label: 'SMB & RDP Playbook', prompt: '/suggest smb rdp modules' },
        { label: 'Web & SSH Playbook', prompt: '/suggest http ssh modules' },
        { label: 'Command Reference', prompt: '/help' },
      );
    }
  }

  // Deduplicate suggested modules by modulePath and enforce depth cap
  const uniqueModules: CopilotSuggestedModule[] = [];
  const seenPaths = new Set<string>();
  for (const mod of suggestedModules) {
    if (!seenPaths.has(mod.modulePath)) {
      seenPaths.add(mod.modulePath);
      uniqueModules.push(mod);
    }
    if (uniqueModules.length >= maxModules) break;
  }

  const uniqueFollowUps = quickFollowUps.slice(0, 3);

  const introLine = activeHost
    ? `Based on live host \`${activeHost.ip}\` (${activeHost.hostname || 'unknown'}) in \`${workspaceName}\`:`
    : inlineIp
      ? `Rule-based playbook for operator-supplied target \`${target}\` in \`${workspaceName}\`:`
      : `Rule-based assessment in \`${workspaceName}\`:`;

  const footerLine = safeMode
    ? 'Safe Mode guardrails active: scanner threads capped at 5 and exploit modules restricted to `check` verification.'
    : 'Standard Mode: confirm target scope and run `check` before launching active modules.';

  const reply = [introLine, '', ...sections, '', footerLine].join('\n');

  const consoleDraft =
    uniqueModules[0]?.commandDraft ??
    `db_nmap -sV -T3 ${target}`;

  return {
    model: RULE_ENGINE_MODEL,
    engineMode: 'rule-based',
    source: 'node-rule-engine',
    latencyMs: Math.max(1, Date.now() - startedAt),
    reply,
    consoleDraft,
    suggestedModules: uniqueModules,
    quickFollowUps: uniqueFollowUps,
    matchedRules,
  };
}
