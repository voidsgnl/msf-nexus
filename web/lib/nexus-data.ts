export type WorkspaceName = string;
export type WorkspaceStatus = 'active' | 'standby' | 'archived';

export interface WorkspaceRecord {
  name: WorkspaceName;
  cidr: string;
  status: WorkspaceStatus;
  description: string;
  hosts: number;
  sessions: number;
  findings: number;
  updatedLabel: string;
  isDefault?: boolean;
}

export interface OperatorPreferences {
  alias: string;
  role: string;
  consoleDensity: 'compact' | 'comfortable';
}

export interface NotificationPreferences {
  desktopPopups: boolean;
  audioAlert: boolean;
  webhookForwarding: boolean;
}

export const DEFAULT_OPERATOR_PREFERENCES: OperatorPreferences = {
  alias: 'Operator (OP)',
  role: 'Lead Security Operator · Red Team Console',
  consoleDensity: 'compact',
};

export const DEFAULT_NOTIFICATION_PREFERENCES: NotificationPreferences = {
  desktopPopups: true,
  audioAlert: true,
  webhookForwarding: true,
};

export const INITIAL_WORKSPACES: WorkspaceRecord[] = [
  {
    name: 'internal_pentest_scope',
    cidr: '10.0.4.0/24, 192.168.50.0/24',
    status: 'active',
    description: 'Primary internal corporate assessment with active session telemetry and scheduled discovery.',
    hosts: 42, sessions: 4, findings: 18, updatedLabel: 'Sample record', isDefault: true,
  },
  {
    name: 'dmz_audit_q4',
    cidr: '172.16.12.0/24',
    status: 'active',
    description: 'Perimeter reverse-proxy, TLS gateway, and ingress service posture review.',
    hosts: 18, sessions: 1, findings: 7, updatedLabel: 'Sample record',
  },
  {
    name: 'cloud_posture_prod',
    cidr: '10.80.0.0/20',
    status: 'standby',
    description: 'VPC workload verification, container registry endpoints, and metadata checks.',
    hosts: 64, sessions: 0, findings: 11, updatedLabel: 'Sample record',
  },
  {
    name: 'branch_office_lan',
    cidr: '192.168.30.0/24',
    status: 'standby',
    description: 'Regional office segment validation, printer VLAN isolation, and SMB signing checks.',
    hosts: 29, sessions: 0, findings: 5, updatedLabel: 'Sample record',
  },
  {
    name: 'staging_api_review',
    cidr: '10.12.8.0/24',
    status: 'standby',
    description: 'Pre-release microservice gateway and REST authentication surface diagnostics.',
    hosts: 12, sessions: 0, findings: 3, updatedLabel: 'Sample record',
  },
  {
    name: 'legacy_infra_baseline',
    cidr: '10.0.99.0/24',
    status: 'archived',
    description: 'Read-only Q3 baseline snapshot retained for remediation comparison.',
    hosts: 21, sessions: 0, findings: 9, updatedLabel: 'Sample archive record',
  },
];

export interface TargetHost {
  ip: string;
  subnet: string;
  hostname: string;
  os: string;
  osShort: 'Linux' | 'Win' | 'IoT';
  ports: string[];
  banners: string;
  confidence: number;
  status: 'Active' | 'Idle' | 'Offline';
  tags?: string[];
  hasSession?: boolean;
  openCount?: number;
  x: number;
  y: number;
}

export interface NexusModule {
  id: string;
  path: string;
  name: string;
  category: 'Auxiliary' | 'Scanners' | 'Gather' | 'Post-Checks';
  subtree: string;
  platform: 'Windows' | 'Linux' | 'Multi';
  rank: 'Excellent' | 'Great' | 'Normal';
  cve?: string;
  date?: string;
  readOnly?: boolean;
  portLabel?: string;
  description: string;
  opsecNote: string;
  defaultPort: string;
  sourceSnippet: string;
}

export interface NexusSession {
  id: string;
  ip: string;
  hostname: string;
  platform: string;
  os: string;
  osShort: 'Win' | 'Linux';
  sessionType: string;
  user: string;
  process: string;
  routeShort: string;
  routeDetail: string;
  lastCheckIn: string;
  status: 'Active' | 'Idle 2m' | 'Closed';
  kind: 'Interactive' | 'Shell';
}

export interface CredentialRecord {
  id: string;
  num: number;
  sourceHost: string;
  port: number;
  proto: string;
  service: string;
  account: string;
  realm: string;
  type: 'NTLM Hash' | 'SHA-512 Hash' | 'SSH Key' | 'API Token';
  valueMasked: string;
  status: 'Verified' | 'Unverified';
}

export interface LootArtifact {
  id: string;
  filename: string;
  size: string;
  sourceHost: string;
  preview: string;
}

export interface TaskJob {
  id: number;
  name: string;
  command: string;
  scope: string;
  priority: 'High' | 'Medium' | 'Normal' | 'Low';
  progress: number;
  status: 'Running' | 'Completed' | 'Queued' | 'Paused';
  summary: string;
  ipsScanned: string;
  portsFound: string;
  workers: number;
}

export interface AlertItem {
  id: string;
  alertNumber: number;
  category: 'session' | 'finding' | 'scan' | 'warning';
  severity: 'CRITICAL' | 'HIGH' | 'INFO / SCAN' | 'SUCCESS / LOOT' | 'WARNING';
  title: string;
  subtitle: string;
  timestamp: string;
  host: string;
  user: string;
  sessionId?: string;
  read: boolean;
  actionPrimary: string;
  actionSecondary?: string;
}

export interface TaskEngineSettings {
  maxConcurrentJobs: number;
  threadsPerModule: number;
  queuePolicy: 'priority' | 'fifo' | 'fair';
  workerMemoryCapMb: number;
  enforceSafeMode: boolean;
  packetRateLimit: number;
  excludedCidrs: string;
  jobTimeoutMin: number;
  maxAutoRetries: number;
  backoffStrategy: 'exponential' | 'linear' | 'none';
  autoRunSmb: boolean;
  autoRunHttp: boolean;
  pauseOnHighRtt: boolean;
  retentionDays: '7d' | '30d' | '90d';
  logVerbosity: 'info' | 'verbose' | 'warn';
}

export const DEFAULT_TASK_SETTINGS: TaskEngineSettings = {
  maxConcurrentJobs: 8,
  threadsPerModule: 16,
  queuePolicy: 'priority',
  workerMemoryCapMb: 2048,
  enforceSafeMode: true,
  packetRateLimit: 100,
  excludedCidrs: '10.0.4.1/32, 10.0.4.254/32, 192.168.100.0/24',
  jobTimeoutMin: 45,
  maxAutoRetries: 2,
  backoffStrategy: 'exponential',
  autoRunSmb: true,
  autoRunHttp: true,
  pauseOnHighRtt: true,
  retentionDays: '30d',
  logVerbosity: 'info',
};

export const INITIAL_HOSTS: TargetHost[] = [
  {
    ip: '10.0.4.112',
    subnet: '192.168.50.0/24',
    hostname: 'WIN-SRV-2019',
    os: 'Windows Server 2019',
    osShort: 'Win',
    ports: ['80', '445', '139', '3389'],
    banners: 'Microsoft IIS 10.0 / SMBv2',
    confidence: 98,
    status: 'Active',
    hasSession: true,
    openCount: 1,
    x: 175,
    y: 190,
  },
  {
    ip: '10.0.4.102',
    subnet: '10.0.4.0/24',
    hostname: 'DC-WEB-01',
    os: 'Ubuntu 22.04 LTS',
    osShort: 'Linux',
    ports: ['22', '80', '443', '5432'],
    banners: 'OpenSSH 8.3p1 / Apache 2.4',
    confidence: 95,
    status: 'Active',
    tags: ['DC', 'WEB', 'DB'],
    openCount: 2,
    x: 105,
    y: 115,
  },
  {
    ip: '10.0.4.12',
    subnet: '10.0.4.0/24',
    hostname: 'Linux-DB-01',
    os: 'Debian 12 (Bookworm)',
    osShort: 'Linux',
    ports: ['22', '5432'],
    banners: 'PostgreSQL 12.4 / OpenSSH',
    confidence: 94,
    status: 'Active',
    openCount: 2,
    x: 165,
    y: 90,
  },
  {
    ip: '10.0.40.103',
    subnet: '192.168.50.0/24',
    hostname: 'APP-NODE-03',
    os: 'Debian 12',
    osShort: 'Linux',
    ports: ['22', '8080'],
    banners: 'OpenSSH 9.2p1 / Jetty 11',
    confidence: 91,
    status: 'Active',
    openCount: 2,
    x: 80,
    y: 180,
  },
  {
    ip: '172.16.10.24',
    subnet: '172.16.10.0/24',
    hostname: 'BASTION-24',
    os: 'CentOS Stream 9',
    osShort: 'Linux',
    ports: ['22'],
    banners: 'OpenSSH 8.7p1',
    confidence: 96,
    status: 'Active',
    openCount: 1,
    x: 120,
    y: 275,
  },
  {
    ip: '172.16.10.25',
    subnet: '172.16.10.0/24',
    hostname: 'WS-FIN-25',
    os: 'Windows 10 Enterprise',
    osShort: 'Win',
    ports: ['445', '3389'],
    banners: 'Microsoft Windows RPC / RDP',
    confidence: 92,
    status: 'Active',
    hasSession: true,
    openCount: 2,
    x: 270,
    y: 215,
  },
  {
    ip: '10.0.8.50',
    subnet: '10.0.8.0/24',
    hostname: 'FILES-50',
    os: 'Ubuntu 20.04 LTS',
    osShort: 'Linux',
    ports: ['22', '445'],
    banners: 'Samba 4.15 / OpenSSH 8.2p1',
    confidence: 93,
    status: 'Active',
    openCount: 1,
    x: 100,
    y: 325,
  },
  {
    ip: '10.0.8.32',
    subnet: '10.0.8.0/24',
    hostname: 'CAM-GW-32',
    os: 'Embedded Linux (IoT)',
    osShort: 'IoT',
    ports: ['80', '554'],
    banners: 'lighttpd 1.4 / RTSP Gateway',
    confidence: 88,
    status: 'Active',
    openCount: 2,
    x: 210,
    y: 290,
  },
];

export const INITIAL_MODULES: NexusModule[] = [
  {
    id: 'smb_ms17_010',
    path: 'auxiliary/scanner/smb/smb_ms17_010',
    name: 'smb_ms17_010',
    category: 'Auxiliary',
    subtree: 'scanner/smb',
    platform: 'Windows',
    rank: 'Excellent',
    cve: 'CVE-2017-0143',
    description:
      'Verifies SMBv1 dialect support and patch posture across Windows Server 2012/2016/2019 targets without modifying target state.',
    opsecNote: 'OPSEC Check: Low noise read-only probe. Check function supported.',
    defaultPort: '445',
    sourceSnippet: `class MetasploitModule < Msf::Auxiliary
  include Msf::Exploit::Remote::DCERPC
  include Msf::Exploit::Remote::SMB::Client
  include Msf::Auxiliary::Scanner

  def initialize(info = {})
    super(update_info(info,
      'Name'        => 'MS17-010 SMB RCE Detection',
      'Description' => 'Read-only SMBv1 dialect & Trans2 posture probe.',
      'License'     => MSF_LICENSE,
      'Rank'        => ExcellentRanking,
      'References'  => [['CVE', '2017-0143']]
    ))
  end

  def run_host(ip)
    connect
    smb_login
    print_good("#{ip}:#{rport} - Host SMB dialect posture verified")
  ensure
    disconnect
  end
end`,
  },
  {
    id: 'smb_version',
    path: 'auxiliary/scanner/smb/smb_version',
    name: 'smb_version',
    category: 'Scanners',
    subtree: 'scanner/smb',
    platform: 'Multi',
    rank: 'Normal',
    date: '2024-02-12',
    description: 'SMB Version & OS Fingerprinting Scanner across Windows and Samba hosts.',
    opsecNote: 'OPSEC Check: Standard SMB Negotiate protocol handshake.',
    defaultPort: '445',
    sourceSnippet: `class MetasploitModule < Msf::Auxiliary
  include Msf::Exploit::Remote::SMB::Client
  include Msf::Auxiliary::Scanner

  def initialize(info = {})
    super(update_info(info,
      'Name'        => 'SMB Version Detection',
      'Description' => 'Fingerprint SMB dialects, native OS, and LANMAN versions.',
      'Rank'        => NormalRanking
    ))
  end
end`,
  },
  {
    id: 'smb_enumshares',
    path: 'auxiliary/scanner/smb/smb_enumshares',
    name: 'smb_enumshares',
    category: 'Auxiliary',
    subtree: 'scanner/smb',
    platform: 'Windows',
    rank: 'Normal',
    readOnly: true,
    description: 'SMB Share Enumeration & ACL Audit for readable shares and permissions.',
    opsecNote: 'OPSEC Check: Read-only NetShareEnumAll RPC call.',
    defaultPort: '445',
    sourceSnippet: `class MetasploitModule < Msf::Auxiliary
  include Msf::Exploit::Remote::SMB::Client
  include Msf::Auxiliary::Scanner

  def initialize(info = {})
    super(update_info(info,
      'Name'        => 'SMB Share Enumeration',
      'Description' => 'Enumerate accessible SMB shares and read/write ACLs.',
      'Rank'        => NormalRanking
    ))
  end
end`,
  },
  {
    id: 'rdp_scanner',
    path: 'auxiliary/scanner/rdp/rdp_scanner',
    name: 'rdp_scanner',
    category: 'Scanners',
    subtree: 'scanner/rdp',
    platform: 'Windows',
    rank: 'Great',
    portLabel: 'Port 3389',
    description: 'RDP NLA & Certificate Compliance Check for Windows Terminal Services.',
    opsecNote: 'OPSEC Check: Passive TLS/CredSSP negotiation check.',
    defaultPort: '3389',
    sourceSnippet: `class MetasploitModule < Msf::Auxiliary
  include Msf::Exploit::Remote::RDP
  include Msf::Auxiliary::Scanner

  def initialize(info = {})
    super(update_info(info,
      'Name'        => 'RDP NLA Posture Scanner',
      'Description' => 'Checks Network Level Authentication and TLS security layer.',
      'Rank'        => GreatRanking
    ))
  end
end`,
  },
  {
    id: 'http_version',
    path: 'auxiliary/scanner/http/http_version',
    name: 'http_version',
    category: 'Scanners',
    subtree: 'scanner/http',
    platform: 'Multi',
    rank: 'Great',
    portLabel: 'Port 80/443',
    description: 'HTTP Server Header & TLS Version Fingerprinting Scanner.',
    opsecNote: 'OPSEC Check: Single HTTP HEAD request per target.',
    defaultPort: '80',
    sourceSnippet: `class MetasploitModule < Msf::Auxiliary
  include Msf::Exploit::Remote::HttpClient
  include Msf::Auxiliary::Scanner

  def run_host(ip)
    res = send_request_raw({'method' => 'HEAD', 'uri' => '/'})
    print_status("#{ip} - Server: #{res.headers['Server']}") if res
  end
end`,
  },
  {
    id: 'enum_shares_post',
    path: 'post/windows/gather/enum_shares',
    name: 'enum_shares',
    category: 'Post-Checks',
    subtree: 'gather',
    platform: 'Windows',
    rank: 'Great',
    readOnly: true,
    description: 'Post-session Windows share & mapped network drive enumeration.',
    opsecNote: 'OPSEC Check: Executes via existing active session API.',
    defaultPort: '445',
    sourceSnippet: `class MetasploitModule < Msf::Post
  def run
    print_status("Enumerating local and mapped shares on #{session.session_host}")
  end
end`,
  },
];

export const INITIAL_SESSIONS: NexusSession[] = [
  {
    id: '1',
    ip: '10.0.4.112',
    hostname: 'WIN-SRV-2019',
    platform: 'Windows x64',
    os: 'Windows Server 2019 Standard (Build 17763)',
    osShort: 'Win',
    sessionType: 'x64 Session',
    user: 'NT AUTHORITY\\SYSTEM',
    process: 'svchost.exe (PID: 3824) · x64',
    routeShort: 'Direct (tun0)',
    routeDetail: 'Pivoting Enabled: Route 192.168.50.0/24 via Session #1',
    lastCheckIn: '<1s ago',
    status: 'Active',
    kind: 'Interactive',
  },
  {
    id: '2',
    ip: '10.0.4.102',
    hostname: 'Ubuntu-Web-01',
    platform: 'Linux x64',
    os: 'Ubuntu 22.04.3 LTS (Kernel 5.15)',
    osShort: 'Linux',
    sessionType: 'x64 SSH',
    user: 'root',
    process: 'sshd (PID: 1492) · x64',
    routeShort: 'Direct (tun0)',
    routeDetail: 'Direct Route: 10.0.4.102 via tun0',
    lastCheckIn: '2s ago',
    status: 'Active',
    kind: 'Interactive',
  },
  {
    id: '3',
    ip: '192.168.50.40',
    hostname: 'Win10-Dev',
    platform: 'Windows x64',
    os: 'Windows 10 Enterprise (Build 19045)',
    osShort: 'Win',
    sessionType: 'x64 Shell',
    user: 'WORKGROUP\\dev-user',
    process: 'powershell.exe (PID: 6104) · x64',
    routeShort: 'Pivoted via 10.0.4.112',
    routeDetail: 'Pivoted via Session #1 (10.0.4.112)',
    lastCheckIn: '4s ago',
    status: 'Idle 2m',
    kind: 'Shell',
  },
  {
    id: '4',
    ip: '10.0.4.12',
    hostname: 'Linux-DB-01',
    platform: 'Linux x64',
    os: 'Debian 12 (Bookworm)',
    osShort: 'Linux',
    sessionType: 'x64 Shell',
    user: 'www-data',
    process: 'bash (PID: 2218) · x64',
    routeShort: 'Direct (tun0)',
    routeDetail: 'Direct Route: 10.0.4.12 via tun0',
    lastCheckIn: '12s ago',
    status: 'Active',
    kind: 'Shell',
  },
];

export const INITIAL_CREDENTIALS: CredentialRecord[] = [
  {
    id: 'cred-1',
    num: 1,
    sourceHost: '10.0.4.112 (WIN-SRV-2019)',
    port: 445,
    proto: 'tcp',
    service: 'smb',
    account: 'Administrator',
    realm: 'INTERNAL.LOCAL',
    type: 'NTLM Hash',
    valueMasked: '31d6cfe0d16ae931b73c59d7e0c089c0',
    status: 'Verified',
  },
  {
    id: 'cred-2',
    num: 2,
    sourceHost: '10.0.4.112 (WIN-SRV-2019)',
    port: 445,
    proto: 'tcp',
    service: 'smb',
    account: 'svc_backup',
    realm: 'INTERNAL.LOCAL',
    type: 'NTLM Hash',
    valueMasked: 'a2b1c3d4e5f6...9876543210ab',
    status: 'Verified',
  },
  {
    id: 'cred-3',
    num: 3,
    sourceHost: '10.0.4.102 (Ubuntu-Web-01)',
    port: 22,
    proto: 'tcp',
    service: 'ssh',
    account: 'root',
    realm: 'LOCALHOST',
    type: 'SSH Key',
    valueMasked: 'OPENSSH PRIVATE KEY (masked)',
    status: 'Verified',
  },
  {
    id: 'cred-4',
    num: 4,
    sourceHost: '192.168.50.40 (Win10-Dev)',
    port: 445,
    proto: 'tcp',
    service: 'smb',
    account: 'dev-user',
    realm: 'WORKGROUP',
    type: 'NTLM Hash',
    valueMasked: '4288a66a122f93f383ec67...',
    status: 'Unverified',
  },
];

export const INITIAL_LOOT_FILES: LootArtifact[] = [
  {
    id: 'loot-1',
    filename: 'sam_hashes.txt',
    size: '14 KB',
    sourceHost: '10.0.4.112',
    preview:
      'Administrator:500:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::\nsvc_backup:1104:aad3b435b51404eeaad3b435b51404ee:a2b1c3d4e5f677889900aabb98765432:::',
  },
  {
    id: 'loot-2',
    filename: 'id_rsa_root',
    size: '3.2 KB',
    sourceHost: '10.0.4.102',
    preview:
      '-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAABlwAAAAdzc2gtcn...\n[REDACTED FOR SAFE STORAGE]',
  },
  {
    id: 'loot-3',
    filename: 'config_prod_env',
    size: '1.2 KB',
    sourceHost: '10.0.4.12',
    preview:
      'PGHOST=10.0.4.12\nPGDATABASE=nexus_inventory\nPGUSER=audit_ro\nPGPASSWORD=********\nAPI_SIGNING_SECRET=********',
  },
  {
    id: 'loot-4',
    filename: 'smb_acl_audit.json',
    size: '8.6 KB',
    sourceHost: '10.0.4.112',
    preview:
      '{"host":"10.0.4.112","shares":[{"name":"ADMIN$","acl":"Administrators:FULL"},{"name":"NETLOGON","acl":"Authenticated Users:READ"}]}',
  },
];

export const INITIAL_TASKS: TaskJob[] = [
  {
    id: 401,
    name: 'db_nmap Service Scan',
    command: 'db_nmap -sV -O -p- 10.0.4.0/24 --max-rate 100',
    scope: '10.0.4.0/24',
    priority: 'Normal',
    progress: 68,
    status: 'Running',
    summary: '142 hosts scanned, 28 open ports',
    ipsScanned: '174 / 256',
    portsFound: '28 TCP',
    workers: 4,
  },
  {
    id: 402,
    name: 'auxiliary/scanner/smb/smb_version',
    command: 'use auxiliary/scanner/smb/smb_version; set RHOSTS 10.0.4.0/24; run',
    scope: '10.0.4.0/24',
    priority: 'Medium',
    progress: 42,
    status: 'Running',
    summary: '18 hosts checked',
    ipsScanned: '18 / 42',
    portsFound: '6 SMB',
    workers: 4,
  },
  {
    id: 405,
    name: 'post/windows/gather/enum_shares',
    command: 'run post/windows/gather/enum_shares SESSION=1',
    scope: 'Session #1',
    priority: 'High',
    progress: 100,
    status: 'Completed',
    summary: 'Share ACL audit finished',
    ipsScanned: '1 / 1',
    portsFound: '4 Shares',
    workers: 1,
  },
  {
    id: 408,
    name: 'auxiliary/scanner/ssh/ssh_version',
    command: 'use auxiliary/scanner/ssh/ssh_version; set RHOSTS 192.168.50.0/24; run',
    scope: '192.168.50.0/24',
    priority: 'Low',
    progress: 0,
    status: 'Queued',
    summary: 'Waiting for available worker slot',
    ipsScanned: '0 / 256',
    portsFound: '0 TCP',
    workers: 0,
  },
];

export const INITIAL_ALERTS: AlertItem[] = [
  {
    id: 'alert-402',
    alertNumber: 402,
    category: 'session',
    severity: 'CRITICAL',
    title: 'New Session #4 opened on 10.0.4.12',
    subtitle: 'Target: Linux-DB-01, interactive shell',
    timestamp: '2026-12-08 21:41:10',
    host: '10.0.4.12 (Linux-DB-01)',
    user: 'root',
    sessionId: '4',
    read: false,
    actionPrimary: 'Interact',
    actionSecondary: 'View Session',
  },
  {
    id: 'alert-401',
    alertNumber: 401,
    category: 'finding',
    severity: 'HIGH',
    title: 'Posture Finding Verified: SMBv1 on 10.0.4.112',
    subtitle: 'Target: WIN-SRV-2019, SMB port 445, Confidence: 98%',
    timestamp: '2026-12-08 21:38:44',
    host: '10.0.4.112 (WIN-SRV-2019)',
    user: 'NT AUTHORITY\\SYSTEM',
    read: false,
    actionPrimary: 'Inspect Finding',
  },
  {
    id: 'alert-399',
    alertNumber: 399,
    category: 'scan',
    severity: 'INFO / SCAN',
    title: 'db_nmap Scan Completed: 10.0.4.0/24',
    subtitle: '142 hosts scanned, 28 open ports found',
    timestamp: '2026-12-08 21:31:09',
    host: '10.0.4.0/24',
    user: 'Operator',
    read: false,
    actionPrimary: 'View Scan Report',
  },
  {
    id: 'alert-396',
    alertNumber: 396,
    category: 'finding',
    severity: 'SUCCESS / LOOT',
    title: 'Credentials Synced: 4 Hashes from 10.0.4.112',
    subtitle: 'Source: post/windows/gather/credentials',
    timestamp: '2026-12-08 21:24:51',
    host: '10.0.4.112 (WIN-SRV-2019)',
    user: 'Administrator',
    read: true,
    actionPrimary: 'View Loot',
  },
  {
    id: 'alert-392',
    alertNumber: 392,
    category: 'warning',
    severity: 'WARNING',
    title: 'Session #3 idle timeout threshold approaching',
    subtitle: 'Host 192.168.50.40 (Win10-Dev) idle for 2m via pivot',
    timestamp: '2026-12-08 21:19:02',
    host: '192.168.50.40 (Win10-Dev)',
    user: 'WORKGROUP\\dev-user',
    sessionId: '3',
    read: true,
    actionPrimary: 'Interact',
  },
];

export const INITIAL_ACTIVITY_LOG: {
  id: string;
  tag: '[+]' | '[*]' | '[!]';
  tone: 'success' | 'primary' | 'warning';
  text: string;
  time: string;
}[] = [
  { id: 'act-1', tag: '[+]', tone: 'success', text: 'Interactive session #4 opened on 10.0.4.12', time: '2m ago' },
  { id: 'act-2', tag: '[*]', tone: 'primary', text: 'db_nmap completed on 10.0.4.0/24', time: '10m ago' },
  { id: 'act-3', tag: '[+]', tone: 'success', text: 'Synced 4 credential hashes from 10.0.4.112', time: '12m ago' },
  { id: 'act-4', tag: '[*]', tone: 'primary', text: 'Auxiliary scanner auxiliary/scanner/smb/smb_version completed', time: '18m ago' },
];

export interface VulnerabilityFinding {
  id: string;
  cve: string;
  title: string;
  severity: 'Critical' | 'High' | 'Medium';
  hostIp: string;
  hostname: string;
  service: string;
  port: number;
  cvss: string;
  modulePath: string;
  status: 'Confirmed' | 'Investigating' | 'Mitigated';
  summary: string;
}

export interface ListenerHandler {
  id: string;
  name: string;
  payload: string;
  lhost: string;
  lport: number;
  protocol: 'HTTP' | 'HTTPS' | 'TCP' | 'DNS';
  status: 'Listening' | 'Paused';
  sessionsCount: number;
  startedAt: string;
}

export const INITIAL_VULNERABILITIES: VulnerabilityFinding[] = [
  {
    id: 'vuln-1',
    cve: 'CVE-2017-0143',
    title: 'SMBv1 Remote Code Execution Posture (MS17-010)',
    severity: 'Critical',
    hostIp: '10.0.4.112',
    hostname: 'WIN-SRV-2019',
    service: 'SMB',
    port: 445,
    cvss: '9.8',
    modulePath: 'auxiliary/scanner/smb/smb_ms17_010',
    status: 'Confirmed',
    summary: 'Legacy SMBv1 dialect enabled on port 445; verified via read-only dialect probe.',
  },
  {
    id: 'vuln-2',
    cve: 'CVE-2021-41773',
    title: 'Apache HTTP Server 2.4.49 Path Traversal Exposure',
    severity: 'High',
    hostIp: '10.0.4.102',
    hostname: 'DC-WEB-01',
    service: 'HTTP',
    port: 80,
    cvss: '7.5',
    modulePath: 'auxiliary/scanner/http/http_version',
    status: 'Confirmed',
    summary: 'Apache httpd banner indicates unpatched minor build on external-facing web tier.',
  },
  {
    id: 'vuln-3',
    cve: 'CVE-2019-0708',
    title: 'Remote Desktop Services NLA Disabled (BlueKeep Check)',
    severity: 'Critical',
    hostIp: '172.16.10.25',
    hostname: 'WS-FIN-25',
    service: 'RDP',
    port: 3389,
    cvss: '9.8',
    modulePath: 'auxiliary/scanner/rdp/rdp_scanner',
    status: 'Confirmed',
    summary: 'Network Level Authentication is not enforced on Terminal Services endpoint.',
  },
  {
    id: 'vuln-4',
    cve: 'CVE-2020-1472',
    title: 'Netlogon Secure Channel Enforcement Audit (Zerologon)',
    severity: 'Critical',
    hostIp: '10.0.4.112',
    hostname: 'WIN-SRV-2019',
    service: 'SMB',
    port: 445,
    cvss: '10.0',
    modulePath: 'auxiliary/scanner/smb/smb_version',
    status: 'Investigating',
    summary: 'Domain controller RPC signing policy requires verification for legacy client compatibility.',
  },
  {
    id: 'vuln-5',
    cve: 'CWE-521',
    title: 'PostgreSQL Weak SCRAM / Trust Auth Scope',
    severity: 'High',
    hostIp: '10.0.4.12',
    hostname: 'Linux-DB-01',
    service: 'PostgreSQL',
    port: 5432,
    cvss: '7.8',
    modulePath: 'auxiliary/scanner/http/http_version',
    status: 'Confirmed',
    summary: 'Database listening on internal subnet interface with permissive pg_hba CIDR rules.',
  },
  {
    id: 'vuln-6',
    cve: 'CVE-2023-38408',
    title: 'OpenSSH Forwarded Agent Exposure Check',
    severity: 'Medium',
    hostIp: '10.0.40.103',
    hostname: 'APP-NODE-03',
    service: 'SSH',
    port: 22,
    cvss: '5.9',
    modulePath: 'auxiliary/scanner/http/http_version',
    status: 'Mitigated',
    summary: 'SSH daemon banner audited; agent forwarding disabled via sshd_config hardening.',
  },
];

export const INITIAL_LISTENERS: ListenerHandler[] = [
  {
    id: 'lst-1',
    name: 'Primary HTTPS Handler',
    payload: 'windows/x64/meterpreter/reverse_https',
    lhost: '10.0.4.5',
    lport: 443,
    protocol: 'HTTPS',
    status: 'Listening',
    sessionsCount: 2,
    startedAt: '18:04:12',
  },
  {
    id: 'lst-2',
    name: 'Internal HTTP Callback',
    payload: 'linux/x64/meterpreter/reverse_http',
    lhost: '10.0.4.5',
    lport: 4444,
    protocol: 'HTTP',
    status: 'Listening',
    sessionsCount: 1,
    startedAt: '18:09:45',
  },
  {
    id: 'lst-3',
    name: 'Pivot TCP Relay',
    payload: 'windows/x64/shell/reverse_tcp',
    lhost: '10.0.4.5',
    lport: 5555,
    protocol: 'TCP',
    status: 'Listening',
    sessionsCount: 1,
    startedAt: '18:14:02',
  },
];

export type ThreatSeverity = 'Critical' | 'High' | 'Medium' | 'Low';

export interface ThreatPatchEntry {
  product: string;
  affectedVersions: string;
  fixedVersion: string;
  patchId: string;
  advisoryUrl: string;
}

export interface ThreatCveEntry {
  id: string;
  cve: string;
  title: string;
  vendor: string;
  severity: ThreatSeverity;
  cvss: string;
  cvssVector: string;
  cwe: string;
  epss: string;
  vector: string;
  published: string;
  dueDate?: string;
  ransomwareUse?: string;
  kevListed: boolean;
  correlatedService?: string;
  description: string;
  remediation: string;
  compensatingControls: string[];
  affectedPatches: ThreatPatchEntry[];
}

export interface AttackerIocEntry {
  id: string;
  indicator: string;
  kind: 'C2 IPv4' | 'Malicious Domain' | 'Payload SHA-256' | 'Scanner ASN';
  severity: ThreatSeverity;
  actor: string;
  confidence: number;
  region: string;
  lastSeen: string;
  tags: string;
}

