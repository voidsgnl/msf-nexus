export type WorkspaceId = `ws-${string}`;
export type WorkspaceName = string;
export type WorkspaceStatus = 'active' | 'standby' | 'archived';

export interface WorkspaceRecord {
  id: WorkspaceId;
  slug: string;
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
  alias: 'Operator',
  role: 'Operator',
  consoleDensity: 'compact',
};

export const DEFAULT_NOTIFICATION_PREFERENCES: NotificationPreferences = {
  desktopPopups: true,
  audioAlert: true,
  webhookForwarding: true,
};

export const INITIAL_WORKSPACES: WorkspaceRecord[] = [
];

export interface TargetHost {
  ip: string;
  subnet: string;
  hostname: string;
  os: string;
  osShort: 'Linux' | 'Win' | 'IoT' | 'Unknown';
  ports: string[];
  services?: string[];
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

export interface NexusOperation {
  id: string;
  workspace_id: string;
  action: string;
  target: string;
  port: number;
  threads: number;
  status:
    | 'awaiting_approval'
    | 'approved'
    | 'dispatching'
    | 'running'
    | 'completed'
    | 'failed'
    | 'cancel_requested'
    | 'cancelled';
  safe_mode: boolean;
  approved: boolean;
  framework_job_id: string | null;
  result: unknown | null;
  error: string | null;
  created_at: number;
  updated_at: number;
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
  enforceSafeMode: false,
  packetRateLimit: 100,
  excludedCidrs: '',
  jobTimeoutMin: 45,
  maxAutoRetries: 2,
  backoffStrategy: 'exponential',
  autoRunSmb: false,
  autoRunHttp: false,
  pauseOnHighRtt: true,
  retentionDays: '30d',
  logVerbosity: 'info',
};

export const INITIAL_HOSTS: TargetHost[] = [
];

export const INITIAL_MODULES: NexusModule[] = [
];

export const INITIAL_SESSIONS: NexusSession[] = [
];

export const INITIAL_CREDENTIALS: CredentialRecord[] = [
];

export const INITIAL_LOOT_FILES: LootArtifact[] = [
];

export const INITIAL_TASKS: TaskJob[] = [
];

export const INITIAL_ALERTS: AlertItem[] = [
];

export const INITIAL_ACTIVITY_LOG: {
  id: string;
  tag: '[+]' | '[*]' | '[!]';
  tone: 'success' | 'primary' | 'warning';
  text: string;
  time: string;
}[] = [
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
];

export const INITIAL_LISTENERS: ListenerHandler[] = [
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

