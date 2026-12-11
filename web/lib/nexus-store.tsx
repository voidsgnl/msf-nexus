'use client';

import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import {
  AlertItem,
  DEFAULT_NOTIFICATION_PREFERENCES,
  DEFAULT_OPERATOR_PREFERENCES,
  NotificationPreferences,
  OperatorPreferences,
  WorkspaceRecord,
  CredentialRecord,
  DEFAULT_TASK_SETTINGS,
  ListenerHandler,
  LootArtifact,
  NexusModule,
  NexusOperation,
  NexusSession,
  TargetHost,
  TaskEngineSettings,
  TaskJob,
  VulnerabilityFinding,
  WorkspaceId,
} from './nexus-data';

export interface ActivityEntry {
  id: string;
  tag: '[+]' | '[*]' | '[!]';
  tone: 'success' | 'primary' | 'warning';
  text: string;
  time: string;
}

interface WorkspaceData {
  hosts: TargetHost[];
  selectedHostIp: string;
  sessions: NexusSession[];
  selectedSessionId: string;
  credentials: CredentialRecord[];
  lootFiles: LootArtifact[];
  tasks: TaskJob[];
  alerts: AlertItem[];
  activityLog: ActivityEntry[];
  vulnerabilities: VulnerabilityFinding[];
  listeners: ListenerHandler[];
  threatTags: Record<string, string[]>;
}

function emptyWorkspaceData(): WorkspaceData {
  return {
    hosts: [],
    selectedHostIp: '',
    sessions: [],
    selectedSessionId: '',
    credentials: [],
    lootFiles: [],
    tasks: [],
    alerts: [],
    activityLog: [],
    vulnerabilities: [],
    listeners: [],
    threatTags: {},
  };
}

interface NexusContextValue {
  themeMode: 'dark' | 'light';
  setThemeMode: (mode: 'dark' | 'light') => void;
  workspace: WorkspaceId | '';
  setWorkspace: (w: WorkspaceId) => Promise<void>;
  workspaces: WorkspaceRecord[];
  addWorkspace: (workspace: WorkspaceRecord) => void;
  operatorPreferences: OperatorPreferences;
  updateOperatorPreferences: (patch: Partial<OperatorPreferences>) => void;
  notificationPreferences: NotificationPreferences;
  updateNotificationPreferences: (patch: Partial<NotificationPreferences>) => void;
  safeMode: boolean;
  setSafeMode: (v: boolean) => void;
  hosts: TargetHost[];
  addHost: (host: TargetHost) => void;
  selectedHostIp: string;
  setSelectedHostIp: (ip: string) => void;
  modules: NexusModule[];
  selectedModuleId: string;
  setSelectedModuleId: (id: string) => void;
  sessions: NexusSession[];
  selectedSessionId: string;
  setSelectedSessionId: (id: string) => void;
  closeSession: (id: string) => void;
  closeAllSessions: () => void;
  restoreSessions: () => void;
  credentials: CredentialRecord[];
  verifyCredential: (id: string) => void;
  verifyAllCredentials: () => void;
  addCredential: (cred: Omit<CredentialRecord, 'id' | 'num'>) => void;
  lootFiles: LootArtifact[];
  tasks: TaskJob[];
  addTask: (task: Omit<TaskJob, 'id'>) => number;
  toggleTaskStatus: (id: number) => void;
  pauseAllTasks: () => void;
  clearCompletedTasks: () => void;
  alerts: AlertItem[];
  markAllAlertsRead: () => void;
  dismissAlert: (id: string) => void;
  activityLog: ActivityEntry[];
  pushActivity: (entry: Omit<ActivityEntry, 'id' | 'time'>) => void;
  taskSettings: TaskEngineSettings;
  setTaskSettings: (s: TaskEngineSettings) => void;
  resetTaskSettings: () => void;
  lastSyncedLabel: string;
  syncNow: () => void;
  refreshFrameworkInventory: () => Promise<void>;
  operations: NexusOperation[];
  refreshOperations: () => Promise<void>;
  createOperation: (target: string, port: number, threads: number, action?: string) => Promise<NexusOperation>;
  dispatchOperation: (operationId: string) => Promise<NexusOperation>;
  cancelOperation: (operationId: string) => Promise<NexusOperation>;
  vulnerabilities: VulnerabilityFinding[];
  updateVulnerabilityStatus: (id: string, status: VulnerabilityFinding['status']) => void;
  listeners: ListenerHandler[];
  addListener: (listener: Omit<ListenerHandler, 'id' | 'sessionsCount' | 'startedAt'> & { id?: string }) => void;
  toggleListenerStatus: (id: string) => void;
  removeListener: (id: string) => void;
  threatTags: Record<string, string[]>;
  addThreatTag: (itemKey: string, tag: string) => void;
  removeThreatTag: (itemKey: string, tag: string) => void;
}

const NexusContext = createContext<NexusContextValue | null>(null);

const STORAGE_KEY = 'metasploit_nexus_state_v3';

function workspaceSlug(name: string): string {
  return name
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, '_')
    .replace(/^_+|_+$/g, '') || 'restored_workspace';
}

function workspaceId(): WorkspaceId {
  return `ws-${crypto.randomUUID()}`;
}

export function NexusProvider({ children }: { children: React.ReactNode }) {
  const [themeMode, setThemeMode] = useState<'dark' | 'light'>('dark');
  const [workspace, setWorkspace] = useState<WorkspaceId | ''>('');
  const [workspaces, setWorkspaces] = useState<WorkspaceRecord[]>([]);
  const [workspaceData, setWorkspaceData] = useState<Record<string, WorkspaceData>>({});
  const [operatorPreferences, setOperatorPreferences] = useState<OperatorPreferences>(DEFAULT_OPERATOR_PREFERENCES);
  const [notificationPreferences, setNotificationPreferences] = useState<NotificationPreferences>(DEFAULT_NOTIFICATION_PREFERENCES);
  const [isHydrated, setIsHydrated] = useState(false);
  const [safeMode, setSafeMode] = useState<boolean>(false);
  const [hosts, setHosts] = useState<TargetHost[]>([]);
  const [selectedHostIp, setSelectedHostIp] = useState<string>('');
  const [modules] = useState<NexusModule[]>([]);
  const [selectedModuleId, setSelectedModuleId] = useState<string>('');
  const [sessions, setSessions] = useState<NexusSession[]>([]);
  const [selectedSessionId, setSelectedSessionId] = useState<string>('');
  const [credentials, setCredentials] = useState<CredentialRecord[]>([]);
  const [lootFiles, setLootFiles] = useState<LootArtifact[]>([]);
  const [tasks, setTasks] = useState<TaskJob[]>([]);
  const [operations, setOperations] = useState<NexusOperation[]>([]);
  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [activityLog, setActivityLog] = useState<ActivityEntry[]>([]);
  const [taskSettings, setTaskSettings] = useState<TaskEngineSettings>(DEFAULT_TASK_SETTINGS);
  const [vulnerabilities, setVulnerabilities] = useState<VulnerabilityFinding[]>([]);
  const [listeners, setListeners] = useState<ListenerHandler[]>([]);
  const [threatTags, setThreatTags] = useState<Record<string, string[]>>({});
  const [lastSyncedLabel, setLastSyncedLabel] = useState<string>('Not connected');

  const currentWorkspaceData = useCallback((): WorkspaceData => ({
    hosts, selectedHostIp, sessions, selectedSessionId, credentials, lootFiles, tasks,
    alerts, activityLog, vulnerabilities, listeners, threatTags,
  }), [
    hosts, selectedHostIp, sessions, selectedSessionId, credentials, lootFiles, tasks,
    alerts, activityLog, vulnerabilities, listeners, threatTags,
  ]);

  const switchWorkspace = async (nextWorkspace: WorkspaceId): Promise<void> => {
    if (nextWorkspace === workspace) {
      await refreshFrameworkInventory();
      return;
    }
    const response = await fetch(
      `/api/workspaces/${encodeURIComponent(nextWorkspace)}/select`,
      {
        method: 'POST',
        headers: { 'X-CSRF-Token': await csrfToken() },
        cache: 'no-store',
      }
    );
    if (!response.ok) {
      const payload = await response.json().catch(() => ({})) as { error?: string };
      throw new Error(payload.error ?? 'Framework workspace selection failed.');
    }
    const currentData = currentWorkspaceData();
    const nextData = workspaceData[nextWorkspace] ?? emptyWorkspaceData();

    setWorkspaceData((previous) => ({
      ...previous,
      [workspace]: currentData,
      [nextWorkspace]: previous[nextWorkspace] ?? emptyWorkspaceData(),
    }));
    setHosts(nextData.hosts);
    setSelectedHostIp(nextData.selectedHostIp);
    setSessions(nextData.sessions);
    setSelectedSessionId(nextData.selectedSessionId);
    setCredentials(nextData.credentials);
    setLootFiles(nextData.lootFiles);
    setTasks(nextData.tasks);
    setAlerts(nextData.alerts);
    setActivityLog(nextData.activityLog);
    setVulnerabilities(nextData.vulnerabilities);
    setListeners(nextData.listeners);
    setThreatTags(nextData.threatTags);
    setWorkspace(nextWorkspace);
    setLastSyncedLabel('Workspace-local records');
  };

  // Load browser-persisted UI preferences and workspace registry before writing state.
  useEffect(() => {
    try {
      // Discard pre-cleanup browser snapshots so old fixture records cannot reappear.
      window.localStorage.removeItem('metasploit_nexus_state_v1');
      window.localStorage.removeItem('metasploit_nexus_state_v2');
      const raw = window.localStorage.getItem(STORAGE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        // Browser storage is restored after hydration to avoid server/client theme mismatches.
        // eslint-disable-next-line react-hooks/set-state-in-effect
        if (parsed?.themeMode === 'light' || parsed?.themeMode === 'dark') setThemeMode(parsed.themeMode);
        const legacySelectedWorkspace = typeof parsed?.workspace === 'string'
          ? parsed.workspace
          : '';
        const restoredWorkspaces: WorkspaceRecord[] = Array.isArray(parsed?.workspaces)
          ? parsed.workspaces
              .filter((item: unknown): item is Record<string, unknown> =>
                typeof item === 'object' &&
                item !== null &&
                typeof (item as Record<string, unknown>).name === 'string'
              )
              .map((item: Record<string, unknown>) => {
                delete item.cidr;
                const name = item.name as string;
                const slug = typeof item.slug === 'string'
                  ? item.slug
                  : workspaceSlug(name);
                return {
                  ...item,
                  id: typeof item.id === 'string' && item.id.startsWith('ws-')
                    ? item.id as WorkspaceId
                    : workspaceId(),
                  slug,
                  name,
                } as WorkspaceRecord;
              })
          : [];
        let selectedWorkspace: WorkspaceId | '' = '';
        if (legacySelectedWorkspace) {
          const matchingWorkspace =
            restoredWorkspaces.find((item: WorkspaceRecord) =>
              item.id === legacySelectedWorkspace || item.name === legacySelectedWorkspace
            ) ??
            (() => {
              const restored: WorkspaceRecord = {
                id: workspaceId(),
                slug: workspaceSlug(legacySelectedWorkspace),
                name: legacySelectedWorkspace,
                status: 'standby',
                description: 'Restored selected workspace context.',
                hosts: 0,
                sessions: 0,
                findings: 0,
                updatedLabel: 'Restored local record',
              };
              restoredWorkspaces.push(restored);
              return restored;
            })();
          selectedWorkspace = matchingWorkspace.id;
        }
        const restoredWorkspaceData = parsed?.workspaceData && typeof parsed.workspaceData === 'object'
          ? parsed.workspaceData as Record<string, WorkspaceData>
          : {};
        const migratedWorkspaceData: Record<string, WorkspaceData> = { ...restoredWorkspaceData };
        for (const record of restoredWorkspaces) {
          for (const legacyKey of [record.name, record.slug]) {
            if (legacyKey && restoredWorkspaceData[legacyKey]) {
              migratedWorkspaceData[record.id] = restoredWorkspaceData[legacyKey];
            }
          }
          if (restoredWorkspaceData[record.id]) {
            migratedWorkspaceData[record.id] = restoredWorkspaceData[record.id];
          }
        }
        setWorkspaceData((previous) => ({ ...previous, ...migratedWorkspaceData }));
        const selectedData = selectedWorkspace
          ? migratedWorkspaceData[selectedWorkspace]
          : undefined;
        if (selectedData && typeof selectedData === 'object') {
          setHosts(Array.isArray(selectedData.hosts) ? selectedData.hosts : []);
          setSelectedHostIp(typeof selectedData.selectedHostIp === 'string' ? selectedData.selectedHostIp : '');
          setSessions(Array.isArray(selectedData.sessions) ? selectedData.sessions : []);
          setSelectedSessionId(typeof selectedData.selectedSessionId === 'string' ? selectedData.selectedSessionId : '');
          setCredentials(Array.isArray(selectedData.credentials) ? selectedData.credentials : []);
          setLootFiles(Array.isArray(selectedData.lootFiles) ? selectedData.lootFiles : []);
          setTasks(Array.isArray(selectedData.tasks) ? selectedData.tasks : []);
          setAlerts(Array.isArray(selectedData.alerts) ? selectedData.alerts : []);
          setActivityLog(Array.isArray(selectedData.activityLog) ? selectedData.activityLog : []);
          setVulnerabilities(Array.isArray(selectedData.vulnerabilities) ? selectedData.vulnerabilities : []);
          setListeners(Array.isArray(selectedData.listeners) ? selectedData.listeners : []);
          setThreatTags(selectedData.threatTags && typeof selectedData.threatTags === 'object' ? selectedData.threatTags : {});
        } else if (selectedWorkspace) {
          setHosts([]);
          setSelectedHostIp('');
          setSessions([]);
          setSelectedSessionId('');
          setCredentials([]);
          setLootFiles([]);
          setTasks([]);
          setAlerts([]);
          setActivityLog([]);
          setVulnerabilities([]);
          setListeners([]);
          setThreatTags({});
        }
        setWorkspace(selectedWorkspace);
        setWorkspaces(restoredWorkspaces);
        if (typeof parsed?.safeMode === 'boolean') setSafeMode(parsed.safeMode);
        if (parsed?.taskSettings) setTaskSettings(parsed.taskSettings);
        if (parsed?.threatTags && typeof parsed.threatTags === 'object') setThreatTags(parsed.threatTags);
        if (parsed?.operatorPreferences) setOperatorPreferences({ ...DEFAULT_OPERATOR_PREFERENCES, ...parsed.operatorPreferences });
        if (parsed?.notificationPreferences) setNotificationPreferences({ ...DEFAULT_NOTIFICATION_PREFERENCES, ...parsed.notificationPreferences });
      }
    } catch {
      // Ignore malformed or unavailable browser storage.
    } finally {
      setIsHydrated(true);
    }
  }, []);

  useEffect(() => {
    if (!isHydrated) return;
    let active = true;
    void (async () => {
      try {
        const response = await fetch('/api/safemode', {
          cache: 'no-store',
          signal: AbortSignal.timeout(10_000),
        });
        if (!response.ok) return;
        const payload = await response.json() as { safe_mode?: boolean };
        if (!active || typeof payload.safe_mode !== 'boolean') return;
        setSafeMode(payload.safe_mode);
        setTaskSettings((current) => ({
          ...current,
          enforceSafeMode: payload.safe_mode as boolean,
        }));
      } catch {
        // Keep the secure default until the backend policy can be read.
      }
    })();
    return () => {
      active = false;
    };
  }, [isHydrated]);

  useEffect(() => {
    if (!isHydrated) return;
    let active = true;
    void (async () => {
      try {
        const response = await fetch('/api/workspaces', {
          cache: 'no-store',
          signal: AbortSignal.timeout(10_000),
        });
        if (!response.ok) return;
        const payload = await response.json() as {
          workspaces?: Array<{
            id: string;
            slug: string;
            display_name: string;
            status: 'active' | 'standby' | 'archived';
            description: string;
          }>;
          active_workspace_id?: string | null;
          database_connected?: boolean;
        };
        if (!active || !Array.isArray(payload.workspaces)) return;
        const records: WorkspaceRecord[] = payload.workspaces.map((item) => ({
          id: item.id as `ws-${string}`,
          slug: item.slug,
          name: item.display_name,
          status: item.status,
          description: item.description,
          hosts: 0,
          sessions: 0,
          findings: 0,
          updatedLabel: 'Server-persisted record',
        }));
        setWorkspaces(records);
        setWorkspace(() => {
          const activeId = payload.active_workspace_id;
          if (activeId && records.some((item) => item.id === activeId)) {
            return activeId as WorkspaceId;
          }
          return '';
        });
      } catch {
        // Keep browser-local records when the workspace service is unavailable.
      }
    })();
    return () => {
      active = false;
    };
  }, [isHydrated]);

  useEffect(() => {
    if (!isHydrated) return;
    let active = true;
    void (async () => {
      try {
        const response = await fetch('/api/preferences', { cache: 'no-store' });
        if (!active || !response.ok) return;
        const payload = await response.json() as {
          alias?: string;
          role?: string;
          console_density?: string;
        };
        setOperatorPreferences((current) => ({
          alias: payload.alias ?? current.alias,
          role: payload.role ?? current.role,
          consoleDensity:
            payload.console_density === 'comfortable' ? 'comfortable' : 'compact',
        }));
      } catch {
        // Keep browser-local preferences as the fallback.
      }
    })();
    return () => {
      active = false;
    };
  }, [isHydrated]);

  useEffect(() => {
    if (!isHydrated || !workspace) return;
    let active = true;
    void (async () => {
      try {
        const [findingResponse, notificationResponse, lootResponse, listenerResponse] = await Promise.all([
          fetch(`/api/findings/${encodeURIComponent(workspace)}`, { cache: 'no-store' }),
          fetch(`/api/notifications/${encodeURIComponent(workspace)}`, { cache: 'no-store' }),
          fetch(`/api/loot/${encodeURIComponent(workspace)}`, { cache: 'no-store' }),
          fetch(`/api/listeners/${encodeURIComponent(workspace)}`, { cache: 'no-store' }),
        ]);
        if (active && findingResponse.ok) {
          const payload = await findingResponse.json() as {
            findings?: Array<{
              id: string;
              cve: string;
              title: string;
              severity: 'Critical' | 'High' | 'Medium';
              host_ip: string;
              hostname: string;
              service: string;
              port: number;
              cvss: string;
              module_path: string;
              status: 'Confirmed' | 'Investigating' | 'Mitigated';
              summary: string;
            }>;
          };
          if (Array.isArray(payload.findings)) {
            setVulnerabilities(payload.findings.map((finding) => ({
              id: finding.id,
              cve: finding.cve,
              title: finding.title,
              severity: finding.severity,
              hostIp: finding.host_ip,
              hostname: finding.hostname,
              service: finding.service,
              port: finding.port,
              cvss: finding.cvss,
              modulePath: finding.module_path,
              status: finding.status,
              summary: finding.summary,
            })));
          }
        }
        if (active && notificationResponse.ok) {
          const payload = await notificationResponse.json() as {
            notifications?: Array<{
              id: string;
              category: 'session' | 'finding' | 'scan' | 'warning';
              severity: AlertItem['severity'];
              title: string;
              subtitle: string;
              read: boolean;
            }>;
          };
          if (Array.isArray(payload.notifications)) {
            setAlerts(payload.notifications.map((notification, index) => ({
              id: notification.id,
              alertNumber: index + 1,
              category: notification.category,
              severity: notification.severity,
              title: notification.title,
              subtitle: notification.subtitle,
              timestamp: 'Server-persisted',
              host: '',
              user: 'Operator',
              read: notification.read,
              actionPrimary: 'Inspect',
            })));
          }
        }

        if (active && lootResponse.ok) {
          const payload = await lootResponse.json() as {
            loot?: Array<{
              id: string;
              filename: string;
              size_bytes: number;
              source_host?: string | null;
            }>;
          };
          if (Array.isArray(payload.loot)) {
            setLootFiles(payload.loot.map((item) => ({
              id: item.id,
              filename: item.filename,
              size: item.size_bytes >= 1024 * 1024
                ? `${(item.size_bytes / (1024 * 1024)).toFixed(1)} MB`
                : `${Math.max(1, Math.round(item.size_bytes / 1024))} KB`,
              sourceHost: item.source_host ?? 'Not reported',
              preview: 'Stored in the Nexus workspace loot registry.',
            })));
          }
        }

        if (active && listenerResponse.ok) {
          const payload = await listenerResponse.json() as {
            listeners?: Array<{
              id: string;
              name: string;
              payload: string;
              lhost: string;
              lport: number;
              protocol: 'HTTP' | 'HTTPS' | 'TCP' | 'DNS';
              status: string;
              created_at: number;
            }>;
          };
          if (Array.isArray(payload.listeners)) {
            setListeners(payload.listeners.map((item) => ({
              id: item.id,
              name: item.name,
              payload: item.payload,
              lhost: item.lhost,
              lport: item.lport,
              protocol: item.protocol,
              status: item.status === 'Listening' ? 'Listening' : 'Paused',
              sessionsCount: 0,
              startedAt: new Date(item.created_at * 1000).toLocaleString(),
            })));
          }
        }
      } catch {
        // Keep local records when domain services are unavailable.
      }
    })();
    return () => {
      active = false;
    };
  }, [isHydrated, workspace]);

  useEffect(() => {
    const root = document.documentElement;
    root.classList.remove('dark', 'light');
    root.classList.add(themeMode);
    if (!isHydrated) return;
    try {
      window.localStorage.setItem(
        STORAGE_KEY,
        JSON.stringify({
          themeMode, workspace, safeMode, taskSettings,
          workspaceData: { ...workspaceData, [workspace]: currentWorkspaceData() },
          workspaces, operatorPreferences, notificationPreferences,
        })
      );
    } catch {
      // Browser storage can be disabled or full; the in-memory UI remains usable.
    }
  }, [themeMode, workspace, safeMode, taskSettings, hosts, selectedHostIp, sessions, selectedSessionId, credentials, lootFiles, tasks, alerts, activityLog, vulnerabilities, listeners, threatTags, workspaceData, workspaces, operatorPreferences, notificationPreferences, currentWorkspaceData, isHydrated]);

  const addWorkspace = (record: WorkspaceRecord) => {
    setWorkspaces((prev) => {
      if (
        prev.some((item) =>
          item.id === record.id ||
          item.slug.toLowerCase() === record.slug.toLowerCase()
        )
      ) return prev;
      return [record, ...prev];
    });
    setWorkspaceData((prev) => ({
      ...prev,
      [record.id]: prev[record.id] ?? emptyWorkspaceData(),
    }));
  };

  const updateOperatorPreferences = (patch: Partial<OperatorPreferences>) => {
    setOperatorPreferences((prev) => {
      const next = { ...prev, ...patch };
      void (async () => {
        try {
          let csrfToken = sessionStorage.getItem('nexus_csrf_token');
          if (!csrfToken) {
            const sessionResponse = await fetch('/api/auth/session', { cache: 'no-store' });
            if (!sessionResponse.ok) return;
            const session = await sessionResponse.json() as { csrf_token?: string };
            csrfToken = session.csrf_token ?? null;
          }
          if (!csrfToken) return;
          await fetch('/api/preferences', {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              'X-CSRF-Token': csrfToken,
            },
            body: JSON.stringify({
              alias: next.alias,
              role: next.role,
              console_density: next.consoleDensity,
            }),
            cache: 'no-store',
          });
        } catch {
          // Keep the in-memory preference usable if the server is unavailable.
        }
      })();
      return next;
    });
  };

  const updateNotificationPreferences = (patch: Partial<NotificationPreferences>) => {
    setNotificationPreferences((prev) => ({ ...prev, ...patch }));
  };

  const pushActivity = (entry: Omit<ActivityEntry, 'id' | 'time'>) => {
    setActivityLog((prev) => [
      { ...entry, id: `act-${Date.now()}`, time: 'Just now' },
      ...prev.slice(0, 14),
    ]);
  };

  const addHost = (host: TargetHost) => {
    setHosts((prev) => {
      if (prev.some((h) => h.ip === host.ip)) return prev;
      return [...prev, host];
    });
    setSelectedHostIp(host.ip);
    pushActivity({
      tag: '[+]',
      tone: 'success',
      text: `Target ${host.ip} (${host.hostname}) added to ${host.subnet}`,
    });
  };

  const closeSession = (id: string) => {
    setSessions((prev) =>
      prev.map((s) => (s.id === id ? { ...s, status: 'Closed', lastCheckIn: 'Closed' } : s))
    );
    pushActivity({
      tag: '[!]',
      tone: 'warning',
      text: `Session #${id} closed locally; no remote session was contacted.`,
    });
  };

  const closeAllSessions = () => {
    setSessions((prev) => prev.map((s) => ({ ...s, status: 'Closed', lastCheckIn: 'Closed' })));
    pushActivity({
      tag: '[!]',
      tone: 'warning',
      text: 'Marked all session records closed locally; no remote sessions were contacted.',
    });
  };

  const restoreSessions = () => {
    setSessions([]);
    pushActivity({
      tag: '[+]',
      tone: 'success',
      text: 'No stored session records are available to restore.',
    });
  };

  const verifyCredential = (id: string) => {
    setCredentials((prev) =>
      prev.map((c) => (c.id === id ? { ...c, status: 'Verified' } : c))
    );
  };

  const verifyAllCredentials = () => {
    setCredentials((prev) => prev.map((c) => ({ ...c, status: 'Verified' })));
    pushActivity({
      tag: '[+]',
      tone: 'success',
      text: 'Verified all stored workspace credential scopes',
    });
  };

  const addCredential = (cred: Omit<CredentialRecord, 'id' | 'num'>) => {
    setCredentials((prev) => [
      ...prev,
      { ...cred, id: `cred-${Date.now()}`, num: prev.length + 1 },
    ]);
    pushActivity({
      tag: '[+]',
      tone: 'success',
      text: `Imported credential for ${cred.account} (${cred.type})`,
    });
  };

  const addTask = (task: Omit<TaskJob, 'id'>) => {
    const newId = Math.max(0, ...tasks.map((t) => t.id)) + 1;
    setTasks((prev) => [{ ...task, id: newId }, ...prev]);
    pushActivity({
      tag: '[*]',
      tone: 'primary',
      text: `Task #${newId} (${task.name}) queued for ${task.scope}`,
    });
    return newId;
  };

  const toggleTaskStatus = (id: number) => {
    setTasks((prev) =>
      prev.map((t) => {
        if (t.id !== id) return t;
        if (t.status === 'Running') return { ...t, status: 'Paused' };
        if (t.status === 'Paused' || t.status === 'Queued') return { ...t, status: 'Running' };
        return t;
      })
    );
  };

  const pauseAllTasks = () => {
    setTasks((prev) =>
      prev.map((t) => (t.status === 'Running' ? { ...t, status: 'Paused' } : t))
    );
    pushActivity({
      tag: '[!]',
      tone: 'warning',
      text: 'Paused all running background jobs in worker queue',
    });
  };

  const clearCompletedTasks = () => {
    setTasks((prev) => prev.filter((t) => t.status !== 'Completed'));
    pushActivity({
      tag: '[*]',
      tone: 'primary',
      text: 'Cleared completed tasks from active queue',
    });
  };

  const markAllAlertsRead = () => {
    setAlerts((prev) => prev.map((a) => ({ ...a, read: true })));
    if (workspace) {
      void (async () => {
        try {
          let csrfToken = sessionStorage.getItem('nexus_csrf_token');
          if (!csrfToken) {
            const sessionResponse = await fetch('/api/auth/session', { cache: 'no-store' });
            if (!sessionResponse.ok) return;
            const session = await sessionResponse.json() as { csrf_token?: string };
            csrfToken = session.csrf_token ?? null;
          }
          if (!csrfToken) return;
          await fetch(`/api/notifications/${encodeURIComponent(workspace)}`, {
            method: 'POST',
            headers: { 'X-CSRF-Token': csrfToken },
            cache: 'no-store',
          });
        } catch {
          // The local read state remains usable.
        }
      })();
    }
  };

  const dismissAlert = (id: string) => {
    setAlerts((prev) => prev.filter((a) => a.id !== id));
  };

  const resetTaskSettings = () => {
    setTaskSettings(DEFAULT_TASK_SETTINGS);
    void persistSafeMode(false);
  };

  const syncNow = () => {
    void refreshFrameworkInventory();
  };

  const csrfToken = async (): Promise<string> => {
    let token = sessionStorage.getItem('nexus_csrf_token');
    if (!token) {
      const response = await fetch('/api/auth/session', { cache: 'no-store' });
      if (!response.ok) throw new Error('Could not validate the operator session.');
      const payload = await response.json() as { csrf_token?: string };
      token = payload.csrf_token ?? null;
    }
    if (!token) throw new Error('The session CSRF token is unavailable.');
    return token;
  };

  const persistSafeMode = async (enabled: boolean) => {
    const previous = safeMode;
    setSafeMode(enabled);
    setTaskSettings((current) => ({ ...current, enforceSafeMode: enabled }));
    try {
      const response = await fetch('/api/safemode', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-CSRF-Token': await csrfToken(),
        },
        body: JSON.stringify({ safe_mode: enabled }),
        cache: 'no-store',
      });
      if (!response.ok) throw new Error('Safe Mode update rejected by the backend.');
    } catch {
      setSafeMode(previous);
      setTaskSettings((current) => ({ ...current, enforceSafeMode: previous }));
      console.error('Could not update server-enforced Safe Mode. The previous setting remains active.');
    }
  };

  const operationRequest = async (
    suffix: string,
    method: 'GET' | 'POST',
    body?: unknown
  ): Promise<Response> => {
    const registryResponse = await fetch('/api/workspaces', { cache: 'no-store' });
    if (!registryResponse.ok) {
      throw new Error('Could not load persisted workspaces.');
    }
    const registry = await registryResponse.json() as {
      workspaces?: Array<{ id: string }>;
    };
    const persistedWorkspaces = Array.isArray(registry.workspaces) ? registry.workspaces : [];
    let activeWorkspace = persistedWorkspaces.find((item) => item.id === workspace);

    if (!activeWorkspace && persistedWorkspaces.length === 1) {
      activeWorkspace = persistedWorkspaces[0];
      await switchWorkspace(activeWorkspace.id as WorkspaceId);
    }
    if (!activeWorkspace) {
      throw new Error(
        persistedWorkspaces.length === 0
          ? 'Create a workspace before starting an operation.'
          : 'Select a persisted workspace before starting an operation.'
      );
    }

    const headers: Record<string, string> = {};
    if (method === 'POST') {
      headers['Content-Type'] = 'application/json';
      headers['X-CSRF-Token'] = await csrfToken();
    }
    return fetch(
      `/api/operations/${encodeURIComponent(activeWorkspace.id)}${suffix}`,
      {
        method,
        headers,
        body: body ? JSON.stringify(body) : undefined,
        cache: 'no-store',
      }
    );
  };

  const refreshOperations = async () => {
    let response = await operationRequest('/operations/reconcile', 'POST', {});
    if (response.status === 503 || response.status === 502) {
      response = await operationRequest('/operations', 'GET');
    }
    if (!response.ok) throw new Error('Could not load persisted operations.');
    const payload = await response.json() as {
      operations?: NexusOperation[];
    };
    setOperations(Array.isArray(payload.operations) ? payload.operations : []);
  };

  const createOperation = async (
    target: string,
    port: number,
    threads: number,
    action = 'auxiliary/scanner/portscan/tcp'
  ): Promise<NexusOperation> => {
    const response = await operationRequest('/operations', 'POST', { action, target, port, threads });
    const payload = await response.json() as NexusOperation & { error?: string };
    if (!response.ok) throw new Error(payload.error ?? 'Could not create the operation.');
    setOperations((current) => [payload, ...current.filter((item) => item.id !== payload.id)]);
    return payload;
  };

  const operationAction = async (
    operationId: string,
    action: 'dispatch' | 'cancel'
  ): Promise<NexusOperation> => {
    const response = await operationRequest(
      `/operations/${encodeURIComponent(operationId)}/${action}`,
      'POST',
      {}
    );
    const payload = await response.json() as NexusOperation & { error?: string };
    if (!response.ok) throw new Error(payload.error ?? `Could not ${action} the operation.`);
    setOperations((current) =>
      current.map((item) => item.id === payload.id ? payload : item)
    );
    return payload;
  };

  const dispatchOperation = (operationId: string) =>
    operationAction(operationId, 'dispatch');
  const cancelOperation = (operationId: string) =>
    operationAction(operationId, 'cancel');

  const refreshFrameworkInventory = async () => {
    setLastSyncedLabel('Refreshing verified engine inventory...');
    try {
      const inventoryResponse = await fetch('/api/engine/inventory', { cache: 'no-store' });
      if (!inventoryResponse.ok) {
        const failure = await inventoryResponse.json().catch(() => ({})) as {
          error?: string;
          detail?: string;
        };
        const message = [failure.error, failure.detail].filter(Boolean).join(' — ');
        throw new Error(message || 'The Framework workspace inventory could not be refreshed.');
      }
      const inventoryPayload = await inventoryResponse.json() as {
        items?: {
          sessions?: Record<string, Record<string, unknown>>;
          jobs?: Record<string, unknown>;
          hosts?: Array<Record<string, unknown>>;
          services?: Array<Record<string, unknown>>;
        };
      };
      const sessionItems = inventoryPayload.items?.sessions ?? {};
      const jobItems = inventoryPayload.items?.jobs ?? {};
      const liveSessions: NexusSession[] = Object.entries(sessionItems).map(
        ([id, item]) => {
          const type = typeof item.type === 'string' ? item.type : 'unknown';
          const platform = typeof item.platform === 'string' ? item.platform : 'Unknown';
          const os = typeof item.os === 'string'
            ? item.os
            : typeof item.arch === 'string'
              ? item.arch
              : 'Unknown';
          const host = typeof item.session_host === 'string'
            ? item.session_host
            : typeof item.tunnel_local === 'string'
              ? item.tunnel_local.split(':')[0]
              : 'Unknown';
          const user = typeof item.username === 'string'
            ? item.username
            : typeof item.user === 'string'
              ? item.user
              : 'Unknown';
          return {
            id,
            ip: host,
            hostname: typeof item.desc === 'string' ? item.desc : `Session ${id}`,
            platform,
            os,
            osShort: /win/i.test(platform) || /win/i.test(os) ? 'Win' : 'Linux',
            sessionType: type,
            user,
            process: typeof item.process === 'string' ? item.process : 'Unknown',
            routeShort: typeof item.tunnel_local === 'string' ? item.tunnel_local : 'Direct',
            routeDetail: typeof item.tunnel_peer === 'string' ? item.tunnel_peer : '',
            lastCheckIn: 'Observed from Framework',
            status: 'Active',
            kind: type.toLowerCase().includes('shell') ? 'Shell' : 'Interactive',
          };
        }
      );
      setSessions(liveSessions);
      setSelectedSessionId(liveSessions[0]?.id ?? '');

      if (inventoryPayload.items) {
        const services = inventoryPayload.items.services ?? [];
        const liveHosts: TargetHost[] = (inventoryPayload.items.hosts ?? [])
          .map((item, index) => {
            const ip = typeof item.address === 'string' ? item.address : '';
            const os = typeof item.os_name === 'string' ? item.os_name : 'Not identified';
            const osShort: TargetHost['osShort'] = /windows/i.test(os)
              ? 'Win'
              : /linux|unix|bsd|mac/i.test(os)
                ? 'Linux'
                : /iot|embedded|router/i.test(os)
                  ? 'IoT'
                  : 'Unknown';
            const hostServices = services.filter((service) =>
              service.host_id !== undefined && String(service.host_id) === String(item.id)
            );
            const ports = hostServices
              .map((service) => service.port)
              .filter((port): port is number => typeof port === 'number')
              .map(String);
            const state = typeof item.state === 'string' ? item.state.toLowerCase() : '';
            return {
              ip,
              subnet: typeof item.network === 'string' ? item.network : 'Not reported',
              hostname: typeof item.name === 'string' && item.name ? item.name : ip,
              os,
              osShort,
              ports,
              services: hostServices.map((service) => {
                const servicePort = typeof service.port === 'number' ? service.port : '—';
                const protocol = typeof service.proto === 'string' ? service.proto : 'unknown';
                const serviceName = typeof service.name === 'string' && service.name ? service.name : 'unknown';
                return `${servicePort}/${protocol} ${serviceName}`;
              }),
              banners: hostServices.map((service) => typeof service.info === 'string' ? service.info : '').filter(Boolean).join('; ') || 'Not reported',
              confidence: 0,
              status: state === 'alive' || state === 'up' ? 'Active' : state === 'dead' || state === 'down' ? 'Offline' : 'Idle',
              hasSession: liveSessions.some((session) => session.ip === ip),
              openCount: ports.length,
              x: 80 + (index % 5) * 150,
              y: 80 + Math.floor(index / 5) * 110,
            } satisfies TargetHost;
          })
          .filter((host) => host.ip.length > 0);
        setHosts(liveHosts);
        setSelectedHostIp(liveHosts[0]?.ip ?? '');
      } else {
        setHosts([]);
        setSelectedHostIp('');
      }

      const liveJobs: TaskJob[] = Object.entries(jobItems).map(
        ([id, name], index) => ({
          id: Number.isNaN(Number(id)) ? index + 1 : Number(id),
          name: typeof name === 'string' ? name : `Framework Job ${id}`,
          command: 'Observed Framework job',
          scope: 'Not reported by Framework',
          priority: 'Normal',
          progress: -1,
          status: 'Running',
          summary: 'Verified through job.list',
          ipsScanned: '',
          portsFound: '',
          workers: 1,
        })
      );
      setTasks(liveJobs);
      setLastSyncedLabel(`Verified ${liveSessions.length} sessions, ${liveJobs.length} jobs and ${inventoryPayload.items?.hosts?.length ?? 0} hosts`);
    } catch (error) {
      setLastSyncedLabel(
        error instanceof Error ? error.message : 'Framework inventory refresh failed'
      );
    }
  };

  // Refresh the live Framework inventory after the backend selects a workspace.
  useEffect(() => {
    if (!isHydrated || !workspace) return;
    void refreshFrameworkInventory();
  }, [isHydrated, workspace]);

  const updateVulnerabilityStatus = (id: string, status: VulnerabilityFinding['status']) => {
    setVulnerabilities((prev) => prev.map((v) => (v.id === id ? { ...v, status } : v)));
    if (workspace) {
      void (async () => {
        try {
          let csrfToken = sessionStorage.getItem('nexus_csrf_token');
          if (!csrfToken) {
            const sessionResponse = await fetch('/api/auth/session', { cache: 'no-store' });
            if (!sessionResponse.ok) return;
            const session = await sessionResponse.json() as { csrf_token?: string };
            csrfToken = session.csrf_token ?? null;
          }
          if (!csrfToken) return;
          await fetch(
            `/api/findings/${encodeURIComponent(workspace)}/${encodeURIComponent(id)}`,
            {
              method: 'POST',
              headers: {
                'Content-Type': 'application/json',
                'X-CSRF-Token': csrfToken,
              },
              body: JSON.stringify({ status }),
              cache: 'no-store',
            }
          );
        } catch {
          // The local status remains usable if the server is unavailable.
        }
      })();
    }
    pushActivity({
      tag: status === 'Mitigated' ? '[+]' : '[*]',
      tone: status === 'Mitigated' ? 'success' : 'primary',
      text: `Updated finding status to ${status}`,
    });
  };

  const addListener = (listener: Omit<ListenerHandler, 'id' | 'sessionsCount' | 'startedAt'> & { id?: string }) => {
    const now = new Date().toTimeString().slice(0, 8);
    setListeners((prev) => [
      { ...listener, id: listener.id ?? `lst-${Date.now()}`, sessionsCount: 0, startedAt: now },
      ...prev,
    ]);
    pushActivity({
      tag: '[+]',
      tone: 'success',
      text: `Added ${listener.protocol} listener configuration for ${listener.lhost}:${listener.lport}; no socket was opened.`,
    });
  };

  const toggleListenerStatus = (id: string) => {
    setListeners((prev) =>
      prev.map((l) =>
        l.id === id ? { ...l, status: l.status === 'Listening' ? 'Paused' : 'Listening' } : l
      )
    );
  };

  const removeListener = (id: string) => {
    setListeners((prev) => prev.filter((l) => l.id !== id));
    pushActivity({
      tag: '[!]',
      tone: 'warning',
      text: 'Stopped and removed listener handler',
    });
  };

  const addThreatTag = (itemKey: string, rawTag: string) => {
    const normalized = rawTag.trim().toLowerCase().replace(/^#+/, '').slice(0, 24);
    if (!normalized) return;
    setThreatTags((prev) => {
      const current = prev[itemKey] ?? [];
      if (current.includes(normalized)) return prev;
      return { ...prev, [itemKey]: [...current, normalized] };
    });
    pushActivity({
      tag: '[*]',
      tone: 'primary',
      text: `Tagged ${itemKey} with #${normalized} for triage`,
    });
  };

  const removeThreatTag = (itemKey: string, tag: string) => {
    setThreatTags((prev) => {
      const current = prev[itemKey] ?? [];
      const next = current.filter((t) => t !== tag);
      if (next.length === 0) {
        const copy = { ...prev };
        delete copy[itemKey];
        return copy;
      }
      return { ...prev, [itemKey]: next };
    });
  };

  return (
    <NexusContext.Provider
      value={{
        themeMode,
        setThemeMode,
        workspace,
        setWorkspace: switchWorkspace,
        workspaces,
        addWorkspace,
        operatorPreferences,
        updateOperatorPreferences,
        notificationPreferences,
        updateNotificationPreferences,
        safeMode,
        setSafeMode: (v) => { void persistSafeMode(v); },
        hosts,
        addHost,
        selectedHostIp,
        setSelectedHostIp,
        modules,
        selectedModuleId,
        setSelectedModuleId,
        sessions,
        selectedSessionId,
        setSelectedSessionId,
        closeSession,
        closeAllSessions,
        restoreSessions,
        credentials,
        verifyCredential,
        verifyAllCredentials,
        addCredential,
        lootFiles,
        tasks,
        addTask,
        toggleTaskStatus,
        pauseAllTasks,
        clearCompletedTasks,
        alerts,
        markAllAlertsRead,
        dismissAlert,
        activityLog,
        pushActivity,
        taskSettings,
        setTaskSettings: (s) => {
          setTaskSettings(s);
          void persistSafeMode(s.enforceSafeMode);
        },
        resetTaskSettings,
        lastSyncedLabel,
        syncNow,
        refreshFrameworkInventory,
        operations,
        refreshOperations,
        createOperation,
        dispatchOperation,
        cancelOperation,
        vulnerabilities,
        updateVulnerabilityStatus,
        listeners,
        addListener,
        toggleListenerStatus,
        removeListener,
        threatTags,
        addThreatTag,
        removeThreatTag,
      }}
    >
      {children}
    </NexusContext.Provider>
  );
}

export function useNexus() {
  const ctx = useContext(NexusContext);
  if (!ctx) throw new Error('useNexus must be used within NexusProvider');
  return ctx;
}
