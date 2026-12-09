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
  NexusSession,
  TargetHost,
  TaskEngineSettings,
  TaskJob,
  VulnerabilityFinding,
  WorkspaceName,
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
  workspace: WorkspaceName;
  setWorkspace: (w: WorkspaceName) => void;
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
  vulnerabilities: VulnerabilityFinding[];
  updateVulnerabilityStatus: (id: string, status: VulnerabilityFinding['status']) => void;
  listeners: ListenerHandler[];
  addListener: (listener: Omit<ListenerHandler, 'id' | 'sessionsCount' | 'startedAt'>) => void;
  toggleListenerStatus: (id: string) => void;
  removeListener: (id: string) => void;
  threatTags: Record<string, string[]>;
  addThreatTag: (itemKey: string, tag: string) => void;
  removeThreatTag: (itemKey: string, tag: string) => void;
}

const NexusContext = createContext<NexusContextValue | null>(null);

const STORAGE_KEY = 'metasploit_nexus_state_v3';

export function NexusProvider({ children }: { children: React.ReactNode }) {
  const [themeMode, setThemeMode] = useState<'dark' | 'light'>('dark');
  const [workspace, setWorkspace] = useState<WorkspaceName>('');
  const [workspaces, setWorkspaces] = useState<WorkspaceRecord[]>([]);
  const [workspaceData, setWorkspaceData] = useState<Record<string, WorkspaceData>>({});
  const [operatorPreferences, setOperatorPreferences] = useState<OperatorPreferences>(DEFAULT_OPERATOR_PREFERENCES);
  const [notificationPreferences, setNotificationPreferences] = useState<NotificationPreferences>(DEFAULT_NOTIFICATION_PREFERENCES);
  const [isHydrated, setIsHydrated] = useState(false);
  const [safeMode, setSafeMode] = useState<boolean>(true);
  const [hosts, setHosts] = useState<TargetHost[]>([]);
  const [selectedHostIp, setSelectedHostIp] = useState<string>('');
  const [modules] = useState<NexusModule[]>([]);
  const [selectedModuleId, setSelectedModuleId] = useState<string>('');
  const [sessions, setSessions] = useState<NexusSession[]>([]);
  const [selectedSessionId, setSelectedSessionId] = useState<string>('');
  const [credentials, setCredentials] = useState<CredentialRecord[]>([]);
  const [lootFiles, setLootFiles] = useState<LootArtifact[]>([]);
  const [tasks, setTasks] = useState<TaskJob[]>([]);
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

  const switchWorkspace = (nextWorkspace: WorkspaceName) => {
    if (nextWorkspace === workspace) return;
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
        const selectedWorkspace = typeof parsed?.workspace === 'string'
          ? parsed.workspace
          : '';
        const restoredWorkspaces: WorkspaceRecord[] = Array.isArray(parsed?.workspaces)
          ? parsed.workspaces.filter((item: unknown): item is WorkspaceRecord =>
              typeof item === 'object' &&
              item !== null &&
              typeof (item as WorkspaceRecord).name === 'string' &&
              typeof (item as WorkspaceRecord).cidr === 'string'
            )
          : [];
        if (selectedWorkspace && !restoredWorkspaces.some((item) => item.name === selectedWorkspace)) {
          restoredWorkspaces.push({
            name: selectedWorkspace,
            cidr: 'Scope not configured',
            status: 'standby',
            description: 'Restored selected workspace context. Define its scope before connecting an engine.',
            hosts: 0,
            sessions: 0,
            findings: 0,
            updatedLabel: 'Restored local record',
          });
        }
        const restoredWorkspaceData = parsed?.workspaceData && typeof parsed.workspaceData === 'object'
          ? parsed.workspaceData as Record<string, WorkspaceData>
          : {};
        setWorkspaceData((previous) => ({ ...previous, ...restoredWorkspaceData }));
        const selectedData = restoredWorkspaceData[selectedWorkspace];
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
      if (prev.some((item) => item.name === record.name)) return prev;
      return [record, ...prev];
    });
    setWorkspaceData((prev) => ({
      ...prev,
      [record.name]: prev[record.name] ?? emptyWorkspaceData(),
    }));
  };

  const updateOperatorPreferences = (patch: Partial<OperatorPreferences>) => {
    setOperatorPreferences((prev) => ({ ...prev, ...patch }));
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
    const newId = Math.max(400, ...tasks.map((t) => t.id)) + 1;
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
  };

  const dismissAlert = (id: string) => {
    setAlerts((prev) => prev.filter((a) => a.id !== id));
  };

  const resetTaskSettings = () => {
    setTaskSettings(DEFAULT_TASK_SETTINGS);
    setSafeMode(true);
  };

  const syncNow = () => {
    setLastSyncedLabel('Refresh requested');
  };

  const updateVulnerabilityStatus = (id: string, status: VulnerabilityFinding['status']) => {
    setVulnerabilities((prev) => prev.map((v) => (v.id === id ? { ...v, status } : v)));
    pushActivity({
      tag: status === 'Mitigated' ? '[+]' : '[*]',
      tone: status === 'Mitigated' ? 'success' : 'primary',
      text: `Updated finding status to ${status}`,
    });
  };

  const addListener = (listener: Omit<ListenerHandler, 'id' | 'sessionsCount' | 'startedAt'>) => {
    const now = new Date().toTimeString().slice(0, 8);
    setListeners((prev) => [
      { ...listener, id: `lst-${Date.now()}`, sessionsCount: 0, startedAt: now },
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
        setSafeMode: (v) => {
          setSafeMode(v);
          setTaskSettings((prev) => ({ ...prev, enforceSafeMode: v }));
        },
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
          setSafeMode(s.enforceSafeMode);
        },
        resetTaskSettings,
        lastSyncedLabel,
        syncNow,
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
