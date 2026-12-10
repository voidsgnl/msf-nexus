'use client';

import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Play, RefreshCw, Search, ShieldCheck, Info } from 'lucide-react';
import { useNexus } from '@/lib/nexus-store';

type ModuleType = 'auxiliary' | 'exploit' | 'post' | 'payload' | 'encoder' | 'nop' | 'evasion';
type FrameworkModule = { id: string; type: ModuleType; path: string };
type ModuleOption = {
  type?: string;
  desc?: string;
  required?: boolean;
  default?: unknown;
  enums?: unknown;
  advanced?: boolean;
  evasion?: boolean;
  value: string;
};

const MODULE_TYPES: Array<{ value: ModuleType; label: string }> = [
  { value: 'auxiliary', label: 'Auxiliary' },
  { value: 'exploit', label: 'Exploits' },
  { value: 'post', label: 'Post' },
  { value: 'payload', label: 'Payloads' },
  { value: 'encoder', label: 'Encoders' },
  { value: 'nop', label: 'NOPs' },
  { value: 'evasion', label: 'Evasion' },
];

function displayType(type: ModuleType): string {
  return MODULE_TYPES.find((item) => item.value === type)?.label ?? type;
}

function asString(value: unknown): string {
  if (value === null || value === undefined) return '';
  if (typeof value === 'string') return value;
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  return JSON.stringify(value);
}

export function ModuleBrowserView({ initialSearch = '' }: { initialSearch?: string }) {
  const { selectedHostIp } = useNexus();
  const [modules, setModules] = useState<FrameworkModule[]>([]);
  const [moduleType, setModuleType] = useState<ModuleType>('auxiliary');
  const [selectedPath, setSelectedPath] = useState('');
  const [filterText, setFilterText] = useState(initialSearch);
  const [options, setOptions] = useState<Record<string, ModuleOption>>({});
  const [moduleInfo, setModuleInfo] = useState<Record<string, unknown>>({});
  const [loadingCatalog, setLoadingCatalog] = useState(false);
  const [loadingDetails, setLoadingDetails] = useState(false);
  const [running, setRunning] = useState(false);
  const [checking, setChecking] = useState(false);
  const [activeRunUuid, setActiveRunUuid] = useState('');
  const [runStatus, setRunStatus] = useState('Idle');
  const [error, setError] = useState('');
  const [consoleOut, setConsoleOut] = useState<string[]>([]);
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [detailTab, setDetailTab] = useState<'overview' | 'options' | 'targets' | 'references' | 'output'>('overview');
  const [targetIndex, setTargetIndex] = useState('0');
  const [compatiblePayloads, setCompatiblePayloads] = useState<string[]>([]);
  const [payloadsLoading, setPayloadsLoading] = useState(false);

  const csrfToken = useCallback(async (): Promise<string> => {
    const cached = sessionStorage.getItem('nexus_csrf_token');
    if (cached) return cached;
    const response = await fetch('/api/auth/session', { cache: 'no-store' });
    if (!response.ok) throw new Error('Operator session validation failed.');
    const payload = await response.json() as { csrf_token?: string };
    if (!payload.csrf_token) throw new Error('CSRF token is unavailable.');
    sessionStorage.setItem('nexus_csrf_token', payload.csrf_token);
    return payload.csrf_token;
  }, []);

  const loadCatalog = useCallback(async () => {
    setLoadingCatalog(true);
    setError('');
    try {
      const results = await Promise.all(MODULE_TYPES.map(async ({ value }) => {
        try {
          const response = await fetch(`/api/modules/${value}`, { cache: 'no-store' });
          if (!response.ok) {
            const payload = await response.json().catch(() => ({})) as { error?: string; detail?: string };
            const detail = payload.detail ? ` — ${payload.detail}` : '';
            throw new Error(`${payload.error ?? `Could not load ${value} modules.`}${detail}`);
          }
          const payload = await response.json() as { modules?: unknown[] };
          return (Array.isArray(payload.modules) ? payload.modules : [])
            .filter((item): item is string => typeof item === 'string')
            .map((path) => ({ id: `${value}:${path}`, type: value, path }));
        } catch (cause) {
          setConsoleOut((current) => [...current, `[!] ${value} catalogue unavailable: ${cause instanceof Error ? cause.message : 'unknown error'}`]);
          return [];
        }
      }));
      const allModules = results.flat();
      if (allModules.length === 0) {
        throw new Error('Framework returned no modules. Check the RPC connection and module catalogue methods.');
      }
      setModules(allModules);
      setSelectedPath((current) => current && allModules.some((item) => item.id === current)
        ? current
        : allModules[0]?.id ?? '');
      setConsoleOut((current) => [...current, `[+] Loaded ${allModules.length.toLocaleString()} modules from Metasploit Framework.`]);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Framework module catalog could not be loaded.');
    } finally {
      setLoadingCatalog(false);
    }
  }, []);

  useEffect(() => { void loadCatalog(); }, [loadCatalog]);

  useEffect(() => {
    const first = modules.find((item) => item.type === moduleType);
    if (first && !modules.some((item) => item.id === selectedPath && item.type === moduleType)) {
      setSelectedPath(first.id);
    }
  }, [modules, moduleType, selectedPath]);

  const selectedModule = modules.find((item) => item.id === selectedPath && item.type === moduleType)
    ?? modules.find((item) => item.type === moduleType)
    ?? null;

  const targetEntries = useMemo(() => {
    const raw = moduleInfo.targets;
    if (Array.isArray(raw)) return raw.map((target, index) => [String(index), asString(target)] as const);
    if (raw && typeof raw === 'object') {
      return Object.entries(raw as Record<string, unknown>).map(([id, target]) => [id, asString(target)] as const);
    }
    return [];
  }, [moduleInfo.targets]);

  useEffect(() => {
    let active = true;
    if (!selectedModule || selectedModule.type !== 'exploit') {
      setCompatiblePayloads([]);
      setPayloadsLoading(false);
      return () => { active = false; };
    }
    const loadCompatiblePayloads = async () => {
      setPayloadsLoading(true);
      try {
        const token = await csrfToken();
        const response = await fetch('/api/modules/compatible-payloads', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': token },
          body: JSON.stringify({
            name: selectedModule.path,
            ...(targetEntries.length > 0 ? { target: Number(targetIndex) } : {}),
          }),
          cache: 'no-store',
        });
        const payload = await response.json().catch(() => ({})) as Record<string, unknown>;
        if (!response.ok) throw new Error(typeof payload.detail === 'string' ? payload.detail : typeof payload.error === 'string' ? payload.error : 'Compatible payload discovery failed.');
        const values = payload.payloads ?? payload.modules;
        if (active) setCompatiblePayloads(Array.isArray(values) ? values.filter((value): value is string => typeof value === 'string') : []);
      } catch (cause) {
        if (active) {
          setCompatiblePayloads([]);
          setConsoleOut((current) => [...current, `[!] Compatible payload discovery failed: ${cause instanceof Error ? cause.message : 'unknown error'}`]);
        }
      } finally {
        if (active) setPayloadsLoading(false);
      }
    };
    void loadCompatiblePayloads();
    return () => { active = false; };
  }, [selectedModule?.id, targetEntries.length, targetIndex]);

  const postModuleAction = useCallback(async (
    action: 'info' | 'options' | 'check' | 'execute',
    module: FrameworkModule,
    datastore: Record<string, string> = {},
  ) => {
    const token = await csrfToken();
    const response = await fetch(`/api/modules/${action}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': token },
      body: JSON.stringify({ module_type: module.type, name: module.path, datastore }),
      cache: 'no-store',
    });
    const payload = await response.json().catch(() => ({})) as Record<string, unknown>;
    if (!response.ok) {
      const detail = typeof payload.detail === 'string' ? ` ${payload.detail}` : '';
      throw new Error(`${typeof payload.error === 'string' ? payload.error : `Framework ${action} request failed.`}${detail}`);
    }
    return payload;
  }, [csrfToken]);

  useEffect(() => {
    if (!selectedModule) return;
    let cancelled = false;
    setLoadingDetails(true);
    setError('');
    if (selectedModule.type === 'evasion') {
      setModuleInfo({ description: 'Framework evasion module. This category exposes execution options through the Framework module runner.' });
      setDetailTab('overview');
      setOptions({});
      setLoadingDetails(false);
      return () => { cancelled = true; };
    }
    void Promise.all([
      postModuleAction('info', selectedModule),
      postModuleAction('options', selectedModule),
    ]).then(([info, optionPayload]) => {
      if (cancelled) return;
      setModuleInfo(info);
      setDetailTab('overview');
      setTargetIndex(String(info.default_target ?? 0));
      const rawOptions = (optionPayload.options && typeof optionPayload.options === 'object'
        ? optionPayload.options
        : optionPayload) as Record<string, unknown>;
      const mapped: Record<string, ModuleOption> = {};
      for (const [name, raw] of Object.entries(rawOptions)) {
        if (!raw || typeof raw !== 'object' || Array.isArray(raw)) continue;
        const definition = raw as Omit<ModuleOption, 'value'>;
        const defaultValue = asString(definition.default);
        mapped[name] = {
          ...definition,
          value: name.toUpperCase() === 'RHOSTS' && selectedHostIp
            ? selectedHostIp
            : name.toUpperCase() === 'TARGET'
              ? String(info.default_target ?? defaultValue ?? '0')
              : defaultValue,
        };
      }
      setOptions(mapped);
      setConsoleOut((current) => [...current, `[*] Selected ${selectedModule.type}/${selectedModule.path}`]);
    }).catch((cause) => {
      if (!cancelled) setError(cause instanceof Error ? cause.message : 'Module metadata could not be loaded.');
    }).finally(() => {
      if (!cancelled) setLoadingDetails(false);
    });
    return () => { cancelled = true; };
  }, [selectedModule, postModuleAction, selectedHostIp]);

  const filteredModules = useMemo(() => {
    const query = filterText.trim().toLowerCase();
    return modules.filter((item) =>
      (moduleType === item.type) &&
      (!query || item.path.toLowerCase().includes(query))
    );
  }, [modules, moduleType, filterText]);

  const datastore = () => Object.fromEntries(
    Object.entries(options)
      .filter(([, option]) => option.value !== '')
      .map(([name, option]) => [name, option.value])
  );

  const updateOption = (name: string, value: string) => {
    setOptions((current) => ({
      ...current,
      [name]: { ...current[name], value },
    }));
  };

  const pollModuleRun = async (uuid: string) => {
    setActiveRunUuid(uuid);
    setRunStatus('Queued');
    const token = await csrfToken();
    for (let attempt = 0; attempt < 40; attempt += 1) {
      await new Promise((resolve) => window.setTimeout(resolve, 1500));
      const response = await fetch('/api/modules/results', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': token },
        body: JSON.stringify({ uuid }),
        cache: 'no-store',
      });
      const payload = await response.json().catch(() => ({})) as Record<string, unknown>;
      if (!response.ok) {
        throw new Error(typeof payload.detail === 'string' ? payload.detail : typeof payload.error === 'string' ? payload.error : 'Framework module result could not be retrieved.');
      }
      const status = typeof payload.status === 'string' ? payload.status : 'unknown';
      setRunStatus(status);
      if (status === 'completed' || status === 'errored') {
        if (status === 'completed') {
          await fetch('/api/modules/ack', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': token },
            body: JSON.stringify({ uuid }),
            cache: 'no-store',
          }).catch(() => undefined);
        }
        setActiveRunUuid('');
        return payload;
      }
      if (status !== 'ready' && status !== 'running') {
        throw new Error(`Unexpected Framework module run state: ${status}`);
      }
    }
    setRunStatus('Still running');
    throw new Error(`Framework module run ${uuid} is still running. The run UUID is retained so its result can be checked again.`);
  };

  const handleCheck = async () => {
    if (!selectedModule) return;
    setChecking(true);
    setError('');
    try {
      const submitted = await postModuleAction('check', selectedModule, datastore());
      const uuid = typeof submitted.uuid === 'string' ? submitted.uuid : '';
      if (!uuid) {
        setConsoleOut((current) => [...current, `[!] Framework did not return a run UUID: ${JSON.stringify(submitted)}`]);
        return;
      }
      setConsoleOut((current) => [...current, `[*] Check submitted · job ${String(submitted.job_id ?? '—')} · UUID ${uuid}`]);
      const result = await pollModuleRun(uuid);
      setConsoleOut((current) => [...current, `[+] Check ${String(result.status)}: ${JSON.stringify(result.result ?? result.error ?? result)}`]);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Module check failed.');
    } finally {
      setChecking(false);
    }
  };

  const handleExecute = async () => {
    if (!selectedModule) return;
    setRunning(true);
    setError('');
    try {
      const submitted = await postModuleAction('execute', selectedModule, datastore());
      const uuid = typeof submitted.uuid === 'string' ? submitted.uuid : '';
      const jobId = submitted.job_id;
      if (!uuid && (jobId === null || jobId === undefined)) {
        const generatedPayload = typeof submitted.payload === 'string' ? submitted.payload : null;
        if (generatedPayload !== null) {
          setConsoleOut((current) => [...current, `[+] Payload generated by Framework (${generatedPayload.length} bytes).`, generatedPayload]);
          return;
        }
        setConsoleOut((current) => [...current, `[!] Framework returned without starting a module run: ${JSON.stringify(submitted)}`]);
        throw new Error('Framework did not start this module. Review required options, targets and the Framework response.');
      }
      setConsoleOut((current) => [...current, `[+] Framework accepted ${selectedModule.type}/${selectedModule.path}`, `[*] Job: ${String(jobId ?? '—')} · UUID: ${uuid || 'not supplied'}`]);
      if (uuid) {
        const result = await pollModuleRun(uuid);
        setConsoleOut((current) => [...current, `[+] Module ${String(result.status)}: ${JSON.stringify(result.result ?? result.error ?? result)}`]);
      } else {
        setRunStatus('Submitted');
      }
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Module execution failed.');
    } finally {
      setRunning(false);
    }
  };

  const description = typeof moduleInfo.description === 'string'
    ? moduleInfo.description
    : typeof moduleInfo.name === 'string' ? moduleInfo.name : 'No description supplied by Framework.';
  const advancedOptions = Object.entries(options).filter(([, option]) => option.advanced || option.evasion);
  const visibleOptions = Object.entries(options).filter(([, option]) =>
    showAdvanced || (!option.advanced && !option.evasion)
  );

  const treeGroups = useMemo(() => {
    const groups = new Map<string, FrameworkModule[]>();
    for (const item of modules.filter((entry) => entry.type === moduleType)) {
      const family = item.path.split('/')[0] || 'Other';
      groups.set(family, [...(groups.get(family) ?? []), item]);
    }
    return [...groups.entries()].sort(([a], [b]) => a.localeCompare(b));
  }, [modules, moduleType]);

  return (
    <main className="flex-1 min-w-0 min-h-0 bg-dark-background p-gutter-md flex flex-col gap-3 overflow-hidden">
      <header className="flex flex-wrap items-center justify-between gap-3 shrink-0">
        <div>
          <h1 className="font-headline text-headline-lg text-dark-on-surface">Module Browser</h1>
          <p className="font-body text-body-sm text-dark-on-surface-variant">Browse, inspect, configure and run modules installed in Metasploit Framework.</p>
        </div>
        <div className="flex items-center gap-2">
          <span className="rounded border border-dark-outline-variant bg-dark-surface-container px-2.5 py-1.5 text-xs text-dark-on-surface-variant">
            {modules.length.toLocaleString()} installed modules
          </span>
          <button type="button" onClick={() => void loadCatalog()} disabled={loadingCatalog}
            className="inline-flex items-center gap-2 rounded bg-dark-surface-container-high border border-dark-outline-variant px-3 py-2 font-label text-label-sm text-dark-on-surface hover:bg-dark-surface-bright disabled:opacity-50">
            <RefreshCw className={`h-4 w-4 ${loadingCatalog ? 'animate-spin' : ''}`} /> Refresh
          </button>
        </div>
      </header>

      <section className="shrink-0 rounded-md bg-dark-surface-container-low border border-dark-outline-variant p-2.5 flex flex-wrap items-center gap-2">
        <label className="relative flex-1 min-w-[220px] max-w-xl">
          <Search className="absolute left-2.5 top-2.5 h-4 w-4 text-dark-on-surface-variant" />
          <input value={filterText} onChange={(event) => setFilterText(event.target.value)}
            placeholder="Search module name or path..."
            className="w-full rounded bg-dark-surface-container border border-dark-outline-variant pl-8 pr-3 py-2 text-sm text-dark-on-surface outline-none focus:border-dark-primary" />
        </label>
        <div className="flex flex-wrap gap-1">
          {MODULE_TYPES.map((item) => (
            <button key={item.value} type="button" onClick={() => setModuleType(item.value)}
              className={`rounded px-2.5 py-1.5 text-xs border ${moduleType === item.value ? 'bg-dark-primary-container text-dark-on-primary-container border-dark-primary' : 'bg-dark-surface-container text-dark-on-surface-variant border-dark-outline-variant hover:text-dark-on-surface'}`}>
              {item.label}
            </button>
          ))}
        </div>
        <div className="ml-auto font-mono text-xs text-dark-on-surface-variant whitespace-nowrap">
          {filteredModules.length.toLocaleString()} / {modules.filter((item) => item.type === moduleType).length.toLocaleString()} results
        </div>
      </section>

      {error && <div role="alert" className="shrink-0 rounded border border-red-500/40 bg-red-950/30 px-3 py-2 text-sm text-red-300">{error}</div>}

      <section className="grid grid-cols-1 lg:grid-cols-[minmax(190px,0.72fr)_minmax(250px,0.95fr)_minmax(360px,1.65fr)] gap-3 flex-1 min-h-0">
        <aside className="rounded-md bg-dark-surface-container-low border border-dark-outline-variant flex flex-col min-h-0 overflow-hidden">
          <header className="px-3 py-3 border-b border-dark-outline-variant">
            <div className="text-xs font-semibold uppercase tracking-wider text-dark-on-surface">Module tree</div>
            <div className="mt-1 text-[11px] text-dark-on-surface-variant">{displayType(moduleType)} families</div>
          </header>
          <div className="flex-1 overflow-y-auto p-2">
            {treeGroups.map(([family, entries]) => (
              <details key={family} open={treeGroups.length < 12} className="group mb-1">
                <summary className="cursor-pointer list-none rounded px-2 py-2 text-xs text-dark-on-surface hover:bg-dark-surface-container-high flex items-center justify-between gap-2">
                  <span className="truncate font-medium">{family}</span>
                  <span className="text-[10px] text-dark-on-surface-variant">{entries.length}</span>
                </summary>
                <div className="ml-2 border-l border-dark-outline-variant pl-2">
                  {entries.map((item) => (
                    <button key={item.id} type="button" onClick={() => setSelectedPath(item.id)}
                      title={item.path}
                      className={`block w-full text-left truncate rounded px-2 py-1.5 font-mono text-[10px] ${selectedPath === item.id ? 'bg-dark-primary-container text-dark-on-primary-container' : 'text-dark-on-surface-variant hover:bg-dark-surface-container-high hover:text-dark-on-surface'}`}>
                      {item.path.split('/').slice(1).join('/')}
                    </button>
                  ))}
                </div>
              </details>
            ))}
            {!loadingCatalog && treeGroups.length === 0 && <p className="p-3 text-xs text-dark-on-surface-variant">No module families available.</p>}
          </div>
        </aside>

        <section className="rounded-md bg-dark-surface-container-low border border-dark-outline-variant flex flex-col min-h-0 overflow-hidden">
          <header className="px-3 py-3 border-b border-dark-outline-variant flex items-center justify-between gap-2">
            <div>
              <div className="text-xs font-semibold uppercase tracking-wider text-dark-on-surface">Installed modules</div>
              <div className="mt-1 text-[11px] text-dark-on-surface-variant">Select a module to inspect</div>
            </div>
            {loadingCatalog && <RefreshCw className="h-4 w-4 animate-spin text-dark-primary" />}
          </header>
          <div className="flex-1 overflow-y-auto divide-y divide-dark-outline-variant">
            {filteredModules.slice(0, 1000).map((item) => (
              <button key={item.id} type="button" onClick={() => setSelectedPath(item.id)}
                className={`w-full text-left px-3 py-3 hover:bg-dark-surface-container-high ${selectedPath === item.id ? 'bg-dark-surface-container-high border-l-2 border-dark-primary' : ''}`}>
                <div className="font-mono text-[11px] leading-relaxed text-dark-on-surface break-all">{item.path}</div>
                <div className="mt-1.5 flex items-center justify-between gap-2">
                  <span className="text-[10px] uppercase tracking-wide text-dark-on-surface-variant">{item.type}</span>
                  <span className="text-[10px] text-dark-primary">{selectedPath === item.id ? 'Selected' : 'Inspect'}</span>
                </div>
              </button>
            ))}
            {!loadingCatalog && filteredModules.length === 0 && <div className="p-4 text-sm text-dark-on-surface-variant">No modules match this search.</div>}
            {filteredModules.length > 1000 && <div className="p-3 text-xs text-dark-on-surface-variant">Showing 1,000 matches. Refine your search.</div>}
          </div>
        </section>

        <section className="rounded-md bg-dark-surface-container-low border border-dark-outline-variant flex flex-col min-w-0 min-h-0 overflow-hidden">
          {selectedModule ? (
            <>
              <header className="p-3 border-b border-dark-outline-variant">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="font-label text-[10px] uppercase tracking-wider text-dark-primary">{displayType(selectedModule.type)} module</div>
                    <h2 className="mt-1 font-mono text-sm text-dark-on-surface break-all">{selectedModule.path}</h2>
                  </div>
                  <span className="rounded bg-dark-surface-container-high px-2 py-1 text-[10px] text-dark-on-surface-variant">{loadingDetails ? 'Loading…' : asString(moduleInfo.rank) || 'Framework module'}</span>
                </div>
                <p className="mt-2 text-xs leading-relaxed text-dark-on-surface-variant">{description}</p>
              </header>

              <div className="flex items-center gap-1 px-3 pt-2 border-b border-dark-outline-variant overflow-x-auto shrink-0">
                {([
                  ['overview', 'Overview'],
                  ['options', `Options · ${Object.keys(options).length}`],
                  ['targets', 'Targets & Payloads'],
                  ['references', 'References'],
                  ['output', 'Output'],
                ] as const).map(([tab, label]) => (
                  <button key={tab} type="button" onClick={() => setDetailTab(tab)}
                    className={`px-2.5 py-2 text-[11px] font-label border-b-2 whitespace-nowrap ${detailTab === tab ? 'border-dark-primary text-dark-primary' : 'border-transparent text-dark-on-surface-variant hover:text-dark-on-surface'}`}>
                    {label}
                  </button>
                ))}
              </div>

              <div className="p-3 flex-1 flex flex-col gap-3 min-h-0 overflow-y-auto">
                {loadingDetails ? (
                  <p className="text-sm text-dark-on-surface-variant">Requesting live module metadata and options from Framework…</p>
                ) : detailTab === 'overview' ? (
                  <div className="flex flex-col gap-4">
                    <div className="grid grid-cols-2 xl:grid-cols-4 gap-2">
                      {[
                        ['Rank', asString(moduleInfo.rank) || '—'],
                        ['Platform', asString(moduleInfo.platform) || '—'],
                        ['Architecture', asString(moduleInfo.arch) || '—'],
                        ['Default target', asString(moduleInfo.default_target) || '—'],
                      ].map(([label, value]) => (
                        <div key={label} className="rounded bg-dark-surface-container border border-dark-outline-variant p-2.5">
                          <div className="text-[9px] uppercase tracking-wide text-dark-on-surface-variant">{label}</div>
                          <div className="mt-1 font-mono text-[11px] text-dark-on-surface break-all">{value}</div>
                        </div>
                      ))}
                    </div>
                    <div>
                      <h3 className="mb-1 text-xs font-semibold text-dark-on-surface">Description</h3>
                      <p className="text-xs leading-relaxed text-dark-on-surface-variant">{description}</p>
                    </div>
                    <div className="grid grid-cols-1 xl:grid-cols-2 gap-2">
                      <div className="rounded bg-dark-surface-container border border-dark-outline-variant p-3">
                        <h3 className="mb-2 text-[10px] font-semibold uppercase tracking-wide text-dark-on-surface-variant">Authors</h3>
                        <div className="text-xs text-dark-on-surface">{Array.isArray(moduleInfo.authors) ? moduleInfo.authors.map(asString).join(', ') : 'Not supplied'}</div>
                      </div>
                      <div className="rounded bg-dark-surface-container border border-dark-outline-variant p-3">
                        <h3 className="mb-2 text-[10px] font-semibold uppercase tracking-wide text-dark-on-surface-variant">Module metadata</h3>
                        <div className="space-y-1 text-[11px] text-dark-on-surface-variant">
                          <div>Version: <span className="text-dark-on-surface">{asString(moduleInfo.version) || '—'}</span></div>
                          <div>Disclosure: <span className="text-dark-on-surface">{asString(moduleInfo.disclosure_date) || '—'}</span></div>
                          <div>License: <span className="text-dark-on-surface">{asString(moduleInfo.license) || '—'}</span></div>
                          <div>File: <span className="font-mono text-dark-on-surface break-all">{asString(moduleInfo.filepath) || '—'}</span></div>
                        </div>
                      </div>
                    </div>
                  </div>
                ) : detailTab === 'options' ? (
                  <div className="flex flex-col gap-3">
                    <div className="flex items-center justify-between gap-2">
                      <h3 className="font-headline text-sm text-dark-on-surface">Module options</h3>
                      <button type="button" onClick={() => setShowAdvanced((value) => !value)} className="text-[11px] text-dark-primary hover:underline">
                        {showAdvanced ? 'Hide advanced' : `Show advanced (${advancedOptions.length})`}
                      </button>
                    </div>
                    <div className="grid grid-cols-1 xl:grid-cols-2 gap-3">
                      {visibleOptions.map(([name, option]) => (
                        <label key={name} className="flex flex-col gap-1 min-w-0">
                          <span className="font-mono text-[11px] text-dark-on-surface">{name}{option.required ? <span className="text-red-400"> *</span> : ''}</span>
                          {Array.isArray(option.enums) && option.enums.length > 0 ? (
                            <select value={option.value} onChange={(event) => updateOption(name, event.target.value)} className="w-full rounded bg-dark-surface-container border border-dark-outline-variant px-2 py-2 text-xs text-dark-on-surface">
                              <option value="">Select…</option>{option.enums.map((entry) => <option key={asString(entry)} value={asString(entry)}>{asString(entry)}</option>)}
                            </select>
                          ) : ['bool', 'boolean'].includes(String(option.type ?? '').toLowerCase()) ? (
                            <label className="inline-flex items-center gap-2 rounded bg-dark-surface-container border border-dark-outline-variant px-3 py-2 text-xs text-dark-on-surface">
                              <input type="checkbox" checked={option.value === 'true' || option.value === '1'} onChange={(event) => updateOption(name, event.target.checked ? 'true' : 'false')} />
                              {option.value === 'true' || option.value === '1' ? 'Enabled' : 'Disabled'}
                            </label>
                          ) : ['integer', 'float', 'number'].includes(String(option.type ?? '').toLowerCase()) ? (
                            <input type="number" value={option.value} onChange={(event) => updateOption(name, event.target.value)} placeholder={asString(option.default) || `Enter ${name}`} className="w-full rounded bg-dark-surface-container border border-dark-outline-variant px-2 py-2 text-xs font-mono text-dark-on-surface outline-none focus:border-dark-primary" />
                          ) : (
                            <input type="text" value={option.value} onChange={(event) => updateOption(name, event.target.value)} placeholder={asString(option.default) || `Enter ${name}`} className="w-full rounded bg-dark-surface-container border border-dark-outline-variant px-2 py-2 text-xs font-mono text-dark-on-surface outline-none focus:border-dark-primary" />
                          )}
                          {option.desc && <span className="text-[10px] leading-snug text-dark-on-surface-variant">{option.desc}</span>}
                        </label>
                      ))}
                      {Object.keys(options).length === 0 && <p className="text-sm text-dark-on-surface-variant">No configurable options returned by Framework.</p>}
                    </div>
                  </div>
                ) : detailTab === 'targets' ? (
                  <div className="flex flex-col gap-3">
                    <div>
                      <h3 className="text-xs font-semibold text-dark-on-surface mb-2">Exploit targets</h3>
                      {targetEntries.length > 0 ? (
                        <label className="flex flex-col gap-1 max-w-xl">
                          <span className="text-[11px] text-dark-on-surface-variant">Selected target</span>
                          <select value={targetIndex} onChange={(event) => { setTargetIndex(event.target.value); updateOption('TARGET', event.target.value); }} className="rounded bg-dark-surface-container border border-dark-outline-variant px-3 py-2 text-xs text-dark-on-surface">
                            {targetEntries.map(([id, target]) => <option key={id} value={id}>{id} — {target}</option>)}
                          </select>
                        </label>
                      ) : <p className="text-xs text-dark-on-surface-variant">This module does not expose target variants.</p>}
                    </div>
                    <div className="border-t border-dark-outline-variant pt-3 flex flex-col gap-2">
                      <div className="flex items-center justify-between gap-2">
                        <h3 className="text-xs font-semibold text-dark-on-surface">Compatible payloads</h3>
                        <span className="text-[10px] text-dark-on-surface-variant">{payloadsLoading ? 'Loading…' : `${compatiblePayloads.length} available`}</span>
                      </div>
                      {compatiblePayloads.length > 0 ? (
                        <div className="max-h-64 overflow-y-auto rounded border border-dark-outline-variant divide-y divide-dark-outline-variant">
                          {compatiblePayloads.map((payload) => (
                            <div key={payload} className="flex items-center justify-between gap-2 px-3 py-2">
                              <span className="font-mono text-[11px] text-dark-on-surface break-all">{payload}</span>
                              <button type="button" onClick={() => { updateOption('PAYLOAD', payload); setDetailTab('options'); }} className="shrink-0 rounded border border-dark-outline-variant px-2 py-1 text-[10px] text-dark-primary hover:bg-dark-surface-container-high">Use</button>
                            </div>
                          ))}
                        </div>
                      ) : <p className="text-xs text-dark-on-surface-variant">{payloadsLoading ? 'Querying Framework compatibility…' : 'Framework returned no compatible payloads for this target.'}</p>}
                    </div>
                  </div>
                ) : detailTab === 'references' ? (
                  <div className="flex flex-col gap-2">
                    <h3 className="text-xs font-semibold text-dark-on-surface">References</h3>
                    {Array.isArray(moduleInfo.references) && moduleInfo.references.length > 0 ? (
                      <div className="flex flex-wrap gap-2">{moduleInfo.references.map((reference, index) => <span key={index} className="rounded bg-dark-surface-container border border-dark-outline-variant px-2 py-1 font-mono text-[10px] text-dark-on-surface">{asString(reference)}</span>)}</div>
                    ) : <p className="text-xs text-dark-on-surface-variant">No references were supplied by Framework.</p>}
                  </div>
                ) : (
                  <div className="font-mono text-[11px] text-dark-on-surface-variant space-y-1">
                    {consoleOut.length === 0 ? <p>No module requests have been sent yet.</p> : consoleOut.map((line, index) => <div key={index} className="break-all">{line}</div>)}
                  </div>
                )}

                <div className="mt-auto pt-3 border-t border-dark-outline-variant flex flex-wrap items-center justify-between gap-2 shrink-0">
                  <div className="flex items-center gap-2 text-[11px] text-dark-on-surface-variant"><Info className="h-4 w-4" /> {runStatus} · {Object.keys(options).length} options</div>
                  <div className="flex flex-wrap gap-2">
                    {activeRunUuid && <button type="button" onClick={() => { void pollModuleRun(activeRunUuid).then((result) => setConsoleOut((current) => [...current, `[+] Module ${String(result.status)}: ${JSON.stringify(result.result ?? result.error ?? result)}`])).catch((cause) => setError(cause instanceof Error ? cause.message : 'Module result polling failed.')); }} disabled={running || checking} className="rounded border border-dark-outline-variant bg-dark-surface-container-high px-3 py-2 text-xs text-dark-on-surface disabled:opacity-40">Poll Result</button>}
                    <button type="button" onClick={() => void handleCheck()} disabled={checking || loadingDetails || selectedModule.type !== 'exploit'} className="inline-flex items-center gap-2 rounded border border-dark-outline-variant bg-dark-surface-container-high px-3 py-2 text-xs text-dark-on-surface disabled:opacity-40"><ShieldCheck className="h-4 w-4" /> {checking ? 'Checking…' : 'Check Target'}</button>
                    <button type="button" onClick={() => void handleExecute()} disabled={running || loadingDetails || !['exploit', 'auxiliary', 'post', 'payload'].includes(selectedModule.type)} className="inline-flex items-center gap-2 rounded bg-dark-primary-container px-3 py-2 text-xs font-medium text-dark-on-primary-container disabled:opacity-50"><Play className="h-4 w-4" /> {running ? 'Submitting…' : 'Run Module'}</button>
                  </div>
                </div>
              </div>
            </>
          ) : (
            <div className="flex-1 flex items-center justify-center p-8 text-center text-sm text-dark-on-surface-variant">
              {loadingCatalog ? 'Loading the Framework module catalog…' : 'Select a module to inspect its live metadata and options.'}
            </div>
          )}
        </section>
      </section>
    </main>
  );
}
