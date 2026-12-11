'use client';

import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Play, RefreshCw, Search, ShieldCheck, ChevronDown, ChevronRight, Code2, SlidersHorizontal } from 'lucide-react';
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

function asString(value: unknown): string {
  if (value === null || value === undefined) return '';
  if (typeof value === 'string') return value;
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  return JSON.stringify(value);
}

export function ModuleBrowserView({ initialSearch = '' }: { initialSearch?: string }) {
  const { selectedHostIp } = useNexus();
  const [modules, setModules] = useState<FrameworkModule[]>([]);
  const [moduleType, setModuleType] = useState<ModuleType>('exploit');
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
  const emitModuleConsole = useCallback((line: string) => {
    window.dispatchEvent(new CustomEvent('nexus-task-stream', { detail: { line } }));
  }, []);
  const [targetIndex, setTargetIndex] = useState('0');
  const [compatiblePayloads, setCompatiblePayloads] = useState<string[]>([]);
  const [payloadsLoading, setPayloadsLoading] = useState(false);
  const [showPayloadPicker, setShowPayloadPicker] = useState(false);
  const [expandedFamilies, setExpandedFamilies] = useState<string[]>(['exploit']);
  const [expandedFolders, setExpandedFolders] = useState<string[]>([]);
  const [platformFilter, setPlatformFilter] = useState('All Platforms');
  const [rankFilter, setRankFilter] = useState('All Ranks');
  const [disclosureFilter, setDisclosureFilter] = useState('All Time');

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
          emitModuleConsole(`[!] ${value} catalogue unavailable: ${cause instanceof Error ? cause.message : 'unknown error'}`);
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
      emitModuleConsole(`[+] Loaded ${allModules.length.toLocaleString()} modules from Metasploit Framework.`);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Framework module catalog could not be loaded.');
    } finally {
      setLoadingCatalog(false);
    }
  }, [emitModuleConsole]);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      void loadCatalog();
    }, 0);
    return () => window.clearTimeout(timer);
  }, [loadCatalog]);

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

  const selectedModulePath = selectedModule?.path ?? '';
  const selectedModuleType = selectedModule?.type ?? '';

  useEffect(() => {
    let active = true;
    if (!selectedModulePath || selectedModuleType !== 'exploit') {
      return () => { active = false; };
    }
    const loadCompatiblePayloads = async () => {
      await Promise.resolve();
      if (!active) return;
      setPayloadsLoading(true);
      try {
        const token = await csrfToken();
        const response = await fetch('/api/modules/compatible-payloads', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': token },
          body: JSON.stringify({
            name: selectedModulePath,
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
          emitModuleConsole(`[!] Compatible payload discovery failed: ${cause instanceof Error ? cause.message : 'unknown error'}`);
        }
      } finally {
        if (active) setPayloadsLoading(false);
      }
    };
    void loadCompatiblePayloads();
    return () => { active = false; };
  }, [selectedModulePath, selectedModuleType, targetEntries.length, targetIndex, csrfToken, emitModuleConsole]);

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
    void Promise.resolve().then(() => {
      if (cancelled) return;
      setLoadingDetails(true);
      setError('');
      if (selectedModule.type === 'evasion') {
        setModuleInfo({ description: 'Framework evasion module. This category exposes execution options through the Framework module runner.' });
        setShowPayloadPicker(false);
        setOptions({});
        setLoadingDetails(false);
        return;
      }
      void Promise.all([
        postModuleAction('info', selectedModule),
        postModuleAction('options', selectedModule),
      ]).then(([info, optionPayload]) => {
        if (cancelled) return;
        setModuleInfo(info);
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
        emitModuleConsole(`[*] Selected ${selectedModule.type}/${selectedModule.path}`);
      }).catch((cause) => {
        if (!cancelled) setError(cause instanceof Error ? cause.message : 'Module metadata could not be loaded.');
      }).finally(() => {
        if (!cancelled) setLoadingDetails(false);
      });
    });
    return () => { cancelled = true; };
  }, [selectedModule, postModuleAction, selectedHostIp, emitModuleConsole]);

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
        emitModuleConsole(`[!] Framework did not return a run UUID: ${JSON.stringify(submitted)}`);
        return;
      }
      emitModuleConsole(`[*] Check submitted · job ${String(submitted.job_id ?? '—')} · UUID ${uuid}`);
      const result = await pollModuleRun(uuid);
      emitModuleConsole(`[+] Check ${String(result.status)}: ${JSON.stringify(result.result ?? result.error ?? result)}`);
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
          emitModuleConsole(`[+] Payload generated by Framework (${generatedPayload.length} bytes).`);
          emitModuleConsole(generatedPayload);
          return;
        }
        emitModuleConsole(`[!] Framework returned without starting a module run: ${JSON.stringify(submitted)}`);
        throw new Error('Framework did not start this module. Review required options, targets and the Framework response.');
      }
      emitModuleConsole(`[+] Framework accepted ${selectedModule.type}/${selectedModule.path}`);
      emitModuleConsole(`[*] Job: ${String(jobId ?? '—')} · UUID: ${uuid || 'not supplied'}`);
      if (uuid) {
        const result = await pollModuleRun(uuid);
        emitModuleConsole(`[+] Module ${String(result.status)}: ${JSON.stringify(result.result ?? result.error ?? result)}`);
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

  const treeGroups = useMemo(() => {
    const groups = new Map<string, FrameworkModule[]>();
    for (const item of modules.filter((entry) => entry.type === moduleType)) {
      const family = item.path.split('/')[0] || 'Other';
      groups.set(family, [...(groups.get(family) ?? []), item]);
    }
    return [...groups.entries()].sort(([a], [b]) => a.localeCompare(b));
  }, [modules, moduleType]);

  const moduleCounts = {
    total: modules.length,
    exploit: modules.filter((item) => item.type === 'exploit').length,
    auxiliary: modules.filter((item) => item.type === 'auxiliary').length,
    payload: modules.filter((item) => item.type === 'payload').length,
    post: modules.filter((item) => item.type === 'post').length,
    encoder: modules.filter((item) => item.type === 'encoder').length,
  };
  const moduleRank = asString(moduleInfo.rank);
  const modulePlatform = asString(moduleInfo.platform);
  const moduleDisclosure = asString(moduleInfo.disclosure_date);

  return (
    <main className="flex-1 min-w-0 min-h-0 bg-dark-background px-3 pt-3 pb-3 flex flex-col overflow-hidden">
      <header className="shrink-0 flex items-start justify-between gap-4 pb-2">
        <div><h1 className="font-headline text-[19px] leading-6 font-bold text-dark-on-surface">Module Browser</h1>
          <p className="mt-0.5 text-[11px] leading-4 text-dark-on-surface-variant">Explore, Search, and Configure Exploits, Auxiliary Scanners, Payloads, Post-Exploitation, and Encoders</p></div>
        <div className="flex items-center gap-2 shrink-0"><span className="font-mono text-[10px] text-dark-on-surface-variant">{modules.length.toLocaleString()} modules installed</span>
          <button type="button" onClick={() => void loadCatalog()} disabled={loadingCatalog} className="inline-flex items-center gap-1.5 rounded border border-dark-outline-variant bg-dark-surface-container px-2.5 py-1.5 text-[10px] text-dark-on-surface hover:border-dark-primary disabled:opacity-50"><RefreshCw className={`h-3 w-3 ${loadingCatalog ? 'animate-spin' : ''}`} /> Refresh</button></div>
      </header>

      <section className="shrink-0 grid grid-cols-[minmax(220px,1.3fr)_minmax(105px,.55fr)_minmax(105px,.55fr)_minmax(105px,.55fr)_minmax(105px,.55fr)] gap-2 pb-2">
        <label className="relative min-w-0"><Search className="absolute left-2.5 top-2 h-3.5 w-3.5 text-dark-on-surface-variant" />
          <input value={filterText} onChange={(event) => setFilterText(event.target.value)} placeholder="Search: windows smb exploit / CVE-2017-0143" className="h-[29px] w-full rounded border border-dark-outline-variant bg-dark-surface-container px-8 text-[10px] text-dark-on-surface outline-none focus:border-dark-primary" /></label>
        <label className="relative min-w-0"><select value={moduleType} onChange={(event) => setModuleType(event.target.value as ModuleType)} className="h-[29px] w-full appearance-none rounded border border-dark-outline-variant bg-dark-surface-container px-2.5 pr-6 text-[10px] text-dark-on-surface outline-none focus:border-dark-primary">{MODULE_TYPES.map((item) => <option key={item.value} value={item.value}>Category: {item.label}</option>)}</select><ChevronDown className="pointer-events-none absolute right-2 top-2 h-3 w-3 text-dark-on-surface-variant" /></label>
        <label className="relative min-w-0"><select value={platformFilter} onChange={(event) => setPlatformFilter(event.target.value)} className="h-[29px] w-full appearance-none rounded border border-dark-outline-variant bg-dark-surface-container px-2.5 pr-6 text-[10px] text-dark-on-surface"><option>All Platforms</option><option>Windows</option><option>Linux</option><option>Unix</option><option>OSX</option><option>Multi</option></select><ChevronDown className="pointer-events-none absolute right-2 top-2 h-3 w-3 text-dark-on-surface-variant" /></label>
        <label className="relative min-w-0"><select value={rankFilter} onChange={(event) => setRankFilter(event.target.value)} className="h-[29px] w-full appearance-none rounded border border-dark-outline-variant bg-dark-surface-container px-2.5 pr-6 text-[10px] text-dark-on-surface"><option>All Ranks</option><option>Excellent</option><option>Great</option><option>Good</option><option>Normal</option><option>Average</option><option>Low</option></select><ChevronDown className="pointer-events-none absolute right-2 top-2 h-3 w-3 text-dark-on-surface-variant" /></label>
        <label className="relative min-w-0"><select value={disclosureFilter} onChange={(event) => setDisclosureFilter(event.target.value)} className="h-[29px] w-full appearance-none rounded border border-dark-outline-variant bg-dark-surface-container px-2.5 pr-6 text-[10px] text-dark-on-surface"><option>All Time</option><option>Last Year</option><option>Last 5 Years</option><option>Undisclosed</option></select><ChevronDown className="pointer-events-none absolute right-2 top-2 h-3 w-3 text-dark-on-surface-variant" /></label>
      </section>

      <div className="shrink-0 pb-2 text-[10px] text-dark-on-surface-variant">Showing <span className="font-mono text-dark-on-surface">{filteredModules.length.toLocaleString()}</span> modules <span className="mx-1.5">·</span><span className="font-mono text-dark-on-surface">{moduleCounts.exploit.toLocaleString()}</span> Exploits <span className="mx-1.5">·</span><span className="font-mono text-dark-on-surface">{moduleCounts.auxiliary.toLocaleString()}</span> Auxiliary <span className="mx-1.5">·</span><span className="font-mono text-dark-on-surface">{moduleCounts.payload.toLocaleString()}</span> Payloads <span className="mx-1.5">·</span><span className="font-mono text-dark-on-surface">{moduleCounts.post.toLocaleString()}</span> Post-Exploitation <span className="mx-1.5">·</span><span className="font-mono text-dark-on-surface">{moduleCounts.encoder.toLocaleString()}</span> Encoders</div>
      {error && <div role="alert" className="mb-2 shrink-0 rounded border border-red-500/40 bg-red-950/30 px-3 py-2 text-[11px] text-red-300">{error}</div>}

      <section className="grid flex-1 min-h-0 grid-cols-[205px_minmax(0,1.05fr)_minmax(0,1.25fr)] gap-2.5">
        <aside className="min-h-0 overflow-hidden rounded-md border border-dark-outline-variant bg-dark-surface-container-low flex flex-col">
          <header className="h-[33px] shrink-0 border-b border-dark-outline-variant px-2.5 flex items-center text-[11px] font-semibold text-dark-on-surface">Module Tree / Categories</header>
          <div className="min-h-0 flex-1 overflow-y-auto py-1.5">
            {MODULE_TYPES.map((type) => { const entries = modules.filter((item) => item.type === type.value); const open = expandedFamilies.includes(type.value);
              return <div key={type.value}>
                <button type="button" onClick={() => { setModuleType(type.value); setExpandedFamilies((current) => current.includes(type.value) ? current.filter((item) => item !== type.value) : [...current, type.value]); }} className={`flex w-full items-center gap-1.5 px-2 py-1 text-left text-[10px] ${moduleType === type.value ? 'text-dark-primary font-semibold' : 'text-dark-on-surface'} hover:bg-dark-surface-container-high`}>{open ? <ChevronDown className="h-3 w-3" /> : <ChevronRight className="h-3 w-3" />}<span>{type.label}</span><span className="ml-auto font-mono text-[9px] text-dark-on-surface-variant">{entries.length}</span></button>
                {open && treeGroups.filter(([family]) => entries.some((entry) => entry.path.split('/')[0] === family)).map(([family, familyEntries]) => {
                  const folderKey = type.value + '/' + family;
                  const folderOpen = expandedFolders.includes(folderKey);
                  return <div key={family}>
                    <button type="button" onClick={() => setExpandedFolders((current) => current.includes(folderKey) ? current.filter((key) => key !== folderKey) : [...current, folderKey])} className="flex w-full items-center gap-1 px-4 py-1 text-left text-[10px] text-dark-on-surface-variant hover:bg-dark-surface-container-high"><ChevronRight className={`h-2.5 w-2.5 transition-transform ${folderOpen ? 'rotate-90' : ''}`} /><span className="truncate">{family}/</span><span className="ml-auto font-mono text-[9px]">{familyEntries.length}</span></button>
                    {folderOpen && familyEntries.slice(0, 120).map((item) => <button key={item.id} type="button" onClick={() => { setModuleType(item.type); setSelectedPath(item.id); }} title={item.path} className={`flex w-full items-center gap-1.5 border-l-2 py-[5px] pl-6 pr-1 text-left font-mono text-[9px] ${selectedPath === item.id ? 'border-dark-primary bg-dark-secondary-container/60 text-dark-primary' : 'border-transparent text-dark-on-surface-variant hover:bg-dark-surface-container-high'}`}><span className="h-1.5 w-1.5 shrink-0 rounded-full bg-success" /><span className="min-w-0 flex-1 truncate">{item.path.split('/').slice(1).join('/')}</span></button>)}
                  </div>;
                })}</div>;
            })}
          </div>
        </aside>

        <section className="min-h-0 overflow-hidden rounded-md border border-dark-outline-variant bg-dark-surface-container-low flex flex-col">
          <header className="h-[36px] shrink-0 border-b border-dark-outline-variant px-3 flex items-center justify-between"><span className="text-[11px] font-semibold tracking-[0.01em] text-dark-on-surface">Module Search &amp; Results List</span><span className="font-mono text-[9px] font-medium text-dark-on-surface-variant">{Math.min(filteredModules.length, 5)} loaded <span className="mx-1">/</span> {filteredModules.length.toLocaleString()} matches</span></header>
          <div className="min-h-0 flex-1 overflow-hidden divide-y divide-dark-outline-variant">
            {filteredModules.slice(0, 5).map((item) => { const selected = selectedPath === item.id; return <button key={item.id} type="button" onClick={() => setSelectedPath(item.id)} className={`block w-full border-l-[3px] px-3 py-2.5 text-left transition-colors ${selected ? 'border-dark-primary bg-dark-secondary-container/55' : 'border-transparent hover:bg-dark-surface-container-high'}`}>
              <div className="truncate font-mono text-[11px] font-semibold leading-[16px] tracking-[0.01em] text-dark-on-surface">{item.path}</div><div className="mt-1 truncate text-[10px] font-normal leading-[14px] text-dark-on-surface-variant">{selected ? description : 'Framework module · Select to load live module details'}</div>
              <div className="mt-1.5 flex flex-wrap items-center gap-x-3 text-[9px] font-medium leading-3 text-dark-on-surface-variant"><span>Rank: {selected ? moduleRank || '—' : '—'}</span><span>Platform: {selected ? modulePlatform || '—' : '—'}</span><span>Date: {selected ? moduleDisclosure || '—' : '—'}</span></div></button>; })}
            {!loadingCatalog && filteredModules.length === 0 && <div className="p-4 text-[11px] text-dark-on-surface-variant">No modules match this search.</div>}
          </div>
        </section>

        <section className="min-h-0 overflow-hidden rounded-md border border-dark-outline-variant bg-dark-surface-container-low flex flex-col">
          {selectedModule ? <>
            <header className="shrink-0 border-b border-dark-outline-variant p-2.5"><h2 className="break-all font-mono text-[11px] font-semibold leading-4 text-dark-on-surface">{selectedModule.path}</h2>
              <div className="mt-1.5 flex flex-wrap items-center gap-1"><span className="rounded bg-red-950/70 px-1.5 py-0.5 text-[8px] font-semibold uppercase text-red-300">{selectedModule.type}</span><span className="rounded bg-dark-surface-container-high px-1.5 py-0.5 text-[8px] uppercase text-dark-on-surface-variant">Rank: {moduleRank || 'Unknown'}</span>{asString(moduleInfo.cve) && <span className="rounded bg-amber-950/60 px-1.5 py-0.5 text-[8px] text-amber-300">{asString(moduleInfo.cve)}</span>}</div>
              <p className="mt-1.5 line-clamp-3 text-[9px] leading-[13px] text-dark-on-surface-variant">{description}</p></header>
            <div className="min-h-0 flex-1 overflow-y-auto p-2.5">
              {loadingDetails ? <div className="py-5 text-center text-[10px] text-dark-on-surface-variant">Loading live Framework module details…</div> : <>
                <div className="overflow-hidden rounded border border-dark-outline-variant">
                  <div className="grid grid-cols-[minmax(70px,.7fr)_minmax(100px,1.2fr)_minmax(70px,.7fr)] bg-dark-surface-container-high px-2 py-1 text-[9px] font-semibold text-dark-on-surface-variant"><span>Feature</span><span>Value</span><span>Target</span></div>
                  {Object.entries(options).slice(0, 14).map(([name, option]) => <div key={name} className="grid grid-cols-[minmax(70px,.7fr)_minmax(100px,1.2fr)_minmax(70px,.7fr)] border-t border-dark-outline-variant px-2 py-1 text-[9px]"><span className="truncate font-mono text-dark-on-surface">{name}</span><span className="truncate font-mono text-dark-on-surface-variant">{option.value || asString(option.default) || '—'}</span><span className="truncate text-dark-on-surface-variant">{name === 'RHOSTS' ? 'Target IP' : name === 'RPORT' ? 'Service port' : name === 'PAYLOAD' ? 'Payload' : option.required ? 'Required' : '—'}</span></div>)}
                  {Object.keys(options).length === 0 && <div className="px-2 py-3 text-[9px] text-dark-on-surface-variant">No options returned by Framework.</div>}
                </div>
                {targetEntries.length > 0 && <label className="mt-2 flex items-center gap-2 text-[9px] text-dark-on-surface-variant"><span className="shrink-0">Targets</span><select value={targetIndex} onChange={(event) => { setTargetIndex(event.target.value); updateOption('TARGET', event.target.value); }} className="min-w-0 flex-1 rounded border border-dark-outline-variant bg-dark-surface-container px-2 py-1.5 text-[9px] text-dark-on-surface">{targetEntries.map(([id, target]) => <option key={id} value={id}>{id} - {target}</option>)}</select></label>}
                <div className="mt-2 border-t border-dark-outline-variant pt-2"><div className="text-[9px] leading-[13px] text-dark-on-surface-variant"><span className="font-semibold text-dark-on-surface">OPSEC Check:</span> {asString(moduleInfo.opsec) || 'Review module behavior and network impact before execution.'}</div><div className="mt-1 text-[9px] text-dark-on-surface-variant"><span className="font-semibold text-dark-on-surface">Platform:</span> {modulePlatform || 'Not specified'} <span className="mx-1">·</span><span className="font-semibold text-dark-on-surface">Architecture:</span> {asString(moduleInfo.arch) || 'Not specified'}</div></div>
                {showPayloadPicker && <div className="mt-2 rounded border border-dark-outline-variant bg-dark-surface-container p-2"><div className="mb-1 flex items-center justify-between text-[9px] font-semibold text-dark-on-surface"><span>Compatible Payloads</span><span>{payloadsLoading ? 'Loading…' : compatiblePayloads.length}</span></div>{compatiblePayloads.length ? compatiblePayloads.slice(0, 30).map((payload) => <button key={payload} type="button" onClick={() => { updateOption('PAYLOAD', payload); setShowPayloadPicker(false); }} className="block w-full truncate border-t border-dark-outline-variant py-1 text-left font-mono text-[9px] text-dark-primary hover:bg-dark-surface-container-high">{payload}</button>) : <p className="text-[9px] text-dark-on-surface-variant">{payloadsLoading ? 'Querying Framework…' : 'No compatible payloads returned by Framework.'}</p>}</div>}

              </>}
            </div>
            <div className="shrink-0 border-t border-dark-outline-variant px-2 py-2 flex flex-wrap items-center justify-between gap-1.5 bg-dark-surface-container-low">
              <button type="button" title={asString(moduleInfo.filepath) || 'Framework did not supply a source path'} className="inline-flex items-center gap-1 rounded border border-dark-outline-variant px-2 py-1.5 text-[9px] text-dark-on-surface-variant"><Code2 className="h-3 w-3" /> Source Path</button>
              <button type="button" onClick={() => setShowPayloadPicker((value) => !value)} disabled={selectedModule.type !== 'exploit'} className="inline-flex items-center gap-1 rounded border border-dark-outline-variant px-2 py-1.5 text-[9px] text-dark-on-surface hover:bg-dark-surface-container-high disabled:opacity-40"><SlidersHorizontal className="h-3 w-3" /> Configure Payload</button>
              <button type="button" onClick={() => void handleCheck()} disabled={checking || loadingDetails || selectedModule.type !== 'exploit'} className="inline-flex items-center gap-1 rounded border border-dark-outline-variant bg-dark-surface-container-high px-2 py-1.5 text-[9px] text-dark-on-surface disabled:opacity-40"><ShieldCheck className="h-3 w-3" /> {checking ? 'Checking…' : 'Check Target'}</button>
              <button type="button" onClick={() => void handleExecute()} disabled={running || loadingDetails || !['exploit', 'auxiliary', 'post', 'payload'].includes(selectedModule.type)} className="inline-flex items-center gap-1 rounded bg-dark-primary-container px-2.5 py-1.5 text-[9px] font-semibold text-dark-on-primary-container disabled:opacity-50"><Play className="h-3 w-3" /> {running ? 'Submitting…' : 'Run Module / Exploit'}</button>
            </div>
            <footer className="shrink-0 border-t border-dark-outline-variant px-2.5 py-1.5 flex items-center justify-between text-[9px] text-dark-on-surface-variant"><span>{runStatus}{activeRunUuid ? ` · ${activeRunUuid.slice(0, 8)}` : ''}</span>{activeRunUuid && <button type="button" onClick={() => { void pollModuleRun(activeRunUuid).catch((cause) => setError(cause instanceof Error ? cause.message : 'Result polling failed.')); }} className="text-dark-primary hover:underline">Poll Result</button>}</footer>
          </> : <div className="flex flex-1 items-center justify-center p-6 text-center text-[10px] text-dark-on-surface-variant">{loadingCatalog ? 'Loading Framework module catalogue…' : 'Select a module to inspect its Framework metadata and options.'}</div>}
        </section>
      </section>
    </main>
  );
}
