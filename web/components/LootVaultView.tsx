'use client';

import React, { useEffect, useMemo, useState } from 'react';
import { Eye, EyeOff, FileDown, FileText, KeyRound, Lock, Plus, Send, ShieldCheck, Upload, X } from 'lucide-react';
import { useNexus } from '@/lib/nexus-store';
import type { CredentialRecord, LootArtifact } from '@/lib/nexus-data';

export function LootVaultView() {
  const { addCredential, lootFiles, workspace } = useNexus();
  const [credentials, setCredentials] = useState<CredentialRecord[]>([]);
  const [frameworkLoot, setFrameworkLoot] = useState<LootArtifact[]>([]);
  const [inventoryState, setInventoryState] = useState<'loading' | 'ready' | 'unavailable'>('loading');

  useEffect(() => {
    let active = true;
    const mask = (value: unknown) => {
      const secret = typeof value === 'string' ? value : value == null ? '' : String(value);
      if (!secret) return '—';
      if (secret.length <= 8) return '•'.repeat(secret.length);
      return `${secret.slice(0, 3)}••••••${secret.slice(-3)}`;
    };
    const load = async () => {
      try {
        const [credsResponse, lootResponse] = await Promise.all([
          fetch('/api/engine/credentials', { cache: 'no-store' }),
          fetch('/api/engine/loot', { cache: 'no-store' }),
        ]);
        if (!credsResponse.ok || !lootResponse.ok) throw new Error('Framework inventory unavailable');
        const [credsPayload, lootPayload] = await Promise.all([credsResponse.json(), lootResponse.json()]);
        const rawCreds = credsPayload.items?.creds ?? credsPayload.items?.credentials ?? [];
        const rawLoot = lootPayload.items?.loots ?? lootPayload.items?.loot ?? [];
        const mappedCreds: CredentialRecord[] = (Array.isArray(rawCreds) ? rawCreds : []).map((item: Record<string, unknown>, index: number) => {
          const secret = item.pass ?? item.private ?? item.value;
          const rawType = String(item.private_type ?? item.type ?? 'Credential').toLowerCase();
          const type: CredentialRecord['type'] = rawType.includes('ntlm') ? 'NTLM Hash' : rawType.includes('sha') ? 'SHA-512 Hash' : rawType.includes('ssh') || String(secret ?? '').includes('OPENSSH') ? 'SSH Key' : 'API Token';
          return {
            id: String(item.id ?? `framework-cred-${index}`), num: index + 1,
            sourceHost: String(item.host ?? item.address ?? 'Unknown host'),
            port: Number(item.port ?? 0), proto: String(item.proto ?? ''),
            service: String(item.service_name ?? item.service ?? 'unknown'),
            account: String(item.user ?? item.username ?? '—'),
            realm: String(item.realm ?? item.domain ?? ''), type,
            valueMasked: mask(secret), status: item.active === false ? 'Unverified' : 'Verified',
          };
        });
        const mappedLoot: LootArtifact[] = (Array.isArray(rawLoot) ? rawLoot : []).map((item: Record<string, unknown>, index: number) => ({
          id: String(item.id ?? `framework-loot-${index}`),
          filename: String(item.name ?? item.filename ?? item.type ?? 'Framework loot'),
          size: item.size ? String(item.size) : '—',
          sourceHost: String(item.host ?? item.address ?? 'Unknown host'),
          preview: String(item.info ?? item.path ?? item.type ?? 'Framework loot record'),
        }));
        if (active) { setCredentials(mappedCreds); setFrameworkLoot(mappedLoot); setInventoryState('ready'); }
      } catch {
        if (active) setInventoryState('unavailable');
      }
    };
    void load();
    return () => { active = false; };
  }, [workspace]);

  const displayedLoot = [...frameworkLoot, ...lootFiles];

  const [selectedCredId, setSelectedCredId] = useState<string>(credentials[0]?.id || '');
  const [filterText, setFilterText] = useState('');
  const [typeFilter, setTypeFilter] = useState('All');
  const [statusFilter, setStatusFilter] = useState('All');
  const [unmasked, setUnmasked] = useState(false);
  const [sprayScope, setSprayScope] = useState('');
  const [sprayProto, setSprayProto] = useState('SMB / WinRM (psexec)');
  const [importOpen, setImportOpen] = useState(false);
  const [importHost, setImportHost] = useState('');
  const [importAccount, setImportAccount] = useState('');
  const [importRealm, setImportRealm] = useState('');
  const [importType, setImportType] = useState<'NTLM Hash' | 'SHA-512 Hash' | 'SSH Key' | 'API Token'>('API Token');
  const [importVal, setImportVal] = useState('');

  const [consoleLogs, setConsoleLogs] = useState<string[]>([]);

  const filteredCreds = useMemo(() => {
    const q = filterText.trim().toLowerCase();
    return credentials.filter((c) => {
      if (typeFilter !== 'All' && c.type !== typeFilter) return false;
      if (statusFilter !== 'All' && c.status !== statusFilter) return false;
      if (!q) return true;
      return (
        c.sourceHost.toLowerCase().includes(q) ||
        c.account.toLowerCase().includes(q) ||
        c.type.toLowerCase().includes(q) ||
        c.valueMasked.toLowerCase().includes(q)
      );
    });
  }, [credentials, filterText, typeFilter, statusFilter]);

  const selectedCred =
    credentials.find((c) => c.id === selectedCredId) || credentials[0];


  if (!selectedCred && displayedLoot.length === 0) {
    return (
      <main className="flex-1 p-gutter-md flex flex-col gap-gutter-sm bg-dark-background min-w-0">
        <div>
          <h1 className="font-headline text-headline-lg text-dark-on-surface">Loot &amp; Credentials</h1>
          <p className="font-body text-body-sm text-dark-on-surface-variant">
            Live credentials and loot metadata from the selected Framework database workspace.
          </p>
        </div>
        <section className="flex-1 min-h-64 rounded-md bg-dark-surface-container-low border border-dark-outline-variant flex flex-col items-center justify-center gap-2 p-8 text-center">
          <Lock className="w-8 h-8 text-dark-on-surface-variant" aria-hidden="true" />
          <h2 className="font-headline text-title-md text-dark-on-surface">No loot or credentials</h2>
          <p className="max-w-lg font-body text-body-sm text-dark-on-surface-variant">
            {inventoryState === 'loading' ? 'Loading live Framework database records…' : inventoryState === 'unavailable' ? 'Framework credential and loot inventory could not be loaded. Check the Framework connection and database workspace.' : 'No credential or loot records were returned by the connected Framework.'}
          </p>
        </section>
      </main>
    );
  }

  const handleExportCsv = () => {
    const header = 'Source Host,Account,Realm,Type,Value,Status\n';
    const rows = credentials
      .map(
        (c) =>
          `"${c.sourceHost}","${c.account}","${c.realm}","${c.type}","${c.valueMasked}","${c.status}"`
      )
      .join('\n');
    const blob = new Blob([header + rows], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'metasploit_nexus_credentials_audit.csv';
    a.click();
    URL.revokeObjectURL(url);
    setConsoleLogs((prev) => [
      ...prev,
      '[+] Exported credentials audit CSV (metasploit_nexus_credentials_audit.csv)',
    ]);
  };

  const handleImportSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const localRecord = {
      sourceHost: importHost,
      port: 22,
      proto: 'tcp',
      service: 'custom',
      account: importAccount,
      realm: importRealm,
      type: importType,
      valueMasked: importVal,
      status: 'Unverified' as const,
    };
    addCredential(localRecord);
    setCredentials((previous) => [
      ...previous,
      { ...localRecord, id: `local-${Date.now()}`, num: previous.length + 1 },
    ]);
    setConsoleLogs((prev) => [
      ...prev,
      `[+] Imported ${importType} for ${importAccount} from ${importHost}`,
    ]);
    setImportOpen(false);
  };

  return (
    <main className="flex-1 p-gutter-md flex flex-col gap-gutter-sm bg-dark-background min-w-0">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="font-headline text-headline-lg text-dark-on-surface">
            Credentials &amp; Loot Vault
          </h1>
          <p className="font-body text-body-sm text-dark-on-surface-variant">
            Stored authentication records, password hashes, SSH keys, and collected artifacts.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-gutter-xs">
          <button
            type="button"
            onClick={handleExportCsv}
            className="inline-flex items-center gap-1.5 px-gutter-sm py-1.5 rounded bg-dark-surface-container border border-dark-outline-variant font-label text-label-sm text-dark-on-surface hover:border-dark-primary cursor-pointer whitespace-nowrap shrink-0"
          >
            <FileDown className="w-3.5 h-3.5 text-dark-primary" aria-hidden="true" />
            <span>Export Audit CSV</span>
          </button>
          <button
            type="button"
            onClick={() => setImportOpen(true)}
            className="inline-flex items-center gap-1.5 px-gutter-sm py-1.5 rounded bg-dark-surface-container border border-dark-outline-variant font-label text-label-sm text-dark-on-surface hover:border-dark-primary cursor-pointer whitespace-nowrap shrink-0"
          >
            <Upload className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Import Local Loot</span>
          </button>
          <button
            type="button"
            onClick={() => setImportOpen(true)}
            className="inline-flex items-center gap-1.5 px-gutter-sm py-1.5 rounded bg-dark-surface-container border border-dark-outline-variant font-label text-label-sm text-dark-on-surface hover:border-dark-primary cursor-pointer whitespace-nowrap shrink-0"
          >
            <Plus className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Add Local Record</span>
          </button>
          <button
            type="button"
            disabled
            title="Credential verification is not connected to Framework RPC."
            className="inline-flex items-center gap-1.5 px-gutter-sm py-1.5 rounded bg-dark-surface-container border border-dark-outline-variant text-dark-on-surface-variant font-label text-label-sm cursor-not-allowed whitespace-nowrap shrink-0 opacity-60"
          >
            <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Framework Records</span>
          </button>
        </div>
      </div>

      <div className="text-[11px] text-dark-on-surface-variant">{inventoryState === 'ready' ? 'Framework database connected · live inventory' : inventoryState === 'loading' ? 'Connecting to Framework database…' : 'Framework inventory unavailable'}</div>\n\n      {/* 4 Summary Cards */}
      <section className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-gutter-sm">
        <article className="rounded-md bg-dark-surface-container-low border border-dark-outline-variant p-gutter-md flex items-start justify-between gap-2">
          <div>
            <div className="flex items-center gap-1.5 font-label text-label-sm text-dark-on-surface-variant">
              <KeyRound className="w-3.5 h-3.5 text-dark-primary" aria-hidden="true" />
              <span>Total Credentials</span>
            </div>
            <div className="font-headline text-[22px] leading-7 font-bold text-dark-on-surface tabular-nums mt-1">
              {credentials.length} Stored
            </div>
            <div className="font-label text-label-sm text-dark-on-surface-variant mt-0.5 tabular-nums">
              {credentials.filter((c) => c.type.includes('Hash')).length} Hashes · {credentials.filter((c) => c.type === 'SSH Key').length} SSH Keys · {credentials.filter((c) => c.type === 'API Token').length} Tokens
            </div>
          </div>
          <svg viewBox="0 0 48 22" className="w-12 h-6 shrink-0 mt-2" aria-hidden="true">
            <polyline
              fill="none"
              stroke="#10B981"
              strokeWidth="1.8"
              strokeLinecap="round"
              strokeLinejoin="round"
              points="2,18 12,13 22,15 34,7 46,4"
            />
          </svg>
        </article>
        <article className="rounded-md bg-dark-surface-container-low border border-dark-outline-variant p-gutter-md">
          <div className="flex items-center gap-1.5 font-label text-label-sm text-dark-on-surface-variant">
            <Lock className="w-3.5 h-3.5 text-warning" aria-hidden="true" />
            <span>Password Hashes</span>
          </div>
          <div className="font-headline text-[22px] leading-7 font-bold text-dark-on-surface tabular-nums mt-1">
            {credentials.filter((c) => c.type.includes('Hash')).length} Hashes
          </div>
          <div className="flex items-center justify-between gap-2 mt-0.5">
            <span className="font-label text-label-sm text-dark-on-surface-variant">{credentials.filter((c) => c.type === 'NTLM Hash').length} NTLM, {credentials.filter((c) => c.type === 'SHA-512 Hash').length} SHA-512</span>
            <span className="px-1.5 py-0.5 rounded-sm bg-success-container text-on-success-container font-label text-[10px]">
              Records
            </span>
          </div>
        </article>
        <article className="rounded-md bg-dark-surface-container-low border border-dark-outline-variant p-gutter-md">
          <div className="flex items-center gap-1.5 font-label text-label-sm text-dark-on-surface-variant">
            <KeyRound className="w-3.5 h-3.5 text-dark-primary" aria-hidden="true" />
            <span>SSH Keys &amp; Tokens</span>
          </div>
          <div className="font-headline text-[22px] leading-7 font-bold text-dark-on-surface tabular-nums mt-1">
            {credentials.filter((c) => c.type === 'SSH Key').length} Keys / {credentials.filter((c) => c.type === 'API Token').length} Tokens
          </div>
          <div className="font-label text-label-sm text-dark-on-surface-variant mt-0.5">
            RSA 2048/4096, API Tokens
          </div>
        </article>
        <article className="rounded-md bg-dark-surface-container-low border border-dark-outline-variant p-gutter-md">
          <div className="flex items-center gap-1.5 font-label text-label-sm text-dark-on-surface-variant">
            <FileText className="w-3.5 h-3.5 text-dark-primary" aria-hidden="true" />
            <span>Loot Files</span>
          </div>
          <div className="font-headline text-[22px] leading-7 font-bold text-dark-on-surface tabular-nums mt-1">
            {displayedLoot.length} Collected
          </div>
          <div className="font-label text-label-sm text-dark-on-surface-variant mt-0.5">
            SAM dump, shadow, config, env files
          </div>
        </article>
      </section>

      {/* Main Split */}
      <div className="grid grid-cols-12 gap-gutter-sm flex-1 min-h-0">
        <div className="col-span-12 xl:col-span-8 flex flex-col gap-gutter-sm min-w-0">
          <section className="rounded-md bg-dark-surface-container-low border border-dark-outline-variant overflow-hidden">
            <header className="px-gutter-md py-gutter-sm border-b border-dark-outline-variant flex flex-wrap items-center justify-between gap-2">
              <h2 className="font-headline text-title-sm text-dark-on-surface">
                Discovered Credentials &amp; Hashes Table
              </h2>
              <div className="flex flex-wrap items-center gap-1.5">
                <input
                  type="search"
                  value={filterText}
                  onChange={(e) => setFilterText(e.target.value)}
                  placeholder="Search accounts, hashes..."
                  className="w-48 rounded bg-dark-surface-container border border-dark-outline-variant px-2 py-1 font-body text-body-sm text-dark-on-surface focus-visible:ring-2 focus-visible:ring-dark-primary outline-none"
                />
                <select
                  aria-label="Filter by credential type"
                  value={typeFilter}
                  onChange={(e) => setTypeFilter(e.target.value)}
                  className="rounded bg-dark-surface-container border border-dark-outline-variant px-2 py-1 font-label text-label-sm text-dark-on-surface outline-none"
                >
                  <option value="All">All Types</option>
                  <option value="NTLM Hash">NTLM Hash</option>
                  <option value="SHA-512 Hash">SHA-512 Hash</option>
                  <option value="SSH Key">SSH Key</option>
                  <option value="API Token">API Token</option>
                </select>
                <select
                  aria-label="Filter by status"
                  value={statusFilter}
                  onChange={(e) => setStatusFilter(e.target.value)}
                  className="rounded bg-dark-surface-container border border-dark-outline-variant px-2 py-1 font-label text-label-sm text-dark-on-surface outline-none"
                >
                  <option value="All">Status: All</option>
                  <option value="Verified">Verified</option>
                  <option value="Unverified">Unverified</option>
                </select>
              </div>
            </header>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-dark-outline-variant font-label text-label-sm text-dark-on-surface-variant bg-dark-surface-container">
                    <th className="p-2">Source Host</th>
                    <th className="p-2">Account / User</th>
                    <th className="p-2">Type</th>
                    <th className="p-2">Value (Masked / Truncated)</th>
                    <th className="p-2">Origin</th>
                    <th className="p-2">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-dark-outline-variant/60 font-mono text-mono-sm">
                  {filteredCreds.map((c) => {
                    const selected = c.id === selectedCred.id;
                    return (
                      <tr
                        key={c.id}
                        onClick={() => setSelectedCredId(c.id)}
                        className={`cursor-pointer transition-colors ${
                          selected
                            ? 'bg-dark-secondary-container/40 shadow-[inset_3px_0_0_var(--nexus-accent-rail)]'
                            : 'hover:bg-dark-surface-container'
                        }`}
                      >
                        <td className="p-2 text-dark-on-surface whitespace-nowrap">{c.sourceHost}</td>
                        <td className="p-2 text-dark-on-surface whitespace-nowrap">{c.account}</td>
                        <td className="p-2 text-dark-on-surface-variant whitespace-nowrap">{c.type}</td>
                        <td className="p-2 text-dark-on-surface-variant truncate max-w-[200px]">{c.valueMasked}</td>
                        <td className="p-2 text-dark-on-surface-variant whitespace-nowrap">
                          {c.service}/{c.port}
                        </td>
                        <td className="p-2">
                          <span
                            className={`px-1.5 py-0.5 rounded-sm font-label text-label-sm whitespace-nowrap ${
                              c.status === 'Verified'
                                ? 'bg-success-container text-on-success-container'
                                : 'bg-dark-surface-container-high text-dark-on-surface-variant'
                            }`}
                          >
                            {c.status === 'Verified' ? 'Verified (Active)' : c.status}
                          </span>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </section>

          <section className="flex-1 min-h-[200px] rounded-md bg-dark-surface-container-low border border-dark-outline-variant flex flex-col overflow-hidden">
            <header className="px-gutter-md py-gutter-xs border-b border-dark-outline-variant">
              <span className="font-mono text-mono-md text-dark-on-surface">
                msfconsole (Credentials &amp; Loot DB Output)
              </span>
            </header>
            <div className="flex-1 p-gutter-sm bg-dark-surface-container-lowest font-mono text-mono-sm text-dark-on-surface-variant space-y-0.5 overflow-y-auto whitespace-pre">
              {consoleLogs.map((log, i) => (
                <div
                  key={`${i}-${log.slice(0, 10)}`}
                  className={
                    log.startsWith('[+]')
                      ? 'text-success'
                      : log.startsWith('[*]') || log.startsWith('msf6')
                      ? 'text-dark-primary'
                      : 'text-dark-on-surface-variant'
                  }
                >
                  {log}
                </div>
              ))}
            </div>
          </section>
        </div>

        <aside className="col-span-12 xl:col-span-4 flex flex-col gap-gutter-sm">
          <section className="rounded-md bg-dark-surface-container-low border border-dark-outline-variant p-gutter-md flex flex-col gap-gutter-sm">
            <h2 className="font-headline text-title-sm text-dark-on-surface">
              Credential Inspector &amp; Audit
            </h2>
            <div className="font-mono text-mono-sm text-dark-primary">
              Credential #{selectedCred.num} — {selectedCred.account} ({selectedCred.sourceHost.split(' ')[0]})
            </div>
            <div className="grid grid-cols-12 gap-y-1 text-body-sm">
              <span className="col-span-4 text-dark-on-surface-variant">Source Host:</span>
              <span className="col-span-8 font-mono text-mono-sm text-dark-on-surface truncate">
                {selectedCred.sourceHost}
              </span>
              <span className="col-span-4 text-dark-on-surface-variant">Account:</span>
              <span className="col-span-8 font-mono text-mono-sm text-dark-on-surface truncate">
                {selectedCred.account}
              </span>
              <span className="col-span-4 text-dark-on-surface-variant">Realm:</span>
              <span className="col-span-8 font-mono text-mono-sm text-dark-on-surface truncate">
                {selectedCred.realm}
              </span>
              <span className="col-span-4 text-dark-on-surface-variant">Type:</span>
              <span className="col-span-8 text-dark-on-surface">{selectedCred.type}</span>
              <span className="col-span-4 text-dark-on-surface-variant">Value:</span>
              <span className="col-span-8 font-mono text-mono-sm text-dark-primary truncate">
                {unmasked ? selectedCred.valueMasked : '•••••••••••• (masked)'}
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => setUnmasked((v) => !v)}
                className="flex-1 inline-flex items-center justify-center gap-1.5 py-1.5 px-2 rounded bg-dark-surface-container border border-dark-outline-variant font-label text-label-sm text-dark-on-surface hover:border-dark-primary cursor-pointer whitespace-nowrap"
              >
                {unmasked ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                <span>{unmasked ? 'Mask Value' : 'Reveal Value'}</span>
              </button>
              <button
                type="button"
                onClick={handleExportCsv}
                className="flex-1 inline-flex items-center justify-center gap-1.5 py-1.5 px-2 rounded bg-dark-surface-container border border-dark-outline-variant font-label text-label-sm text-dark-on-surface hover:border-dark-primary cursor-pointer whitespace-nowrap"
              >
                <FileDown className="w-3.5 h-3.5" />
                <span>Export Audit</span>
              </button>
            </div>

            {/* Scope Verification Launcher */}
            <div className="pt-2 border-t border-dark-outline-variant flex flex-col gap-2">
              <div className="font-label text-label-md text-dark-on-surface">
                Credential Scope Verification
              </div>
              <div className="grid grid-cols-2 gap-2">
                <label className="flex flex-col gap-1">
                  <span className="font-label text-label-sm text-dark-on-surface-variant">Target scope</span>
                  <input
                    type="text"
                    value={sprayScope}
                    onChange={(e) => setSprayScope(e.target.value)}
                    className="rounded bg-dark-surface-container border border-dark-outline-variant px-2 py-1 font-mono text-mono-sm text-dark-on-surface outline-none focus:border-dark-primary"
                  />
                </label>
                <label className="flex flex-col gap-1">
                  <span className="font-label text-label-sm text-dark-on-surface-variant">Protocol</span>
                  <select
                    value={sprayProto}
                    onChange={(e) => setSprayProto(e.target.value)}
                    className="rounded bg-dark-surface-container border border-dark-outline-variant px-2 py-1 font-label text-label-sm text-dark-on-surface outline-none"
                  >
                    <option value="SMB / WinRM (psexec)">SMB / WinRM</option>
                    <option value="SSH (key / auth)">SSH Auth</option>
                    <option value="PostgreSQL / DB">PostgreSQL</option>
                  </select>
                </label>
              </div>
              <div className="grid grid-cols-2 gap-2">
                <button
                  type="button"
                  onClick={() =>
                    setConsoleLogs((prev) => [
                      ...prev,
                      `[*] Local preview only for ${selectedCred.account} against ${sprayScope} (${sprayProto}). No target or credential validation was performed.`,
                    ])
                  }
                  className="py-1.5 px-2 rounded bg-dark-surface-container-high border border-dark-outline-variant font-label text-label-sm text-dark-on-surface hover:border-dark-primary cursor-pointer whitespace-nowrap"
                >
                  Dry Run / Test
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setConsoleLogs((prev) => [
                      ...prev,
                      `[*] Local scope preview for ${selectedCred.account}: ${sprayScope} via ${sprayProto}. No credential validation or authentication attempt was performed.`,
                    ]);
                  }}
                  className="inline-flex items-center justify-center gap-1 py-1.5 px-2 rounded bg-dark-primary-container text-dark-on-primary-container font-label text-label-sm font-medium hover:brightness-110 cursor-pointer whitespace-nowrap"
                >
                  <Send className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Log Scope Preview</span>
                </button>
              </div>
            </div>
          </section>

          <section className="flex-1 rounded-md bg-dark-surface-container-low border border-dark-outline-variant p-gutter-md flex flex-col gap-gutter-xs">
            <h2 className="font-headline text-title-sm text-dark-on-surface">
              Collected Loot Files ({displayedLoot.length})
            </h2>
            {displayedLoot.map((file) => (
              <button
                key={file.id}
                type="button"
                onClick={() =>
                  setConsoleLogs((prev) => [
                    ...prev,
                    `[*] Inspecting loot artifact: ${file.filename} (${file.sourceHost})`,
                    file.preview,
                  ])
                }
                className="w-full p-2 rounded bg-dark-surface-container border border-dark-outline-variant hover:border-dark-primary flex items-center justify-between gap-2 font-mono text-mono-sm cursor-pointer"
              >
                <div className="flex items-center gap-2 min-w-0 text-left">
                  <FileText className="w-4 h-4 text-dark-primary shrink-0" aria-hidden="true" />
                  <div className="min-w-0">
                    <div className="text-dark-on-surface truncate">{file.filename}</div>
                    <div className="text-[10.5px] text-dark-on-surface-variant">{file.sourceHost}</div>
                  </div>
                </div>
                <span className="text-dark-on-surface-variant tabular-nums shrink-0">{file.size}</span>
              </button>
            ))}
          </section>
        </aside>
      </div>

      {/* Import Loot Modal */}
      {importOpen && (
        <div className="fixed inset-0 z-50 bg-black/70 flex items-center justify-center p-4">
          <form
            onSubmit={handleImportSubmit}
            className="w-full max-w-md rounded-md bg-dark-surface-container-low border border-dark-outline-variant p-gutter-md flex flex-col gap-gutter-sm shadow-2xl"
          >
            <header className="flex items-center justify-between border-b border-dark-outline-variant pb-2">
              <h3 className="font-headline text-title-sm text-dark-on-surface">Import Credential / Loot Record</h3>
              <button
                type="button"
                onClick={() => setImportOpen(false)}
                className="text-dark-on-surface-variant hover:text-dark-on-surface cursor-pointer"
              >
                <X className="w-4 h-4" aria-hidden="true" />
              </button>
            </header>
            <label className="flex flex-col gap-1">
              <span className="font-label text-label-sm text-dark-on-surface-variant">Source Host</span>
              <input
                type="text"
                value={importHost}
                onChange={(e) => setImportHost(e.target.value)}
                className="rounded bg-dark-surface-container border border-dark-outline-variant px-2.5 py-1.5 font-mono text-mono-sm text-dark-on-surface outline-none focus:border-dark-primary"
              />
            </label>
            <div className="grid grid-cols-2 gap-2">
              <label className="flex flex-col gap-1">
                <span className="font-label text-label-sm text-dark-on-surface-variant">Account</span>
                <input
                  type="text"
                  value={importAccount}
                  onChange={(e) => setImportAccount(e.target.value)}
                  className="rounded bg-dark-surface-container border border-dark-outline-variant px-2.5 py-1.5 font-mono text-mono-sm text-dark-on-surface outline-none"
                />
              </label>
              <label className="flex flex-col gap-1">
                <span className="font-label text-label-sm text-dark-on-surface-variant">Type</span>
                <select
                  value={importType}
                  onChange={(e) => setImportType(e.target.value as typeof importType)}
                  className="rounded bg-dark-surface-container border border-dark-outline-variant px-2 py-1.5 font-label text-label-sm text-dark-on-surface outline-none"
                >
                  <option value="NTLM Hash">NTLM Hash</option>
                  <option value="SHA-512 Hash">SHA-512 Hash</option>
                  <option value="SSH Key">SSH Key</option>
                  <option value="API Token">API Token</option>
                </select>
              </label>
            </div>
            <label className="flex flex-col gap-1">
              <span className="font-label text-label-sm text-dark-on-surface-variant">Realm</span>
              <input
                type="text"
                value={importRealm}
                onChange={(e) => setImportRealm(e.target.value)}
                className="rounded bg-dark-surface-container border border-dark-outline-variant px-2.5 py-1.5 font-mono text-mono-sm text-dark-on-surface outline-none"
              />
            </label>
            <label className="flex flex-col gap-1">
              <span className="font-label text-label-sm text-dark-on-surface-variant">Value (Masked)</span>
              <input
                type="text"
                value={importVal}
                onChange={(e) => setImportVal(e.target.value)}
                className="rounded bg-dark-surface-container border border-dark-outline-variant px-2.5 py-1.5 font-mono text-mono-sm text-dark-on-surface outline-none"
              />
            </label>
            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setImportOpen(false)}
                className="px-3 py-1.5 rounded bg-dark-surface-container border border-dark-outline-variant font-label text-label-sm text-dark-on-surface cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="submit"
                className="px-3 py-1.5 rounded bg-dark-primary-container text-dark-on-primary-container font-label text-label-sm cursor-pointer"
              >
                Import Record
              </button>
            </div>
          </form>
        </div>
      )}
    </main>
  );
}
