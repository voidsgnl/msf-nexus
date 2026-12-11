'use client';

import React, { useEffect, useMemo, useState } from 'react';
import {
  Eye,
  EyeOff,
  FileDown,
  FileText,
  KeyRound,
  Lock,
  Plus,
  Send,
  ShieldCheck,
  Upload,
  X,
} from 'lucide-react';
import { useNexus } from '@/lib/nexus-store';
import type { CredentialRecord, LootArtifact } from '@/lib/nexus-data';
import { PageHeader, Panel, StatCard, StatusPill, ToolButton } from './ui/primitives';

function emitConsoleLog(line: string) {
  window.dispatchEvent(new CustomEvent('nexus-task-stream', { detail: { line } }));
}

function CredentialSparkline({ count }: { count: number }) {
  const width = 64;
  const height = 22;
  if (count <= 0) {
    return (
      <svg width={width} height={height} viewBox={`0 0 ${width} ${height}`} className="shrink-0" aria-hidden="true">
        <line
          x1="2"
          y1={height - 5}
          x2={width - 2}
          y2={height - 5}
          stroke="#2b3743"
          strokeWidth="1.5"
          strokeDasharray="3 3"
        />
      </svg>
    );
  }
  return (
    <svg width={width} height={height} viewBox={`0 0 ${width} ${height}`} className="shrink-0" aria-hidden="true">
      <polyline
        fill="none"
        stroke="#2eb66e"
        strokeWidth="1.75"
        strokeLinecap="round"
        strokeLinejoin="round"
        points={`2,${height - 5} ${width - 2},${Math.max(4, height - 5 - Math.min(12, count * 2))}`}
      />
    </svg>
  );
}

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
        const [credsPayload, lootPayload] = await Promise.all([
          credsResponse.json(),
          lootResponse.json(),
        ]);
        const rawCreds = credsPayload.items?.creds ?? credsPayload.items?.credentials ?? [];
        const rawLoot = lootPayload.items?.loots ?? lootPayload.items?.loot ?? [];
        const mappedCreds: CredentialRecord[] = (Array.isArray(rawCreds) ? rawCreds : []).map(
          (item: Record<string, unknown>, index: number) => {
            const secret = item.pass ?? item.private ?? item.value;
            const rawType = String(item.private_type ?? item.type ?? 'Credential').toLowerCase();
            const type: CredentialRecord['type'] = rawType.includes('ntlm')
              ? 'NTLM Hash'
              : rawType.includes('sha')
                ? 'SHA-512 Hash'
                : rawType.includes('ssh') || String(secret ?? '').includes('OPENSSH')
                  ? 'SSH Key'
                  : 'API Token';
            return {
              id: String(item.id ?? `framework-cred-${index}`),
              num: index + 1,
              sourceHost: String(item.host ?? item.address ?? 'Unknown host'),
              port: Number(item.port ?? 0),
              proto: String(item.proto ?? ''),
              service: String(item.service_name ?? item.service ?? 'unknown'),
              account: String(item.user ?? item.username ?? '—'),
              realm: String(item.realm ?? item.domain ?? ''),
              type,
              valueMasked: mask(secret),
              status: item.active === false ? 'Unverified' : 'Verified',
            };
          },
        );
        const mappedLoot: LootArtifact[] = (Array.isArray(rawLoot) ? rawLoot : []).map(
          (item: Record<string, unknown>, index: number) => ({
            id: String(item.id ?? `framework-loot-${index}`),
            filename: String(item.name ?? item.filename ?? item.type ?? 'Framework loot'),
            size: item.size ? String(item.size) : '—',
            sourceHost: String(item.host ?? item.address ?? 'Unknown host'),
            preview: String(item.info ?? item.path ?? item.type ?? 'Framework loot record'),
          }),
        );
        if (active) {
          setCredentials(mappedCreds);
          setFrameworkLoot(mappedLoot);
          setInventoryState('ready');
        }
      } catch {
        if (active) setInventoryState('unavailable');
      }
    };
    void load();
    return () => {
      active = false;
    };
  }, [workspace]);

  const displayedLoot = [...frameworkLoot, ...lootFiles];

  const [selectedCredId, setSelectedCredId] = useState<string>('');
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
  const [importType, setImportType] = useState<CredentialRecord['type']>('API Token');
  const [importVal, setImportVal] = useState('');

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

  const selectedCred = credentials.find((c) => c.id === selectedCredId) || credentials[0] || null;

  const hashCount = useMemo(
    () => credentials.filter((c) => c.type.includes('Hash')).length,
    [credentials],
  );
  const ntlmCount = useMemo(
    () => credentials.filter((c) => c.type === 'NTLM Hash').length,
    [credentials],
  );
  const shaCount = useMemo(
    () => credentials.filter((c) => c.type === 'SHA-512 Hash').length,
    [credentials],
  );
  const sshCount = useMemo(
    () => credentials.filter((c) => c.type === 'SSH Key').length,
    [credentials],
  );
  const tokenCount = useMemo(
    () => credentials.filter((c) => c.type === 'API Token').length,
    [credentials],
  );

  const handleExportCsv = () => {
    const header = 'Source Host,Account,Realm,Type,Value,Status\n';
    const rows = credentials
      .map(
        (c) =>
          `"${c.sourceHost}","${c.account}","${c.realm}","${c.type}","${c.valueMasked}","${c.status}"`,
      )
      .join('\n');
    const blob = new Blob([header + rows], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'metasploit_nexus_credentials_audit.csv';
    a.click();
    URL.revokeObjectURL(url);
    emitConsoleLog('[+] Exported credentials audit CSV (metasploit_nexus_credentials_audit.csv)');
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
    emitConsoleLog(`[+] Imported ${importType} for ${importAccount} from ${importHost}`);
    setImportOpen(false);
  };

  return (
    <main className="flex-1 px-gutter-lg pt-gutter-md pb-gutter-md flex flex-col gap-gutter-md bg-dark-background min-w-0">
      <PageHeader
        title="Credentials & Loot Vault"
        subtitle={
          inventoryState === 'ready'
            ? 'Stored Authentication Credentials, Password Hashes, SSH Keys, and Collected Loot · Live inventory'
            : inventoryState === 'loading'
              ? 'Connecting to Framework database…'
              : 'Framework credential and loot inventory unavailable'
        }
        actions={
          <>
            <ToolButton
              icon={<FileDown className="w-3.5 h-3.5 text-dark-primary" aria-hidden="true" />}
              onClick={handleExportCsv}
              disabled={credentials.length === 0}
            >
              Export Audit CSV
            </ToolButton>
            <ToolButton
              icon={<Upload className="w-3.5 h-3.5" aria-hidden="true" />}
              onClick={() => setImportOpen(true)}
            >
              Import Loot
            </ToolButton>
            <ToolButton
              icon={<Plus className="w-3.5 h-3.5" aria-hidden="true" />}
              onClick={() => setImportOpen(true)}
            >
              Add Credential
            </ToolButton>
            <ToolButton
              icon={<ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />}
              disabled
              title="Credential verification is not connected to Framework RPC."
            >
              Verify All
            </ToolButton>
          </>
        }
      />

      {/* 4 Summary StatCards */}
      <section className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-gutter-md">
        <StatCard
          title="Total Credentials"
          icon={<KeyRound className="w-4 h-4 text-dark-primary" aria-hidden="true" />}
          value={`${credentials.length} Stored`}
          visual={<CredentialSparkline count={credentials.length} />}
          caption={`${hashCount} Hashes · ${sshCount} SSH Keys · ${tokenCount} Tokens`}
        />

        <StatCard
          title="Password Hashes"
          icon={<Lock className="w-4 h-4 text-warning" aria-hidden="true" />}
          badge={
            hashCount > 0 ? (
              <StatusPill tone="success">Cracking Ready</StatusPill>
            ) : (
              <StatusPill tone="neutral">Empty</StatusPill>
            )
          }
          value={`${hashCount} Hashes`}
          caption={`${ntlmCount} NTLM, ${shaCount} SHA-512`}
        />

        <StatCard
          title="SSH Keys & Tokens"
          icon={<KeyRound className="w-4 h-4 text-dark-primary" aria-hidden="true" />}
          value={`${sshCount} Keys / ${tokenCount} Tokens`}
          caption="RSA 2048/4096, API Tokens"
        />

        <StatCard
          title="Loot Files"
          icon={<FileText className="w-4 h-4 text-dark-primary" aria-hidden="true" />}
          value={`${displayedLoot.length} Collected`}
          caption="SAM dump, shadow, config, env files"
        />
      </section>

      {/* Main Split: Credentials Table (8 cols) | Inspector & Loot Files (4 cols) */}
      <div className="grid grid-cols-12 gap-gutter-md flex-1 min-h-0">
        <Panel
          title="Discovered Credentials & Hashes Table"
          className="col-span-12 xl:col-span-8"
          bodyClassName="px-0 pb-0"
          headerRight={
            <div className="flex flex-wrap items-center gap-1.5">
              <input
                type="search"
                value={filterText}
                onChange={(e) => setFilterText(e.target.value)}
                placeholder="Search accounts, hashes..."
                className="w-48 rounded bg-dark-surface-container-lowest border border-dark-outline-variant px-2.5 py-1 font-body text-body-sm text-dark-on-surface placeholder:text-dark-on-surface-variant focus:border-dark-primary outline-none"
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
          }
        >
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="bg-dark-surface-container-high border-y border-dark-outline-variant font-label text-label-sm text-dark-on-surface-variant">
                  <th className="py-2 pl-gutter-md pr-2">Source Host</th>
                  <th className="py-2 px-2">Account / User</th>
                  <th className="py-2 px-2">Type</th>
                  <th className="py-2 px-2">Value (Masked / Truncated)</th>
                  <th className="py-2 px-2">Origin</th>
                  <th className="py-2 pl-2 pr-gutter-md">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-dark-outline-variant/60 font-mono text-mono-sm">
                {filteredCreds.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="py-12 px-gutter-md text-center font-body text-body-sm text-dark-on-surface-variant">
                      {inventoryState === 'loading'
                        ? 'Loading live Framework database records…'
                        : inventoryState === 'unavailable'
                          ? 'Framework credential inventory unavailable. Check the RPC and database connection.'
                          : credentials.length === 0
                            ? 'No credentials reported in this workspace.'
                            : 'No credentials match the active filter.'}
                    </td>
                  </tr>
                ) : (
                  filteredCreds.map((c) => {
                    const selected = selectedCred ? c.id === selectedCred.id : false;
                    return (
                      <tr
                        key={c.id}
                        onClick={() => setSelectedCredId(c.id)}
                        className={`cursor-pointer transition-colors ${
                          selected
                            ? 'bg-dark-secondary-container/40 shadow-[inset_3px_0_0_var(--nexus-accent-rail)]'
                            : 'hover:bg-dark-surface-container/70'
                        }`}
                      >
                        <td className="py-2 pl-gutter-md pr-2 text-dark-on-surface whitespace-nowrap">
                          {c.sourceHost}
                        </td>
                        <td className="py-2 px-2 text-dark-on-surface whitespace-nowrap">{c.account}</td>
                        <td className="py-2 px-2 text-dark-on-surface-variant whitespace-nowrap">{c.type}</td>
                        <td className="py-2 px-2 text-dark-on-surface-variant truncate max-w-[200px]">
                          {c.valueMasked}
                        </td>
                        <td className="py-2 px-2 text-dark-on-surface-variant whitespace-nowrap">
                          {c.service}/{c.port}
                        </td>
                        <td className="py-2 pl-2 pr-gutter-md">
                          <StatusPill tone={c.status === 'Verified' ? 'success' : 'neutral'}>
                            {c.status === 'Verified' ? 'Verified (Active)' : c.status}
                          </StatusPill>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </Panel>

        <aside className="col-span-12 xl:col-span-4 flex flex-col gap-gutter-md min-w-0">
          <Panel title="Credential Inspector & Reuse" bodyClassName="flex flex-col gap-3">
            {!selectedCred ? (
              <div className="py-6 text-center font-body text-body-sm text-dark-on-surface-variant">
                Select a credential record to inspect metadata, unmask its value, or prepare a scope check.
              </div>
            ) : (
              <>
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
                    {selectedCred.realm || '—'}
                  </span>
                  <span className="col-span-4 text-dark-on-surface-variant">Type:</span>
                  <span className="col-span-8 text-dark-on-surface">{selectedCred.type}</span>
                  <span className="col-span-4 text-dark-on-surface-variant">Value:</span>
                  <span className="col-span-8 font-mono text-mono-sm text-dark-primary truncate">
                    {unmasked ? selectedCred.valueMasked : '•••••••••••• (masked)'}
                  </span>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <ToolButton
                    icon={unmasked ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                    onClick={() => setUnmasked((v) => !v)}
                    className="flex-1 justify-center"
                  >
                    {unmasked ? 'Mask Value' : 'Reveal Value'}
                  </ToolButton>
                  <ToolButton
                    icon={<FileDown className="w-3.5 h-3.5" />}
                    onClick={handleExportCsv}
                    className="flex-1 justify-center"
                  >
                    Export Audit
                  </ToolButton>
                </div>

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
                        placeholder="e.g. 10.0.4.0/24"
                        className="rounded bg-dark-surface-container-lowest border border-dark-outline-variant px-2 py-1 font-mono text-mono-sm text-dark-on-surface outline-none focus:border-dark-primary"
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
                    <ToolButton
                      className="justify-center"
                      onClick={() =>
                        emitConsoleLog(
                          `[*] Local preview only for ${selectedCred.account} against ${sprayScope || 'unset scope'} (${sprayProto}). No target or credential validation was performed.`,
                        )
                      }
                    >
                      Dry Run / Test
                    </ToolButton>
                    <ToolButton
                      variant="primary"
                      icon={<Send className="w-3.5 h-3.5" aria-hidden="true" />}
                      className="justify-center"
                      onClick={() =>
                        emitConsoleLog(
                          `[*] Local scope preview for ${selectedCred.account}: ${sprayScope || 'unset scope'} via ${sprayProto}. No credential validation or authentication attempt was performed.`,
                        )
                      }
                    >
                      Log Scope Preview
                    </ToolButton>
                  </div>
                </div>
              </>
            )}
          </Panel>

          <Panel
            title={`Collected Loot Files (${displayedLoot.length})`}
            className="flex-1"
            bodyClassName="flex flex-col gap-2"
          >
            {displayedLoot.length === 0 ? (
              <div className="py-6 text-center font-body text-body-sm text-dark-on-surface-variant">
                No loot artifacts collected in this workspace yet.
              </div>
            ) : (
              displayedLoot.map((file) => (
                <button
                  key={file.id}
                  type="button"
                  onClick={() =>
                    emitConsoleLog(
                      `[*] Inspecting loot artifact: ${file.filename} (${file.sourceHost}) — ${file.preview}`,
                    )
                  }
                  className="w-full p-2 rounded bg-dark-surface-container border border-dark-outline-variant hover:border-dark-primary flex items-center justify-between gap-2 font-mono text-mono-sm cursor-pointer transition-colors"
                >
                  <div className="flex items-center gap-2 min-w-0 text-left">
                    <FileText className="w-4 h-4 text-dark-primary shrink-0" aria-hidden="true" />
                    <div className="min-w-0">
                      <div className="text-dark-on-surface truncate">{file.filename}</div>
                      <div className="text-[11px] text-dark-on-surface-variant">{file.sourceHost}</div>
                    </div>
                  </div>
                  <span className="text-dark-on-surface-variant tabular-nums shrink-0">{file.size}</span>
                </button>
              ))
            )}
          </Panel>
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
              <ToolButton onClick={() => setImportOpen(false)}>Cancel</ToolButton>
              <ToolButton type="submit" variant="primary">Import Record</ToolButton>
            </div>
          </form>
        </div>
      )}
    </main>
  );
}
