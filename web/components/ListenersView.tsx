'use client';

import React, { useMemo, useState } from 'react';
import Link from 'next/link';
import {
  CheckCircle2,
  Pause,
  Play,
  Plus,
  Radio,
  Route,
  ShieldCheck,
  Terminal,
  Trash2,
  X,
} from 'lucide-react';
import { useNexus } from '@/lib/nexus-store';
import { ListenerHandler } from '@/lib/nexus-data';

const PAYLOAD_PRESETS: { label: string; payload: string; protocol: ListenerHandler['protocol']; defaultPort: number }[] = [
  {
    label: 'Windows x64 Meterpreter (HTTPS)',
    payload: 'windows/x64/meterpreter/reverse_https',
    protocol: 'HTTPS',
    defaultPort: 443,
  },
  {
    label: 'Linux x64 Meterpreter (HTTP)',
    payload: 'linux/x64/meterpreter/reverse_http',
    protocol: 'HTTP',
    defaultPort: 8080,
  },
  {
    label: 'Windows x64 Shell (TCP)',
    payload: 'windows/x64/shell/reverse_tcp',
    protocol: 'TCP',
    defaultPort: 5555,
  },
  {
    label: 'Multi Meterpreter (DNS Tunnel)',
    payload: 'generic/shell_reverse_tcp',
    protocol: 'DNS',
    defaultPort: 53,
  },
];

const INITIAL_PIVOT_ROUTES = [
  {
    id: 'piv-1',
    subnet: '192.168.50.0/24',
    gatewaySession: 'Session #1 (10.0.4.112 · WIN-SRV-2019)',
    iface: 'tun0 → eth1',
    status: 'Active',
  },
  {
    id: 'piv-2',
    subnet: '172.16.10.0/24',
    gatewaySession: 'Session #2 (10.0.4.102 · Ubuntu-Web-01)',
    iface: 'tun0 → ens192',
    status: 'Active',
  },
];

export function ListenersView() {
  const { listeners, addListener, toggleListenerStatus, removeListener, sessions, pushActivity } =
    useNexus();

  const [selectedId, setSelectedId] = useState<string>(listeners[0]?.id || '');
  const [showCreateForm, setShowCreateForm] = useState(false);
  const [formName, setFormName] = useState('Staging Callback Handler');
  const [formPayload, setFormPayload] = useState(PAYLOAD_PRESETS[0].payload);
  const [formLhost, setFormLhost] = useState('10.0.4.5');
  const [formLport, setFormLport] = useState('8443');
  const [formProtocol, setFormProtocol] = useState<ListenerHandler['protocol']>('HTTPS');
  const [handlerOutput, setHandlerOutput] = useState<string[]>([
    '[DEMO] Sample listener output. No network sockets are open.',
    '[SAMPLE] HTTPS handler configuration: 10.0.4.5:443',
    '[SAMPLE] HTTP handler configuration: 10.0.4.5:4444',
    '[SAMPLE] TCP handler configuration: 10.0.4.5:5555',
    '[SAMPLE] Pivot route example: 192.168.50.0/24 (not active)',
  ]);

  const activeListeners = useMemo(
    () => listeners.filter((l) => l.status === 'Listening').length,
    [listeners]
  );

  const selectedListener =
    listeners.find((l) => l.id === selectedId) || listeners[0] || null;

  const activeSessionCount = sessions.filter((s) => s.status !== 'Closed').length;

  const handleCreate = (e: React.FormEvent) => {
    e.preventDefault();
    const parsedPort = Math.max(1, Math.min(65535, Number(formLport) || 4444));
    const trimmedName = formName.trim() || `${formProtocol} Handler :${parsedPort}`;
    addListener({
      name: trimmedName,
      payload: formPayload,
      lhost: formLhost.trim() || '10.0.4.5',
      lport: parsedPort,
      protocol: formProtocol,
      status: 'Listening',
    });
    setHandlerOutput((prev) => [
      ...prev,
      `msf6 exploit(multi/handler) > set PAYLOAD ${formPayload}`,
      `msf6 exploit(multi/handler) > set LHOST ${formLhost.trim() || '10.0.4.5'}`,
      `msf6 exploit(multi/handler) > set LPORT ${parsedPort}`,
      `[DEMO] Listener configuration added locally for ${formLhost.trim() || '10.0.4.5'}:${parsedPort}. No socket was opened.`,
    ]);
    setShowCreateForm(false);
  };

  return (
    <main className="flex-1 p-gutter-md flex flex-col gap-gutter-sm bg-dark-background min-w-0">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="font-headline text-headline-lg text-dark-on-surface">
            Listeners &amp; Pivot Routes
          </h1>
          <p className="font-body text-body-sm text-dark-on-surface-variant">
            Manage multi/handler callback endpoints, transport encryption, and active autoroute pivot subnets.
          </p>
        </div>
        <div className="flex items-center gap-gutter-xs">
          <Link
            href="/sessions"
            className="inline-flex items-center gap-1.5 px-gutter-sm py-1.5 rounded bg-dark-surface-container border border-dark-outline-variant font-label text-label-sm text-dark-on-surface hover:border-dark-primary whitespace-nowrap shrink-0"
          >
            <Terminal className="w-3.5 h-3.5 text-dark-primary" aria-hidden="true" />
            <span>Session Manager ({activeSessionCount})</span>
          </Link>
          <button
            type="button"
            onClick={() => setShowCreateForm((v) => !v)}
            className="inline-flex items-center gap-1.5 px-gutter-sm py-1.5 rounded bg-dark-primary-container text-dark-on-primary-container font-label text-label-sm font-medium hover:brightness-110 cursor-pointer whitespace-nowrap shrink-0"
          >
            {showCreateForm ? <X className="w-3.5 h-3.5" aria-hidden="true" /> : <Plus className="w-3.5 h-3.5" aria-hidden="true" />}
            <span>{showCreateForm ? 'Cancel' : 'New Listener'}</span>
          </button>
        </div>
      </div>

      {/* Summary Strip */}
      <section className="rounded-md bg-dark-surface-container-low border border-dark-outline-variant px-gutter-md py-gutter-sm flex flex-wrap items-center justify-between gap-gutter-md">
        <div className="flex flex-wrap items-center gap-gutter-lg font-mono text-mono-sm tabular-nums">
          <span className="inline-flex items-center gap-1.5 text-dark-on-surface-variant">
            <Radio className="w-4 h-4 text-success" aria-hidden="true" />
            <span>
              Demo Listener Records: <strong className="text-success">{activeListeners}</strong> / {listeners.length}
            </span>
          </span>
          <span className="inline-flex items-center gap-1.5 text-dark-on-surface-variant">
            <Route className="w-4 h-4 text-dark-primary" aria-hidden="true" />
            <span>
              Pivot Subnets: <strong className="text-dark-on-surface">{INITIAL_PIVOT_ROUTES.length} Active</strong>
            </span>
          </span>
          <span className="inline-flex items-center gap-1.5 text-dark-on-surface-variant">
            <ShieldCheck className="w-4 h-4 text-dark-primary" aria-hidden="true" />
            <span>
              Bind Interface: <strong className="text-dark-on-surface">tun0 (10.0.4.5)</strong>
            </span>
          </span>
        </div>
        <span className="font-mono text-mono-sm text-dark-on-surface-variant">
          Demo listener records · engine disconnected
        </span>
      </section>

      {/* Inline Create Listener Form */}
      {showCreateForm && (
        <form
          onSubmit={handleCreate}
          className="rounded-md bg-dark-surface-container-low border border-dark-primary/50 p-gutter-md grid grid-cols-1 sm:grid-cols-12 gap-gutter-sm items-end"
        >
          <label className="sm:col-span-3 flex flex-col gap-1">
            <span className="font-label text-label-sm text-dark-on-surface-variant">Handler Name</span>
            <input
              type="text"
              value={formName}
              onChange={(e) => setFormName(e.target.value)}
              className="rounded bg-dark-surface-container border border-dark-outline-variant px-2.5 py-1.5 font-body text-body-sm text-dark-on-surface focus:border-dark-primary outline-none"
            />
          </label>
          <label className="sm:col-span-4 flex flex-col gap-1">
            <span className="font-label text-label-sm text-dark-on-surface-variant">Payload</span>
            <select
              value={formPayload}
              onChange={(e) => {
                const chosen = PAYLOAD_PRESETS.find((p) => p.payload === e.target.value);
                setFormPayload(e.target.value);
                if (chosen) {
                  setFormProtocol(chosen.protocol);
                  setFormLport(String(chosen.defaultPort));
                }
              }}
              className="rounded bg-dark-surface-container border border-dark-outline-variant px-2.5 py-1.5 font-mono text-mono-sm text-dark-on-surface focus:border-dark-primary outline-none"
            >
              {PAYLOAD_PRESETS.map((preset) => (
                <option key={preset.payload} value={preset.payload}>
                  {preset.payload}
                </option>
              ))}
            </select>
          </label>
          <label className="sm:col-span-2 flex flex-col gap-1">
            <span className="font-label text-label-sm text-dark-on-surface-variant">LHOST</span>
            <input
              type="text"
              value={formLhost}
              onChange={(e) => setFormLhost(e.target.value)}
              className="rounded bg-dark-surface-container border border-dark-outline-variant px-2.5 py-1.5 font-mono text-mono-sm text-dark-on-surface focus:border-dark-primary outline-none"
            />
          </label>
          <label className="sm:col-span-1 flex flex-col gap-1">
            <span className="font-label text-label-sm text-dark-on-surface-variant">LPORT</span>
            <input
              type="number"
              min={1}
              max={65535}
              value={formLport}
              onChange={(e) => setFormLport(e.target.value)}
              className="rounded bg-dark-surface-container border border-dark-outline-variant px-2.5 py-1.5 font-mono text-mono-sm text-dark-on-surface focus:border-dark-primary outline-none tabular-nums"
            />
          </label>
          <div className="sm:col-span-2 flex items-center gap-2">
            <button
              type="submit"
              className="w-full px-3 py-1.5 rounded bg-dark-primary-container text-dark-on-primary-container font-label text-label-sm font-medium hover:brightness-110 cursor-pointer whitespace-nowrap"
            >
              Start Listener
            </button>
          </div>
        </form>
      )}

      {/* Main Split Workspace */}
      <div className="grid grid-cols-12 gap-gutter-sm flex-1 min-h-0">
        {/* Left: Active Listeners Table + Pivot Routes */}
        <div className="col-span-12 xl:col-span-8 flex flex-col gap-gutter-sm min-w-0">
          <section className="rounded-md bg-dark-surface-container-low border border-dark-outline-variant flex flex-col overflow-hidden">
            <header className="px-gutter-md py-gutter-xs border-b border-dark-outline-variant flex items-center justify-between">
              <span className="font-headline text-title-sm text-dark-on-surface">
                Active Callback Handlers
              </span>
              <span className="font-mono text-mono-sm text-dark-on-surface-variant tabular-nums">
                {listeners.length} configured
              </span>
            </header>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-dark-outline-variant bg-dark-surface-container font-label text-label-sm text-dark-on-surface-variant">
                    <th className="py-2 px-3">Name</th>
                    <th className="py-2 px-3">Payload</th>
                    <th className="py-2 px-3">Bind LHOST:LPORT</th>
                    <th className="py-2 px-3">Protocol</th>
                    <th className="py-2 px-3">Sessions</th>
                    <th className="py-2 px-3">Started</th>
                    <th className="py-2 px-3">Status</th>
                    <th className="py-2 px-3">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-dark-outline-variant font-mono text-mono-sm">
                  {listeners.map((lst) => {
                    const isSelected = selectedListener?.id === lst.id;
                    return (
                      <tr
                        key={lst.id}
                        onClick={() => setSelectedId(lst.id)}
                        className={`cursor-pointer transition-colors ${
                          isSelected
                            ? 'bg-dark-secondary-container/40 shadow-[inset_3px_0_0_var(--nexus-accent-rail)]'
                            : 'hover:bg-dark-surface-container'
                        }`}
                      >
                        <td className="py-2 px-3 font-body text-body-sm text-dark-on-surface font-medium whitespace-nowrap">
                          {lst.name}
                        </td>
                        <td className="py-2 px-3 text-dark-primary truncate max-w-[210px]">{lst.payload}</td>
                        <td className="py-2 px-3 text-dark-on-surface tabular-nums whitespace-nowrap">
                          {lst.lhost}:{lst.lport}
                        </td>
                        <td className="py-2 px-3">
                          <span className="px-1.5 py-0.5 rounded-sm bg-dark-surface-container border border-dark-outline-variant text-dark-on-surface">
                            {lst.protocol}
                          </span>
                        </td>
                        <td className="py-2 px-3 text-dark-on-surface tabular-nums">{lst.sessionsCount}</td>
                        <td className="py-2 px-3 text-dark-on-surface-variant tabular-nums whitespace-nowrap">
                          {lst.startedAt}
                        </td>
                        <td className="py-2 px-3 whitespace-nowrap">
                          <span
                            className={`px-1.5 py-0.5 rounded-sm font-label text-label-sm ${
                              lst.status === 'Listening'
                                ? 'bg-success-container text-on-success-container'
                                : 'bg-warning-container text-on-warning-container'
                            }`}
                          >
                            {lst.status}
                          </span>
                        </td>
                        <td className="py-2 px-3 whitespace-nowrap">
                          <div className="flex items-center gap-1.5">
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                toggleListenerStatus(lst.id);
                                setHandlerOutput((prev) => [
                                  ...prev,
                                  `[*] ${lst.status === 'Listening' ? 'Paused' : 'Resumed'} handler ${lst.lhost}:${lst.lport}`,
                                ]);
                              }}
                              className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-dark-surface-container border border-dark-outline-variant font-label text-label-sm text-dark-on-surface hover:border-dark-primary cursor-pointer"
                            >
                              {lst.status === 'Listening' ? (
                                <>
                                  <Pause className="w-3 h-3" aria-hidden="true" />
                                  <span>Pause</span>
                                </>
                              ) : (
                                <>
                                  <Play className="w-3 h-3" aria-hidden="true" />
                                  <span>Resume</span>
                                </>
                              )}
                            </button>
                            <button
                              type="button"
                              aria-label={`Stop ${lst.name}`}
                              onClick={(e) => {
                                e.stopPropagation();
                                removeListener(lst.id);
                                setHandlerOutput((prev) => [
                                  ...prev,
                                  `[!] Stopped handler ${lst.lhost}:${lst.lport}`,
                                ]);
                              }}
                              className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-dark-error-container/50 border border-dark-error/40 font-label text-label-sm text-dark-on-error-container hover:brightness-110 cursor-pointer"
                            >
                              <Trash2 className="w-3 h-3" aria-hidden="true" />
                              <span>Stop</span>
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                  {listeners.length === 0 && (
                    <tr>
                      <td colSpan={8} className="py-6 text-center font-body text-body-sm text-dark-on-surface-variant">
                        No live listeners. Add a demo listener configuration; no socket will be opened.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </section>

          {/* Active Autoroute / Pivot Subnets */}
          <section className="rounded-md bg-dark-surface-container-low border border-dark-outline-variant p-gutter-md flex flex-col gap-gutter-sm">
            <header className="flex items-center justify-between border-b border-dark-outline-variant pb-gutter-xs">
              <div className="flex items-center gap-1.5">
                <Route className="w-4 h-4 text-dark-primary" aria-hidden="true" />
                <h2 className="font-headline text-title-sm text-dark-on-surface">
                  Active Autoroute &amp; Pivot Subnets
                </h2>
              </div>
              <Link
                href="/sessions"
                className="font-label text-label-sm text-dark-primary hover:underline whitespace-nowrap shrink-0"
              >
                Manage Pivots in Sessions
              </Link>
            </header>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-gutter-sm">
              {INITIAL_PIVOT_ROUTES.map((route) => (
                <div
                  key={route.id}
                  className="rounded bg-dark-surface-container border border-dark-outline-variant p-gutter-sm flex flex-col gap-1"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-mono-md text-dark-primary font-medium tabular-nums">
                      {route.subnet}
                    </span>
                    <span className="px-1.5 py-0.5 rounded-sm bg-success-container text-on-success-container font-label text-label-sm">
                      {route.status}
                    </span>
                  </div>
                  <div className="font-body text-body-sm text-dark-on-surface">
                    Gateway: <span className="font-mono text-mono-sm">{route.gatewaySession}</span>
                  </div>
                  <div className="font-mono text-mono-sm text-dark-on-surface-variant">
                    Interface path: {route.iface}
                  </div>
                </div>
              ))}
            </div>
          </section>
        </div>

        {/* Right: Listener Inspector & Quick Preset */}
        <aside className="col-span-12 xl:col-span-4 flex flex-col gap-gutter-sm">
          <section className="rounded-md bg-dark-surface-container-low border border-dark-outline-variant p-gutter-md flex flex-col gap-gutter-sm">
            <h2 className="font-headline text-title-sm text-dark-on-surface border-b border-dark-outline-variant pb-gutter-xs">
              Handler Inspector
            </h2>
            {selectedListener ? (
              <>
                <div className="flex items-center justify-between gap-2">
                  <span className="font-title text-title-sm text-dark-on-surface">
                    {selectedListener.name}
                  </span>
                  <span className="px-1.5 py-0.5 rounded-sm bg-dark-secondary-container text-dark-on-secondary-container font-mono text-mono-sm">
                    {selectedListener.protocol}
                  </span>
                </div>
                <div className="rounded bg-dark-surface-container-lowest border border-dark-outline-variant p-gutter-sm font-mono text-mono-sm space-y-1">
                  <div className="text-dark-on-surface-variant">
                    PAYLOAD: <span className="text-dark-primary">{selectedListener.payload}</span>
                  </div>
                  <div className="text-dark-on-surface-variant">
                    BIND: <span className="text-dark-on-surface">{selectedListener.lhost}:{selectedListener.lport}</span>
                  </div>
                  <div className="text-dark-on-surface-variant">
                    SESSIONS SERVED: <span className="text-success tabular-nums">{selectedListener.sessionsCount}</span>
                  </div>
                  <div className="text-dark-on-surface-variant">
                    STARTED AT: <span className="text-dark-on-surface tabular-nums">{selectedListener.startedAt}</span>
                  </div>
                </div>
                <div className="flex gap-2">
                  <button
                    type="button"
                    onClick={() => {
                      toggleListenerStatus(selectedListener.id);
                      pushActivity({
                        tag: '[*]',
                        tone: 'primary',
                        text: `Toggled listener ${selectedListener.name}`,
                      });
                    }}
                    className="flex-1 py-1.5 rounded bg-dark-surface-container border border-dark-outline-variant font-label text-label-sm text-dark-on-surface hover:border-dark-primary cursor-pointer"
                  >
                    {selectedListener.status === 'Listening' ? 'Pause Handler' : 'Resume Handler'}
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setHandlerOutput((prev) => [
                        ...prev,
                        `[DEMO] Socket check unavailable: no listener is bound because the engine is disconnected.`,
                      ]);
                    }}
                    className="flex-1 py-1.5 rounded bg-dark-primary-container text-dark-on-primary-container font-label text-label-sm hover:brightness-110 cursor-pointer"
                  >
                    Preview Socket Settings
                  </button>
                </div>
              </>
            ) : (
              <div className="font-body text-body-sm text-dark-on-surface-variant">
                Select a listener row to inspect binding options.
              </div>
            )}
          </section>

          <section className="flex-1 rounded-md bg-dark-surface-container-low border border-dark-outline-variant p-gutter-md flex flex-col gap-gutter-xs">
            <h2 className="font-headline text-title-sm text-dark-on-surface border-b border-dark-outline-variant pb-gutter-xs">
              Quick Handler Presets
            </h2>
            {PAYLOAD_PRESETS.map((preset) => (
              <button
                key={preset.label}
                type="button"
                onClick={() => {
                  addListener({
                    name: preset.label,
                    payload: preset.payload,
                    lhost: '10.0.4.5',
                    lport: preset.defaultPort,
                    protocol: preset.protocol,
                    status: 'Listening',
                  });
                  setHandlerOutput((prev) => [
                    ...prev,
                    `[+] Quick-started ${preset.protocol} handler on 10.0.4.5:${preset.defaultPort}`,
                  ]);
                }}
                className="w-full text-left rounded bg-dark-surface-container border border-dark-outline-variant p-2 hover:border-dark-primary transition-colors cursor-pointer flex items-center justify-between gap-2"
              >
                <div className="min-w-0">
                  <div className="font-label text-label-sm text-dark-on-surface truncate">
                    {preset.label}
                  </div>
                  <div className="font-mono text-mono-sm text-dark-on-surface-variant truncate">
                    10.0.4.5:{preset.defaultPort} · {preset.payload}
                  </div>
                </div>
                <CheckCircle2 className="w-4 h-4 text-dark-primary shrink-0" aria-hidden="true" />
              </button>
            ))}
          </section>
        </aside>
      </div>

      {/* Bottom Handler Output Terminal */}
      <section className="h-36 rounded-md bg-dark-surface-container-low border border-dark-outline-variant flex flex-col overflow-hidden shrink-0">
        <header className="px-gutter-md py-gutter-xs border-b border-dark-outline-variant flex items-center justify-between">
          <span className="font-mono text-mono-md text-dark-on-surface">
            msfconsole (Handler Output)
          </span>
          <span className="font-mono text-mono-sm text-success">demo configuration only</span>
        </header>
        <div className="flex-1 p-gutter-sm bg-dark-surface-container-lowest font-mono text-mono-sm space-y-0.5 overflow-y-auto">
          {handlerOutput.map((line, i) => (
            <div
              key={`${i}-${line.slice(0, 12)}`}
              className={
                line.startsWith('[+]')
                  ? 'text-success'
                  : line.startsWith('[!]')
                  ? 'text-warning'
                  : line.startsWith('msf6')
                  ? 'text-dark-primary'
                  : 'text-dark-on-surface-variant'
              }
            >
              {line}
            </div>
          ))}
        </div>
      </section>
    </main>
  );
}
