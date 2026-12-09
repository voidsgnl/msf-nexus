'use client';

import React, { useMemo, useRef, useState } from 'react';
import { useRouter } from 'next/navigation';
import {
  AlertTriangle,
  Bell,
  CheckCircle2,
  ShieldAlert,
  SlidersHorizontal,
  Terminal,
  Webhook,
} from 'lucide-react';
import { useNexus } from '@/lib/nexus-store';

type AlertFilter = 'all' | 'session' | 'finding' | 'scan' | 'warning';

export function NotificationsView() {
  const router = useRouter();
  const {
    alerts, markAllAlertsRead, dismissAlert, setSelectedSessionId,
    notificationPreferences, updateNotificationPreferences,
  } = useNexus();

  const [activeFilter, setActiveFilter] = useState<AlertFilter>('all');
  const [selectedAlertId, setSelectedAlertId] = useState<string>(alerts[0]?.id || 'alert-402');
  const [rulesHighlighted, setRulesHighlighted] = useState(false);
  const rulesRef = useRef<HTMLElement>(null);

  const [eventLog, setEventLog] = useState<string[]>([
    '[DEMO] Sample event log. No live framework events are being streamed.',
    '[SAMPLE] Session 4 opened on 10.0.4.12',
    '[SAMPLE] SMBv1 posture finding recorded for 10.0.4.112',
  ]);

  const counts = useMemo(
    () => ({
      all: alerts.length,
      session: alerts.filter((a) => a.category === 'session').length,
      finding: alerts.filter((a) => a.category === 'finding').length,
      scan: alerts.filter((a) => a.category === 'scan').length,
      warning: alerts.filter((a) => a.category === 'warning').length,
    }),
    [alerts]
  );

  const visibleAlerts = useMemo(() => {
    if (activeFilter === 'all') return alerts;
    return alerts.filter((a) => a.category === activeFilter);
  }, [alerts, activeFilter]);

  const inspectedAlert =
    alerts.find((a) => a.id === selectedAlertId) || visibleAlerts[0] || alerts[0];

  const handleActionRoute = (alert: (typeof alerts)[number]) => {
    if (alert.sessionId) {
      setSelectedSessionId(alert.sessionId);
      router.push('/sessions');
    } else if (alert.severity.includes('LOOT')) {
      router.push('/loot');
    } else if (alert.category === 'finding') {
      router.push('/vulnerabilities');
    } else if (alert.category === 'scan') {
      router.push('/recon');
    } else {
      router.push('/target-map');
    }
  };

  const focusNotificationRules = () => {
    rulesRef.current?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    setRulesHighlighted(true);
    window.setTimeout(() => setRulesHighlighted(false), 1600);
  };

  return (
    <main className="flex-1 p-gutter-md flex flex-col gap-gutter-sm bg-dark-background min-w-0">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="font-headline text-headline-lg text-dark-on-surface">
            Notifications &amp; Alerts Center
          </h1>
          <p className="font-body text-body-sm text-dark-on-surface-variant">
            Real-time security events, session triggers, scan completions, and framework alerts.
          </p>
        </div>
        <div className="flex items-center gap-gutter-xs">
          <button
            type="button"
            onClick={focusNotificationRules}
            className="inline-flex items-center gap-1.5 px-gutter-sm py-1.5 rounded bg-dark-surface-container border border-dark-outline-variant font-label text-label-sm text-dark-on-surface hover:border-dark-primary cursor-pointer whitespace-nowrap shrink-0"
          >
            <SlidersHorizontal className="w-3.5 h-3.5 text-dark-primary" aria-hidden="true" />
            <span>Notification Rules</span>
          </button>
          <button
            type="button"
            onClick={() => {
              markAllAlertsRead();
              setEventLog((prev) => [...prev, '[+] Marked all workspace alerts as read.']);
            }}
            className="inline-flex items-center gap-1.5 px-gutter-sm py-1.5 rounded bg-dark-primary-container text-dark-on-primary-container font-label text-label-sm font-medium hover:brightness-110 cursor-pointer whitespace-nowrap shrink-0"
          >
            <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Mark All Read</span>
          </button>
        </div>
      </div>

      {/* Filter Tabs */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-dark-outline-variant pb-1">
        <div className="flex flex-wrap items-center gap-gutter-md font-label text-label-md">
          {(
            [
              { id: 'all', label: `All Alerts (${counts.all})` },
              { id: 'session', label: `New Sessions (${counts.session})` },
              { id: 'finding', label: `Findings (${counts.finding})` },
              { id: 'scan', label: `Scan Completions (${counts.scan})` },
              { id: 'warning', label: `Warnings (${counts.warning})` },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setActiveFilter(tab.id)}
              className={`pb-1.5 border-b-2 cursor-pointer transition-colors whitespace-nowrap shrink-0 tabular-nums ${
                activeFilter === tab.id
                  ? 'border-dark-primary text-dark-primary'
                  : 'border-transparent text-dark-on-surface-variant hover:text-dark-on-surface'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>
      </div>

      <div className="grid grid-cols-12 gap-gutter-sm flex-1 min-h-0">
        {/* Event Notification Feed */}
        <section className="col-span-12 xl:col-span-8 rounded-md bg-dark-surface-container-low border border-dark-outline-variant p-gutter-sm flex flex-col gap-gutter-xs overflow-y-auto">
          <header className="flex items-center justify-between pb-1 border-b border-dark-outline-variant">
            <div className="flex items-center gap-1.5">
              <Bell className="w-4 h-4 text-dark-primary" aria-hidden="true" />
              <h2 className="font-headline text-title-sm text-dark-on-surface">
                Event Notification Feed
              </h2>
            </div>
            <span className="font-mono text-mono-sm text-dark-on-surface-variant tabular-nums">
              {visibleAlerts.length} events
            </span>
          </header>

          {visibleAlerts.length === 0 ? (
            <div className="p-6 text-center font-body text-body-sm text-dark-on-surface-variant">
              No active notifications in this category.
            </div>
          ) : (
            visibleAlerts.map((alert) => {
              const isCritical = alert.severity === 'CRITICAL';
              const isSelected = inspectedAlert && alert.id === inspectedAlert.id;
              return (
                <article
                  key={alert.id}
                  onClick={() => setSelectedAlertId(alert.id)}
                  className={`p-gutter-sm rounded border flex flex-wrap items-center justify-between gap-2 cursor-pointer transition-colors ${
                    isSelected
                      ? 'bg-dark-secondary-container/40 border-dark-primary/60 shadow-[inset_3px_0_0_var(--nexus-accent-rail)]'
                      : isCritical
                      ? 'bg-dark-error-container/25 border-dark-error/40 hover:border-dark-error/70'
                      : 'bg-dark-surface-container border-dark-outline-variant hover:border-dark-primary/40'
                  }`}
                >
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className={`inline-flex items-center gap-1 px-1.5 py-0.5 rounded-sm font-label text-label-sm ${
                          alert.severity === 'CRITICAL'
                            ? 'bg-dark-error-container text-dark-on-error-container'
                            : alert.severity === 'HIGH' || alert.severity === 'WARNING'
                            ? 'bg-warning-container text-on-warning-container'
                            : alert.severity === 'SUCCESS / LOOT'
                            ? 'bg-success-container text-on-success-container'
                            : 'bg-dark-secondary-container text-dark-on-secondary-container'
                        }`}
                      >
                        {alert.severity === 'CRITICAL' ? (
                          <ShieldAlert className="w-3 h-3" aria-hidden="true" />
                        ) : alert.severity === 'WARNING' || alert.severity === 'HIGH' ? (
                          <AlertTriangle className="w-3 h-3" aria-hidden="true" />
                        ) : null}
                        <span>{alert.severity}</span>
                      </span>
                      <span className="font-title text-title-sm text-dark-on-surface">
                        {alert.title}
                      </span>
                      {!alert.read && (
                        <span className="font-mono text-mono-sm text-dark-primary">Unread</span>
                      )}
                    </div>
                    <div className="font-body text-body-sm text-dark-on-surface-variant mt-0.5">
                      {alert.subtitle}
                    </div>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        handleActionRoute(alert);
                      }}
                      className="px-2.5 py-1 rounded bg-dark-surface-container-high border border-dark-outline-variant font-label text-label-sm text-dark-on-surface hover:border-dark-primary cursor-pointer whitespace-nowrap shrink-0"
                    >
                      {alert.actionPrimary}
                    </button>
                    {alert.actionSecondary && (
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          handleActionRoute(alert);
                        }}
                        className="px-2.5 py-1 rounded bg-dark-surface-container border border-dark-outline-variant font-label text-label-sm text-dark-on-surface hover:border-dark-primary cursor-pointer whitespace-nowrap shrink-0"
                      >
                        {alert.actionSecondary}
                      </button>
                    )}
                  </div>
                </article>
              );
            })
          )}
        </section>

        {/* Right Alert Inspector & Rules */}
        <aside className="col-span-12 xl:col-span-4 flex flex-col gap-gutter-sm">
          <section className="rounded-md bg-dark-surface-container-low border border-dark-outline-variant p-gutter-md flex flex-col gap-gutter-sm">
            <header className="flex items-center gap-1.5 border-b border-dark-outline-variant pb-gutter-xs">
              <Terminal className="w-4 h-4 text-dark-primary" aria-hidden="true" />
              <h2 className="font-headline text-title-sm text-dark-on-surface">Alert Inspector</h2>
            </header>
            {inspectedAlert ? (
              <>
                <div className="font-mono text-mono-sm text-dark-primary">
                  Alert #{inspectedAlert.alertNumber}: {inspectedAlert.title}
                </div>
                <div className="rounded bg-dark-surface-container-lowest border border-dark-outline-variant p-gutter-sm text-body-sm space-y-1 text-dark-on-surface-variant">
                  <div>
                    Timestamp:{' '}
                    <span className="font-mono text-dark-on-surface tabular-nums">
                      {inspectedAlert.timestamp}
                    </span>
                  </div>
                  <div>
                    Host: <span className="font-mono text-dark-on-surface">{inspectedAlert.host}</span>
                  </div>
                  <div>
                    User: <span className="font-mono text-dark-on-surface">{inspectedAlert.user}</span>
                  </div>
                </div>
                <div className="flex gap-2 pt-1">
                  <button
                    type="button"
                    onClick={() => handleActionRoute(inspectedAlert)}
                    className="flex-1 py-1.5 rounded bg-dark-primary-container text-dark-on-primary-container font-label text-label-sm hover:brightness-110 cursor-pointer whitespace-nowrap"
                  >
                    Interact in Console
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      dismissAlert(inspectedAlert.id);
                      setEventLog((prev) => [
                        ...prev,
                        `[*] Dismissed Alert #${inspectedAlert.alertNumber}`,
                      ]);
                    }}
                    className="px-3 py-1.5 rounded bg-dark-surface-container border border-dark-outline-variant font-label text-label-sm text-dark-on-surface hover:border-dark-primary cursor-pointer whitespace-nowrap shrink-0"
                  >
                    Dismiss
                  </button>
                </div>
              </>
            ) : (
              <div className="text-body-sm text-dark-on-surface-variant">All alerts dismissed.</div>
            )}
          </section>

          <section
            ref={rulesRef}
            className={`flex-1 rounded-md bg-dark-surface-container-low border p-gutter-md flex flex-col gap-gutter-sm transition-colors ${
              rulesHighlighted ? 'border-dark-primary' : 'border-dark-outline-variant'
            }`}
          >
            <header className="flex items-center gap-1.5 border-b border-dark-outline-variant pb-gutter-xs">
              <SlidersHorizontal className="w-4 h-4 text-dark-primary" aria-hidden="true" />
              <h2 className="font-headline text-title-sm text-dark-on-surface">
                Notification Rules &amp; Triggers
              </h2>
            </header>

            <div className="flex flex-col gap-gutter-sm">
              {[
                {
                  label: 'Desktop Popups / OS Notifications',
                  desc: 'Surface session & critical posture alerts immediately.',
                  checked: notificationPreferences.desktopPopups,
                  toggle: () => updateNotificationPreferences({ desktopPopups: !notificationPreferences.desktopPopups }),
                },
                {
                  label: 'Audio Alert on Session Established',
                  desc: 'Play notification chime on incoming handler callback.',
                  checked: notificationPreferences.audioAlert,
                  toggle: () => updateNotificationPreferences({ audioAlert: !notificationPreferences.audioAlert }),
                },
                {
                  label: 'Webhook Forwarding (Slack / Splunk)',
                  desc: 'Relay verified findings and session telemetry to SIEM.',
                  checked: notificationPreferences.webhookForwarding,
                  toggle: () => updateNotificationPreferences({ webhookForwarding: !notificationPreferences.webhookForwarding }),
                },
              ].map((rule) => (
                <div key={rule.label} className="flex items-center justify-between gap-3">
                  <div className="min-w-0">
                    <div className="font-label text-label-md text-dark-on-surface">{rule.label}</div>
                    <div className="font-body text-body-sm text-dark-on-surface-variant">
                      {rule.desc}
                    </div>
                  </div>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={rule.checked}
                    aria-label={rule.label}
                    onClick={rule.toggle}
                    className={`relative inline-flex h-5 w-9 shrink-0 cursor-pointer rounded-full transition-colors items-center px-0.5 ${
                      rule.checked ? 'bg-dark-primary-container' : 'bg-dark-surface-container-highest'
                    }`}
                  >
                    <span
                      className={`inline-block h-4 w-4 rounded-full transition-transform ${
                        rule.checked
                          ? 'bg-dark-on-primary-container translate-x-4'
                          : 'bg-dark-on-surface-variant translate-x-0'
                      }`}
                    />
                  </button>
                </div>
              ))}
            </div>

            <button
              type="button"
              onClick={() =>
                setEventLog((prev) => [
                  ...prev,
                  '[LOCAL PREVIEW] Webhook test payload prepared. No external endpoint was contacted.',
                ])
              }
              className="mt-auto w-full py-1.5 rounded bg-dark-surface-container-high border border-dark-outline-variant font-label text-label-sm text-dark-on-surface hover:border-dark-primary cursor-pointer inline-flex items-center justify-center gap-1.5"
            >
              <Webhook className="w-3.5 h-3.5 text-dark-primary" aria-hidden="true" />
              <span>Preview Webhook Payload</span>
            </button>
          </section>
        </aside>
      </div>

      {/* Bottom Framework Event Log */}
      <section className="h-36 rounded-md bg-dark-surface-container-low border border-dark-outline-variant flex flex-col overflow-hidden shrink-0">
        <header className="px-gutter-md py-gutter-xs border-b border-dark-outline-variant flex items-center justify-between">
          <span className="font-mono text-mono-md text-dark-on-surface">
            Sample Event Log
          </span>
          <span className="font-mono text-mono-sm text-success">Local sample records</span>
        </header>
        <div className="flex-1 p-gutter-sm bg-dark-surface-container-lowest font-mono text-mono-sm text-dark-on-surface-variant space-y-0.5 overflow-y-auto">
          {eventLog.map((line, i) => (
            <div
              key={`${i}-${line.slice(0, 12)}`}
              className={
                line.includes('[session]') || line.startsWith('[+]')
                  ? 'text-success'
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
