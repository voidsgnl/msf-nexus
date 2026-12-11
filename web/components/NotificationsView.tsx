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
import { PageHeader, Panel, StatusPill, Switch, ToolButton } from './ui/primitives';

type AlertFilter = 'all' | 'session' | 'finding' | 'scan' | 'warning';

function emitEventLog(line: string) {
  window.dispatchEvent(new CustomEvent('nexus-task-stream', { detail: { line } }));
}

export function NotificationsView() {
  const router = useRouter();
  const {
    alerts,
    markAllAlertsRead,
    dismissAlert,
    setSelectedSessionId,
    notificationPreferences,
    updateNotificationPreferences,
  } = useNexus();

  const [activeFilter, setActiveFilter] = useState<AlertFilter>('all');
  const [selectedAlertId, setSelectedAlertId] = useState<string>(alerts[0]?.id || '');
  const [rulesHighlighted, setRulesHighlighted] = useState(false);
  const rulesRef = useRef<HTMLDivElement>(null);

  const counts = useMemo(
    () => ({
      all: alerts.length,
      session: alerts.filter((a) => a.category === 'session').length,
      finding: alerts.filter((a) => a.category === 'finding').length,
      scan: alerts.filter((a) => a.category === 'scan').length,
      warning: alerts.filter((a) => a.category === 'warning').length,
    }),
    [alerts],
  );

  const visibleAlerts = useMemo(() => {
    if (activeFilter === 'all') return alerts;
    return alerts.filter((a) => a.category === activeFilter);
  }, [alerts, activeFilter]);

  const inspectedAlert =
    alerts.find((a) => a.id === selectedAlertId) || visibleAlerts[0] || alerts[0] || null;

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
    <main className="flex-1 px-gutter-lg pt-gutter-md pb-gutter-md flex flex-col gap-gutter-md bg-dark-background min-w-0">
      <PageHeader
        title="Notifications & Alerts Center"
        subtitle="Real-time security events, session triggers, scan completions, and framework alerts"
      />

      {/* Filter Tabs + Actions */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-dark-outline-variant pb-1.5">
        <div className="flex flex-wrap items-center gap-gutter-md font-label text-label-md">
          {(
            [
              { id: 'all', label: `All Alerts (${counts.all})` },
              { id: 'session', label: `New Sessions (${counts.session})` },
              { id: 'finding', label: `Vuln Discoveries (${counts.finding})` },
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

        <div className="flex flex-wrap items-center gap-gutter-xs pb-1">
          <ToolButton
            icon={<CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />}
            onClick={() => {
              markAllAlertsRead();
              emitEventLog('[+] Marked all workspace alerts as read.');
            }}
            disabled={alerts.length === 0}
          >
            Mark All Read
          </ToolButton>
          <ToolButton
            icon={<SlidersHorizontal className="w-3.5 h-3.5 text-dark-primary" aria-hidden="true" />}
            onClick={focusNotificationRules}
          >
            Notification Rules (Webhooks)
          </ToolButton>
        </div>
      </div>

      {/* Main Split: Feed (8 cols) | Alert Inspector + Rules (4 cols) */}
      <div className="grid grid-cols-12 gap-gutter-md flex-1 min-h-0">
        <Panel
          title="Event Notification Feed"
          icon={<Bell className="w-4 h-4 text-dark-primary" aria-hidden="true" />}
          headerRight={
            <span className="font-mono text-mono-sm text-dark-on-surface-variant tabular-nums">
              {visibleAlerts.length} events
            </span>
          }
          className="col-span-12 xl:col-span-8"
          bodyClassName="flex flex-col gap-2 overflow-y-auto"
        >
          {visibleAlerts.length === 0 ? (
            <div className="py-12 text-center font-body text-body-sm text-dark-on-surface-variant">
              No active notifications in this category. Live Framework alerts will stream here when events occur.
            </div>
          ) : (
            visibleAlerts.map((alert) => {
              const isCritical = alert.severity === 'CRITICAL';
              const isHighOrWarn = alert.severity === 'HIGH' || alert.severity === 'WARNING';
              const isSuccess = alert.severity === 'SUCCESS / LOOT';
              const isSelected = inspectedAlert ? alert.id === inspectedAlert.id : false;

              const tone = isCritical
                ? 'critical'
                : isHighOrWarn
                  ? 'warning'
                  : isSuccess
                    ? 'success'
                    : 'info';

              const cardStyle = isSelected
                ? 'bg-dark-secondary-container/40 border-dark-primary/70 shadow-[inset_3px_0_0_var(--nexus-accent-rail)]'
                : isCritical
                  ? 'bg-dark-error-container/25 border-dark-error/45 hover:border-dark-error/70'
                  : isHighOrWarn
                    ? 'bg-warning-container/20 border-warning/40 hover:border-warning/70'
                    : isSuccess
                      ? 'bg-success-container/20 border-success/40 hover:border-success/70'
                      : 'bg-dark-surface-container border-dark-outline-variant hover:border-dark-primary/50';

              return (
                <article
                  key={alert.id}
                  onClick={() => setSelectedAlertId(alert.id)}
                  className={`p-3 rounded border flex flex-wrap items-center justify-between gap-2 cursor-pointer transition-colors ${cardStyle}`}
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <StatusPill tone={tone} className="gap-1">
                        {isCritical ? (
                          <ShieldAlert className="w-3 h-3" aria-hidden="true" />
                        ) : isHighOrWarn ? (
                          <AlertTriangle className="w-3 h-3" aria-hidden="true" />
                        ) : null}
                        <span>{alert.severity}</span>
                      </StatusPill>
                      <span className="font-title text-title-sm text-dark-on-surface truncate">
                        {alert.title}
                      </span>
                      {!alert.read && (
                        <span className="font-mono text-[11px] text-dark-primary">Unread</span>
                      )}
                    </div>
                    <div className="font-body text-body-sm text-dark-on-surface-variant mt-1">
                      {alert.subtitle}
                    </div>
                  </div>

                  <div className="flex flex-col items-end gap-1.5 shrink-0">
                    <span className="font-mono text-[11px] text-dark-on-surface-variant tabular-nums">
                      {alert.timestamp}
                    </span>
                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          handleActionRoute(alert);
                        }}
                        className="px-2.5 py-1 rounded bg-dark-surface-container-high border border-dark-outline-variant font-label text-label-sm text-dark-on-surface hover:border-dark-primary cursor-pointer whitespace-nowrap"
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
                          className="px-2.5 py-1 rounded bg-dark-surface-container border border-dark-outline-variant font-label text-label-sm text-dark-on-surface hover:border-dark-primary cursor-pointer whitespace-nowrap"
                        >
                          {alert.actionSecondary}
                        </button>
                      )}
                    </div>
                  </div>
                </article>
              );
            })
          )}
        </Panel>

        <aside className="col-span-12 xl:col-span-4 flex flex-col gap-gutter-md min-w-0">
          <Panel
            title="Alert Inspector & Notification Rules"
            icon={<Terminal className="w-4 h-4 text-dark-primary" aria-hidden="true" />}
            bodyClassName="flex flex-col gap-3"
          >
            {inspectedAlert ? (
              <>
                <div className="font-mono text-mono-sm text-dark-primary">
                  Selected Alert Details - Alert #{inspectedAlert.alertNumber}: {inspectedAlert.title}
                </div>
                <div className="rounded bg-dark-surface-container-lowest border border-dark-outline-variant p-3 text-body-sm space-y-1.5 text-dark-on-surface-variant">
                  <div className="flex items-center justify-between gap-2">
                    <span>Timestamp:</span>
                    <span className="font-mono text-dark-on-surface tabular-nums">
                      {inspectedAlert.timestamp}
                    </span>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <span>Host:</span>
                    <span className="font-mono text-dark-on-surface">{inspectedAlert.host}</span>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <span>User:</span>
                    <span className="font-mono text-dark-on-surface">{inspectedAlert.user}</span>
                  </div>
                </div>
                <div className="flex gap-2">
                  <ToolButton
                    variant="primary"
                    className="flex-1 justify-center"
                    onClick={() => handleActionRoute(inspectedAlert)}
                  >
                    Interact in Console
                  </ToolButton>
                  <ToolButton
                    onClick={() => {
                      dismissAlert(inspectedAlert.id);
                      emitEventLog(`[*] Dismissed Alert #${inspectedAlert.alertNumber}`);
                    }}
                  >
                    Dismiss Alert
                  </ToolButton>
                </div>
              </>
            ) : (
              <div className="py-4 text-body-sm text-dark-on-surface-variant">
                No alert selected. Select an event from the feed to inspect its details.
              </div>
            )}
          </Panel>

          <div ref={rulesRef} className="flex-1 flex flex-col">
            <Panel
              title="Notification Rules & Delivery Triggers"
              icon={<SlidersHorizontal className="w-4 h-4 text-dark-primary" aria-hidden="true" />}
              className={`flex-1 transition-colors ${rulesHighlighted ? 'border-dark-primary' : ''}`}
              bodyClassName="flex flex-col gap-3 flex-1 justify-between"
            >
              <div className="flex flex-col gap-3">
                {[
                  {
                    label: 'Desktop Popups / OS Notifications',
                    desc: 'Surface session & critical posture alerts immediately.',
                    checked: notificationPreferences.desktopPopups,
                    toggle: () =>
                      updateNotificationPreferences({
                        desktopPopups: !notificationPreferences.desktopPopups,
                      }),
                  },
                  {
                    label: 'Audio Alert on Session Established',
                    desc: 'Play notification chime on incoming handler callback.',
                    checked: notificationPreferences.audioAlert,
                    toggle: () =>
                      updateNotificationPreferences({
                        audioAlert: !notificationPreferences.audioAlert,
                      }),
                  },
                  {
                    label: 'Webhook Forwarding (Slack / Splunk)',
                    desc: 'Relay verified findings and session telemetry to SIEM.',
                    checked: notificationPreferences.webhookForwarding,
                    toggle: () =>
                      updateNotificationPreferences({
                        webhookForwarding: !notificationPreferences.webhookForwarding,
                      }),
                  },
                ].map((rule) => (
                  <div key={rule.label} className="flex items-center justify-between gap-3">
                    <div className="min-w-0">
                      <div className="font-label text-label-md text-dark-on-surface">{rule.label}</div>
                      <div className="font-body text-body-sm text-dark-on-surface-variant">
                        {rule.desc}
                      </div>
                    </div>
                    <Switch
                      checked={rule.checked}
                      label={rule.label}
                      onChange={rule.toggle}
                    />
                  </div>
                ))}
              </div>

              <ToolButton
                icon={<Webhook className="w-3.5 h-3.5 text-dark-primary" aria-hidden="true" />}
                className="w-full justify-center"
                onClick={() =>
                  emitEventLog(
                    '[LOCAL PREVIEW] Webhook test payload prepared. No external endpoint was contacted.',
                  )
                }
              >
                Preview Webhook Payload
              </ToolButton>
            </Panel>
          </div>
        </aside>
      </div>
    </main>
  );
}
