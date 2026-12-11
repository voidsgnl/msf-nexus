'use client';

import React from 'react';

/**
 * Shared building blocks for the reference-parity UI (see docs/ui-parity/PLAN.md).
 * They are presentational only: pages pass in live data and render empty states
 * themselves; nothing here invents values.
 */

export function cx(...parts: Array<string | false | null | undefined>): string {
  return parts.filter(Boolean).join(' ');
}

/** Page title + subtitle on the left, action buttons on the right. */
export function PageHeader({
  title,
  subtitle,
  actions,
}: {
  title: string;
  subtitle?: string;
  actions?: React.ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-start justify-between gap-gutter-md">
      <div className="min-w-0">
        <h1 className="font-headline text-[20px] leading-7 font-bold text-dark-on-surface">{title}</h1>
        {subtitle && (
          <p className="font-body text-body-sm text-dark-on-surface-variant mt-0.5">{subtitle}</p>
        )}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-gutter-sm">{actions}</div>}
    </div>
  );
}

/** Bordered panel with an optional titled header row. */
export function Panel({
  title,
  icon,
  headerRight,
  children,
  className,
  bodyClassName,
}: {
  title?: string;
  icon?: React.ReactNode;
  headerRight?: React.ReactNode;
  children: React.ReactNode;
  className?: string;
  bodyClassName?: string;
}) {
  return (
    <section
      className={cx(
        'rounded-md bg-dark-surface-container-low border border-dark-outline-variant min-w-0 flex flex-col',
        className,
      )}
    >
      {title && (
        <header className="flex items-center justify-between gap-2 px-gutter-md pt-gutter-md pb-gutter-sm">
          <div className="flex items-center gap-2 min-w-0">
            {icon && <span className="text-dark-on-surface-variant shrink-0">{icon}</span>}
            <h2 className="font-headline text-title-md text-dark-on-surface truncate">{title}</h2>
          </div>
          {headerRight}
        </header>
      )}
      <div className={cx('px-gutter-md pb-gutter-md min-w-0', !title && 'pt-gutter-md', bodyClassName)}>
        {children}
      </div>
    </section>
  );
}

/** KPI card: icon + title, big value, optional sub-line, visual (sparkline), and segmented bar. */
export function StatCard({
  title,
  icon,
  value,
  caption,
  badge,
  visual,
  bar,
  href,
}: {
  title: string;
  icon?: React.ReactNode;
  value: React.ReactNode;
  caption?: React.ReactNode;
  badge?: React.ReactNode;
  visual?: React.ReactNode;
  bar?: React.ReactNode;
  href?: string;
}) {
  const body = (
    <div className="rounded-md bg-dark-surface-container-low border border-dark-outline-variant p-gutter-md h-full flex flex-col justify-between gap-2 min-w-0 transition-colors hover:border-dark-primary/50">
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2 min-w-0 text-dark-on-surface-variant">
          {icon}
          <span className="font-body text-body-md text-dark-on-surface truncate">{title}</span>
        </div>
        {badge}
      </div>
      <div className="flex items-end justify-between gap-3">
        <div className="font-headline text-[26px] leading-8 font-bold text-dark-on-surface tabular-nums">
          {value}
        </div>
        {visual}
      </div>
      {bar}
      {caption && <div className="font-body text-body-sm text-dark-on-surface-variant">{caption}</div>}
    </div>
  );
  return href ? (
    <a href={href} className="block min-w-0">
      {body}
    </a>
  ) : (
    body
  );
}

export interface BarSegment {
  label: string;
  value: number;
  colorClass: string;
}

/** Thin horizontal segmented bar; renders a subtle empty track when all segments are 0. */
export function SegmentedBar({ segments }: { segments: BarSegment[] }) {
  const total = segments.reduce((sum, seg) => sum + Math.max(0, seg.value), 0);
  return (
    <div
      className="h-1.5 w-full rounded-full bg-dark-surface-container-highest overflow-hidden flex gap-0.5"
      aria-hidden="true"
    >
      {total > 0 &&
        segments.map((seg) =>
          seg.value > 0 ? (
            <div
              key={seg.label}
              className={cx('h-full rounded-full transition-all', seg.colorClass)}
              style={{ width: `${(seg.value / total) * 100}%` }}
            />
          ) : null,
        )}
    </div>
  );
}

type PillTone = 'success' | 'warning' | 'critical' | 'info' | 'neutral';

const PILL_TONES: Record<PillTone, string> = {
  success: 'bg-success/15 text-success border-success/30',
  warning: 'bg-warning/15 text-warning border-warning/30',
  critical: 'bg-dark-error/15 text-dark-error border-dark-error/30',
  info: 'bg-dark-primary-container/15 text-dark-primary border-dark-primary-container/30',
  neutral: 'bg-dark-surface-container-high text-dark-on-surface-variant border-dark-outline-variant',
};

/** Small status / rank / severity badge (e.g. "Active", "Excellent", "RUNNING"). */
export function StatusPill({
  tone = 'neutral',
  children,
  className,
}: {
  tone?: PillTone;
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <span
      className={cx(
        'inline-flex items-center rounded border px-1.5 py-px font-label text-[11px] leading-4 font-semibold whitespace-nowrap',
        PILL_TONES[tone],
        className,
      )}
    >
      {children}
    </span>
  );
}

/** Pill-shaped on/off switch used in the status bar and settings panels. */
export function Switch({
  checked,
  onChange,
  label,
  disabled,
}: {
  checked: boolean;
  onChange?: (next: boolean) => void;
  label: string;
  disabled?: boolean;
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      disabled={disabled}
      onClick={() => onChange?.(!checked)}
      className={cx(
        'relative inline-flex h-[18px] w-8 shrink-0 items-center rounded-full px-0.5 transition-colors cursor-pointer disabled:cursor-not-allowed disabled:opacity-50',
        checked ? 'bg-dark-primary-container' : 'bg-dark-surface-container-highest',
      )}
    >
      <span
        className={cx(
          'inline-block h-3.5 w-3.5 rounded-full bg-white transition-transform',
          checked ? 'translate-x-3.5' : 'translate-x-0',
        )}
      />
    </button>
  );
}

/** Outlined action button used in page headers and toolbars. */
export function ToolButton({
  children,
  icon,
  variant = 'default',
  ...rest
}: React.ButtonHTMLAttributes<HTMLButtonElement> & {
  icon?: React.ReactNode;
  variant?: 'default' | 'primary' | 'danger';
}) {
  const styles =
    variant === 'primary'
      ? 'bg-dark-primary-container text-dark-on-primary-container border-transparent hover:brightness-110'
      : variant === 'danger'
        ? 'bg-dark-surface-container border-dark-outline-variant text-dark-on-surface hover:border-dark-error'
        : 'bg-dark-surface-container border-dark-outline-variant text-dark-on-surface hover:border-dark-primary';
  return (
    <button
      type="button"
      {...rest}
      className={cx(
        'inline-flex items-center gap-1.5 rounded border px-gutter-md py-1.5 font-label text-label-md transition-colors cursor-pointer disabled:cursor-not-allowed disabled:opacity-50 whitespace-nowrap',
        styles,
        rest.className,
      )}
    >
      {icon}
      {children}
    </button>
  );
}

/**
 * Inline terminal panel shown at the bottom of every page in the reference
 * ("msfconsole (…)"). The shell step wires this to the live Framework console.
 */
export function ConsolePanel({
  title,
  icon,
  children,
  actions,
  footer,
  collapsed = false,
  bodyRef,
  className,
  bodyClassName,
}: {
  title: React.ReactNode;
  icon?: React.ReactNode;
  children: React.ReactNode;
  actions?: React.ReactNode;
  footer?: React.ReactNode;
  collapsed?: boolean;
  bodyRef?: React.Ref<HTMLDivElement>;
  className?: string;
  bodyClassName?: string;
}) {
  return (
    <section
      className={cx(
        'rounded-md bg-dark-surface-container-low border border-dark-outline-variant overflow-hidden flex flex-col min-w-0',
        className,
      )}
    >
      <header
        className={cx(
          'flex items-center justify-between gap-2 px-gutter-md py-1.5 shrink-0',
          !collapsed && 'border-b border-dark-outline-variant',
        )}
      >
        <div className="flex items-center gap-2 min-w-0">
          {icon && <span className="text-dark-primary shrink-0">{icon}</span>}
          <span className="font-mono text-mono-md text-dark-on-surface truncate">{title}</span>
        </div>
        <div className="flex items-center gap-1.5 text-dark-on-surface-variant shrink-0">{actions}</div>
      </header>
      {!collapsed && (
        <>
          <div
            ref={bodyRef}
            className={cx(
              'flex-1 min-h-0 overflow-y-auto bg-dark-surface-container-lowest px-gutter-md py-gutter-sm font-mono text-mono-sm text-dark-on-surface whitespace-pre-wrap',
              bodyClassName,
            )}
          >
            {children}
          </div>
          {footer}
        </>
      )}
    </section>
  );
}
