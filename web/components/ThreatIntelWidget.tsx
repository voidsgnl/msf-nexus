'use client';

import React, { useEffect, useMemo, useState } from 'react';
import { useRouter } from 'next/navigation';
import {
  AlertTriangle,
  ArrowUpRight,
  Check,
  Copy,
  Eye,
  Filter,
  Globe,
  Plus,
  RefreshCw,
  Search,
  ShieldAlert,
  Tag,
  X,
} from 'lucide-react';
import type { AttackerIocEntry, ThreatCveEntry, ThreatSeverity } from '@/lib/nexus-data';
import { useNexus } from '@/lib/nexus-store';
import { CveDetailModal } from '@/components/CveDetailModal';

type FeedTab = 'all' | 'cves' | 'iocs';
type SeverityFilter = 'All' | ThreatSeverity;

const SEVERITY_OPTIONS: SeverityFilter[] = ['All', 'Critical', 'High', 'Medium', 'Low'];
const PRESET_TRIAGE_TAGS = ['patch-now', 'investigate', 'exploited', 'mitigated', 'false-positive'];

function severityTextTone(severity: ThreatSeverity): string {
  switch (severity) {
    case 'Critical':
      return 'text-dark-error';
    case 'High':
      return 'text-warning';
    case 'Medium':
      return 'text-dark-primary';
    case 'Low':
      return 'text-dark-on-surface-variant';
  }
}

function severityTagClass(severity: ThreatSeverity): string {
  switch (severity) {
    case 'Critical':
      return 'bg-dark-error-container text-dark-on-error-container';
    case 'High':
      return 'bg-warning-container text-on-warning-container';
    case 'Medium':
      return 'bg-dark-secondary-container text-dark-on-secondary-container';
    case 'Low':
      return 'bg-dark-surface-container border border-dark-outline-variant text-dark-on-surface-variant';
  }
}

export function ThreatIntelWidget() {
  const router = useRouter();
  const { hosts, pushActivity, threatTags, addThreatTag, removeThreatTag } = useNexus();

  const [tab, setTab] = useState<FeedTab>('all');
  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>('All');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [selectedTagFilter, setSelectedTagFilter] = useState<string>('All');
  const [editingTagKey, setEditingTagKey] = useState<string | null>(null);
  const [tagDraft, setTagDraft] = useState<string>('');
  const [livePolling, setLivePolling] = useState<boolean>(true);
  const [loading, setLoading] = useState<boolean>(true);
  const [feedSource, setFeedSource] = useState<string>('CISA KEV + Threat Mesh');
  const [lastUpdated, setLastUpdated] = useState<string>('Just now');
  const [cves, setCves] = useState<ThreatCveEntry[]>([]);
  const [iocs, setIocs] = useState<AttackerIocEntry[]>([]);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [watchlistedIds, setWatchlistedIds] = useState<string[]>(['ioc-1']);
  const [selectedCve, setSelectedCve] = useState<ThreatCveEntry | null>(null);

  const applyFeedData = (data: {
    updatedAt?: string;
    feedSource?: string;
    cves?: ThreatCveEntry[];
    iocs?: AttackerIocEntry[];
  }) => {
    if (Array.isArray(data?.cves)) setCves(data.cves);
    if (Array.isArray(data?.iocs)) setIocs(data.iocs);
    if (typeof data?.feedSource === 'string' && data.feedSource) {
      setFeedSource(data.feedSource);
    }
    if (typeof data?.updatedAt === 'string') {
      const parsed = new Date(data.updatedAt);
      if (!Number.isNaN(parsed.getTime())) {
        setLastUpdated(parsed.toTimeString().slice(0, 8));
      }
    }
  };

  const handleManualRefresh = () => {
    setLoading(true);
    fetch('/api/threat-intel', { cache: 'no-store' })
      .then((res) => (res.ok ? res.json() : Promise.reject(new Error('Feed fetch failed'))))
      .then((data) => applyFeedData(data))
      .catch(() => {})
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    let active = true;
    fetch('/api/threat-intel', { cache: 'no-store' })
      .then((res) => (res.ok ? res.json() : Promise.reject(new Error('Feed fetch failed'))))
      .then((data) => {
        if (active) applyFeedData(data);
      })
      .catch(() => {})
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (!livePolling) return;
    let active = true;
    const interval = window.setInterval(() => {
      fetch('/api/threat-intel', { cache: 'no-store' })
        .then((res) => (res.ok ? res.json() : Promise.reject(new Error('Feed fetch failed'))))
        .then((data) => {
          if (active) applyFeedData(data);
        })
        .catch(() => {});
    }, 30000);
    return () => {
      active = false;
      window.clearInterval(interval);
    };
  }, [livePolling]);

  const workspaceServices = useMemo(() => {
    const joined = hosts.map((h) => `${h.banners} ${h.ports.join(' ')}`).join(' ').toLowerCase();
    return {
      SMB: joined.includes('445') || joined.includes('smb'),
      HTTP: joined.includes('80') || joined.includes('443') || joined.includes('http'),
      SSH: joined.includes('22') || joined.includes('ssh'),
      RDP: joined.includes('3389') || joined.includes('rdp'),
    };
  }, [hosts]);

  const normalizedQuery = searchQuery.trim().toLowerCase().replace(/^#/, '');

  const availableTags = useMemo(() => {
    const tagCounts = new Map<string, number>();
    const visibleKeys = new Set<string>([
      ...cves.map((c) => c.cve),
      ...iocs.map((i) => i.id),
    ]);
    for (const [key, tags] of Object.entries(threatTags)) {
      if (visibleKeys.size > 0 && !visibleKeys.has(key)) continue;
      for (const t of tags) {
        tagCounts.set(t, (tagCounts.get(t) ?? 0) + 1);
      }
    }
    return Array.from(tagCounts.entries()).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  }, [cves, iocs, threatTags]);

  const searchedCves = useMemo(() => {
    return cves.filter((c) => {
      const itemTags = threatTags[c.cve] ?? [];
      if (selectedTagFilter !== 'All' && !itemTags.includes(selectedTagFilter)) {
        return false;
      }
      if (!normalizedQuery) return true;
      const hay = [
        c.cve,
        c.title,
        c.vendor,
        c.vector,
        c.cwe,
        c.correlatedService ?? '',
        ...itemTags,
      ]
        .join(' ')
        .toLowerCase();
      return hay.includes(normalizedQuery);
    });
  }, [cves, threatTags, selectedTagFilter, normalizedQuery]);

  const searchedIocs = useMemo(() => {
    return iocs.filter((i) => {
      const itemTags = threatTags[i.id] ?? [];
      if (selectedTagFilter !== 'All' && !itemTags.includes(selectedTagFilter)) {
        return false;
      }
      if (!normalizedQuery) return true;
      const hay = [i.indicator, i.actor, i.kind, i.region, i.tags, ...itemTags]
        .join(' ')
        .toLowerCase();
      return hay.includes(normalizedQuery);
    });
  }, [iocs, threatTags, selectedTagFilter, normalizedQuery]);

  const severityCounts = useMemo(() => {
    const counts: Record<SeverityFilter, number> = {
      All: searchedCves.length + searchedIocs.length,
      Critical: 0,
      High: 0,
      Medium: 0,
      Low: 0,
    };
    for (const c of searchedCves) {
      counts[c.severity] = (counts[c.severity] ?? 0) + 1;
    }
    for (const i of searchedIocs) {
      const sev = i.severity ?? 'Medium';
      counts[sev] = (counts[sev] ?? 0) + 1;
    }
    return counts;
  }, [searchedCves, searchedIocs]);

  const filteredCves = useMemo(() => {
    if (severityFilter === 'All') return searchedCves;
    return searchedCves.filter((c) => c.severity === severityFilter);
  }, [searchedCves, severityFilter]);

  const filteredIocs = useMemo(() => {
    if (severityFilter === 'All') return searchedIocs;
    return searchedIocs.filter((i) => (i.severity ?? 'Medium') === severityFilter);
  }, [searchedIocs, severityFilter]);

  const hasActiveFilters =
    severityFilter !== 'All' || selectedTagFilter !== 'All' || normalizedQuery.length > 0;

  const clearAllFilters = () => {
    setSeverityFilter('All');
    setSelectedTagFilter('All');
    setSearchQuery('');
  };

  const handleOpenTagEditor = (key: string) => {
    setEditingTagKey((prev) => (prev === key ? null : key));
    setTagDraft('');
  };

  const handleCommitTag = (key: string, tagValue?: string) => {
    const val = (tagValue ?? tagDraft).trim();
    if (!val) return;
    addThreatTag(key, val);
    setTagDraft('');
    setEditingTagKey(null);
  };

  const handleCopyIoc = (ioc: AttackerIocEntry) => {
    if (typeof navigator !== 'undefined' && navigator.clipboard) {
      navigator.clipboard.writeText(ioc.indicator).catch(() => {});
    }
    setCopiedId(ioc.id);
    window.setTimeout(() => setCopiedId((prev) => (prev === ioc.id ? null : prev)), 1500);
  };

  const handleWatchlistToggle = (ioc: AttackerIocEntry) => {
    const exists = watchlistedIds.includes(ioc.id);
    setWatchlistedIds((prev) =>
      exists ? prev.filter((id) => id !== ioc.id) : [...prev, ioc.id]
    );
    pushActivity({
      tag: exists ? '[*]' : '[!]',
      tone: exists ? 'primary' : 'warning',
      text: exists
        ? `Removed IOC ${ioc.indicator} from scope watchlist`
        : `Flagged attacker IOC ${ioc.indicator} (${ioc.actor}) on workspace watchlist`,
    });
  };

  const showCves = tab === 'all' || tab === 'cves';
  const showIocs = tab === 'all' || tab === 'iocs';
  const visibleCves = hasActiveFilters ? filteredCves : filteredCves.slice(0, 6);

  return (
    <section
      aria-label="Live Threat Intelligence Feed"
      className="rounded-md bg-dark-surface-container-low border border-dark-outline-variant p-gutter-md flex flex-col gap-gutter-sm"
    >
      {/* Header Toolbar */}
      <header className="flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-dark-outline-variant/70">
        <div className="flex flex-wrap items-center gap-gutter-sm min-w-0">
          <div className="flex items-center gap-gutter-xs">
            <Globe className="w-4 h-4 text-dark-primary shrink-0" aria-hidden="true" />
            <h2 className="font-headline text-title-sm text-dark-on-surface">
              Live Threat Intelligence Feed
            </h2>
          </div>
          <span className="hidden sm:inline font-mono text-mono-sm text-dark-on-surface-variant">
            {feedSource} · Synced {lastUpdated}
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-gutter-sm">
          {/* Segmented Feed Type Tabs */}
          <div className="flex items-center p-0.5 rounded bg-dark-surface-container border border-dark-outline-variant">
            {(
              [
                { id: 'all', label: 'All Intel' },
                { id: 'cves', label: `Active CVEs (${filteredCves.length})` },
                { id: 'iocs', label: `Attacker IOCs (${filteredIocs.length})` },
              ] as const
            ).map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => setTab(item.id)}
                className={`px-2.5 py-1 rounded-sm font-label text-label-sm transition-colors cursor-pointer whitespace-nowrap shrink-0 tabular-nums ${
                  tab === item.id
                    ? 'bg-dark-secondary-container text-dark-primary'
                    : 'text-dark-on-surface-variant hover:text-dark-on-surface'
                }`}
              >
                {item.label}
              </button>
            ))}
          </div>

          {/* Live Polling Switch */}
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              role="switch"
              aria-checked={livePolling}
              aria-label="Toggle live threat feed polling"
              onClick={() => setLivePolling((v) => !v)}
              className={`relative inline-flex h-4 w-8 shrink-0 cursor-pointer rounded-full transition-colors items-center px-0.5 ${
                livePolling ? 'bg-dark-primary-container' : 'bg-dark-surface-container-highest'
              }`}
            >
              <span
                className={`inline-block h-3 w-3 rounded-full transition-transform ${
                  livePolling
                    ? 'bg-dark-on-primary-container translate-x-4'
                    : 'bg-dark-on-surface-variant translate-x-0'
                }`}
              />
            </button>
            <span className="font-label text-label-sm text-dark-on-surface-variant whitespace-nowrap">
              {livePolling ? 'Live' : 'Paused'}
            </span>
          </div>

          <button
            type="button"
            onClick={handleManualRefresh}
            className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-dark-surface-container border border-dark-outline-variant font-label text-label-sm text-dark-on-surface hover:border-dark-primary cursor-pointer whitespace-nowrap shrink-0"
          >
            <RefreshCw
              className={`w-3.5 h-3.5 text-dark-primary ${loading ? 'animate-spin' : ''}`}
              aria-hidden="true"
            />
            <span>Refresh</span>
          </button>

        </div>
      </header>

      {/* Search + Severity Filter Toolbar */}
      <div className="flex flex-col gap-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Filter threat intelligence by severity">
            <span className="inline-flex items-center gap-1 font-label text-label-sm text-dark-on-surface-variant mr-1">
              <Filter className="w-3.5 h-3.5 text-dark-primary" aria-hidden="true" />
              <span>Severity:</span>
            </span>
            {SEVERITY_OPTIONS.map((level) => {
              const active = severityFilter === level;
              const activeClass =
                level === 'Critical'
                  ? 'bg-dark-error-container/70 border-dark-error/60 text-dark-on-error-container'
                  : level === 'High'
                  ? 'bg-warning-container/80 border-warning/60 text-on-warning-container'
                  : level === 'Medium'
                  ? 'bg-dark-secondary-container border-dark-primary/60 text-dark-primary'
                  : level === 'Low'
                  ? 'bg-dark-surface-container-high border-dark-outline text-dark-on-surface'
                  : 'bg-dark-secondary-container border-dark-primary/60 text-dark-primary';

              return (
                <button
                  key={level}
                  type="button"
                  aria-pressed={active}
                  onClick={() => setSeverityFilter(level)}
                  className={`px-2.5 py-1 rounded border font-label text-label-sm transition-colors cursor-pointer whitespace-nowrap shrink-0 tabular-nums ${
                    active
                      ? activeClass
                      : 'bg-dark-surface-container border-dark-outline-variant text-dark-on-surface-variant hover:text-dark-on-surface hover:border-dark-primary/40'
                  }`}
                >
                  {level} ({severityCounts[level]})
                </button>
              );
            })}
          </div>

          <div className="flex items-center gap-2 flex-1 sm:flex-initial sm:min-w-[280px] justify-end">
            <div className="relative flex-1 sm:w-72">
              <Search
                className="w-3.5 h-3.5 text-dark-on-surface-variant absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none"
                aria-hidden="true"
              />
              <input
                type="search"
                aria-label="Search CVEs, vendors, IOCs, or triage tags"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search CVE, vendor, IOC, or #tag..."
                className="w-full pl-8 pr-7 py-1 rounded bg-dark-surface-container border border-dark-outline-variant font-body text-body-sm text-dark-on-surface placeholder:text-dark-on-surface-variant focus:border-dark-primary outline-none"
              />
              {searchQuery && (
                <button
                  type="button"
                  aria-label="Clear search query"
                  onClick={() => setSearchQuery('')}
                  className="absolute right-1.5 top-1/2 -translate-y-1/2 p-0.5 rounded text-dark-on-surface-variant hover:text-dark-on-surface cursor-pointer"
                >
                  <X className="w-3.5 h-3.5" aria-hidden="true" />
                </button>
              )}
            </div>

            {hasActiveFilters && (
              <button
                type="button"
                onClick={clearAllFilters}
                className="font-label text-label-sm text-dark-primary hover:underline cursor-pointer whitespace-nowrap shrink-0"
              >
                Reset
              </button>
            )}
          </div>
        </div>

        {/* Custom Triage Tags Filter Strip */}
        {availableTags.length > 0 && (
          <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Filter by custom triage tags">
            <span className="inline-flex items-center gap-1 font-label text-label-sm text-dark-on-surface-variant mr-1">
              <Tag className="w-3 h-3 text-dark-primary" aria-hidden="true" />
              <span>Triage Tags:</span>
            </span>
            <button
              type="button"
              aria-pressed={selectedTagFilter === 'All'}
              onClick={() => setSelectedTagFilter('All')}
              className={`px-2 py-0.5 rounded border font-mono text-mono-sm transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
                selectedTagFilter === 'All'
                  ? 'bg-dark-secondary-container border-dark-primary/60 text-dark-primary'
                  : 'bg-dark-surface-container border-dark-outline-variant text-dark-on-surface-variant hover:text-dark-on-surface'
              }`}
            >
              All
            </button>
            {availableTags.map(([tag, count]) => {
              const active = selectedTagFilter === tag;
              return (
                <button
                  key={tag}
                  type="button"
                  aria-pressed={active}
                  onClick={() => setSelectedTagFilter(active ? 'All' : tag)}
                  className={`px-2 py-0.5 rounded border font-mono text-mono-sm transition-colors cursor-pointer whitespace-nowrap shrink-0 tabular-nums ${
                    active
                      ? 'bg-dark-secondary-container border-dark-primary/60 text-dark-primary'
                      : 'bg-dark-surface-container border-dark-outline-variant text-dark-on-surface-variant hover:text-dark-on-surface hover:border-dark-primary/40'
                  }`}
                >
                  #{tag} ({count})
                </button>
              );
            })}
          </div>
        )}
      </div>

      {/* Content Grid */}
      {loading && cves.length === 0 ? (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-gutter-md">
          <div className="xl:col-span-7 h-52 rounded bg-dark-surface-container animate-pulse" />
          <div className="xl:col-span-5 h-52 rounded bg-dark-surface-container animate-pulse" />
        </div>
      ) : (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-gutter-md">
          {/* Active Exploited CVEs */}
          {showCves && (
            <div className={`${showIocs ? 'xl:col-span-7' : 'xl:col-span-12'} flex flex-col gap-gutter-xs min-w-0`}>
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-1.5 font-label text-label-md text-dark-on-surface">
                  <ShieldAlert className="w-3.5 h-3.5 text-dark-error" aria-hidden="true" />
                  <span>Active Exploited CVEs (KEV Watch)</span>
                </div>
                <button
                  type="button"
                  onClick={() => router.push('/vulnerabilities')}
                  className="inline-flex items-center gap-1 font-label text-label-sm text-dark-primary hover:underline cursor-pointer whitespace-nowrap"
                >
                  <span>Correlate Findings</span>
                  <ArrowUpRight className="w-3.5 h-3.5" aria-hidden="true" />
                </button>
              </div>

              <div className="rounded bg-dark-surface-container-lowest border border-dark-outline-variant overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-dark-outline-variant bg-dark-surface-container font-label text-label-sm text-dark-on-surface-variant">
                      <th className="py-1.5 px-2.5">Advisory &amp; Triage Tags</th>
                      <th className="py-1.5 px-2.5">Severity</th>
                      <th className="py-1.5 px-2.5">Target Vector</th>
                      <th className="py-1.5 px-2.5">CVSS / EPSS</th>
                      <th className="py-1.5 px-2.5 text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-dark-outline-variant/60 font-mono text-mono-sm">
                    {visibleCves.map((item) => {
                      const hasScopeMatch =
                        item.correlatedService &&
                        workspaceServices[item.correlatedService as keyof typeof workspaceServices];
                      const itemTags = threatTags[item.cve] ?? [];
                      const isEditingTag = editingTagKey === item.cve;

                      return (
                        <tr
                          key={item.id}
                          onClick={() => setSelectedCve(item)}
                          className="group hover:bg-dark-surface-container/70 transition-colors cursor-pointer"
                        >
                          <td className="py-2 px-2.5 min-w-[230px]">
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                setSelectedCve(item);
                              }}
                              className="flex items-center gap-2 text-left cursor-pointer focus-visible:outline-none focus-visible:underline"
                            >
                              <span
                                className={`font-semibold group-hover:underline ${severityTextTone(
                                  item.severity
                                )}`}
                              >
                                {item.cve}
                              </span>
                              <span className="font-body text-body-sm text-dark-on-surface group-hover:text-dark-primary transition-colors truncate max-w-[220px]">
                                {item.title}
                              </span>
                            </button>
                            <div className="font-body text-[11px] text-dark-on-surface-variant">
                              {item.vendor} · Added {item.published}
                            </div>

                            {/* Custom Triage Tags Row */}
                            <div
                              className="flex flex-wrap items-center gap-1 mt-1"
                              onClick={(e) => e.stopPropagation()}
                            >
                              {itemTags.map((tag) => (
                                <span
                                  key={tag}
                                  className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-dark-secondary-container/70 border border-dark-primary/30 font-mono text-[10px] text-dark-on-secondary-container"
                                >
                                  <button
                                    type="button"
                                    onClick={() =>
                                      setSelectedTagFilter((curr) => (curr === tag ? 'All' : tag))
                                    }
                                    className="hover:underline cursor-pointer"
                                    title={`Filter by #${tag}`}
                                  >
                                    #{tag}
                                  </button>
                                  <button
                                    type="button"
                                    aria-label={`Remove tag ${tag} from ${item.cve}`}
                                    onClick={() => removeThreatTag(item.cve, tag)}
                                    className="hover:text-dark-error cursor-pointer"
                                  >
                                    <X className="w-2.5 h-2.5" aria-hidden="true" />
                                  </button>
                                </span>
                              ))}

                              <button
                                type="button"
                                aria-label={`Add custom tag to ${item.cve}`}
                                onClick={() => handleOpenTagEditor(item.cve)}
                                className="inline-flex items-center gap-0.5 px-1.5 py-0.5 rounded bg-dark-surface-container border border-dark-outline-variant font-label text-[10px] text-dark-on-surface-variant hover:text-dark-primary hover:border-dark-primary/50 cursor-pointer"
                              >
                                <Plus className="w-2.5 h-2.5" aria-hidden="true" />
                                <span>Tag</span>
                              </button>
                            </div>

                            {isEditingTag && (
                              <div
                                className="mt-1.5 p-1.5 rounded bg-dark-surface-container border border-dark-primary/40 flex flex-col gap-1.5"
                                onClick={(e) => e.stopPropagation()}
                              >
                                <div className="flex items-center gap-1">
                                  <input
                                    type="text"
                                    autoFocus
                                    value={tagDraft}
                                    onChange={(e) => setTagDraft(e.target.value)}
                                    onKeyDown={(e) => {
                                      if (e.key === 'Enter') {
                                        e.preventDefault();
                                        handleCommitTag(item.cve);
                                      } else if (e.key === 'Escape') {
                                        setEditingTagKey(null);
                                      }
                                    }}
                                    placeholder="Custom tag (e.g. patch-now)..."
                                    className="flex-1 min-w-[120px] px-2 py-0.5 rounded bg-dark-surface-container-lowest border border-dark-outline-variant font-mono text-[11px] text-dark-on-surface focus:border-dark-primary outline-none"
                                  />
                                  <button
                                    type="button"
                                    onClick={() => handleCommitTag(item.cve)}
                                    className="px-2 py-0.5 rounded bg-dark-primary-container text-dark-on-primary-container font-label text-[10px] font-medium cursor-pointer"
                                  >
                                    Add
                                  </button>
                                  <button
                                    type="button"
                                    aria-label="Cancel adding tag"
                                    onClick={() => setEditingTagKey(null)}
                                    className="p-0.5 rounded text-dark-on-surface-variant hover:text-dark-on-surface cursor-pointer"
                                  >
                                    <X className="w-3 h-3" aria-hidden="true" />
                                  </button>
                                </div>
                                <div className="flex flex-wrap items-center gap-1">
                                  {PRESET_TRIAGE_TAGS.filter((t) => !itemTags.includes(t)).map((preset) => (
                                    <button
                                      key={preset}
                                      type="button"
                                      onClick={() => handleCommitTag(item.cve, preset)}
                                      className="px-1.5 py-0.5 rounded bg-dark-surface-container-high border border-dark-outline-variant font-mono text-[10px] text-dark-on-surface-variant hover:text-dark-primary hover:border-dark-primary cursor-pointer"
                                    >
                                      +{preset}
                                    </button>
                                  ))}
                                </div>
                              </div>
                            )}
                          </td>
                          <td className="py-2 px-2.5 whitespace-nowrap">
                            <span
                              className={`px-1.5 py-0.5 rounded-sm font-label text-label-sm ${severityTagClass(
                                item.severity
                              )}`}
                            >
                              {item.severity}
                            </span>
                          </td>
                          <td className="py-2 px-2.5 text-dark-on-surface-variant whitespace-nowrap">
                            {item.vector}
                          </td>
                          <td className="py-2 px-2.5 whitespace-nowrap tabular-nums">
                            <span className="text-dark-on-surface font-medium">{item.cvss}</span>
                            <span className="text-dark-on-surface-variant"> / {item.epss}</span>
                          </td>
                          <td className="py-2 px-2.5 text-right whitespace-nowrap">
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                setSelectedCve(item);
                              }}
                              className={`px-2 py-0.5 rounded font-label text-label-sm cursor-pointer transition-colors ${
                                hasScopeMatch
                                  ? 'bg-dark-error-container/60 border border-dark-error/40 text-dark-on-error-container hover:brightness-110'
                                  : 'bg-dark-surface-container border border-dark-outline-variant text-dark-on-surface-variant hover:border-dark-primary hover:text-dark-primary'
                              }`}
                            >
                              {hasScopeMatch ? `${item.correlatedService} Match` : 'Inspect CVE'}
                            </button>
                          </td>
                        </tr>
                      );
                    })}
                    {filteredCves.length === 0 && (
                      <tr>
                        <td colSpan={5} className="py-6 px-3 text-center font-body text-body-sm text-dark-on-surface-variant">
                          No CVEs match the active triage filters.{' '}
                          <button
                            type="button"
                            onClick={clearAllFilters}
                            className="text-dark-primary hover:underline cursor-pointer"
                          >
                            Reset filters
                          </button>
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* Global Attacker Indicators (IOCs) */}
          {showIocs && (
            <div className={`${showCves ? 'xl:col-span-5' : 'xl:col-span-12'} flex flex-col gap-gutter-xs min-w-0`}>
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-1.5 font-label text-label-md text-dark-on-surface">
                  <AlertTriangle className="w-3.5 h-3.5 text-warning" aria-hidden="true" />
                  <span>Global Attacker Indicators (IOCs)</span>
                </div>
                <span className="font-mono text-mono-sm text-dark-on-surface-variant tabular-nums">
                  {watchlistedIds.length} Watchlisted
                </span>
              </div>

              <div className="rounded bg-dark-surface-container-lowest border border-dark-outline-variant divide-y divide-dark-outline-variant/60">
                {filteredIocs.map((ioc) => {
                  const watchlisted = watchlistedIds.includes(ioc.id);
                  const isCopied = copiedId === ioc.id;
                  const iocSeverity = ioc.severity ?? 'Medium';
                  const iocTags = threatTags[ioc.id] ?? [];
                  const isEditingIocTag = editingTagKey === ioc.id;

                  return (
                    <div
                      key={ioc.id}
                      className="px-gutter-sm py-2 flex flex-col gap-1.5 hover:bg-dark-surface-container/60 transition-colors"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <div className="min-w-0">
                          <div className="flex items-center gap-2">
                            <span
                              className={`px-1.5 py-0.5 rounded-sm font-label text-[10px] shrink-0 ${severityTagClass(
                                iocSeverity
                              )}`}
                            >
                              {iocSeverity}
                            </span>
                            <span className="font-mono text-mono-sm text-dark-primary truncate">
                              {ioc.indicator}
                            </span>
                            <span className="font-label text-label-sm text-dark-on-surface-variant whitespace-nowrap">
                              · {ioc.kind}
                            </span>
                          </div>
                          <div className="font-body text-[11.5px] text-dark-on-surface-variant truncate mt-0.5">
                            {ioc.actor} · {ioc.region} · <span className="tabular-nums">{ioc.confidence}% conf</span> · {ioc.lastSeen}
                          </div>
                        </div>

                        <div className="flex items-center gap-1.5 shrink-0">
                          <button
                            type="button"
                            aria-label={`Add custom tag to ${ioc.indicator}`}
                            onClick={() => handleOpenTagEditor(ioc.id)}
                            className="p-1.5 rounded bg-dark-surface-container border border-dark-outline-variant text-dark-on-surface-variant hover:text-dark-primary hover:border-dark-primary cursor-pointer"
                            title="Add triage tag"
                          >
                            <Tag className="w-3.5 h-3.5" aria-hidden="true" />
                          </button>
                          <button
                            type="button"
                            aria-label={`Copy ${ioc.indicator}`}
                            onClick={() => handleCopyIoc(ioc)}
                            className="p-1.5 rounded bg-dark-surface-container border border-dark-outline-variant text-dark-on-surface-variant hover:text-dark-primary hover:border-dark-primary cursor-pointer"
                          >
                            {isCopied ? (
                              <Check className="w-3.5 h-3.5 text-success" aria-hidden="true" />
                            ) : (
                              <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                            )}
                          </button>
                          <button
                            type="button"
                            onClick={() => handleWatchlistToggle(ioc)}
                            className={`inline-flex items-center gap-1 px-2 py-1 rounded border font-label text-label-sm cursor-pointer whitespace-nowrap transition-colors ${
                              watchlisted
                                ? 'bg-warning-container border-warning/50 text-on-warning-container'
                                : 'bg-dark-surface-container border-dark-outline-variant text-dark-on-surface hover:border-dark-primary'
                            }`}
                          >
                            <Eye className="w-3 h-3" aria-hidden="true" />
                            <span>{watchlisted ? 'Watching' : 'Watch'}</span>
                          </button>
                        </div>
                      </div>

                      {iocTags.length > 0 && (
                        <div className="flex flex-wrap items-center gap-1">
                          {iocTags.map((tag) => (
                            <span
                              key={tag}
                              className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-dark-secondary-container/70 border border-dark-primary/30 font-mono text-[10px] text-dark-on-secondary-container"
                            >
                              <button
                                type="button"
                                onClick={() =>
                                  setSelectedTagFilter((curr) => (curr === tag ? 'All' : tag))
                                }
                                className="hover:underline cursor-pointer"
                              >
                                #{tag}
                              </button>
                              <button
                                type="button"
                                aria-label={`Remove tag ${tag} from ${ioc.indicator}`}
                                onClick={() => removeThreatTag(ioc.id, tag)}
                                className="hover:text-dark-error cursor-pointer"
                              >
                                <X className="w-2.5 h-2.5" aria-hidden="true" />
                              </button>
                            </span>
                          ))}
                        </div>
                      )}

                      {isEditingIocTag && (
                        <div className="p-1.5 rounded bg-dark-surface-container border border-dark-primary/40 flex flex-col gap-1.5">
                          <div className="flex items-center gap-1">
                            <input
                              type="text"
                              autoFocus
                              value={tagDraft}
                              onChange={(e) => setTagDraft(e.target.value)}
                              onKeyDown={(e) => {
                                if (e.key === 'Enter') {
                                  e.preventDefault();
                                  handleCommitTag(ioc.id);
                                } else if (e.key === 'Escape') {
                                  setEditingTagKey(null);
                                }
                              }}
                              placeholder="Custom IOC tag (e.g. block-egress)..."
                              className="flex-1 min-w-[120px] px-2 py-0.5 rounded bg-dark-surface-container-lowest border border-dark-outline-variant font-mono text-[11px] text-dark-on-surface focus:border-dark-primary outline-none"
                            />
                            <button
                              type="button"
                              onClick={() => handleCommitTag(ioc.id)}
                              className="px-2 py-0.5 rounded bg-dark-primary-container text-dark-on-primary-container font-label text-[10px] font-medium cursor-pointer"
                            >
                              Add
                            </button>
                            <button
                              type="button"
                              aria-label="Cancel adding IOC tag"
                              onClick={() => setEditingTagKey(null)}
                              className="p-0.5 rounded text-dark-on-surface-variant hover:text-dark-on-surface cursor-pointer"
                            >
                              <X className="w-3 h-3" aria-hidden="true" />
                            </button>
                          </div>
                          <div className="flex flex-wrap items-center gap-1">
                            {['block-egress', 'siem-hunt', ...PRESET_TRIAGE_TAGS]
                              .filter((t) => !iocTags.includes(t))
                              .slice(0, 5)
                              .map((preset) => (
                                <button
                                  key={preset}
                                  type="button"
                                  onClick={() => handleCommitTag(ioc.id, preset)}
                                  className="px-1.5 py-0.5 rounded bg-dark-surface-container-high border border-dark-outline-variant font-mono text-[10px] text-dark-on-surface-variant hover:text-dark-primary hover:border-dark-primary cursor-pointer"
                                >
                                  +{preset}
                                </button>
                              ))}
                          </div>
                        </div>
                      )}
                    </div>
                  );
                })}
                {filteredIocs.length === 0 && (
                  <div className="py-6 px-3 text-center font-body text-body-sm text-dark-on-surface-variant">
                    No attacker indicators match the active triage filters.{' '}
                    <button
                      type="button"
                      onClick={clearAllFilters}
                      className="text-dark-primary hover:underline cursor-pointer"
                    >
                      Reset filters
                    </button>
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      )}

      {selectedCve && (
        <CveDetailModal
          cve={selectedCve}
          onClose={() => setSelectedCve(null)}
        />
      )}

    </section>
  );
}
