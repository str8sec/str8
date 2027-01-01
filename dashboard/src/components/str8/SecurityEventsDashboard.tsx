'use client';

import React, { useEffect, useMemo, useState } from 'react';
import { WuiIcon } from '../wui/WuiIcon';
import { Str8FilterBar, type Str8QuickFilter } from './Str8FilterBar';
import { ExpandableCard } from './ExpandableCard';
import { FimDashboard } from './FimDashboard';
import {
  AuditTrailPanel,
  CommandQueueHistoryPanel,
  HitlPendingQueuePanel,
  QuarantineVaultPanel,
} from './AuditAndCommandsView';
import { PeriodFilter } from './PeriodFilter';
import { Pagination } from './Pagination';
import { useAuth } from '../AuthContext';
import { WuiCallOut, WuiModal, WuiPanel } from '../wui/WuiPrimitives';
import { copyTextToClipboard } from '@/lib/clipboard';
import {
  formatTimestamp,
  isExternalAgentId,
  isRealFilesystemPath,
  resolveEventSourceLabel,
  severityLevel,
  useEventHistory,
  periodToWindow,
} from '@/lib/fleet';
import { postCommand } from '@/lib/commands';
import type {
  EventHistoryQuery,
  FleetEvent,
  HistorySource,
  PeriodPreset,
  PeriodValue,
} from '@/lib/fleet';

export type SecurityEventsTabId =
  | 'dashboard'
  | 'events'
  | 'fim'
  | 'quarantine'
  | 'commands'
  | 'audit';

interface SecurityEventsDashboardProps {
  onSelectAgent?: (agentId: string) => void;
  /** Buka view Agents (opsional; tombol Explore agent disembunyikan bila tak ada). */
  onOpenAgents?: () => void;
  onRefresh?: () => void;
  initialAgentId?: string;
  initialSeverity?: string[];
  initialTab?: SecurityEventsTabId;
  onTabChange?: (tab: SecurityEventsTabId) => void;
  initialPeriod?: PeriodPreset;
  initialSource?: HistorySource;
  initialQuery?: string;
  initialFilters?: string[];
  /** Naikkan angka ini dari parent setiap navigasi eksplisit agar filter awal selalu diterapkan deterministik. */
  navSeq?: number;
  /** Sembunyikan tab admin (commands & audit) bila dipindahkan ke Settings. */
  hideAdminTabs?: boolean;
}

/** Warna seri untuk donut Top 5, disamakan dengan desain Wazuh. */
const TOP_AGENT_COLORS = ['#D9381E', '#007871', '#006BB4', '#9B51E0', '#E2B93B'];

/** Keliling donut (r=38) pada desain lama. */
const DONUT_CIRCUMFERENCE = 240;

const DEFAULT_PERIOD_VALUE: PeriodValue = { preset: '7d', since: null, until: null };

function getMitreBadge(ruleId: string, description: string) {
  const d = description.toLowerCase();
  const r = ruleId.toLowerCase();
  if (r === '100004' || d.includes('ransomware') || d.includes('canary')) {
    return { id: 'T1486', name: 'Ransomware' };
  }
  if (r === '100003' || r === '100005' || d.includes('double extension') || d.includes('masquerading')) {
    return { id: 'T1036.007', name: 'Masquerading' };
  }
  if (r === '100002' || r === '100001' || d.includes('phishing')) {
    return { id: 'T1566.002', name: 'Phishing' };
  }
  if (r === '110039' || r === '110040' || d.includes('shadow') || d.includes('recovery')) {
    return { id: 'T1490', name: 'Inhibit Recovery' };
  }
  if (r === '110041' || r === '110042' || d.includes('currentversion\\run') || d.includes('autostart')) {
    return { id: 'T1547.001', name: 'Persistence' };
  }
  if (r === '110043' || r === '110044' || d.includes('schtasks')) {
    return { id: 'T1053.005', name: 'Scheduled Task' };
  }
  if (r.startsWith('1100') || d.includes('powershell') || d.includes('lolbin') || d.includes('cmd.exe')) {
    return { id: 'T1059.001', name: 'Command & Script' };
  }
  if (r === '550' || r === '554' || d.includes('syscheck') || d.includes('file added') || d.includes('checksum')) {
    return { id: 'T1565.001', name: 'FIM / File Mod' };
  }
  return null;
}

export function SecurityEventsDashboard({
  onSelectAgent,
  onOpenAgents,
  onRefresh,
  initialAgentId,
  initialSeverity,
  initialTab,
  onTabChange,
  initialPeriod,
  initialSource,
  initialQuery,
  initialFilters,
  navSeq,
  hideAdminTabs = false,
}: SecurityEventsDashboardProps) {
  const { user } = useAuth();
  const canWrite = user?.role === 'admin' || user?.role === 'analyst';
  const isViewer = user?.role === 'viewer';

  const sanitizeTab = (tab?: SecurityEventsTabId): SecurityEventsTabId => {
    const resolved = tab || 'dashboard';
    if (isViewer && resolved === 'audit') return 'dashboard';
    if (hideAdminTabs && (resolved === 'commands' || resolved === 'audit')) {
      return 'dashboard';
    }
    return resolved;
  };

  const [activeTab, setActiveTab] = useState<SecurityEventsTabId>(() =>
    sanitizeTab(initialTab)
  );
  const selectTab = (tab: SecurityEventsTabId) => {
    const safe = sanitizeTab(tab);
    setActiveTab(safe);
    onTabChange?.(safe);
  };
  const [expandedRow, setExpandedRow] = useState<string | null>(null);
  const [query, setQuery] = useState(() => initialQuery || '');
  const [activeFilters, setActiveFilters] = useState<string[]>(() =>
    initialFilters ? [...initialFilters] : []
  );
  const [agentFilter, setAgentFilter] = useState<string | null>(initialAgentId || null);
  const [selectedSeverities, setSelectedSeverities] = useState<string[]>(
    () => initialSeverity || []
  );
  const [period, setPeriod] = useState<PeriodValue>(() =>
    initialPeriod
      ? { preset: initialPeriod, since: null, until: null }
      : DEFAULT_PERIOD_VALUE
  );
  const [source, setSource] = useState<HistorySource>(initialSource || 'all');
  const [page, setPage] = useState(0);
  const [rowsPerPage, setRowsPerPage] = useState(10);
  /** Status antrean AR per `${rowId}:${action}` agar tiap aksi independen dan bisa retry bila gagal. */
  const [arState, setArState] = useState<Record<string, string>>({});
  /** Modal konfirmasi Active Response in-app. */
  const [confirmAction, setConfirmAction] = useState<{
    rowId: string;
    agentId: string;
    action: 'quarantine' | 'restore' | 'sinkhole';
    target: string;
  } | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [triageFilter, setTriageFilter] = useState<string>('all');
  const [triageOverrides, setTriageOverrides] = useState<
    Record<string, { status: string; note: string; assignee: string }>
  >({});
  const [triageNoteDrafts, setTriageNoteDrafts] = useState<Record<string, string>>({});
  const [triageSavingId, setTriageSavingId] = useState<string | null>(null);
  const [triageError, setTriageError] = useState<string | null>(null);

  const handleCopyValue = async (key: string, val: string) => {
    const ok = await copyTextToClipboard(val);
    if (!ok) return;
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1800);
  };

  // Serialisasi array prop agar tidak memicu reset terus-menerus akibat referensi array baru
  const serializeArray = (arr?: string[]) => (arr ? [...arr].sort().join(',') : '');
  const [prevNavSeq, setPrevNavSeq] = useState(navSeq);
  const [prevSeverityPropKey, setPrevSeverityPropKey] = useState(() => serializeArray(initialSeverity));
  const [prevTabProp, setPrevTabProp] = useState(initialTab);
  const [prevAgentProp, setPrevAgentProp] = useState(initialAgentId);
  const [prevPeriodProp, setPrevPeriodProp] = useState(initialPeriod);
  const [prevSourceProp, setPrevSourceProp] = useState(initialSource);
  const [prevQueryProp, setPrevQueryProp] = useState(initialQuery);
  const [prevFiltersPropKey, setPrevFiltersPropKey] = useState(() => serializeArray(initialFilters));

  const currentSeverityPropKey = serializeArray(initialSeverity);
  const currentFiltersPropKey = serializeArray(initialFilters);

  if (navSeq !== undefined && navSeq !== prevNavSeq) {
    setPrevNavSeq(navSeq);
    setPrevSeverityPropKey(currentSeverityPropKey);
    setPrevTabProp(initialTab);
    setPrevAgentProp(initialAgentId);
    setPrevPeriodProp(initialPeriod);
    setPrevSourceProp(initialSource);
    setPrevQueryProp(initialQuery);
    setPrevFiltersPropKey(currentFiltersPropKey);

    setSelectedSeverities(initialSeverity ? [...initialSeverity] : []);
    setActiveTab(sanitizeTab(initialTab));
    setAgentFilter(initialAgentId || null);
    setPeriod(
      initialPeriod
        ? { preset: initialPeriod, since: null, until: null }
        : DEFAULT_PERIOD_VALUE
    );
    setSource(initialSource || 'all');
    setQuery(initialQuery || '');
    setActiveFilters(initialFilters ? [...initialFilters] : []);
    setPage(0);
  } else if (navSeq === undefined) {
    if (currentSeverityPropKey !== prevSeverityPropKey) {
      setPrevSeverityPropKey(currentSeverityPropKey);
      setSelectedSeverities(initialSeverity ? [...initialSeverity] : []);
      setPage(0);
    }

    if (initialTab !== prevTabProp) {
      setPrevTabProp(initialTab);
      setActiveTab(sanitizeTab(initialTab));
    }

    if (initialAgentId !== prevAgentProp) {
      setPrevAgentProp(initialAgentId);
      setAgentFilter(initialAgentId || null);
      setPage(0);
    }

    if (initialPeriod !== prevPeriodProp) {
      setPrevPeriodProp(initialPeriod);
      setPeriod(
        initialPeriod
          ? { preset: initialPeriod, since: null, until: null }
          : DEFAULT_PERIOD_VALUE
      );
      setPage(0);
    }

    if (initialSource !== prevSourceProp) {
      setPrevSourceProp(initialSource);
      setSource(initialSource || 'all');
      setPage(0);
    }

    if (initialQuery !== prevQueryProp) {
      setPrevQueryProp(initialQuery);
      setQuery(initialQuery || '');
      setPage(0);
    }

    if (currentFiltersPropKey !== prevFiltersPropKey) {
      setPrevFiltersPropKey(currentFiltersPropKey);
      setActiveFilters(initialFilters ? [...initialFilters] : []);
      setPage(0);
    }
  }

  // Fallback otomatis bila viewer membuka ?tab=audit atau admin tab disembunyikan
  const safeActiveTab = sanitizeTab(activeTab);
  if (safeActiveTab !== activeTab) {
    setActiveTab(safeActiveTab);
  }

  useEffect(() => {
    if (
      (isViewer && initialTab === 'audit') ||
      (hideAdminTabs && (initialTab === 'commands' || initialTab === 'audit'))
    ) {
      onTabChange?.('dashboard');
    }
  }, [isViewer, hideAdminTabs, initialTab, onTabChange]);

  const timeWindow = useMemo(() => periodToWindow(period), [period]);
  const tokens = useMemo(
    () => [query, ...activeFilters].map((t) => t.trim()).filter(Boolean),
    [query, activeFilters]
  );

  const isAllRows = rowsPerPage <= 0;

  const historyQuery = useMemo<EventHistoryQuery>(
    () => ({
      since: timeWindow.since,
      until: timeWindow.until,
      q: tokens,
      severity: selectedSeverities.length ? selectedSeverities : undefined,
      agentId: agentFilter || undefined,
      source,
      triage: triageFilter !== 'all' ? triageFilter : undefined,
      limit: isAllRows ? 500 : rowsPerPage,
      offset: isAllRows ? 0 : page * rowsPerPage,
    }),
    [
      timeWindow.since,
      timeWindow.until,
      tokens,
      selectedSeverities,
      agentFilter,
      source,
      triageFilter,
      isAllRows,
      rowsPerPage,
      page,
    ]
  );

  const {
    events: historyEvents,
    stats: historyStats,
    total,
    loading,
    error,
    indexerOk,
    indexerMatched,
    sources,
    refresh: refreshHistory,
  } = useEventHistory(historyQuery, 20000);

  const updateAlertTriage = async (eventKey: string, status: string, note?: string) => {
    setTriageSavingId(eventKey);
    setTriageError(null);
    const assignee = user?.email || user?.username || '';
    const finalNote = note ?? triageNoteDrafts[eventKey] ?? '';
    try {
      const res = await fetch('/api/triage', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          event_key: eventKey,
          status,
          note: finalNote,
          assignee,
        }),
      });
      if (!res.ok) {
        const errData = await res.json().catch(() => null);
        setTriageError(
          (errData && errData.error) || `Could not save the triage status (HTTP ${res.status})`
        );
        return;
      }
      setTriageOverrides((prev) => ({
        ...prev,
        [eventKey]: {
          status,
          note: finalNote,
          assignee: assignee || 'analyst',
        },
      }));
      await Promise.resolve(refreshHistory());
      setTriageOverrides((prev) => {
        if (!(eventKey in prev)) return prev;
        const next = { ...prev };
        delete next[eventKey];
        return next;
      });
    } catch (err: unknown) {
      setTriageError(
        err instanceof Error
          ? `Could not save the triage status: ${err.message}`
          : 'Could not reach the server while saving the triage status.'
      );
    } finally {
      setTriageSavingId(null);
    }
  };

  /** Pemilihan filter keparahan: saat tab eksplisit diberikan (drill-down KPI/donut), selalu aktifkan target. */
  const handleSelectSeverityFilter = (sevs: string[], tab?: 'dashboard' | 'events') => {
    if (tab) {
      setSelectedSeverities(sevs);
      selectTab(tab);
      setPage(0);
      return;
    }
    const currentKey = [...selectedSeverities].sort().join(',');
    const targetKey = [...sevs].sort().join(',');
    if (currentKey === targetKey && sevs.length > 0) {
      setSelectedSeverities([]);
    } else {
      setSelectedSeverities(sevs);
    }
    setPage(0);
  };

  /** Toggle satu nilai severity dari popover + Add filter. */
  const toggleSingleSeverity = (sevKey: string) => {
    setSelectedSeverities((prev) =>
      prev.includes(sevKey) ? prev.filter((s) => s !== sevKey) : [...prev, sevKey]
    );
    setPage(0);
  };

  const quickFilters = useMemo<Str8QuickFilter[]>(
    () => [
      {
        label: 'CRITICAL',
        group: 'Severity',
        active: selectedSeverities.includes('CRITICAL'),
        onToggle: () => toggleSingleSeverity('CRITICAL'),
      },
      {
        label: 'HIGH',
        group: 'Severity',
        active: selectedSeverities.includes('HIGH'),
        onToggle: () => toggleSingleSeverity('HIGH'),
      },
      {
        label: 'MEDIUM',
        group: 'Severity',
        active: selectedSeverities.includes('MEDIUM'),
        onToggle: () => toggleSingleSeverity('MEDIUM'),
      },
      {
        label: 'LOW / INFO',
        group: 'Severity',
        active: selectedSeverities.includes('INFO'),
        onToggle: () => toggleSingleSeverity('INFO'),
      },
      {
        label: 'Open',
        group: 'Triage',
        active: triageFilter === 'new',
        onToggle: () => {
          setTriageFilter((cur) => (cur === 'new' ? 'all' : 'new'));
          setPage(0);
        },
      },
      {
        label: 'Investigating',
        group: 'Triage',
        active: triageFilter === 'investigating',
        onToggle: () => {
          setTriageFilter((cur) => (cur === 'investigating' ? 'all' : 'investigating'));
          setPage(0);
        },
      },
      {
        label: 'Resolved',
        group: 'Triage',
        active: triageFilter === 'resolved',
        onToggle: () => {
          setTriageFilter((cur) => (cur === 'resolved' ? 'all' : 'resolved'));
          setPage(0);
        },
      },
      {
        label: 'False Positive',
        group: 'Triage',
        active: triageFilter === 'false_positive',
        onToggle: () => {
          setTriageFilter((cur) => (cur === 'false_positive' ? 'all' : 'false_positive'));
          setPage(0);
        },
      },
    ],
    [selectedSeverities, triageFilter]
  );

  /** Terima search + chip filter dari Str8FilterBar, reset ke halaman 1. */
  const handleSearch = (q: string, filters: string[]) => {
    setQuery(q);
    setActiveFilters(filters);
    setPage(0);
  };

  const handlePeriod = (value: PeriodValue) => {
    setPeriod(value);
    setPage(0);
  };

  const handleSource = (value: HistorySource) => {
    setSource(value);
    setPage(0);
  };

  const refresh = () => {
    refreshHistory();
    onRefresh?.();
  };

  const pageCount = isAllRows ? 1 : Math.max(1, Math.ceil(total / rowsPerPage));
  const safePage = isAllRows ? 0 : loading ? page : Math.min(page, pageCount - 1);

  // Riwayat (sudah terfilter + terpaginasi di server) -> baris tabel events.
  const visibleAlerts = useMemo(
    () =>
      historyEvents
        .map((e: FleetEvent) => {
          const rowId = e.id || JSON.stringify([e.ts, e.agent_id, e.hash, e.path, e.url]);
          const ov = triageOverrides[rowId];
          return {
            id: rowId,
            time: formatTimestamp(e.ts),
            agentId: e.agent_id || '-',
            agentName: e.agent || '-',
            hash: e.hash || '',
            rawPath: e.path && e.path !== '-' ? e.path : '',
            rawUrl: e.url || '',
            commandLine: e.command_line || '',
            parentImage: e.parent_image || '',
            parentCommandLine: e.parent_command_line || '',
            source: e.source || 'soar',
            description: e.ai
              ? `${e.path || '-'} - ${e.ai}`
              : e.rule_desc || e.path || e.status || '-',
            level: e.rule_level ?? severityLevel(e.severity),
            ruleId: e.rule_id || (e.severity || 'INFO').toUpperCase(),
            severity: (e.severity || 'INFO').toUpperCase(),
            triageStatus: ov?.status || e.triage_status || 'new',
            triageAssignee: ov?.assignee || e.triage_assignee || '',
            triageNote: ov?.note ?? e.triage_note ?? '',
          };
        })
        .filter((r) => triageFilter === 'all' || r.triageStatus === triageFilter),
    [historyEvents, triageOverrides, triageFilter]
  );

  /** Unduh event yang tampil (halaman + filter aktif) sebagai CSV. */
  const exportCsv = () => {
    // Cegah formula injection di Excel/Sheets untuk sel yang diawali = + - @.
    const cell = (v: string | number) => {
      let s = String(v).replace(/"/g, '""');
      if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
      return `"${s}"`;
    };
    const header = ['time', 'agent_id', 'agent_name', 'hash', 'description', 'level', 'rule', 'source'];
    const lines = visibleAlerts.map((r) =>
      [r.time, r.agentId, r.agentName, r.hash, r.description, r.level, r.ruleId, r.source]
        .map(cell)
        .join(',')
    );
    const csv = [header.join(','), ...lines].join('\n');
    const blob = new Blob([csv], { type: 'text/csv' });
    const url = URL.createObjectURL(blob);
    const el = document.createElement('a');
    el.href = url;
    el.download = 'security-events.csv';
    el.click();
    URL.revokeObjectURL(url);
  };

  /** Extract domain dari URL event phishing (untuk sinkhole). */
  function domainOf(url: string): string {
    try {
      const h = new URL(url).hostname;
      if (h && /^[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/.test(h)) return h;
    } catch {}
    const m = url.match(/https?:\/\/([^/:?\s#]+)/i);
    return m ? m[1] : '';
  }

  /** Buka dialog konfirmasi Active Response. */
  function queueCommand(
    rowId: string,
    agentId: string,
    action: 'quarantine' | 'restore' | 'sinkhole',
    target: string
  ) {
    setConfirmAction({ rowId, agentId, action, target });
  }

  /** Antrekan perintah ke agent via fleet-monitor setelah dikonfirmasi pengguna. */
  async function executeQueuedCommand(
    rowId: string,
    agentId: string,
    action: 'quarantine' | 'restore' | 'sinkhole',
    target: string
  ) {
    const stateKey = `${rowId}:${action}`;
    setConfirmAction(null);
    setArState((s) => ({ ...s, [stateKey]: 'sending...' }));
    try {
      const r = await postCommand({ agent_id: agentId, action, target });
      const j = await r.json().catch(() => ({}));
      setArState((s) => ({
        ...s,
        [stateKey]: r.ok && j.status === 'queued' ? 'queued' : `failed: ${j.error || r.status}`,
      }));
    } catch {
      setArState((s) => ({ ...s, [stateKey]: 'failed: network' }));
    }
  }

  const sev = historyStats.severity;
  const statsTotal =
    sev.CRITICAL + sev.HIGH + sev.MEDIUM + sev.UNVERIFIED + sev.INFO;
  const topAgents = historyStats.top_agents.map((a) => [a.key, a.count] as [string, number]);
  const topPaths = historyStats.top_paths.map((p) => [p.key, p.count] as [string, number]);
  const topPathTotal = topPaths.reduce((sum, [, n]) => sum + n, 0) || 1;
  const topPathArcs = topPaths.map(([, n]) => Math.round((n / topPathTotal) * DONUT_CIRCUMFERENCE));
  const topTotal = topAgents.reduce((sum, [, n]) => sum + n, 0) || 1;
  const topArcs = topAgents.map(([, n]) => Math.round((n / topTotal) * DONUT_CIRCUMFERENCE));
  const dailyHits = historyStats.daily.slice(-30).map((d) => ({
    label: d.date.slice(5),
    count: d.count,
  }));
  const dailyMax = Math.max(1, ...dailyHits.map((d) => d.count));

  return (
    <div className="space-y-4">
      {/* Subheader Tabs & Actions */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#D3DAE6] pb-2">
        <div className="flex flex-wrap items-center gap-6 text-[13px]">
          <button
            type="button"
            onClick={() => selectTab('dashboard')}
            className={`pb-2.5 -mb-2 font-medium transition-colors cursor-pointer ${
              activeTab === 'dashboard'
                ? 'border-b-2 border-[#006BB4] text-[#006BB4]'
                : 'text-[#5A626F] hover:text-[#1A1C21]'
            }`}
          >
            Dashboard
          </button>
          <button
            type="button"
            onClick={() => selectTab('events')}
            className={`pb-2.5 -mb-2 font-medium transition-colors cursor-pointer ${
              activeTab === 'events'
                ? 'border-b-2 border-[#006BB4] text-[#006BB4]'
                : 'text-[#5A626F] hover:text-[#1A1C21]'
            }`}
          >
            Events
          </button>
          <button
            type="button"
            onClick={() => selectTab('fim')}
            className={`inline-flex items-center gap-1.5 pb-2.5 -mb-2 font-medium transition-colors cursor-pointer ${
              activeTab === 'fim'
                ? 'border-b-2 border-[#006BB4] text-[#006BB4]'
                : 'text-[#5A626F] hover:text-[#1A1C21]'
            }`}
          >
            <WuiIcon type="document" size="s" />
            <span>File Inventory</span>
          </button>
          <button
            type="button"
            onClick={() => selectTab('quarantine')}
            className={`inline-flex items-center gap-1.5 pb-2.5 -mb-2 font-medium transition-colors cursor-pointer ${
              activeTab === 'quarantine'
                ? 'border-b-2 border-[#006BB4] text-[#006BB4]'
                : 'text-[#5A626F] hover:text-[#1A1C21]'
            }`}
          >
            <WuiIcon type="lock" size="s" />
            <span>Quarantine Vault</span>
          </button>
          {!hideAdminTabs && (
            <button
              type="button"
              onClick={() => selectTab('commands')}
              className={`inline-flex items-center gap-1.5 pb-2.5 -mb-2 font-medium transition-colors cursor-pointer ${
                activeTab === 'commands'
                  ? 'border-b-2 border-[#006BB4] text-[#006BB4]'
                  : 'text-[#5A626F] hover:text-[#1A1C21]'
              }`}
            >
              <WuiIcon type="pulse" size="s" />
              <span>Command Queue &amp; ACK</span>
            </button>
          )}
          {!hideAdminTabs && !isViewer && (
            <button
              type="button"
              onClick={() => selectTab('audit')}
              className={`inline-flex items-center gap-1.5 pb-2.5 -mb-2 font-medium transition-colors cursor-pointer ${
                activeTab === 'audit'
                  ? 'border-b-2 border-[#006BB4] text-[#006BB4]'
                  : 'text-[#5A626F] hover:text-[#1A1C21]'
              }`}
            >
              <WuiIcon type="securityApp" size="s" className="ouiIcon--mono" />
              <span>Audit Trail (SHA-256 Chain)</span>
            </button>
          )}
        </div>

        {(activeTab === 'dashboard' || activeTab === 'events') && (
          <div className="flex items-center gap-4 text-[12px]">
            {onOpenAgents && (
              <button
                onClick={onOpenAgents}
                className="flex items-center gap-1.5 text-[#006BB4] hover:underline font-medium"
              >
                <WuiIcon type="spacesApp" size="s" className="ouiIcon--mono" />
                <span>Explore agent</span>
              </button>
            )}
            <button
              onClick={exportCsv}
              title="Download the events shown as CSV"
              className="flex items-center gap-1.5 text-[#006BB4] hover:underline font-medium"
            >
              <WuiIcon type="reportingApp" size="s" className="ouiIcon--mono" />
              <span>Generate report</span>
            </button>
          </div>
        )}
      </div>

      {activeTab === 'fim' ? (
        <FimDashboard embedded initialAgentId={agentFilter || undefined} />
      ) : activeTab === 'quarantine' ? (
        <WuiPanel title="Quarantine Vault (files isolated now)">
          <QuarantineVaultPanel canWrite={canWrite} />
        </WuiPanel>
      ) : activeTab === 'commands' && !hideAdminTabs ? (
        <WuiPanel title="Persistent Command Queue &amp; Agent Execution ACK History">
          <CommandQueueHistoryPanel />
        </WuiPanel>
      ) : activeTab === 'audit' && !hideAdminTabs && !isViewer ? (
        <AuditTrailPanel />
      ) : (
        <>
          {/* HITL Pending Approval Queue (SOC Dashboard Actionable Banner) */}
          <HitlPendingQueuePanel canWrite={canWrite} onResolved={refresh} />

      {triageError && (
        <WuiCallOut tone="danger" title="Could not update the triage status">
          <div className="flex items-center justify-between gap-2">
            <span>{triageError}</span>
            <button
              type="button"
              onClick={() => setTriageError(null)}
              className="text-[11px] font-medium text-[#BD271E] hover:underline cursor-pointer shrink-0"
            >
              Close
            </button>
          </div>
        </WuiCallOut>
      )}

      {/* Filter and Search Bar */}
      <Str8FilterBar
        onRefresh={refresh}
        onSearch={handleSearch}
        query={query}
        filters={activeFilters}
        quickFilters={quickFilters}
        agentFilter={agentFilter || undefined}
        onClearAgentFilter={() => {
          setAgentFilter(null);
          setPage(0);
        }}
        periodSlot={
          <PeriodFilter
            value={period}
            onChange={handlePeriod}
            source={source}
            onSourceChange={handleSource}
          />
        }
      />

      {/* Status sumber riwayat & filter Triage */}
      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-[#8A94A6] -mt-2">
        <div>
          History: {total.toLocaleString('en-US')} events · str8 pipeline {sources.soar.toLocaleString('en-US')} ·{' '}
          str8 Indexer (soar-indexer-rs) {sources.wazuh.toLocaleString('en-US')}
          {indexerMatched !== null && indexerMatched > sources.wazuh && (
            <span className="text-[#B25E09]">
              {' '}(of {indexerMatched.toLocaleString('en-US')} matching)
            </span>
          )}
          {indexerOk === false && <span className="text-[#BD271E]"> · indexer unreachable</span>}
          {error && <span className="text-[#BD271E]"> · {error}</span>}
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-[#535966] font-medium">Triage:</span>
          {(['all', 'new', 'investigating', 'contained', 'false_positive', 'resolved'] as const).map((st) => (
            <button
              key={st}
              type="button"
              onClick={() => {
                setTriageFilter(st);
                setPage(0);
              }}
              className={`px-2 py-0.5 rounded border text-[10.5px] font-medium transition cursor-pointer ${
                triageFilter === st
                  ? 'bg-[#006BB4] text-white border-[#006BB4]'
                  : 'bg-white text-[#535966] border-[#D3DAE6] hover:bg-[#FAFBFD]'
              }`}
            >
              {st.replace('_', ' ')}
            </button>
          ))}
        </div>
      </div>

      {activeTab === 'dashboard' && (
        <>
          {/* Top 4 Metric KPI Counters (OUI unified strip split by 1px dividers) */}
          <div className="grid grid-cols-2 lg:grid-cols-4 bg-white border border-[#D3DAE6] rounded-[4px] divide-y lg:divide-y-0 lg:divide-x divide-[#E9EDF3] text-center">
            <button
              type="button"
              onClick={() => handleSelectSeverityFilter([], 'events')}
              className="py-3 px-4 hover:bg-[#FAFBFD] transition-colors text-center group cursor-pointer"
              title="Show all security alerts in the Events tab"
            >
              <div className="text-[12px] text-[#535966] font-medium group-hover:text-[#1A1C21]">Total</div>
              <div className="text-[24px] font-semibold text-[#1A1C21] tabular-nums leading-tight mt-1">
                {statsTotal.toLocaleString('en-US')}
              </div>
              <div className="text-[11px] text-[#69707D] group-hover:text-[#006BB4] mt-0.5">
                Open Events tab &rarr;
              </div>
            </button>
            <button
              type="button"
              onClick={() => handleSelectSeverityFilter(['CRITICAL'], 'events')}
              className="py-3 px-4 hover:bg-[#FAFBFD] transition-colors text-center group cursor-pointer"
              title="Show only Critical alerts (Level 12+) in the Events tab"
            >
              <div className="text-[12px] text-[#535966] font-medium group-hover:text-[#BD271E]">Critical alerts (Level 12+)</div>
              <div className="text-[24px] font-semibold text-[#BD271E] tabular-nums leading-tight mt-1">
                {sev.CRITICAL.toLocaleString('en-US')}
              </div>
              <div className="text-[11px] text-[#69707D] group-hover:text-[#BD271E] mt-0.5">
                Filter Critical in Events &rarr;
              </div>
            </button>
            <button
              type="button"
              onClick={() => handleSelectSeverityFilter(['HIGH'], 'events')}
              className="py-3 px-4 hover:bg-[#FAFBFD] transition-colors text-center group cursor-pointer"
              title="Show only High severity threats in the Events tab"
            >
              <div className="text-[12px] text-[#535966] font-medium group-hover:text-[#8A5300]">High severity threats</div>
              <div className="text-[24px] font-semibold text-[#8A5300] tabular-nums leading-tight mt-1">
                {sev.HIGH.toLocaleString('en-US')}
              </div>
              <div className="text-[11px] text-[#69707D] group-hover:text-[#8A5300] mt-0.5">
                Filter High in Events &rarr;
              </div>
            </button>
            <button
              type="button"
              onClick={() => handleSelectSeverityFilter(['MEDIUM'], 'events')}
              className="py-3 px-4 hover:bg-[#FAFBFD] transition-colors text-center group cursor-pointer"
              title="Show only Medium severity events in the Events tab"
            >
              <div className="text-[12px] text-[#535966] font-medium group-hover:text-[#007871]">Medium severity events</div>
              <div className="text-[24px] font-semibold text-[#007871] tabular-nums leading-tight mt-1">
                {sev.MEDIUM.toLocaleString('en-US')}
              </div>
              <div className="text-[11px] text-[#69707D] group-hover:text-[#007871] mt-0.5">
                Filter Medium in Events &rarr;
              </div>
            </button>
          </div>

          {/* Charts Grid */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {/* Card 1: Severity breakdown donut */}
            <ExpandableCard title="Severity breakdown">
              <div className="flex items-center justify-center gap-6 h-56">
                <div className="relative w-40 h-40 flex items-center justify-center">
                  <svg viewBox="0 0 100 100" className="w-full h-full -rotate-90">
                    <circle cx="50" cy="50" r="38" fill="none" stroke="#EBEFF5" strokeWidth="18" />
                    {(() => {
                      const totalSev = sev.CRITICAL + sev.HIGH + sev.MEDIUM + sev.UNVERIFIED || 1;
                      const items = [
                        { label: 'CRITICAL', count: sev.CRITICAL, color: '#BD271E' },
                        { label: 'HIGH', count: sev.HIGH, color: '#D97706' },
                        { label: 'MEDIUM', count: sev.MEDIUM, color: '#F5A623' },
                        { label: 'UNVERIFIED', count: sev.UNVERIFIED, color: '#535966' },
                      ];
                      let offset = 0;
                      const arcs: Array<{ label: string; color: string; len: number; offset: number }> = [];
                      const circum = 238.76;
                      for (const item of items) {
                        const len = (item.count / totalSev) * circum;
                        if (len > 0) arcs.push({ ...item, len, offset });
                        offset += len;
                      }
                      return arcs.map((a) =>
                        a.len >= 1 ? (
                          <circle
                            key={a.label}
                            cx="50"
                            cy="50"
                            r="38"
                            fill="none"
                            stroke={a.color}
                            strokeWidth="18"
                            strokeDasharray={`${a.len} ${circum - a.len}`}
                            strokeDashoffset={`-${a.offset}`}
                          />
                        ) : null
                      );
                    })()}
                  </svg>
                  <div className="absolute inset-0 flex items-center justify-center">
                    <span className="text-[20px] font-bold text-[#1A1C21]">
                      {sev.CRITICAL + sev.HIGH + sev.MEDIUM + sev.UNVERIFIED}
                    </span>
                  </div>
                </div>

                <div className="text-[11px] space-y-1.5 text-[#5A626F]">
                  {[
                    { label: 'CRITICAL', count: sev.CRITICAL, color: '#BD271E' },
                    { label: 'HIGH', count: sev.HIGH, color: '#D97706' },
                    { label: 'MEDIUM', count: sev.MEDIUM, color: '#F5A623' },
                    { label: 'UNVERIFIED', count: sev.UNVERIFIED, color: '#535966' },
                  ].map((s) =>
                    s.count > 0 ? (
                      <button
                        key={s.label}
                        type="button"
                        onClick={() => handleSelectSeverityFilter([s.label], 'events')}
                        className="flex items-center gap-2 hover:opacity-80 transition-opacity cursor-pointer text-left w-full group"
                        title={`Filter ${s.label} in the Events tab`}
                      >
                        <span className="w-2.5 h-2.5 rounded-full shrink-0" style={{ backgroundColor: s.color }} />
                        <span className="group-hover:underline">{s.label}</span>
                        <span className="font-semibold">{s.count}</span>
                        <span className="text-[10px] text-[#8A94A6] ml-auto group-hover:text-[#006BB4]">&rarr;</span>
                      </button>
                    ) : null
                  )}
                </div>
              </div>
            </ExpandableCard>

            {/* Card 2: Top paths */}
            <ExpandableCard title="Top paths">
              <div className="flex items-center justify-center gap-6 h-56">
                <div className="relative w-40 h-40 flex items-center justify-center">
                  <svg viewBox="0 0 100 100" className="w-full h-full -rotate-90">
                    <circle cx="50" cy="50" r="38" fill="none" stroke="#EBEFF5" strokeWidth="18" />
                    {topPathArcs.map((len, i) => {
                      const offset = topPathArcs.slice(0, i).reduce((a, b) => a + b, 0);
                      return len > 0 ? (
                        <circle
                          key={i}
                          cx="50"
                          cy="50"
                          r="38"
                          fill="none"
                          stroke={TOP_AGENT_COLORS[i % TOP_AGENT_COLORS.length]}
                          strokeWidth="18"
                          strokeDasharray={`${len} ${DONUT_CIRCUMFERENCE - len}`}
                          strokeDashoffset={`-${offset}`}
                        />
                      ) : null;
                    })}
                  </svg>
                  <div className="absolute inset-0 flex items-center justify-center">
                    <span className="text-[20px] font-bold text-[#1A1C21]">
                      {topPaths.reduce((s, [, n]) => s + n, 0)}
                    </span>
                  </div>
                </div>

                <div className="text-[11px] space-y-1 text-[#5A626F] overflow-y-auto max-h-48 pr-2">
                  {topPaths.length ? (
                    topPaths.map(([path, n], i) => (
                      <div key={path} className="flex items-center gap-2">
                        <span
                          className="w-2.5 h-2.5 rounded-full shrink-0"
                          style={{ backgroundColor: TOP_AGENT_COLORS[i % TOP_AGENT_COLORS.length] }}
                        ></span>
                        <span className="truncate max-w-[160px] font-mono" title={path}>
                          {path.split(/[/\\]/).pop()}
                        </span>
                        <span className="font-semibold">{n}</span>
                      </div>
                    ))
                  ) : (
                    <span className="text-[#8A94A6]">no events yet</span>
                  )}
                </div>
              </div>
            </ExpandableCard>

            {/* Card 3: Top 5 Agents */}
            <ExpandableCard title="Top 5 agents">
              <div className="flex items-center justify-center gap-6 h-56">
                <div className="relative w-40 h-40 flex items-center justify-center">
                  <svg viewBox="0 0 100 100" className="w-full h-full -rotate-90">
                    <circle cx="50" cy="50" r="38" fill="none" stroke="#EBEFF5" strokeWidth="18" />
                    {topArcs.map((len, i) => {
                      const offset = topArcs.slice(0, i).reduce((a, b) => a + b, 0);
                      return (
                        <circle
                          key={i}
                          cx="50"
                          cy="50"
                          r="38"
                          fill="none"
                          stroke={TOP_AGENT_COLORS[i % TOP_AGENT_COLORS.length]}
                          strokeWidth="18"
                          strokeDasharray={`${len} ${DONUT_CIRCUMFERENCE - len}`}
                          strokeDashoffset={`-${offset}`}
                        />
                      );
                    })}
                  </svg>
                </div>

                <div className="text-[11px] space-y-1.5 text-[#5A626F]">
                  {topAgents.length ? (
                    topAgents.map(([name, count], i) => (
                      <div key={name} className="flex items-center gap-2">
                        <span
                          className="w-2.5 h-2.5 rounded-full"
                          style={{ backgroundColor: TOP_AGENT_COLORS[i % TOP_AGENT_COLORS.length] }}
                        ></span>
                        <span className="truncate max-w-[140px]" title={name}>{name}</span>
                        <span className="font-semibold">{count}</span>
                      </div>
                    ))
                  ) : (
                    <span className="text-[#8A94A6]">no events yet</span>
                  )}
                </div>
              </div>
            </ExpandableCard>

            {/* Card 4: Alerts evolution (histogram per hari, mengikuti rentang) */}
            <ExpandableCard title="Alerts evolution">
              <div className="flex items-center justify-between gap-4 h-56">
                <div className="flex-1 h-full flex flex-col justify-end">
                  <div className="h-44 flex items-end justify-between gap-1 border-b border-[#D3DAE6] pb-1">
                    {dailyHits.length ? (
                      dailyHits.map((d) => (
                        <div
                          key={d.label}
                          className="flex-1 flex flex-col justify-end items-center h-full"
                          title={`${d.label}: ${d.count} event`}
                        >
                          <div
                            style={{
                              height: `${Math.round((d.count / dailyMax) * 100)}%`,
                              minHeight: d.count > 0 ? 4 : 0,
                            }}
                            className="bg-[#006BB4] w-full"
                          ></div>
                        </div>
                      ))
                    ) : (
                      <span className="text-[11px] text-[#8A94A6] self-center">no events yet</span>
                    )}
                  </div>
                  {dailyHits.length > 0 && (
                    <div className="flex justify-between text-[10px] text-[#8A94A6] mt-2">
                      <span>{dailyHits[0]?.label}</span>
                      <span>{dailyHits[Math.floor(dailyHits.length / 2)]?.label}</span>
                      <span>{dailyHits[dailyHits.length - 1]?.label}</span>
                    </div>
                  )}
                </div>
              </div>
            </ExpandableCard>
          </div>
        </>
      )}

      {/* Quick Severity Filter Bar & Active Filter Chips */}
      {(() => {
        const isAll = selectedSeverities.length === 0;
        const isCritAndHigh =
          selectedSeverities.length === 2 &&
          selectedSeverities.includes('CRITICAL') &&
          selectedSeverities.includes('HIGH');
        const isCritOnly =
          selectedSeverities.length === 1 && selectedSeverities.includes('CRITICAL');
        const isHighOnly =
          selectedSeverities.length === 1 && selectedSeverities.includes('HIGH');
        const isMedOnly =
          selectedSeverities.length === 1 && selectedSeverities.includes('MEDIUM');

        return (
          <div className="bg-white border border-[#D3DAE6] rounded-[4px] px-3 py-2 flex flex-wrap items-center justify-between gap-3 text-[12px]">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-[12px] font-medium text-[#535966] mr-1">
                Severity:
              </span>

              <div className="inline-flex rounded-[4px] border border-[#D3DAE6] bg-[#FAFBFD] p-0.5 gap-0.5">
                <button
                  type="button"
                  onClick={() => handleSelectSeverityFilter([])}
                  className={`px-2.5 py-1 rounded-[3px] text-[12px] font-medium transition-colors cursor-pointer ${
                    isAll
                      ? 'bg-white text-[#1A1C21] font-semibold border border-[#D3DAE6]'
                      : 'text-[#535966] hover:text-[#1A1C21] hover:bg-white/60'
                  }`}
                >
                  All ({statsTotal.toLocaleString('en-US')})
                </button>

                <button
                  type="button"
                  onClick={() => handleSelectSeverityFilter(['CRITICAL', 'HIGH'])}
                  className={`px-2.5 py-1 rounded-[3px] text-[12px] font-medium transition-colors cursor-pointer flex items-center gap-1.5 ${
                    isCritAndHigh
                      ? 'bg-white text-[#BD271E] font-semibold border border-[#F5C2C0]'
                      : 'text-[#535966] hover:text-[#BD271E] hover:bg-white/60'
                  }`}
                  title="Filter Critical & High"
                >
                  <span>Crit+High</span>
                  <span className="tabular-nums text-[11px] text-[#69707D]">({sev.CRITICAL + sev.HIGH})</span>
                </button>

                <button
                  type="button"
                  onClick={() => handleSelectSeverityFilter(['CRITICAL'])}
                  className={`px-2.5 py-1 rounded-[3px] text-[12px] font-medium transition-colors cursor-pointer flex items-center gap-1.5 ${
                    isCritOnly
                      ? 'bg-white text-[#BD271E] font-semibold border border-[#F5C2C0]'
                      : 'text-[#535966] hover:text-[#BD271E] hover:bg-white/60'
                  }`}
                  title="Filter Critical only"
                >
                  <span>Critical</span>
                  <span className="tabular-nums text-[11px] text-[#69707D]">({sev.CRITICAL})</span>
                </button>

                <button
                  type="button"
                  onClick={() => handleSelectSeverityFilter(['HIGH'])}
                  className={`px-2.5 py-1 rounded-[3px] text-[12px] font-medium transition-colors cursor-pointer flex items-center gap-1.5 ${
                    isHighOnly
                      ? 'bg-white text-[#8A5300] font-semibold border border-[#F5D9A8]'
                      : 'text-[#535966] hover:text-[#8A5300] hover:bg-white/60'
                  }`}
                  title="Filter High only"
                >
                  <span>High</span>
                  <span className="tabular-nums text-[11px] text-[#69707D]">({sev.HIGH})</span>
                </button>

                <button
                  type="button"
                  onClick={() => handleSelectSeverityFilter(['MEDIUM'])}
                  className={`px-2.5 py-1 rounded-[3px] text-[12px] font-medium transition-colors cursor-pointer flex items-center gap-1.5 ${
                    isMedOnly
                      ? 'bg-white text-[#007871] font-semibold border border-[#B3DCD9]'
                      : 'text-[#535966] hover:text-[#007871] hover:bg-white/60'
                  }`}
                  title="Filter Medium only"
                >
                  <span>Medium</span>
                  <span className="tabular-nums text-[11px] text-[#69707D]">({sev.MEDIUM})</span>
                </button>
              </div>
            </div>

            {selectedSeverities.length > 0 && (
              <div className="flex items-center gap-2">
                <span className="text-[11px] text-[#5A626F]">
                  Filtered: <span className="font-mono font-semibold text-[#1A1C21]">{total}</span>{' '}
                  {total === 1 ? 'event' : 'events'}
                </span>
                <button
                  type="button"
                  onClick={() => handleSelectSeverityFilter([])}
                  className="inline-flex items-center gap-1 text-[11px] text-[#BD271E] hover:text-[#9E1F18] font-medium border border-[#F5C2C0] bg-white hover:bg-[#FDF3F2] px-2 py-0.5 rounded cursor-pointer transition-colors"
                  title="Reset the severity filter"
                >
                  <WuiIcon type="cross" size="xs" />
                  <span>Reset</span>
                </button>
              </div>
            )}
          </div>
        );
      })()}

      {/* Security Alerts Data Table Card */}
      <ExpandableCard title="Security Alerts">
        <div className="overflow-x-auto border border-[#EBEFF5] rounded">
          <table className="w-full text-left border-collapse text-[12px]">
            <thead>
              <tr className="bg-[#FAFBFD] border-b border-[#D3DAE6] text-[#5A626F] font-semibold select-none">
                <th className="py-2.5 px-1.5 w-7"></th>
                <th className="py-2.5 px-2 whitespace-nowrap">Time ↓</th>
                <th className="py-2.5 px-2 whitespace-nowrap">Source</th>
                <th className="py-2.5 px-2 whitespace-nowrap">Agent ID</th>
                <th className="py-2.5 px-2 whitespace-nowrap">Agent name</th>
                <th className="py-2.5 px-2 whitespace-nowrap">Hash (VT)</th>
                <th className="py-2.5 px-2 whitespace-nowrap">Rule / MITRE</th>
                <th className="py-2.5 px-2">Description</th>
                <th className="py-2.5 px-2 whitespace-nowrap">Triage status</th>
                <th className="py-2.5 px-2 text-center whitespace-nowrap">Level</th>
                <th className="py-2.5 px-2 text-right whitespace-nowrap">Severity</th>
                <th className="py-2.5 px-2.5 text-right whitespace-nowrap sticky right-0 bg-[#FAFBFD]">
                  Actions
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#EBEFF5]">
              {!visibleAlerts.length && (
                <tr>
                  <td colSpan={12} className="py-8 text-center text-[#8A94A6]">
                    {loading ? (
                      'loading history…'
                    ) : (
                      <div className="space-y-1">
                        <div>
                          {tokens.length
                            ? `no events match "${tokens.join(' + ')}"${
                                selectedSeverities.length
                                  ? ` with severity ${selectedSeverities.join(', ')}`
                                  : ''
                              }`
                            : selectedSeverities.length
                            ? `no events with severity ${selectedSeverities.join(', ')} in this period`
                            : 'no events in this period'}
                        </div>
                        {selectedSeverities.length > 0 && (
                          <div>
                            <button
                              type="button"
                              onClick={() => handleSelectSeverityFilter([])}
                              className="text-[11px] text-[#006BB4] hover:underline font-medium cursor-pointer"
                            >
                              Reset the severity filter &rarr;
                            </button>
                          </div>
                        )}
                      </div>
                    )}
                  </td>
                </tr>
              )}
              {visibleAlerts.map((row) => {
                const isExpanded = expandedRow === row.id;
                const mitre = getMitreBadge(row.ruleId, row.description);
                return (
                  <React.Fragment key={row.id}>
                    <tr className="group hover:bg-[#FAFBFD] transition-colors">
                      <td className="py-2 px-1.5 text-center">
                        <button
                          type="button"
                          aria-label={isExpanded ? 'Close alert details' : 'Open alert details'}
                          onClick={() => setExpandedRow(isExpanded ? null : row.id)}
                          className="text-[#5A626F] hover:text-[#1A1C21]"
                        >
                          {isExpanded ? (
                            <WuiIcon type="arrowDown" size="s" />
                          ) : (
                            <WuiIcon type="arrowRight" size="s" />
                          )}
                        </button>
                      </td>
                      <td className="py-2 px-2 text-[#5A626F] whitespace-nowrap">{row.time}</td>
                      <td className="py-2 px-2 text-[11px] font-medium whitespace-nowrap">
                        {(() => {
                          const sourceLabel = resolveEventSourceLabel({
                            source: row.source,
                            agentId: row.agentId,
                            ruleId: row.ruleId,
                          });
                          const isExternalSource =
                            sourceLabel !== 'str8' && sourceLabel !== 'Wazuh';
                          return (
                            <span
                              className={
                                isExternalSource
                                  ? 'inline-block px-1.5 py-0.5 rounded-[3px] border border-[#D3DAE6] bg-[#FAFBFD] text-[#1A1C21] font-mono text-[10.5px]'
                                  : 'text-[#5A626F]'
                              }
                            >
                              {sourceLabel}
                            </span>
                          );
                        })()}
                      </td>
                      <td className="py-2 px-2 font-medium whitespace-nowrap">
                        {row.agentId === '-' ? (
                          <span className="text-[#8A94A6]">-</span>
                        ) : isExternalAgentId(row.agentId) ? (
                          <span
                            className="font-mono text-[11px] text-[#5A626F]"
                            title="External ingested source (no managed str8 endpoint)"
                          >
                            {row.agentId}
                          </span>
                        ) : (
                          <button
                            type="button"
                            onClick={() => onSelectAgent?.(row.agentId)}
                            className="text-[#006BB4] hover:underline cursor-pointer"
                          >
                            {row.agentId}
                          </button>
                        )}
                      </td>
                      <td className="py-2 px-2 text-[#1A1C21] font-medium max-w-[120px]">
                        <span className="block truncate" title={row.agentName}>
                          {row.agentName}
                        </span>
                      </td>
                      <td className="py-2 px-2 text-[#006BB4] font-mono text-[12px] whitespace-nowrap">
                        {row.hash ? (
                          <a
                            href={`https://www.virustotal.com/gui/file/${encodeURIComponent(row.hash)}`}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="hover:underline"
                            title={row.hash}
                          >
                            {row.hash.slice(0, 10)}...
                          </a>
                        ) : (
                          '-'
                        )}
                      </td>
                      <td className="py-2 px-2 font-mono text-[11px] font-semibold text-[#5A626F] whitespace-nowrap">
                        <span
                          title={
                            mitre
                              ? `${mitre.id} - ${mitre.name} (rule ${row.ruleId})`
                              : row.ruleId
                          }
                        >
                          {mitre ? mitre.id : row.ruleId || '-'}
                        </span>
                      </td>
                      <td className="py-2 px-2 text-[#1A1C21] max-w-[200px] xl:max-w-[260px] 2xl:max-w-[340px]">
                        <span className="block truncate" title={row.description}>
                          {row.description}
                        </span>
                      </td>
                      <td className="py-2 px-2 whitespace-nowrap">
                        <span
                          className={`text-[11px] uppercase ${
                            row.triageStatus === 'contained' || row.triageStatus === 'resolved'
                              ? 'text-[#017D73] font-semibold'
                              : row.triageStatus === 'investigating'
                              ? 'text-[#B25E09] font-semibold'
                              : row.triageStatus === 'false_positive'
                              ? 'text-[#535966] font-medium'
                              : 'text-[#8A94A6] font-medium'
                          }`}
                        >
                          {(row.triageStatus || 'new').replace('_', ' ')}
                        </span>
                      </td>
                      <td className="py-2 px-2 text-center">
                        <span
                          className={`text-[12px] font-semibold tabular-nums ${
                            row.level >= 12
                              ? 'text-[#BD271E]'
                              : row.level >= 7
                              ? 'text-[#B45309]'
                              : 'text-[#006BB4]'
                          }`}
                        >
                          {row.level}
                        </span>
                      </td>
                      <td className="py-2 px-2 text-right font-medium text-[#5A626F] whitespace-nowrap">
                        {row.severity}
                      </td>
                      <td className="py-2 px-2.5 text-right whitespace-nowrap sticky right-0 bg-white group-hover:bg-[#FAFBFD]">
                        {(() => {
                          const qSt = arState[`${row.id}:quarantine`];
                          const rSt = arState[`${row.id}:restore`];
                          const sSt = arState[`${row.id}:sinkhole`];
                          const statusBadges = [
                            qSt ? `quarantine: ${qSt}` : null,
                            rSt ? `restore: ${rSt}` : null,
                            sSt ? `sinkhole: ${sSt}` : null,
                          ].filter(Boolean) as string[];
                          const hasFailure = [qSt, rSt, sSt].some((s) => s?.startsWith('failed'));
                          const isExternalAgent = isExternalAgentId(row.agentId);
                          const dom = !isExternalAgent && row.rawUrl ? domainOf(row.rawUrl) : '';
                          const isLocalFilePath =
                            !isExternalAgent && isRealFilesystemPath(row.rawPath);
                          const isInfo = row.severity === 'INFO' || row.level <= 3;
                          if (isInfo || !canWrite) {
                            return <span className="text-[#8A94A6]">-</span>;
                          }
                          return (
                            <span className="inline-flex items-center gap-1.5">
                              {isLocalFilePath && (
                                <>
                                  <button
                                    type="button"
                                    disabled={qSt === 'sending...' || row.agentId === '-'}
                                    onClick={() =>
                                      queueCommand(row.id, row.agentId, 'quarantine', row.rawPath)
                                    }
                                    title={
                                      qSt?.startsWith('failed')
                                        ? `Try quarantine again: ${row.rawPath}`
                                        : `Quarantine ${row.rawPath} on agent ${row.agentId}`
                                    }
                                    aria-label={`Quarantine ${row.rawPath} on agent ${row.agentId}`}
                                    className="w-7 h-7 inline-flex items-center justify-center border border-[#D3DAE6] rounded-[4px] bg-white hover:bg-[#FDECEB] text-[#BD271E] transition-colors cursor-pointer disabled:opacity-50"
                                  >
                                    <WuiIcon type="lock" size="s" />
                                  </button>
                                  <button
                                    type="button"
                                    disabled={rSt === 'sending...' || row.agentId === '-'}
                                    onClick={() =>
                                      queueCommand(row.id, row.agentId, 'restore', row.rawPath)
                                    }
                                    title={
                                      rSt?.startsWith('failed')
                                        ? `Try restore again: ${row.rawPath}`
                                        : `Restore ${row.rawPath} from quarantine on agent ${row.agentId}`
                                    }
                                    aria-label={`Restore ${row.rawPath} from quarantine on agent ${row.agentId}`}
                                    className="w-7 h-7 inline-flex items-center justify-center border border-[#D3DAE6] rounded-[4px] bg-white hover:bg-[#EBF5FB] text-[#006BB4] transition-colors cursor-pointer disabled:opacity-50"
                                  >
                                    <WuiIcon type="refresh" size="s" />
                                  </button>
                                </>
                              )}
                              {dom && (
                                <button
                                  type="button"
                                  disabled={sSt === 'sending...' || row.agentId === '-'}
                                  onClick={() => queueCommand(row.id, row.agentId, 'sinkhole', dom)}
                                  title={
                                    sSt?.startsWith('failed')
                                      ? `Try blocking the domain again: ${dom}`
                                      : `Block (sinkhole) domain ${dom} on agent ${row.agentId}`
                                  }
                                  aria-label={`Block (sinkhole) domain ${dom} on agent ${row.agentId}`}
                                  className="w-7 h-7 inline-flex items-center justify-center border border-[#D3DAE6] rounded-[4px] bg-white hover:bg-[#FEF6E8] text-[#B25E09] transition-colors cursor-pointer disabled:opacity-50"
                                >
                                  <WuiIcon type="cross" size="s" />
                                </button>
                              )}
                              {statusBadges.length > 0 && (
                                <span
                                  role="status"
                                  aria-live="polite"
                                  className={`text-[11px] ${
                                    hasFailure ? 'text-[#BD271E]' : 'text-[#5A626F]'
                                  }`}
                                >
                                  {statusBadges.join(' | ')}
                                </span>
                              )}
                              {!isLocalFilePath && !dom && <span className="text-[#8A94A6]">-</span>}
                            </span>
                          );
                        })()}
                      </td>
                    </tr>

                    {/* Expandable row with Kibana-style formatted properties */}
                    {isExpanded && (
                      <tr className="bg-[#FAFBFD]">
                        <td colSpan={12} className="p-3.5">
                          <div className="bg-white border border-[#D3DAE6] rounded-[4px] overflow-hidden">
                            {/* Drawer Header */}
                            <div className="flex flex-wrap items-center justify-between border-b border-[#EBEFF5] px-4 py-2.5 bg-[#FAFBFD]">
                              <div className="flex items-center gap-2">
                                <span className="text-[12px] font-bold text-[#1A1C21]">
                                  Alert Detail
                                </span>
                                <span className="px-1.5 py-0.5 rounded font-mono text-[10px] font-semibold bg-[#EBF5FB] text-[#006BB4]">
                                  rule.id: {row.ruleId}
                                </span>
                                <span
                                  className={`px-1.5 py-0.5 rounded font-mono text-[10px] font-semibold ${
                                    row.level >= 12
                                      ? 'bg-[#FDF3F2] text-[#BD271E]'
                                      : row.level >= 7
                                      ? 'bg-[#FEF6E8] text-[#D97706]'
                                      : 'bg-[#E6F4F3] text-[#007871]'
                                  }`}
                                >
                                  level: {row.level}
                                </span>
                                {mitre && (
                                  <span className="px-1.5 py-0.5 rounded border border-[#D3DAE6] bg-[#FAFBFD] font-mono text-[10px] font-semibold text-[#5A626F]">
                                    {mitre.id} · {mitre.name}
                                  </span>
                                )}
                              </div>

                              {row.hash && row.severity !== 'INFO' && row.level > 3 && (
                                <div className="flex items-center gap-3 text-[11px]">
                                  <span className="text-[#8A94A6]">IoC Lookup:</span>
                                  <a
                                    href={`https://www.virustotal.com/gui/file/${encodeURIComponent(row.hash)}`}
                                    target="_blank"
                                    rel="noopener noreferrer"
                                    className="text-[#006BB4] hover:underline flex items-center gap-1 font-medium"
                                  >
                                    VirusTotal <WuiIcon type="popout" size="xs" />
                                  </a>
                                  <span className="text-[#D3DAE6]">·</span>
                                  <a
                                    href={`https://bazaar.abuse.ch/sample/${encodeURIComponent(row.hash)}/`}
                                    target="_blank"
                                    rel="noopener noreferrer"
                                    className="text-[#006BB4] hover:underline flex items-center gap-1 font-medium"
                                  >
                                    MalwareBazaar <WuiIcon type="popout" size="xs" />
                                  </a>
                                  <span className="text-[#D3DAE6]">·</span>
                                  <a
                                    href={`https://otx.alienvault.com/indicator/file/${encodeURIComponent(row.hash)}`}
                                    target="_blank"
                                    rel="noopener noreferrer"
                                    className="text-[#006BB4] hover:underline flex items-center gap-1 font-medium"
                                  >
                                    AlienVault <WuiIcon type="popout" size="xs" />
                                  </a>
                                </div>
                              )}
                            </div>

                            {/* Triage Lifecycle Bar */}
                            <div className="px-4 py-2.5 bg-[#F8FAFC] border-b border-[#EBEFF5] flex flex-wrap items-center justify-between gap-2 text-[11.5px]">
                              <div className="flex flex-wrap items-center gap-2">
                                <span className="font-semibold text-[#1A1C21]">Incident triage status:</span>
                                {(['new', 'investigating', 'contained', 'false_positive', 'resolved'] as const).map((st) => (
                                  <button
                                    key={st}
                                    type="button"
                                    disabled={!canWrite || triageSavingId === row.id}
                                    onClick={() => updateAlertTriage(row.id, st)}
                                    className={`px-2 py-0.5 rounded border text-[10.5px] font-semibold uppercase transition cursor-pointer disabled:opacity-50 ${
                                      row.triageStatus === st
                                        ? 'bg-[#006BB4] text-white border-[#006BB4]'
                                        : 'bg-white text-[#535966] border-[#D3DAE6] hover:bg-[#FAFBFD]'
                                    }`}
                                  >
                                    {st.replace('_', ' ')}
                                  </button>
                                ))}
                                {row.triageAssignee && (
                                  <span className="text-[11px] text-[#535966] font-mono">
                                    · PIC: {row.triageAssignee}
                                  </span>
                                )}
                              </div>
                              {canWrite && (
                                <div className="flex items-center gap-1.5">
                                  <input
                                    value={triageNoteDrafts[row.id] ?? row.triageNote}
                                    onChange={(e) =>
                                      setTriageNoteDrafts((prev) => ({ ...prev, [row.id]: e.target.value }))
                                    }
                                    placeholder="SOC analyst note..."
                                    className="px-2 py-1 rounded border border-[#D3DAE6] bg-white text-[11px] w-56"
                                  />
                                  <button
                                    type="button"
                                    disabled={triageSavingId === row.id}
                                    onClick={() =>
                                      updateAlertTriage(
                                        row.id,
                                        row.triageStatus || 'investigating',
                                        triageNoteDrafts[row.id] ?? row.triageNote
                                      )
                                    }
                                    className="px-2.5 py-1 rounded bg-[#006BB4] text-white text-[11px] font-medium hover:bg-[#00538C] cursor-pointer disabled:opacity-50"
                                  >
                                    Save note
                                  </button>
                                </div>
                              )}
                            </div>

                            {/* Formatted Properties Table */}
                            <div className="divide-y divide-[#EBEFF5] text-[11px] font-mono">
                              {[
                                { key: '@timestamp', val: row.time },
                                { key: 'agent.id', val: row.agentId },
                                { key: 'agent.name', val: row.agentName },
                                { key: 'rule.id', val: String(row.ruleId) },
                                { key: 'rule.level', val: String(row.level) },
                                { key: 'rule.description', val: row.description },
                                { key: 'file.path', val: row.rawPath || '-' },
                                ...(row.commandLine ? [{ key: 'process.command_line', val: row.commandLine }] : []),
                                ...(row.parentImage ? [{ key: 'process.parent.image', val: row.parentImage }] : []),
                                ...(row.parentCommandLine ? [{ key: 'process.parent.command_line', val: row.parentCommandLine }] : []),
                                { key: 'network.url', val: row.rawUrl || '-' },
                                { key: 'hash.sha256', val: row.hash || '-' },
                                {
                                  key: 'telemetry.source',
                                  val:
                                    row.source === 'wazuh'
                                      ? 'str8-indexer'
                                      : row.source === 'soar'
                                        ? 'soar-agent pipeline'
                                        : resolveEventSourceLabel({
                                            source: row.source,
                                            agentId: row.agentId,
                                            ruleId: row.ruleId,
                                          }),
                                },
                              ].map(({ key, val }) => (
                                <div key={key} className="flex items-center px-4 py-1.5 hover:bg-[#FAFBFD] group">
                                  <div className="w-48 text-[#5A626F] shrink-0 font-medium">{key}</div>
                                  <div className="flex-1 text-[#1A1C21] break-all select-all">{val}</div>
                                  {val !== '-' && (
                                    <button
                                      type="button"
                                      onClick={() => handleCopyValue(key, val)}
                                      className="opacity-0 group-hover:opacity-100 text-[#8A94A6] hover:text-[#006BB4] transition p-1"
                                      title={`Copy ${key}`}
                                    >
                                      {copiedKey === key ? (
                                        <WuiIcon type="check" size="s" className="text-[#017D73]" />
                                      ) : (
                                        <WuiIcon type="copy" size="s" />
                                      )}
                                    </button>
                                  )}
                                </div>
                              ))}
                            </div>
                          </div>
                        </td>
                      </tr>
                    )}
                  </React.Fragment>
                );
              })}
            </tbody>
          </table>
        </div>

        {/* Pagination bar (server-side) */}
        <Pagination
          page={safePage}
          pageCount={pageCount}
          total={total}
          rowsPerPage={rowsPerPage}
          rowsOptions={[10, 25, 50, 100, 0]}
          maxAllCap={500}
          visibleCount={visibleAlerts.length}
          onPageChange={setPage}
          onRowsChange={setRowsPerPage}
        />
      </ExpandableCard>
        </>
      )}

      {/* Active Response In-App Confirmation Modal */}
      {confirmAction && (
        <WuiModal
          title={
            <>
              <WuiIcon
                type="alert"
                size="m"
                className={
                  confirmAction.action === 'quarantine' || confirmAction.action === 'sinkhole'
                    ? 'text-[#BD271E]'
                    : 'text-[#006BB4]'
                }
              />
              <span>Confirm Active Response</span>
            </>
          }
          onClose={() => setConfirmAction(null)}
          footer={
            <>
              <button
                type="button"
                onClick={() => setConfirmAction(null)}
                className="px-3 py-1.5 rounded-[4px] border border-[#D3DAE6] text-[12px] font-medium text-[#535966] hover:bg-[#FAFBFD] transition cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() =>
                  executeQueuedCommand(
                    confirmAction.rowId,
                    confirmAction.agentId,
                    confirmAction.action,
                    confirmAction.target
                  )
                }
                className={`px-3 py-1.5 rounded-[4px] text-[12px] font-semibold text-white transition cursor-pointer ${
                  confirmAction.action === 'quarantine' || confirmAction.action === 'sinkhole'
                    ? 'bg-[#BD271E] hover:bg-[#9E1F18]'
                    : 'bg-[#006BB4] hover:bg-[#00538C]'
                }`}
              >
                Run command
              </button>
            </>
          }
        >
          <div className="space-y-3">
            <p className="text-[12px] text-[#535966] leading-relaxed">
              Are you sure you want to run{' '}
              <strong className="text-[#1A1C21] uppercase font-mono">{confirmAction.action}</strong> on this target?
            </p>
            <div className="p-2.5 rounded-[4px] bg-[#FAFBFD] border border-[#D3DAE6] text-[11px] font-mono space-y-1">
              <div><span className="text-[#69707D]">Agent ID:</span> {confirmAction.agentId}</div>
              <div><span className="text-[#69707D]">Action:</span> {confirmAction.action}</div>
              <div className="break-all"><span className="text-[#69707D]">Target:</span> {confirmAction.target}</div>
            </div>
          </div>
        </WuiModal>
      )}
    </div>
  );
}
