'use client';

/**
 * Data layer untuk dashboard fleet SOAR.
 *
 * Sumber data = `scripts/fleet-monitor.py` (backend stdlib yang sudah jalan di :8080):
 *   GET /api/fleet   -> { generated_at, health, stats, agents[] }
 *   GET /api/events  -> { events: FleetEvent[] }
 *
 * Next.js merewrite `/api/*` ke backend (lihat next.config.ts), jadi fetch
 * di sini same-origin dan tidak butuh CORS.
 */

import { useCallback, useEffect, useRef, useState } from 'react';

export type AgentRiskLevel = 'low' | 'medium' | 'high';

export interface AgentRisk {
  level: AgentRiskLevel;
  label?: string;
  score: number;
  window_days: number;
  active_alerts: number;
  critical: number;
  high: number;
  medium: number;
  unverified: number;
  resolved: number;
}

export interface FleetAgent {
  id: string;
  name: string;
  type: 'wazuh' | 'rust' | string;
  status: string;
  ip: string;
  version: string;
  lastKeepAlive: string;
  os: string;
  os_detail?: string;
  arch?: string;
  binary: string;
  ram: string;
  last_hash?: string;
  age_sec?: number;
  cpu_pct?: number;
  ram_gb?: { total?: number; used?: number };
  regDate?: string;
  watch_paths?: string[];
  risk?: AgentRisk;
}

export interface FleetEvent {
  id?: string;
  ts: string;
  agent: string;
  agent_id: string;
  path: string;
  hash: string;
  severity?: string;
  status: string;
  ai?: string;
  url?: string;
  verdict?: string;
  /** Event source: 'soar', 'wazuh', or an external ingest source ('falco', 'suricata', 'generic', etc.). */
  source?: 'soar' | 'wazuh' | 'falco' | 'suricata' | 'generic' | string;
  type?: string;
  rule_id?: string;
  rule_level?: number;
  rule_desc?: string;
  mitre?: string;
  // Field metadata FIM
  size?: number | string;
  perm?: string;
  uname?: string;
  uid?: string | number;
  gname?: string;
  gid?: string | number;
  mtime?: string;
  inode?: string | number;
  md5?: string;
  sha1?: string;
  // Field forensik process_chain (110001..110099)
  command_line?: string;
  parent_image?: string;
  parent_command_line?: string;
  // Field triage lifecycle (v1.1 / WS6)
  triage_status?: 'new' | 'investigating' | 'contained' | 'false_positive' | 'resolved' | string;
  triage_assignee?: string;
  triage_note?: string;
  triage_updated_by?: string;
  triage_updated_at?: string;
}

/** Satu file dalam laporan scan on-demand (`/api/scan-results`). */
export interface FleetScanFile {
  path: string;
  size: number;
  sha256: string;
  /** true = hash belum pernah terlihat (cache-first), false = sudah dikenal. */
  new?: boolean;
  ext?: string;
  risky_ext?: boolean;
  double_ext?: boolean;
  quarantined?: boolean;
  malicious?: boolean;
  vt_malicious?: number;
  vt_total?: number;
  vt_status?: 'malicious' | 'clean' | 'unknown' | string;
  misp_hit?: boolean;
  misp_info?: string;
  mb_hit?: boolean;
  mb_signature?: string;
  threat_level?: 'malicious' | 'suspicious' | 'clean' | 'quarantined' | 'normal' | string;
}

export interface FleetScanAiTriage {
  verdict: 'CLEAN' | 'REVIEW' | 'THREAT' | 'SKIPPED' | string;
  risk_level: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL' | string;
  summary: string;
  highlights?: string[];
  recommendations?: string[];
  provider?: string;
  model?: string;
  latency_ms?: number;
  used_fallback?: boolean;
  generated_at?: string;
  error?: string;
}

/** Ringkasan scan on-demand 1 agent (bukan alert per-file). */
export interface FleetScanResult {
  agent_id: string;
  agent_name: string;
  path: string;
  started: string;
  finished: string;
  elapsed_ms: number;
  scanned: number;
  new_hashes: number;
  known_hashes: number;
  malicious_hashes?: number;
  risky_files?: number;
  misp_hits?: number;
  mb_hits?: number;
  total_bytes: number;
  truncated: boolean;
  analysis_status?: 'idle' | 'running' | 'done' | 'skipped' | 'error' | string;
  ai_triage?: FleetScanAiTriage | null;
  files?: FleetScanFile[];
}

export interface ContainerMemStat {
  mem_used_mb: number;
  mem_limit_mb: number;
  mem_pct: number;
  cpu_pct?: number;
}

export interface ContainerStatsSnapshot {
  updated_at: string;
  containers: Record<string, ContainerMemStat>;
}

export interface FleetBackgroundTask {
  id: string;
  kind: string;
  agent_id: string;
  agent_name: string;
  target: string;
  status: 'queued' | 'delivered' | 'running' | 'succeeded' | 'failed' | 'done' | 'skipped' | 'error' | string;
  detail: string;
  ts: string;
  active: boolean;
}

export interface FleetHealth {
  n8n: boolean;
  orchestrator_engine?: string;
  gemini: boolean;
  wazuh_enabled?: boolean;
  wazuh_api: boolean;
  indexer?: boolean;
  indexer_engine?: string;
  misp?: boolean;
  alert_log?: boolean;
  container_stats?: ContainerStatsSnapshot | null;
  tasks?: {
    running_count: number;
    items: FleetBackgroundTask[];
  };
}

export interface FleetSeverityCounts {
  CRITICAL: number;
  HIGH: number;
  MEDIUM: number;
  UNVERIFIED: number;
  INFO: number;
}

export interface FleetStats {
  total: number;
  active: number;
  disconnected: number;
  rust: number;
  wazuh: number;
  events_total: number;
  events_all_time?: number;
  severity: FleetSeverityCounts;
  risk_summary?: { high: number; medium: number; low: number };
  capacity_demo?: string;
}

export function agentRiskMeta(risk?: AgentRisk): {
  level: AgentRiskLevel;
  label: 'Low' | 'Medium' | 'High';
  tone: 'success' | 'warning' | 'danger';
  activeAlerts: number;
  resolved: number;
} {
  const level: AgentRiskLevel =
    risk?.level === 'high' || risk?.level === 'medium' || risk?.level === 'low'
      ? risk.level
      : 'low';
  if (level === 'high') {
    return {
      level,
      label: 'High',
      tone: 'danger',
      activeAlerts: risk?.active_alerts ?? 0,
      resolved: risk?.resolved ?? 0,
    };
  }
  if (level === 'medium') {
    return {
      level,
      label: 'Medium',
      tone: 'warning',
      activeAlerts: risk?.active_alerts ?? 0,
      resolved: risk?.resolved ?? 0,
    };
  }
  return {
    level,
    label: 'Low',
    tone: 'success',
    activeAlerts: risk?.active_alerts ?? 0,
    resolved: risk?.resolved ?? 0,
  };
}

export interface FleetSnapshot {
  generated_at: string;
  health: FleetHealth;
  stats: FleetStats;
  agents: FleetAgent[];
}

export const EMPTY_SNAPSHOT: FleetSnapshot = {
  generated_at: '',
  health: { n8n: false, gemini: false, wazuh_api: false },
  stats: {
    total: 0,
    active: 0,
    disconnected: 0,
    rust: 0,
    wazuh: 0,
    events_total: 0,
    severity: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, UNVERIFIED: 0, INFO: 0 },
  },
  agents: [],
};

/** Urutan severity dari paling berat, dipakai untuk sorting & filtering. */
export const SEVERITY_ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'UNVERIFIED', 'INFO'] as const;

/**
 * Peta severity fleet -> level alert Wazuh (skala 0-15) supaya badge level di
 * tabel security events tetap konsisten dengan desain Wazuh.
 */
export const SEVERITY_LEVEL: Record<string, number> = {
  CRITICAL: 12,
  HIGH: 8,
  MEDIUM: 5,
  UNVERIFIED: 4,
  INFO: 3,
};

export function severityLevel(sev?: string): number {
  return SEVERITY_LEVEL[(sev || 'INFO').toUpperCase()] ?? 3;
}

const IPV4_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/;

export function isValidIpAddress(value?: string): boolean {
  const s = (value || '').trim();
  if (!s) return false;
  if (IPV4_RE.test(s)) {
    return s.split('.').every((part) => {
      const n = Number(part);
      return Number.isInteger(n) && n >= 0 && n <= 255;
    });
  }
  if (!s.includes(':') || s.includes(':::') || !/^[0-9a-fA-F:]+$/.test(s)) {
    return false;
  }
  const doubleColonParts = s.split('::');
  if (doubleColonParts.length > 2) return false;
  const groups = s.split(':').filter((g) => g.length > 0);
  if (doubleColonParts.length === 1 && groups.length !== 8) return false;
  if (doubleColonParts.length === 2 && groups.length > 7) return false;
  return groups.every((g) => g.length >= 1 && g.length <= 4);
}

export function isExternalAgentId(agentId?: string): boolean {
  return (agentId || '').trim().toLowerCase().startsWith('ext-');
}

export function isRealFilesystemPath(path?: string): boolean {
  const trimmed = (path || '').trim();
  if (!trimmed || trimmed === '-' || trimmed.toLowerCase() === 'unknown') return false;
  if (/^https?:\/\//i.test(trimmed)) return false;
  if (isValidIpAddress(trimmed) || /^\d{1,3}(?:\.\d{1,3}){3}:\d{1,5}$/.test(trimmed)) return false;
  if (trimmed === '/') return false;
  return /^(\/|~\/|[A-Za-z]:[\\/]|\\\\[^\\\s]+\\[^\\\s]+)/.test(trimmed);
}

export function resolveEventSourceLabel(event: {
  source?: string;
  agentId?: string;
  agent_id?: string;
  ruleId?: string;
  rule_id?: string;
}): string {
  const raw = (event.source || '').trim().toLowerCase();
  const agentId = (event.agentId || event.agent_id || '').trim().toLowerCase();
  const ruleId = (event.ruleId || event.rule_id || '').trim().toLowerCase();

  let effective = raw;
  if (!effective || effective === 'soar') {
    if (agentId.startsWith('ext-falco') || ruleId.startsWith('falco-')) {
      effective = 'falco';
    } else if (agentId.startsWith('ext-suricata') || ruleId.startsWith('suricata-')) {
      effective = 'suricata';
    } else if (agentId.startsWith('ext-') || ruleId.startsWith('ext-')) {
      const rest = (ruleId.startsWith('ext-') ? ruleId.slice(4) : agentId.slice(4)).split('-')[0];
      effective = rest || 'generic';
    }
  }

  switch (effective) {
    case 'wazuh':
      return 'Wazuh';
    case '':
    case 'soar':
      return 'str8';
    case 'falco':
      return 'Falco';
    case 'suricata':
      return 'Suricata';
    case 'generic':
    case 'external':
      return 'Generic';
    default:
      return effective.charAt(0).toUpperCase() + effective.slice(1);
  }
}

/** linux | windows | mac — untuk ikon OS di komponen. */
export function osType(os: string): 'linux' | 'windows' | 'mac' {
  const s = (os || '').toLowerCase();
  if (s.includes('windows')) return 'windows';
  if (s.includes('mac') || s.includes('darwin') || s.includes('os x')) return 'mac';
  return 'linux';
}

/** Label OS detail untuk view detail agent (distro Linux / edisi Windows + arsitektur). */
export function formatAgentOsDetail(agent?: Pick<FleetAgent, 'os' | 'os_detail' | 'arch'> | null): string {
  if (!agent) return '-';
  const detail = (agent.os_detail || '').trim();
  const baseOs = (agent.os || '').trim();
  const label = detail && detail.toLowerCase() !== 'unknown'
    ? detail
    : baseOs && baseOs.toLowerCase() !== 'unknown'
      ? baseOs
      : '';
  if (!label) return '-';
  const arch = (agent.arch || '').trim();
  if (arch && !label.toLowerCase().includes(arch.toLowerCase())) {
    return `${label} (${arch})`;
  }
  return label;
}

/** 'active' | 'disconnected' | 'never_connected' - status koneksi endpoint. */
export function agentStatus(status: string): 'active' | 'disconnected' | 'never_connected' {
  const s = (status || '').toLowerCase();
  if (s === 'active') return 'active';
  if (s === 'never_connected' || s === 'never connected' || s === 'pending') {
    return 'never_connected';
  }
  return 'disconnected';
}

/** Format timestamp ISO -> "Jan 24, 2026 @ 09:32:55" (WITA). */
export function formatTimestamp(iso: string): string {
  if (!iso || iso === '-') return '-';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const date = d.toLocaleDateString('en-US', {
    month: 'short',
    day: '2-digit',
    year: 'numeric',
    timeZone: 'Asia/Makassar',
  });
  const time = d.toLocaleTimeString('en-GB', { hour12: false, timeZone: 'Asia/Makassar' });
  return `${date} @ ${time}`;
}

/** "09:12:38" untuk kolom tabel ringkas (WITA). */
export function formatClock(iso: string): string {
  if (!iso || iso === '-') return '-';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleTimeString('en-GB', { hour12: false, timeZone: 'Asia/Makassar' });
}

async function getJson<T>(url: string, signal?: AbortSignal): Promise<T> {
  const res = await fetch(url, {
    cache: 'no-store',
    headers: { Accept: 'application/json' },
    signal,
  });
  if (!res.ok) throw new Error(`${url} -> HTTP ${res.status}`);
  return (await res.json()) as T;
}

export async function fetchSnapshot(signal?: AbortSignal): Promise<{
  snapshot: FleetSnapshot;
  events: FleetEvent[];
}> {
  // Hanya fetch /api/fleet (ringan & cepat). Data event spesifik diambil
  // per view via /api/events/history sesuai kebutuhan periode/filter.
  const snapshot = await getJson<FleetSnapshot>('/api/fleet', signal);
  // 000 adalah node manager internal (self-loopback), bukan endpoint agent:
  // keluarkan dari daftar + hitung ulang stats supaya dashboard hanya bicara
  // soal endpoint. Status manager tetap terpantau via health (Stack health).
  const agents = (snapshot.agents || []).filter((a) => a.id !== '000');
  const active = agents.filter((a) => (a.status || '').toLowerCase() === 'active').length;
  snapshot.agents = agents;
  snapshot.stats = {
    ...snapshot.stats,
    total: agents.length,
    active,
    disconnected: agents.length - active,
    rust: agents.filter((a) => a.type === 'rust').length,
    wazuh: agents.filter((a) => a.type === 'wazuh').length,
  };
  return { snapshot, events: [] };
}

export interface UseFleetResult {
  snapshot: FleetSnapshot;
  events: FleetEvent[];
  loading: boolean;
  error: string | null;
  online: boolean;
  refresh: () => void;
}

/**
 * Poll `/api/fleet` secara berkala (default 5s).
 * Mengabaikan re-render jika data esensial tidak berubah untuk hemat CPU/baterai.
 */
export function useFleet(pollMs = 5000): UseFleetResult {
  const [snapshot, setSnapshot] = useState<FleetSnapshot>(EMPTY_SNAPSHOT);
  const [events, setEvents] = useState<FleetEvent[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [online, setOnline] = useState(false);
  const inFlight = useRef(false);
  const authFailed = useRef(false);

  const load = useCallback(async () => {
    if (inFlight.current || authFailed.current) return;
    if (typeof document !== 'undefined' && document.visibilityState === 'hidden') return;
    inFlight.current = true;
    try {
      const data = await fetchSnapshot();
      setSnapshot((prev) => {
        const prevStats = prev.stats;
        const nextStats = data.snapshot.stats;
        const prevHealth = prev.health;
        const nextHealth = data.snapshot.health;
        const sameSeverity = (
          ['CRITICAL', 'HIGH', 'MEDIUM', 'UNVERIFIED', 'INFO'] as const
        ).every((k) => prevStats.severity?.[k] === nextStats.severity?.[k]);
        if (
          prevStats.total === nextStats.total &&
          prevStats.active === nextStats.active &&
          prevStats.events_total === nextStats.events_total &&
          sameSeverity &&
          prevHealth.n8n === nextHealth.n8n &&
          prevHealth.orchestrator_engine === nextHealth.orchestrator_engine &&
          prevHealth.gemini === nextHealth.gemini &&
          prevHealth.wazuh_enabled === nextHealth.wazuh_enabled &&
          prevHealth.wazuh_api === nextHealth.wazuh_api &&
          prevHealth.indexer === nextHealth.indexer &&
          prevHealth.misp === nextHealth.misp &&
          prevHealth.alert_log === nextHealth.alert_log &&
          JSON.stringify(prevHealth.tasks ?? null) === JSON.stringify(nextHealth.tasks ?? null) &&
          JSON.stringify(prevHealth.container_stats ?? null) === JSON.stringify(nextHealth.container_stats ?? null) &&
          prev.agents.length === data.snapshot.agents.length &&
          prev.agents.every((a, idx) => {
            const b = data.snapshot.agents[idx];
            return (
              b &&
              a.id === b.id &&
              a.status === b.status &&
              a.os === b.os &&
              a.os_detail === b.os_detail &&
              a.arch === b.arch &&
              a.lastKeepAlive === b.lastKeepAlive &&
              a.cpu_pct === b.cpu_pct &&
              a.ram_gb === b.ram_gb &&
              a.risk?.score === b.risk?.score &&
              a.risk?.level === b.risk?.level
            );
          })
        ) {
          return prev;
        }
        return data.snapshot;
      });
      setEvents(data.events);
      setOnline(true);
      setError(null);
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      if (msg.includes('HTTP 401') || msg.includes('HTTP 403')) {
        authFailed.current = true;
      }
      setOnline(false);
      setError(msg);
    } finally {
      inFlight.current = false;
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const kickoff = setTimeout(load, 0);
    const timer = setInterval(load, pollMs);
    const onVis = () => {
      if (document.visibilityState === 'visible') {
        void load();
      }
    };
    document.addEventListener('visibilitychange', onVis);
    return () => {
      clearTimeout(kickoff);
      clearInterval(timer);
      document.removeEventListener('visibilitychange', onVis);
    };
  }, [load, pollMs]);

  const manualRefresh = useCallback(async () => {
    authFailed.current = false;
    await load();
  }, [load]);

  return { snapshot, events, loading, error, online, refresh: manualRefresh };
}

// --- Riwayat event per periode (/api/events/history) ----------------------
// Sumber gabungan: event pipeline SOAR (SQLite di fleet-monitor) + alert Wazuh
// historis (indexer). Dipakai view "minggu/bulan/custom" di semua halaman event.

export type PeriodPreset = '24h' | '7d' | '30d' | '90d' | 'all' | 'custom';
export type HistorySource = 'all' | 'soar' | 'wazuh';

export interface TimeWindow {
  /** ISO; null = tanpa batas bawah. */
  since: string | null;
  /** ISO; null = sekarang. */
  until: string | null;
}

export const DEFAULT_HISTORY_LIMIT = 100;

const PRESET_HOURS: Record<'24h' | '7d' | '30d' | '90d', number> = {
  '24h': 24,
  '7d': 24 * 7,
  '30d': 24 * 30,
  '90d': 24 * 90,
};

/** Ubah preset periode -> rentang {since, until}. 'all' / 'custom' = tanpa batas. */
export function rangeToWindow(preset: PeriodPreset, now: Date = new Date()): TimeWindow {
  if (preset === 'all' || preset === 'custom') return { since: null, until: null };
  const hours = PRESET_HOURS[preset];
  return { since: new Date(now.getTime() - hours * 3600 * 1000).toISOString(), until: null };
}

export interface EventHistoryQuery {
  since?: string | null;
  until?: string | null;
  limit?: number;
  offset?: number;
  severity?: string[];
  agentId?: string;
  /** Token pencarian; tiap token AND (dikirim sebagai `q` berulang). */
  q?: string[];
  source?: HistorySource;
  dedup?: boolean;
  triage?: string;
}

/** Nilai kontrol periode yang dipegang UI (preset + rentang custom). */
export interface PeriodValue {
  preset: PeriodPreset;
  since: string | null;
  until: string | null;
}

export const DEFAULT_PERIOD: PeriodValue = { preset: 'all', since: null, until: null };

/** Ubah nilai kontrol periode -> rentang query {since, until}. */
export function periodToWindow(value: PeriodValue): TimeWindow {
  if (value.preset === 'custom') return { since: value.since, until: value.until };
  return rangeToWindow(value.preset);
}

export interface EventHistoryStats {
  severity: FleetSeverityCounts;
  daily: Array<{ date: string; count: number }>;
  top_agents: Array<{ key: string; count: number }>;
  top_paths: Array<{ key: string; count: number }>;
}

export interface EventHistoryResult {
  events: FleetEvent[];
  total: number;
  limit: number;
  offset: number;
  took_ms: number;
  indexer_ok: boolean | null;
  /** Total dokumen Wazuh yang cocok (bisa > total yang diambil karena cap). */
  indexer_matched?: number | null;
  sources: { soar: number; wazuh: number };
  stats: EventHistoryStats;
}

export const EMPTY_HISTORY_STATS: EventHistoryStats = {
  severity: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, UNVERIFIED: 0, INFO: 0 },
  daily: [],
  top_agents: [],
  top_paths: [],
};

/** Bangun query-string untuk `/api/events/history` (deterministik, mudah diuji). */
export function buildHistoryQuery(query: EventHistoryQuery): string {
  const params = new URLSearchParams();
  if (query.since) params.set('since', query.since);
  if (query.until) params.set('until', query.until);
  params.set('limit', String(query.limit ?? DEFAULT_HISTORY_LIMIT));
  params.set('offset', String(query.offset ?? 0));
  if (query.severity?.length) params.set('severity', query.severity.join(','));
  if (query.agentId) params.set('agent_id', query.agentId);
  for (const token of query.q ?? []) {
    if (token.trim()) params.append('q', token.trim());
  }
  if (query.source) params.set('source', query.source);
  if (query.dedup === false) params.set('dedup', 'false');
  if (query.triage && query.triage !== 'all') params.set('triage', query.triage);
  return params.toString();
}

export async function fetchEventHistory(query: EventHistoryQuery): Promise<EventHistoryResult> {
  return getJson<EventHistoryResult>(`/api/events/history?${buildHistoryQuery(query)}`);
}

export interface UseEventHistoryResult {
  events: FleetEvent[];
  stats: EventHistoryStats;
  total: number;
  indexerOk: boolean | null;
  indexerMatched: number | null;
  sources: { soar: number; wazuh: number };
  loading: boolean;
  error: string | null;
  refresh: () => void;
}

/**
 * Poll riwayat event untuk rentang/parameter tertentu. `query` sebaiknya
 * dimemo parent; hook bergantung pada query-string hasil serialisasinya.
 */
export function useEventHistory(query: EventHistoryQuery, pollMs = 20000): UseEventHistoryResult {
  // Simpan URL bersama hasil agar data query lama tidak tampil saat filter berubah.
  const [payload, setPayload] = useState<{
    url: string;
    result: EventHistoryResult;
  } | null>(null);
  const [settledUrl, setSettledUrl] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const url = `/api/events/history?${buildHistoryQuery(query)}`;
  const abortControllerRef = useRef<AbortController | null>(null);

  const authFailed = useRef(false);

  const load = useCallback(async () => {
    if (authFailed.current) return;
    if (typeof document !== 'undefined' && document.visibilityState === 'hidden') return;
    if (abortControllerRef.current) {
      abortControllerRef.current.abort();
    }
    const controller = new AbortController();
    abortControllerRef.current = controller;
    setLoading(true);

    try {
      const result = await getJson<EventHistoryResult>(url, controller.signal);
      setPayload({ url, result });
      setError(null);
    } catch (e: unknown) {
      if (e instanceof DOMException && e.name === 'AbortError') {
        return;
      }
      const msg = e instanceof Error ? e.message : String(e);
      if (msg.includes('HTTP 401') || msg.includes('HTTP 403')) {
        authFailed.current = true;
      }
      setError(msg);
    } finally {
      if (abortControllerRef.current === controller) {
        setSettledUrl(url);
        setLoading(false);
      }
    }
  }, [url]);

  useEffect(() => {
    authFailed.current = false;
    const kickoff = setTimeout(load, 0);
    const timer = setInterval(load, pollMs);
    const onVis = () => {
      if (document.visibilityState === 'visible') void load();
    };
    document.addEventListener('visibilitychange', onVis);
    return () => {
      clearTimeout(kickoff);
      clearInterval(timer);
      document.removeEventListener('visibilitychange', onVis);
      if (abortControllerRef.current) {
        abortControllerRef.current.abort();
      }
    };
  }, [load, pollMs]);

  const data = payload?.url === url ? payload.result : null;
  return {
    events: data?.events ?? [],
    stats: data?.stats ?? EMPTY_HISTORY_STATS,
    total: data?.total ?? 0,
    indexerOk: data?.indexer_ok ?? null,
    indexerMatched: data?.indexer_matched ?? null,
    sources: data?.sources ?? { soar: 0, wazuh: 0 },
    loading: loading || settledUrl !== url,
    error,
    refresh: load,
  };
}
