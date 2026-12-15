'use client';

import React, { useCallback, useEffect, useMemo, useState } from 'react';

import { agentStatus, formatAgentOsDetail, formatTimestamp, formatClock, severityLevel } from '@/lib/fleet';
import { postCommand } from '@/lib/commands';
import { ExpandableCard } from './ExpandableCard';
import { AgentCredentialLifecyclePanel, CommandQueueHistoryPanel } from './AuditAndCommandsView';
import { PeriodFilter } from './PeriodFilter';
import { useAuth } from '../AuthContext';
import { HostRiskBadge, WuiBadge, WuiCallOut, WuiHealth } from '../wui/WuiPrimitives';
import { WuiIcon } from '../wui/WuiIcon';
import { useEventHistory, periodToWindow } from '@/lib/fleet';
import type { FleetAgent, FleetEvent, FleetScanFile, FleetScanResult, PeriodValue } from '@/lib/fleet';

interface AgentDetailViewProps {
  agentId?: string;
  /** Agent terpilih dari /api/fleet. */
  agent?: FleetAgent;
  onNavigateTab?: (tab: string, agentId?: string) => void;
  onAgentRevoked?: () => void;
}

const DEFAULT_PERIOD: PeriodValue = { preset: '7d', since: null, until: null };

interface MetricPoint {
  ts: string;
  cpu_pct: number;
  ram_used: number;
  ram_total: number;
}

/** Grafik garis resource (CPU% + RAM GB) dari /api/metrics, SVG area chart ala Datadog/Kibana. */
function ResourceChart({ agentId }: { agentId: string }) {
  const [points, setPoints] = useState<MetricPoint[]>([]);
  useEffect(() => {
    let alive = true;
    let authBlocked = false;
    const pull = () => {
      if (authBlocked) return;
      if (typeof document !== 'undefined' && document.visibilityState === 'hidden') return;
      fetch(`/api/metrics?agent_id=${encodeURIComponent(agentId)}`, { cache: 'no-store' })
        .then((r) => {
          if (r.status === 401 || r.status === 403) {
            authBlocked = true;
            return null;
          }
          return r.ok ? r.json() : null;
        })
        .then((d) => {
          if (alive && d) setPoints(d.points || []);
        })
        .catch(() => {});
    };
    pull();
    const id = setInterval(pull, 30000);
    return () => {
      alive = false;
      clearInterval(id);
    };
  }, [agentId]);

  if (!points.length) {
    return (
      <div className="text-[12px] text-[#8A94A6] py-8 text-center font-mono">
        Belum ada data resource · menunggu heartbeat agent (siklus 60 dtk).
      </div>
    );
  }

  const W = 460;
  const H = 130;
  const PAD_BOTTOM = 20;
  const PAD_TOP = 10;
  const CHART_H = H - PAD_BOTTOM - PAD_TOP;

  const maxCpu = Math.max(10, ...points.map((p) => p.cpu_pct));
  const maxRam = Math.max(1, ...points.map((p) => p.ram_total || p.ram_used));
  const n = points.length;
  const x = (i: number) => (n <= 1 ? W / 2 : (i / (n - 1)) * W);
  const yCpu = (p: MetricPoint) =>
    PAD_TOP + (1 - Math.min(1, p.cpu_pct / maxCpu)) * CHART_H;
  const yRam = (p: MetricPoint) =>
    PAD_TOP + (1 - Math.min(1, (p.ram_used / maxRam))) * CHART_H;

  const cpuPoints = points.map((p, i) => `${x(i).toFixed(1)},${yCpu(p).toFixed(1)}`).join(' ');
  const ramPoints = points.map((p, i) => `${x(i).toFixed(1)},${yRam(p).toFixed(1)}`).join(' ');

  // Area paths for subtle gradients
  const cpuArea = `${x(0).toFixed(1)},${PAD_TOP + CHART_H} ${cpuPoints} ${x(n - 1).toFixed(1)},${PAD_TOP + CHART_H}`;
  const ramArea = `${x(0).toFixed(1)},${PAD_TOP + CHART_H} ${ramPoints} ${x(n - 1).toFixed(1)},${PAD_TOP + CHART_H}`;

  const last = points[n - 1];

  return (
    <div className="space-y-2">
      <div className="relative">
        <svg viewBox={`0 0 ${W} ${H}`} className="w-full h-auto max-h-[340px] select-none overflow-visible">
          <defs>
            <linearGradient id="cpuGradient" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#006BB4" stopOpacity="0.22" />
              <stop offset="100%" stopColor="#006BB4" stopOpacity="0.0" />
            </linearGradient>
            <linearGradient id="ramGradient" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#007871" stopOpacity="0.20" />
              <stop offset="100%" stopColor="#007871" stopOpacity="0.0" />
            </linearGradient>
          </defs>

          {/* Grid lines & Y-axis labels */}
          <line
            x1="0"
            y1={PAD_TOP}
            x2={W}
            y2={PAD_TOP}
            stroke="#EBEFF5"
            strokeWidth="1"
            strokeDasharray="3 3"
          />
          <text x="4" y={PAD_TOP + 8} fill="#8A94A6" fontSize="8" fontFamily="monospace">
            MAX ({maxCpu.toFixed(0)}% / {maxRam.toFixed(1)} GB)
          </text>

          <line
            x1="0"
            y1={PAD_TOP + CHART_H / 2}
            x2={W}
            y2={PAD_TOP + CHART_H / 2}
            stroke="#EBEFF5"
            strokeWidth="1"
            strokeDasharray="3 3"
          />
          <text x="4" y={PAD_TOP + CHART_H / 2 + 8} fill="#8A94A6" fontSize="8" fontFamily="monospace">
            50%
          </text>

          <line
            x1="0"
            y1={PAD_TOP + CHART_H}
            x2={W}
            y2={PAD_TOP + CHART_H}
            stroke="#D3DAE6"
            strokeWidth="1"
          />
          <text x="4" y={PAD_TOP + CHART_H - 3} fill="#8A94A6" fontSize="8" fontFamily="monospace">
            0%
          </text>

          {/* Gradient area fills */}
          <polygon points={cpuArea} fill="url(#cpuGradient)" />
          <polygon points={ramArea} fill="url(#ramGradient)" />

          {/* Metric polyline paths */}
          <polyline points={cpuPoints} fill="none" stroke="#006BB4" strokeWidth="1.75" strokeLinecap="round" />
          <polyline points={ramPoints} fill="none" stroke="#007871" strokeWidth="1.75" strokeLinecap="round" />

          {/* Latest data point markers */}
          <circle
            cx={x(n - 1)}
            cy={yCpu(last)}
            r="3"
            fill="#006BB4"
            stroke="#FFFFFF"
            strokeWidth="1.5"
          />
          <circle
            cx={x(n - 1)}
            cy={yRam(last)}
            r="3"
            fill="#007871"
            stroke="#FFFFFF"
            strokeWidth="1.5"
          />
        </svg>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-3 pt-1 text-[11px] text-[#5A626F] border-t border-[#EBEFF5] font-mono tabular-nums">
        <div className="flex items-center gap-4">
          <span className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-[#006BB4]" />
            <span className="font-sans text-[#1A1C21] font-semibold">CPU</span> {last.cpu_pct.toFixed(1)}%
          </span>
          <span className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-[#007871]" />
            <span className="font-sans text-[#1A1C21] font-semibold">RAM</span> {last.ram_used.toFixed(2)}/{last.ram_total.toFixed(2)} GB (
            {last.ram_total > 0 ? ((last.ram_used / last.ram_total) * 100).toFixed(0) : 0}%)
          </span>
        </div>
        <div className="text-[10px] text-[#8A94A6]">
          {n} sampel · Realtime Fleet Stream
        </div>
      </div>
    </div>
  );
}

function QuarantinePanel({ agentId, canQuarantine, events }: { agentId: string; canQuarantine: boolean; events: FleetEvent[] }) {
  const [state, setState] = useState('');
  const recentPaths = Array.from(new Set(events.filter((e) => e.path).map((e) => e.path))).slice(0, 8);
  const [pick, setPick] = useState('');

  async function run() {
    if (!pick) {
      setState('pilih file dulu');
      return;
    }
    if (
      typeof window !== 'undefined' &&
      !window.confirm(`Kirim perintah karantina untuk "${pick}" pada agent ${agentId}?`)
    ) {
      return;
    }
    setState('mengirim...');
    try {
      const r = await postCommand({ agent_id: agentId, action: 'quarantine', target: pick });
      const j = await r.json();
      setState(
        r.ok && j.status === 'queued'
          ? 'diantrekan, menunggu agent poll (<=60 dtk)'
          : `gagal: ${j.error || r.status}`
      );
    } catch {
      setState('gagal: jaringan');
    }
  }

  return (
    <div className="space-y-3 text-[12px]">
      <div className="flex flex-wrap items-center gap-2">
        {recentPaths.length > 0 ? (
          <select
            value={pick}
            onChange={(e) => setPick(e.target.value)}
            className="px-2 py-1.5 rounded border border-[#D3DAE6] text-[11px] bg-white max-w-[420px]"
          >
            <option value="">Pilih file dari event terakhir…</option>
            {recentPaths.map((p) => (
              <option key={p} value={p}>
                {p}
              </option>
            ))}
          </select>
        ) : (
          <span className="text-[11px] text-[#8A94A6]">Tidak ada path dari event; ketik manual di bawah.</span>
        )}
        <button
          onClick={run}
          disabled={!canQuarantine}
          className={`px-3 py-1.5 rounded border text-[11px] font-medium transition-colors ${
            canQuarantine
              ? 'border-[#BD271E] text-[#BD271E] hover:bg-[#FDF3F2]'
              : 'border-[#D3DAE6] text-[#98A2B3] cursor-not-allowed'
          }`}
        >
          Karantina…
        </button>
        {state && <span className="text-[11px] text-[#5A626F]">{state}</span>}
      </div>
      <input
        value={pick}
        onChange={(e) => setPick(e.target.value)}
        placeholder="/path/lengkap/ke/file"
        className="w-full px-2 py-1.5 rounded border border-[#D3DAE6] text-[11px] bg-white"
      />
    </div>
  );
}

function formatFileSize(bytes: number): string {
  const n = Number(bytes) || 0;
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(2)} MB`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function scanStatusMeta(f: FleetScanFile): { label: string; cls: string } {
  if (f.quarantined) return { label: 'dikarantina', cls: 'text-[#69707D]' };
  if (f.threat_level === 'malicious' || f.malicious) {
    return { label: 'terdeteksi', cls: 'text-[#BD271E] font-semibold' };
  }
  if (f.double_ext) return { label: 'double-ext', cls: 'text-[#BD271E] font-semibold' };
  if (f.threat_level === 'suspicious' || f.risky_ext) {
    return { label: 'berisiko', cls: 'text-[#935E00] font-medium' };
  }
  if (f.new) return { label: 'baru', cls: 'text-[#006BB4] font-medium' };
  return { label: 'dikenal', cls: 'text-[#69707D]' };
}

function scanIntelLabel(f: FleetScanFile): string {
  const parts: string[] = [];
  if (typeof f.vt_malicious === 'number' && (f.vt_total || f.vt_status === 'clean' || f.vt_malicious > 0)) {
    parts.push(`VT ${f.vt_malicious}/${f.vt_total || 70}`);
  }
  if (f.misp_hit) parts.push(f.misp_info ? `MISP: ${f.misp_info}` : 'MISP Hit');
  if (f.mb_hit) parts.push(f.mb_signature ? `MB: ${f.mb_signature}` : 'MB Hit');
  if (parts.length > 0) return parts.join(' | ');
  if (f.vt_status === 'unknown') return 'VT belum dikenal';
  return '-';
}

/** Kartu scan on-demand: antre scan folder, enrichment Threat Intel, AI triage, dan tabel hasil paginasi. */
function ScanPanel({
  agentId,
  canScan,
  canAnalyze,
  watchPaths,
}: {
  agentId: string;
  canScan: boolean;
  canAnalyze: boolean;
  watchPaths?: string[];
}) {
  const [scan, setScan] = useState<FleetScanResult | null>(null);
  const [state, setState] = useState('');
  const [pick, setPick] = useState('');
  const [analyzing, setAnalyzing] = useState(false);
  const [pollingScan, setPollingScan] = useState(false);

  // Filter & pagination state
  const [searchQuery, setSearchQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState<'all' | 'risky' | 'new' | 'known'>('all');
  const [pageSize, setPageSize] = useState<number>(20);
  const [page, setPage] = useState<number>(1);
  const [rowCmdState, setRowCmdState] = useState<Record<string, string>>({});

  const load = useCallback(() => {
    fetch(`/api/scan-results?agent_id=${encodeURIComponent(agentId)}`, { cache: 'no-store' })
      .then((r) => r.json())
      .then((d) => setScan(d.scan || null))
      .catch(() => {});
  }, [agentId]);

  useEffect(() => {
    let cancelled = false;
    fetch(`/api/scan-results?agent_id=${encodeURIComponent(agentId)}`, { cache: 'no-store' })
      .then((r) => r.json())
      .then((d) => {
        if (!cancelled) setScan(d.scan || null);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [agentId]);

  useEffect(() => {
    const shouldPoll = pollingScan || scan?.analysis_status === 'running';
    if (!shouldPoll) return;
    let ticks = 0;
    const timer = setInterval(() => {
      ticks += 1;
      load();
      if (ticks >= 25) {
        setPollingScan(false);
      }
    }, 4000);
    return () => clearInterval(timer);
  }, [pollingScan, scan?.analysis_status, load]);

  async function runScan() {
    if (!pick) {
      setState('pilih folder dulu');
      return;
    }
    setState('mengirim...');
    try {
      const r = await postCommand({ agent_id: agentId, action: 'scan', target: pick });
      const j = await r.json();
      if (r.ok && j.status === 'queued') {
        setState('diantrekan, menunggu hasil agent (auto-refresh aktif)');
        setPollingScan(true);
      } else {
        setState(`gagal: ${j.error || r.status}`);
      }
    } catch {
      setState('gagal: jaringan');
    }
  }

  async function runAnalyzeNow() {
    setAnalyzing(true);
    setState('menjalankan Threat Intel & AI Reasoning...');
    try {
      const res = await fetch('/api/scan-results', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ agent_id: agentId }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setState(`analisis gagal: ${data.error || res.status}`);
        return;
      }
      if (data.scan) setScan(data.scan);
      setState('analisis AI & Threat Intel selesai');
    } catch {
      setState('gagal menghubungi server analisis');
    } finally {
      setAnalyzing(false);
    }
  }

  async function quarantineFile(filePath: string) {
    setRowCmdState((prev) => ({ ...prev, [filePath]: 'mengirim...' }));
    try {
      const r = await postCommand({ agent_id: agentId, action: 'quarantine', target: filePath });
      const j = await r.json().catch(() => ({}));
      setRowCmdState((prev) => ({
        ...prev,
        [filePath]: r.ok && j.status === 'queued' ? 'diantrekan' : `gagal (${j.error || r.status})`,
      }));
    } catch {
      setRowCmdState((prev) => ({ ...prev, [filePath]: 'gagal' }));
    }
  }

  const filteredFiles = useMemo(() => {
    const raw = scan?.files || [];
    const q = searchQuery.trim().toLowerCase();
    return raw.filter((f) => {
      if (statusFilter === 'risky') {
        const isRisky =
          f.malicious ||
          f.threat_level === 'malicious' ||
          f.threat_level === 'suspicious' ||
          f.risky_ext ||
          f.double_ext;
        if (!isRisky) return false;
      } else if (statusFilter === 'new' && !f.new) {
        return false;
      } else if (statusFilter === 'known' && f.new) {
        return false;
      }
      if (q) {
        const hay = `${f.path} ${f.sha256}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [scan?.files, statusFilter, searchQuery]);

  const totalFiltered = filteredFiles.length;
  const effectiveSize = pageSize <= 0 ? Math.max(1, totalFiltered) : pageSize;
  const totalPages = Math.max(1, Math.ceil(totalFiltered / effectiveSize));
  const safePage = Math.min(page, totalPages);
  const startIdx = (safePage - 1) * effectiveSize;
  const visibleFiles =
    pageSize <= 0 ? filteredFiles : filteredFiles.slice(startIdx, startIdx + effectiveSize);

  const gb = (n: number) => (n / 1_073_741_824).toFixed(2);
  const ai = scan?.ai_triage;
  const riskUpper = (ai?.risk_level || '').toUpperCase();
  const riskHighlightClass =
    riskUpper === 'CRITICAL' || riskUpper === 'HIGH'
      ? 'text-[#BD271E]'
      : riskUpper === 'MEDIUM'
        ? 'text-[#D97706]'
        : riskUpper === 'LOW' || riskUpper === 'NONE'
          ? 'text-[#017D73]'
          : 'text-[#006BB4]';

  return (
    <div className="space-y-3 text-[12px]">
      <div className="flex flex-wrap items-center gap-2">
        {watchPaths && watchPaths.length > 0 && (
          <select
            value={pick}
            onChange={(e) => setPick(e.target.value)}
            className="px-2 py-1.5 rounded border border-[#D3DAE6] text-[11px] bg-white"
          >
            <option value="">Pilih folder yang dipantau…</option>
            {watchPaths.map((p) => (
              <option key={p} value={p}>
                {p}
              </option>
            ))}
          </select>
        )}
        <button
          onClick={runScan}
          disabled={!canScan || !pick.trim()}
          title={
            canScan
              ? 'Antre scan folder on-demand ke agent ini'
              : 'Membutuhkan agent Rust (soar-agent) dan role Analyst/Admin'
          }
          className={`px-3 py-1.5 rounded border text-[11px] font-medium transition-colors cursor-pointer ${
            canScan
              ? 'border-[#006BB4] text-[#006BB4] hover:bg-[#EBF5FB]'
              : 'border-[#D3DAE6] text-[#98A2B3] cursor-not-allowed'
          }`}
        >
          Scan folder…
        </button>
        {scan && canAnalyze && (
          <button
            type="button"
            onClick={runAnalyzeNow}
            disabled={analyzing || scan.analysis_status === 'running'}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded border border-[#006BB4] text-[#006BB4] hover:bg-[#EBF5FB] text-[11px] font-medium transition-colors disabled:opacity-50 cursor-pointer"
          >
            <WuiIcon
              type="machineLearningApp"
              size="s"
              className={`ouiIcon--mono ${analyzing || scan.analysis_status === 'running' ? 'animate-pulse' : ''}`}
            />
            <span>
              {analyzing || scan.analysis_status === 'running'
                ? 'Menganalisis AI...'
                : 'Analisis AI & Intel'}
            </span>
          </button>
        )}
        <button
          onClick={load}
          className="px-2 py-1.5 rounded border border-[#D3DAE6] text-[11px] text-[#5A626F] hover:bg-[#FAFBFD] cursor-pointer"
        >
          Muat ulang
        </button>
        {state && <span className="text-[11px] text-[#5A626F]">{state}</span>}
      </div>
      <input
        value={pick}
        onChange={(e) => setPick(e.target.value)}
        placeholder="/path/lengkap/folder atau C:\Users\...\Downloads"
        className="w-full px-2.5 py-1.5 rounded border border-[#D3DAE6] text-[11px] bg-white font-mono"
      />

      {!scan ? (
        <div className="text-[12px] text-[#8A94A6] py-4 text-center">
          Belum ada scan on-demand untuk agent ini. Scan menutup blind spot file
          yang sudah ada di disk sebelum agent dipasang.
        </div>
      ) : (
        <>
          <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
            <ScanStat label="File dipindai" value={String(scan.scanned)} />
            <ScanStat
              label="Terdeteksi Intel"
              value={String(scan.malicious_hashes ?? 0)}
              accent={(scan.malicious_hashes ?? 0) > 0}
            />
            <ScanStat label="Ekstensi Berisiko" value={String(scan.risky_files ?? 0)} />
            <ScanStat label="Hash baru" value={String(scan.new_hashes)} />
            <ScanStat label="Total ukuran" value={`${gb(scan.total_bytes)} GB`} />
          </div>

          <div className="text-[11px] text-[#5A626F] flex flex-wrap items-center justify-between gap-2">
            <div>
              <span className="font-mono text-[#1A1C21]">{scan.path}</span> ·{' '}
              {formatTimestamp(scan.finished)}
              {scan.elapsed_ms ? ` · ${scan.elapsed_ms} ms` : ''}
              {scan.truncated ? ' · dipotong di batas 2000 file' : ''}
            </div>
            {(scan.misp_hits || scan.mb_hits) ? (
              <div className="font-mono text-[11px] text-[#BD271E]">
                MISP hit: {scan.misp_hits ?? 0} · MalwareBazaar hit: {scan.mb_hits ?? 0}
              </div>
            ) : null}
          </div>

          {scan.analysis_status === 'running' && (
            <WuiCallOut tone="primary" title="Analisis Threat Intel & AI Sedang Berjalan">
              Memeriksa hash ke MISP lokal, VirusTotal/MalwareBazaar untuk file berisiko, dan menyusun ringkasan triase menggunakan AI Reasoning Engine.
            </WuiCallOut>
          )}

          {ai && scan.analysis_status !== 'running' && (
            <div className="bg-white border border-[#D3DAE6] rounded-[4px] px-4 py-3 text-[12px]">
              <div className="font-semibold text-[#1A1C21] mb-1">
                Triase AI Reasoning Engine: {ai.verdict} (Risiko{' '}
                <span className={`font-semibold ${riskHighlightClass}`}>
                  {ai.risk_level}
                </span>
                )
              </div>
              <div className="space-y-2 text-[#343741] leading-relaxed">
                <p className="text-[12px] text-[#1A1C21] leading-relaxed">{ai.summary}</p>
                {ai.highlights && ai.highlights.length > 0 && (
                  <ul className="list-disc pl-4 space-y-0.5 text-[11px] text-[#343741]">
                    {ai.highlights.map((h, idx) => (
                      <li key={idx}>{h}</li>
                    ))}
                  </ul>
                )}
                {ai.recommendations && ai.recommendations.length > 0 && (
                  <div className="pt-1.5 border-t border-[#E9EDF3]">
                    <div className="text-[11px] font-semibold text-[#1A1C21] mb-0.5">
                      Rekomendasi Mitigasi:
                    </div>
                    <ul className="list-disc pl-4 space-y-0.5 text-[11px] text-[#343741]">
                      {ai.recommendations.map((rec, idx) => (
                        <li key={idx}>{rec}</li>
                      ))}
                    </ul>
                  </div>
                )}
                {ai.provider && (
                  <div className="text-[10px] font-mono text-[#535966]">
                    Engine: {ai.provider} / {ai.model || '-'}
                    {ai.latency_ms ? ` · ${ai.latency_ms} ms` : ''}
                    {ai.used_fallback ? ' (fallback)' : ''}
                  </div>
                )}
              </div>
            </div>
          )}

          {/* Filter, Pencarian & Page Size */}
          <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative w-56">
                <WuiIcon
                  type="search"
                  size="s"
                  className="absolute left-2.5 top-1/2 -translate-y-1/2 text-[#69707D]"
                />
                <input
                  type="text"
                  value={searchQuery}
                  onChange={(e) => {
                    setSearchQuery(e.target.value);
                    setPage(1);
                  }}
                  placeholder="Cari nama file atau SHA256..."
                  className="w-full h-7 pl-7 pr-2.5 text-[11px] bg-white border border-[#D3DAE6] rounded-[4px] focus:outline-none focus:border-[#006BB4]"
                />
              </div>
              <div className="inline-flex rounded-[4px] border border-[#D3DAE6] bg-[#F5F7FA] p-0.5 text-[11px]">
                {(
                  [
                    { id: 'all', label: 'Semua' },
                    { id: 'risky', label: 'Berisiko / Hit' },
                    { id: 'new', label: 'Baru' },
                    { id: 'known', label: 'Dikenal' },
                  ] as const
                ).map((f) => (
                  <button
                    key={f.id}
                    type="button"
                    onClick={() => {
                      setStatusFilter(f.id);
                      setPage(1);
                    }}
                    className={`px-2 py-0.5 rounded-[2px] font-medium cursor-pointer transition-colors ${
                      statusFilter === f.id
                        ? 'bg-white text-[#006BB4] font-semibold border border-[#D3DAE6]'
                        : 'text-[#535966] hover:text-[#1A1C21]'
                    }`}
                  >
                    {f.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="flex items-center gap-2 text-[11px] text-[#535966]">
              <span>Tampilkan:</span>
              <select
                value={pageSize}
                onChange={(e) => {
                  setPageSize(Number(e.target.value));
                  setPage(1);
                }}
                aria-label="Jumlah file per halaman"
                className="h-7 px-2 rounded-[4px] border border-[#D3DAE6] bg-white text-[11px] text-[#1A1C21] cursor-pointer focus:outline-none focus:border-[#006BB4]"
              >
                <option value={20}>20</option>
                <option value={50}>50</option>
                <option value={100}>100</option>
                <option value={0}>All ({totalFiltered})</option>
              </select>
            </div>
          </div>

          <div className="overflow-x-auto border border-[#E9EDF3] rounded-[4px]">
            <table className="w-full text-left text-[11px] border-collapse">
              <thead>
                <tr className="border-b border-[#D3DAE6] bg-[#FAFBFD] text-[#535966] font-semibold">
                  <th className="py-2 px-3">Path</th>
                  <th className="py-2 px-3 text-right whitespace-nowrap">Size</th>
                  <th className="py-2 px-3 whitespace-nowrap">Status</th>
                  <th className="py-2 px-3 whitespace-nowrap">Threat Intel</th>
                  <th className="py-2 px-3 whitespace-nowrap">SHA256 (VT)</th>
                  {canScan && <th className="py-2 px-3 text-right whitespace-nowrap">Aksi</th>}
                </tr>
              </thead>
              <tbody className="divide-y divide-[#EBEFF5]">
                {visibleFiles.length === 0 ? (
                  <tr>
                    <td colSpan={canScan ? 6 : 5} className="py-6 text-center text-[#69707D]">
                      Tidak ada file yang cocok dengan filter saat ini.
                    </td>
                  </tr>
                ) : (
                  visibleFiles.map((f, i) => {
                    const st = scanStatusMeta(f);
                    const intelTxt = scanIntelLabel(f);
                    const cmdFeedback = rowCmdState[f.path];
                    return (
                      <tr key={`${f.sha256}-${i}`} className="hover:bg-[#FAFBFD] transition-colors">
                        <td
                          className="py-1.5 px-3 font-mono text-[#1A1C21] truncate max-w-[260px]"
                          title={f.path}
                        >
                          {f.path.split(/[/\\]/).pop() || f.path}
                        </td>
                        <td className="py-1.5 px-3 text-right text-[#5A626F] font-mono tabular-nums whitespace-nowrap">
                          {formatFileSize(f.size)}
                        </td>
                        <td className="py-1.5 px-3 whitespace-nowrap">
                          <span className={st.cls}>{st.label}</span>
                        </td>
                        <td
                          className={`py-1.5 px-3 whitespace-nowrap ${
                            f.malicious ? 'text-[#BD271E] font-medium' : 'text-[#5A626F]'
                          }`}
                        >
                          {intelTxt}
                        </td>
                        <td className="py-1.5 px-3 whitespace-nowrap">
                          <a
                            className="text-[#006BB4] hover:underline font-mono"
                            href={`https://www.virustotal.com/gui/file/${f.sha256}`}
                            target="_blank"
                            rel="noreferrer"
                          >
                            {f.sha256.slice(0, 12)}…
                          </a>
                        </td>
                        {canScan && (
                          <td className="py-1.5 px-3 text-right whitespace-nowrap">
                            {f.quarantined ? (
                              <WuiBadge tone="default">Terkarantina</WuiBadge>
                            ) : cmdFeedback ? (
                              <span className="text-[10px] text-[#535966]">{cmdFeedback}</span>
                            ) : (
                              <button
                                type="button"
                                onClick={() => quarantineFile(f.path)}
                                className="px-2 py-0.5 rounded border border-[#F3C5C3] text-[#BD271E] hover:bg-[#FDF3F2] text-[10px] font-medium transition-colors cursor-pointer"
                              >
                                Karantina
                              </button>
                            )}
                          </td>
                        )}
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>

          {/* Pagination Footer */}
          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-[#535966]">
            <span className="tabular-nums">
              {totalFiltered === 0
                ? '0 file'
                : `Menampilkan ${startIdx + 1}-${Math.min(startIdx + visibleFiles.length, totalFiltered)} dari ${totalFiltered} file`}
              {scan.files && totalFiltered !== scan.files.length
                ? ` (total scan: ${scan.files.length})`
                : ''}
            </span>
            {pageSize > 0 && totalPages > 1 && (
              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  disabled={safePage <= 1}
                  onClick={() => setPage((p) => Math.max(1, p - 1))}
                  className="px-2.5 py-1 rounded border border-[#D3DAE6] bg-white hover:bg-[#FAFBFD] disabled:opacity-40 cursor-pointer"
                >
                  Sebelumnya
                </button>
                <span className="px-2 font-mono tabular-nums text-[#1A1C21]">
                  {safePage} / {totalPages}
                </span>
                <button
                  type="button"
                  disabled={safePage >= totalPages}
                  onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                  className="px-2.5 py-1 rounded border border-[#D3DAE6] bg-white hover:bg-[#FAFBFD] disabled:opacity-40 cursor-pointer"
                >
                  Berikutnya
                </button>
              </div>
            )}
          </div>
        </>
      )}
    </div>
  );
}

function ScanStat({
  label,
  value,
  accent,
}: {
  label: string;
  value: string;
  accent?: boolean;
}) {
  return (
    <div className="border border-[#D3DAE6] rounded p-2">
      <div className="text-[10px] text-[#8A94A6]">{label}</div>
      <div
        className={`text-[16px] font-semibold ${
          accent ? 'text-[#BD271E]' : 'text-[#1A1C21]'
        }`}
      >
        {value}
      </div>
    </div>
  );
}

export function AgentDetailView({
  agentId = '004',
  agent,
  onNavigateTab,
  onAgentRevoked,
}: AgentDetailViewProps) {
  const { user } = useAuth();
  const canWrite = user?.role === 'admin' || user?.role === 'analyst';
  const [activeTab, setActiveTab] = useState<string | null>(null);
  const [period, setPeriod] = useState<PeriodValue>(DEFAULT_PERIOD);

  const timeWindow = useMemo(() => periodToWindow(period), [period]);
  const { events } = useEventHistory(
    { since: timeWindow.since, until: timeWindow.until, agentId, source: 'all', limit: 500 },
    30000
  );

  const status = agentStatus(agent?.status || 'active');
  const allAgentEvents = events.filter((e) => e.agent_id === agentId);
  const agentEvents = allAgentEvents.slice(0, 4);

  // Severity breakdown agent ini (live dari event).
  const sevCounts = [
    { label: 'CRITICAL', count: 0, color: '#BD271E' },
    { label: 'HIGH', count: 0, color: '#D97706' },
    { label: 'MEDIUM', count: 0, color: '#F5A623' },
    { label: 'UNVERIFIED', count: 0, color: '#535966' },
    { label: 'INFO', count: 0, color: '#006BB4' },
  ];
  allAgentEvents.forEach((e) => {
    const s = (e.severity || 'INFO').toUpperCase();
    const row = sevCounts.find((c) => c.label === s) || sevCounts[4];
    row.count += 1;
  });
  const sevMax = Math.max(1, ...sevCounts.map((c) => c.count));

  // Histogram event agent ini per hari, 14 hari terakhir (live dari ts).
  const agentDaily = (() => {
    const days: { label: string; count: number }[] = [];
    const now = new Date();
    const today = new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime();
    for (let i = 13; i >= 0; i--) {
      const d = new Date(today - i * 86400000);
      days.push({ label: `${d.getDate()}/${d.getMonth() + 1}`, count: 0 });
    }
    allAgentEvents.forEach((e) => {
      const t = new Date(e.ts).getTime();
      if (Number.isNaN(t)) return;
      const day = new Date(new Date(t).getFullYear(), new Date(t).getMonth(), new Date(t).getDate()).getTime();
      const idx = 13 - Math.round((today - day) / 86400000);
      if (idx >= 0 && idx < 14) days[idx].count += 1;
    });
    return days;
  })();
  const agentDailyMax = Math.max(1, ...agentDaily.map((d) => d.count));

  // Hanya tab yang punya halaman tujuan (navigasi beneran via onNavigateTab).
  // Tab khusus telemetry dan active response agent:
  // sumber datanya, dulu cuma ganti underline.
  const tabs = ['Security events', 'Integrity monitoring', 'Threat Intel'];
  const currentTab = activeTab ?? '';

  return (
    <div className="space-y-4">
      {/* Top Sub-tabs & Actions */}
      <div className="flex flex-wrap items-center justify-between border-b border-[#D3DAE6] pb-1 gap-2">
        <div className="flex items-center gap-5 text-[13px] flex-wrap">
          <span className="pb-2 -mb-1 font-semibold text-[#1A1C21] whitespace-nowrap">
            {agent?.name || 'Ubuntu'}
          </span>
          {tabs.map((tab) => (
            <button
              key={tab}
              onClick={() => {
                setActiveTab(tab);
                onNavigateTab?.(tab, agent?.id || agentId);
              }}
              className={`pb-2 -mb-1 whitespace-nowrap font-medium transition-colors ${
                currentTab === tab
                  ? 'border-b-2 border-[#006BB4] text-[#006BB4]'
                  : 'text-[#5A626F] hover:text-[#1A1C21]'
              }`}
            >
              {tab}
            </button>
          ))}
        </div>
        <PeriodFilter value={period} onChange={setPeriod} />
      </div>

      {/* Agent Metadata Strip */}
      <div className="bg-white border border-[#D3DAE6] rounded p-4 flex flex-wrap items-center justify-between gap-4 text-[12px]">
        <div>
          <div className="text-[#8A94A6] text-[11px]">ID</div>
          <div className="font-semibold text-[#1A1C21] mt-0.5">{agent?.id || agentId}</div>
        </div>

        <div>
          <div className="text-[#69707D] text-[11px]">Status</div>
          <div className="mt-0.5">
            <WuiHealth
              tone={
                status === 'active'
                  ? 'success'
                  : status === 'disconnected'
                  ? 'danger'
                  : 'default'
              }
              className="capitalize"
            >
              {status.replace('_', ' ')}
            </WuiHealth>
          </div>
        </div>

        <div>
          <div className="text-[#69707D] text-[11px]">Kerentanan (7h)</div>
          <div className="mt-0.5">
            <HostRiskBadge risk={agent?.risk} showCount />
          </div>
        </div>

        <div>
          <div className="text-[#8A94A6] text-[11px]">IP</div>
          <div className="font-mono text-[#1A1C21] mt-0.5">{agent?.ip || '-'}</div>
        </div>

        <div>
          <div className="text-[#8A94A6] text-[11px]">Version</div>
          <div className="font-mono text-[#1A1C21] mt-0.5">{agent?.version || '-'}</div>
        </div>

        <div>
          <div className="text-[#8A94A6] text-[11px]">Groups</div>
          <div className="flex gap-1 mt-0.5">
            <span className="bg-[#F0F4F8] border border-[#D3DAE6] px-1.5 py-0.5 rounded text-[10px] text-[#5A626F]">default</span>
            <span className="bg-[#F0F4F8] border border-[#D3DAE6] px-1.5 py-0.5 rounded text-[10px] text-[#5A626F]">
              {agent?.type === 'rust' ? 'soar-agent' : 'endpoint'}
            </span>
          </div>
        </div>

        <div>
          <div className="text-[#8A94A6] text-[11px]">Operating system</div>
          <div className="font-medium text-[#1A1C21] mt-0.5">
            {formatAgentOsDetail(agent)}
          </div>
        </div>

        <div>
          <div className="text-[#8A94A6] text-[11px]">Registration date</div>
          <div className="text-[#5A626F] mt-0.5">{formatTimestamp(agent?.regDate || '-')}</div>
        </div>

        <div>
          <div className="text-[#8A94A6] text-[11px]">Last keep alive</div>
          <div className="text-[#5A626F] mt-0.5">{formatTimestamp(agent?.lastKeepAlive || '-')}</div>
        </div>

        <div>
          <div className="text-[#8A94A6] text-[11px]">CPU</div>
          <div className="font-mono text-[#1A1C21] mt-0.5">
            {typeof agent?.cpu_pct === 'number' && agent.cpu_pct > 0
              ? `${agent.cpu_pct.toFixed(1)}%`
              : '-'}
          </div>
        </div>

        <div>
          <div className="text-[#8A94A6] text-[11px]">RAM used / total</div>
          <div className="font-mono text-[#1A1C21] mt-0.5">
            {agent?.ram_gb?.total
              ? `${(agent.ram_gb.used || 0).toFixed(1)} / ${agent.ram_gb.total.toFixed(1)} GB`
              : '-'}
          </div>
        </div>
      </div>

      {/* Top Row: Severity + FIM (live dari event agent ini) */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* Card 1: Severity breakdown */}
        <ExpandableCard title="Severity">

          <div className="text-[12px] font-semibold text-[#5A626F] mb-2">
            {allAgentEvents.length} event agent ini
          </div>
          <div className="space-y-2.5 text-[12px]">
            {sevCounts.map((s) => (
              <div key={s.label}>
                <div className="flex items-center justify-between mb-1">
                  <span className="flex items-center gap-2 text-[#1A1C21]">
                    <span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: s.color }}></span>
                    {s.label}
                  </span>
                  <span className="font-semibold bg-[#F0F4F8] px-2 py-0.5 rounded text-[#5A626F]">{s.count}</span>
                </div>
                <div className="h-1.5 bg-[#F0F4F8] rounded">
                  <div
                    className="h-1.5 rounded"
                    style={{ width: `${Math.round((s.count / sevMax) * 100)}%`, backgroundColor: s.color }}
                  />
                </div>
              </div>
            ))}
          </div>
        </ExpandableCard>
        <ExpandableCard title="FIM: Recent events">

          <div className="overflow-x-auto text-[11px]">
            <table className="w-full text-left">
              <thead>
                <tr className="border-b border-[#D3DAE6] text-[#8A94A6]">
                  <th className="pb-1">Time ↓</th>
                  <th className="pb-1">Path</th>
                  <th className="pb-1">Action</th>
                  <th className="pb-1 text-right">Level</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#EBEFF5]">
                {agentEvents.length ? (
                  agentEvents.map((e, i) => {
                    const level = severityLevel(e.severity);
                    return (
                      <tr key={`${e.ts}-${i}`}>
                        <td className="py-1.5 text-[#5A626F]">{formatClock(e.ts)}</td>
                        <td
                          className="py-1.5 text-[#006BB4] font-mono truncate max-w-[120px]"
                          title={e.path}
                        >
                          {(e.path || '-').split(/[/\\]/).pop()}
                        </td>
                        <td className="py-1.5 text-[#1A1C21]">{e.status || '-'}</td>
                        <td
                          className={`py-1.5 text-right font-medium ${
                            level >= 7 ? 'text-[#BD271E]' : 'text-[#006BB4]'
                          }`}
                        >
                          {level}
                        </td>
                      </tr>
                    );
                  })
                ) : (
                  <tr>
                    <td colSpan={4} className="py-4 text-center text-[#8A94A6]">
                      belum ada event untuk agent ini
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </ExpandableCard>
      </div>

      {/* Bottom Row: Resource usage & Events Count Evolution */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* Card: Resource usage (live dari heartbeat agent) */}
        <ExpandableCard title="Resource usage">
          <ResourceChart agentId={agentId} />
        </ExpandableCard>

        {/* Card: Events evolution (histogram per hari dari ts asli) */}
        <ExpandableCard title="Events count evolution">

          <div className="h-44 flex flex-col justify-end">
            <div className="flex-1 flex items-end justify-between gap-1 border-b border-[#D3DAE6] pb-1">
              {agentDaily.map((d) => (
                <div key={d.label} className="flex-1 flex flex-col justify-end items-center h-full" title={`${d.label}: ${d.count} event`}>
                  <div
                    style={{ height: `${Math.round((d.count / agentDailyMax) * 100)}%`, minHeight: d.count > 0 ? 4 : 0 }}
                    className="bg-[#007871] w-full"
                  ></div>
                </div>
              ))}
            </div>
            <div className="flex justify-between text-[10px] text-[#8A94A6] mt-2">
              <span>{agentDaily[0]?.label}</span>
              <span>{agentDaily[6]?.label}</span>
              <span>{agentDaily[13]?.label}</span>
            </div>
          </div>
        </ExpandableCard>
      </div>

      {/* On-demand scan: tutup blind spot file yang sudah ada di disk
          sebelum agent dipasang (agent reaktif hanya lihat create/modify). */}
      <ExpandableCard title="On-demand scan">
        <ScanPanel
          key={agentId}
          agentId={agentId}
          canScan={canWrite && agent?.type === 'rust'}
          canAnalyze={canWrite}
          watchPaths={agent?.watch_paths}
        />
      </ExpandableCard>

      {/* Karantina manual: pindahkan file mencurigakan ke folder karantina. */}
      <ExpandableCard title="Karantina file">
        <QuarantinePanel agentId={agentId} canQuarantine={canWrite && agent?.type === 'rust'} events={events} />
      </ExpandableCard>

      {/* Riwayat antrean command & status ACK eksekusi pada agent ini */}
      <ExpandableCard title="Command Queue &amp; Execution ACK History">
        <CommandQueueHistoryPanel agentIdFilter={agentId} compact />
      </ExpandableCard>

      {/* Lifecycle kredensial agent Rust (Rotate / Revoke poll_token oleh Admin) */}
      {user?.role === 'admin' && agent?.type === 'rust' && (
        <ExpandableCard title="Agent Credential &amp; Lifecycle Management">
          <AgentCredentialLifecyclePanel
            agentId={agentId}
            agentName={agent?.name || `agent-${agentId}`}
            canManage={user?.role === 'admin'}
            onRevoked={onAgentRevoked}
          />
        </ExpandableCard>
      )}
    </div>
  );
}
