'use client';

import React, { useCallback, useEffect, useId, useMemo, useState } from 'react';

import {
  agentStatus,
  formatAgentOsDetail,
  formatTimestamp,
  formatClock,
  isExternalAgentId,
  isValidIpAddress,
  severityLevel,
} from '@/lib/fleet';
import { postCommand } from '@/lib/commands';
import { ExpandableCard } from './ExpandableCard';
import { AgentCredentialLifecyclePanel, CommandQueueHistoryPanel } from './AuditAndCommandsView';
import { PeriodFilter } from './PeriodFilter';
import { useAuth } from '../AuthContext';
import { HostRiskBadge, WuiBadge, WuiCallOut, WuiHealth, WuiModal } from '../wui/WuiPrimitives';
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
  const gradUid = useId().replace(/:/g, '');
  const cpuGradId = `cpuGradient-${gradUid}`;
  const ramGradId = `ramGradient-${gradUid}`;
  const [points, setPoints] = useState<MetricPoint[]>([]);
  const [loadError, setLoadError] = useState<string | null>(null);
  useEffect(() => {
    let alive = true;
    let authBlocked = false;
    const pull = () => {
      if (authBlocked) return;
      if (typeof document !== 'undefined' && document.visibilityState === 'hidden') return;
      fetch(`/api/metrics?agent_id=${encodeURIComponent(agentId)}`, { cache: 'no-store' })
        .then(async (r) => {
          if (r.status === 401 || r.status === 403) {
            authBlocked = true;
            if (alive) setLoadError('Your session has expired or you are not allowed to load metrics.');
            return null;
          }
          if (!r.ok) {
            if (alive) setLoadError(`Could not load resource metrics (HTTP ${r.status}).`);
            return null;
          }
          return r.json().catch(() => null);
        })
        .then((d) => {
          if (alive && d) {
            setLoadError(null);
            setPoints(d.points || []);
          }
        })
        .catch(() => {
          if (alive) setLoadError('Could not reach the metrics endpoint.');
        });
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
      <div className="space-y-2 py-4">
        {loadError && <WuiCallOut tone="warning">{loadError}</WuiCallOut>}
        <div className="text-[12px] text-[#8A94A6] py-4 text-center font-mono">
          No resource data yet · waiting for the agent heartbeat (every 60 s).
        </div>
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
            <linearGradient id={cpuGradId} x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#006BB4" stopOpacity="0.22" />
              <stop offset="100%" stopColor="#006BB4" stopOpacity="0.0" />
            </linearGradient>
            <linearGradient id={ramGradId} x1="0" y1="0" x2="0" y2="1">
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
          <polygon points={cpuArea} fill={`url(#${cpuGradId})`} />
          <polygon points={ramArea} fill={`url(#${ramGradId})`} />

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
          {n} {n === 1 ? 'sample' : 'samples'} · Realtime Fleet Stream
        </div>
      </div>
    </div>
  );
}

function QuarantinePanel({ agentId, canQuarantine, events }: { agentId: string; canQuarantine: boolean; events: FleetEvent[] }) {
  const [state, setState] = useState('');
  const recentPaths = Array.from(new Set(events.filter((e) => e.path).map((e) => e.path))).slice(0, 8);
  const [pick, setPick] = useState('');
  const [confirmOpen, setConfirmOpen] = useState(false);

  async function executeQuarantine() {
    const target = pick.trim();
    if (!target) {
      setState('choose a file first');
      setConfirmOpen(false);
      return;
    }
    setConfirmOpen(false);
    setState('sending...');
    try {
      const r = await postCommand({ agent_id: agentId, action: 'quarantine', target });
      const j = await r.json().catch(() => ({}));
      setState(
        r.ok && j.status === 'queued'
          ? 'queued, waiting for the agent to check in (<=60 s)'
          : `failed: ${j.error || r.status}`
      );
    } catch {
      setState('failed: network');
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
            <option value="">Choose a file from recent events...</option>
            {recentPaths.map((p) => (
              <option key={p} value={p}>
                {p}
              </option>
            ))}
          </select>
        ) : (
          <span className="text-[11px] text-[#8A94A6]">No paths from events; type one below.</span>
        )}
        <button
          type="button"
          onClick={() => {
            if (!pick.trim()) {
              setState('choose or type a file path first');
              return;
            }
            setConfirmOpen(true);
          }}
          disabled={!canQuarantine}
          className={`px-3 py-1.5 rounded border text-[11px] font-medium transition-colors ${
            canQuarantine
              ? 'border-[#BD271E] text-[#BD271E] hover:bg-[#FDF3F2] cursor-pointer'
              : 'border-[#D3DAE6] text-[#98A2B3] cursor-not-allowed'
          }`}
        >
          Quarantine...
        </button>
        {state && <span className="text-[11px] text-[#5A626F]">{state}</span>}
      </div>
      <input
        value={pick}
        onChange={(e) => setPick(e.target.value)}
        placeholder="/full/path/to/file"
        className="w-full px-2 py-1.5 rounded border border-[#D3DAE6] text-[11px] bg-white font-mono"
      />

      {confirmOpen && (
        <WuiModal
          title="Quarantine this file?"
          onClose={() => setConfirmOpen(false)}
          footer={
            <>
              <button
                type="button"
                onClick={() => setConfirmOpen(false)}
                className="px-3 py-1.5 border border-[#D3DAE6] rounded-[4px] text-[12px] text-[#535966] hover:bg-[#F5F7FA] cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() => void executeQuarantine()}
                className="px-3.5 py-1.5 bg-[#BD271E] hover:bg-[#9E1F18] text-white rounded-[4px] text-[12px] font-medium cursor-pointer"
              >
                Quarantine now
              </button>
            </>
          }
        >
          <p className="text-[12px] text-[#343741] leading-relaxed">
            Tell agent <strong className="font-mono">{agentId}</strong> to move this file to the Quarantine Vault?
          </p>
          <div className="mt-2 p-2 rounded-[4px] bg-[#FAFBFD] border border-[#D3DAE6] font-mono text-[11px] break-all text-[#1A1C21]">
            {pick.trim()}
          </div>
        </WuiModal>
      )}
    </div>
  );
}

function BlockIpPanel({
  agentId,
  canBlockIp,
  events,
}: {
  agentId: string;
  canBlockIp: boolean;
  events: FleetEvent[];
}) {
  const [state, setState] = useState('');
  const [targetIp, setTargetIp] = useState('');
  const [confirmOpen, setConfirmOpen] = useState(false);

  const recentIps = useMemo(() => {
    const found = new Set<string>();
    for (const ev of events) {
      for (const candidate of [ev.url, ev.path]) {
        const clean = (candidate || '').trim();
        if (isValidIpAddress(clean)) {
          found.add(clean);
        }
      }
      if (found.size >= 8) break;
    }
    return Array.from(found);
  }, [events]);

  async function executeBlockIp() {
    const target = targetIp.trim();
    if (!isValidIpAddress(target)) {
      setState('enter a valid IPv4 or IPv6 address');
      setConfirmOpen(false);
      return;
    }
    setConfirmOpen(false);
    setState('sending...');
    try {
      const r = await postCommand({ agent_id: agentId, action: 'block_ip', target });
      const j = await r.json().catch(() => ({}));
      setState(
        r.ok && j.status === 'queued'
          ? 'queued, waiting for the agent to check in (<=60 s)'
          : `failed: ${j.error || r.status}`
      );
    } catch {
      setState('failed: network');
    }
  }

  return (
    <div className="space-y-3 text-[12px]">
      <div className="flex flex-wrap items-center gap-2">
        {recentIps.length > 0 ? (
          <select
            value={recentIps.includes(targetIp) ? targetIp : ''}
            onChange={(e) => setTargetIp(e.target.value)}
            aria-label="Choose a recent IP address"
            className="px-2 py-1.5 rounded border border-[#D3DAE6] text-[11px] bg-white max-w-[320px] font-mono"
          >
            <option value="">Choose an IP from recent events...</option>
            {recentIps.map((ip) => (
              <option key={ip} value={ip}>
                {ip}
              </option>
            ))}
          </select>
        ) : (
          <span className="text-[11px] text-[#8A94A6]">
            Enter an IPv4 or IPv6 address to block at the endpoint firewall.
          </span>
        )}
        <button
          type="button"
          onClick={() => {
            const trimmed = targetIp.trim();
            if (!trimmed) {
              setState('enter an IP address first');
              return;
            }
            if (!isValidIpAddress(trimmed)) {
              setState('enter a valid IPv4 or IPv6 address');
              return;
            }
            setState('');
            setConfirmOpen(true);
          }}
          disabled={!canBlockIp}
          className={`px-3 py-1.5 rounded border text-[11px] font-medium transition-colors ${
            canBlockIp
              ? 'border-[#BD271E] text-[#BD271E] hover:bg-[#FDF3F2] cursor-pointer'
              : 'border-[#D3DAE6] text-[#98A2B3] cursor-not-allowed'
          }`}
        >
          Block IP...
        </button>
        {state && <span className="text-[11px] text-[#5A626F]">{state}</span>}
      </div>
      <input
        value={targetIp}
        onChange={(e) => setTargetIp(e.target.value)}
        placeholder="203.0.113.10 or 2001:db8::1"
        aria-label="IP address to block"
        className="w-full px-2 py-1.5 rounded border border-[#D3DAE6] text-[11px] bg-white font-mono"
      />

      {confirmOpen && (
        <WuiModal
          title="Block this IP address?"
          onClose={() => setConfirmOpen(false)}
          footer={
            <>
              <button
                type="button"
                onClick={() => setConfirmOpen(false)}
                className="px-3 py-1.5 border border-[#D3DAE6] rounded-[4px] text-[12px] text-[#535966] hover:bg-[#F5F7FA] cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() => void executeBlockIp()}
                className="px-3.5 py-1.5 bg-[#BD271E] hover:bg-[#9E1F18] text-white rounded-[4px] text-[12px] font-medium cursor-pointer"
              >
                Block IP now
              </button>
            </>
          }
        >
          <p className="text-[12px] text-[#343741] leading-relaxed">
            Tell agent <strong className="font-mono">{agentId}</strong> to block traffic with this IP address?
          </p>
          <div className="mt-2 p-2 rounded-[4px] bg-[#FAFBFD] border border-[#D3DAE6] font-mono text-[11px] break-all text-[#1A1C21]">
            {targetIp.trim()}
          </div>
        </WuiModal>
      )}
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
  if (f.quarantined) return { label: 'quarantined', cls: 'text-[#69707D]' };
  if (f.threat_level === 'malicious' || f.malicious) {
    return { label: 'detected', cls: 'text-[#BD271E] font-semibold' };
  }
  if (f.double_ext) return { label: 'double-ext', cls: 'text-[#BD271E] font-semibold' };
  if (f.threat_level === 'suspicious' || f.risky_ext) {
    return { label: 'risky', cls: 'text-[#935E00] font-medium' };
  }
  if (f.new) return { label: 'new', cls: 'text-[#006BB4] font-medium' };
  return { label: 'known', cls: 'text-[#69707D]' };
}

function scanIntelLabel(f: FleetScanFile): string {
  const parts: string[] = [];
  if (typeof f.vt_malicious === 'number' && (f.vt_total || f.vt_status === 'clean' || f.vt_malicious > 0)) {
    parts.push(`VT ${f.vt_malicious}/${f.vt_total || 70}`);
  }
  if (f.misp_hit) parts.push(f.misp_info ? `MISP: ${f.misp_info}` : 'MISP Hit');
  if (f.mb_hit) parts.push(f.mb_signature ? `MB: ${f.mb_signature}` : 'MB Hit');
  if (parts.length > 0) return parts.join(' | ');
  if (f.vt_status === 'unknown') return 'unknown to VT';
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
  const [loadError, setLoadError] = useState<string | null>(null);
  const [state, setState] = useState('');
  const [pick, setPick] = useState('');
  const [analyzing, setAnalyzing] = useState(false);
  const [pollingScan, setPollingScan] = useState(false);
  const [quarantineTarget, setQuarantineTarget] = useState<string | null>(null);

  // Filter & pagination state
  const [searchQuery, setSearchQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState<'all' | 'risky' | 'new' | 'known'>('all');
  const [pageSize, setPageSize] = useState<number>(20);
  const [page, setPage] = useState<number>(1);
  const [rowCmdState, setRowCmdState] = useState<Record<string, string>>({});

  const load = useCallback(() => {
    fetch(`/api/scan-results?agent_id=${encodeURIComponent(agentId)}`, { cache: 'no-store' })
      .then(async (r) => {
        if (!r.ok) {
          setLoadError(`Could not load scan results (HTTP ${r.status}).`);
          return null;
        }
        return r.json().catch(() => null);
      })
      .then((d) => {
        if (!d) return;
        setLoadError(null);
        setScan(d.scan || null);
      })
      .catch(() => {
        setLoadError('Could not reach the scan results endpoint.');
      });
  }, [agentId]);

  useEffect(() => {
    let cancelled = false;
    fetch(`/api/scan-results?agent_id=${encodeURIComponent(agentId)}`, { cache: 'no-store' })
      .then(async (r) => {
        if (!r.ok) {
          if (!cancelled) setLoadError(`Could not load scan results (HTTP ${r.status}).`);
          return null;
        }
        return r.json().catch(() => null);
      })
      .then((d) => {
        if (!cancelled && d) {
          setLoadError(null);
          setScan(d.scan || null);
        }
      })
      .catch(() => {
        if (!cancelled) setLoadError('Could not reach the scan results endpoint.');
      });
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
      setState('choose a folder first');
      return;
    }
    setState('sending...');
    try {
      const r = await postCommand({ agent_id: agentId, action: 'scan', target: pick });
      const j = await r.json();
      if (r.ok && j.status === 'queued') {
        setState('queued, waiting for results (refreshes automatically)');
        setPollingScan(true);
      } else {
        setState(`failed: ${j.error || r.status}`);
      }
    } catch {
      setState('failed: network');
    }
  }

  async function runAnalyzeNow() {
    setAnalyzing(true);
    setState('running threat intel and AI analysis...');
    try {
      const res = await fetch('/api/scan-results', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ agent_id: agentId }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setState(`analysis failed: ${data.error || res.status}`);
        return;
      }
      if (data.scan) setScan(data.scan);
      setState('AI and threat intel analysis finished');
    } catch {
      setState('could not reach the analysis server');
    } finally {
      setAnalyzing(false);
    }
  }

  async function quarantineFile(filePath: string) {
    setRowCmdState((prev) => ({ ...prev, [filePath]: 'sending...' }));
    try {
      const r = await postCommand({ agent_id: agentId, action: 'quarantine', target: filePath });
      const j = await r.json().catch(() => ({}));
      setRowCmdState((prev) => ({
        ...prev,
        [filePath]: r.ok && j.status === 'queued' ? 'queued' : `failed (${j.error || r.status})`,
      }));
    } catch {
      setRowCmdState((prev) => ({ ...prev, [filePath]: 'failed' }));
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

  const scanDisabled = !canScan || !pick.trim();

  return (
    <div className="space-y-3 text-[12px]">
      {loadError && <WuiCallOut tone="warning">{loadError}</WuiCallOut>}
      <div className="flex flex-wrap items-center gap-2">
        {watchPaths && watchPaths.length > 0 && (
          <select
            value={pick}
            onChange={(e) => setPick(e.target.value)}
            className="px-2 py-1.5 rounded border border-[#D3DAE6] text-[11px] bg-white"
          >
            <option value="">Choose a watched folder...</option>
            {watchPaths.map((p) => (
              <option key={p} value={p}>
                {p}
              </option>
            ))}
          </select>
        )}
        <button
          type="button"
          onClick={runScan}
          disabled={scanDisabled}
          title={
            !canScan
              ? 'Needs the Rust agent (soar-agent) and the Analyst or Admin role'
              : !pick.trim()
                ? 'Choose or type a folder path first'
                : 'Queue an on-demand folder scan on this agent'
          }
          className={`px-3 py-1.5 rounded border text-[11px] font-medium transition-colors ${
            !scanDisabled
              ? 'border-[#006BB4] text-[#006BB4] hover:bg-[#EBF5FB] cursor-pointer'
              : 'border-[#D3DAE6] text-[#98A2B3] bg-[#FAFBFD] cursor-not-allowed'
          }`}
        >
          Scan folder...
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
                ? 'Analyzing...'
                : 'Analyze with AI & intel'}
            </span>
          </button>
        )}
        <button
          onClick={load}
          className="px-2 py-1.5 rounded border border-[#D3DAE6] text-[11px] text-[#5A626F] hover:bg-[#FAFBFD] cursor-pointer"
        >
          Refresh
        </button>
        {state && <span className="text-[11px] text-[#5A626F]">{state}</span>}
      </div>
      <input
        value={pick}
        onChange={(e) => setPick(e.target.value)}
        placeholder="/full/path/to/folder or C:\Users\...\Downloads"
        className="w-full px-2.5 py-1.5 rounded border border-[#D3DAE6] text-[11px] bg-white font-mono"
      />

      {!scan ? (
        <div className="text-[12px] text-[#8A94A6] py-4 text-center">
          No on-demand scans for this agent yet. A scan covers files that were
          already on disk before the agent was installed.
        </div>
      ) : (
        <>
          <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
            <ScanStat label="Files scanned" value={String(scan.scanned)} />
            <ScanStat
              label="Flagged by intel"
              value={String(scan.malicious_hashes ?? 0)}
              accent={(scan.malicious_hashes ?? 0) > 0}
            />
            <ScanStat label="Risky extensions" value={String(scan.risky_files ?? 0)} />
            <ScanStat label="New hashes" value={String(scan.new_hashes)} />
            <ScanStat label="Total size" value={`${gb(scan.total_bytes)} GB`} />
          </div>

          <div className="text-[11px] text-[#5A626F] flex flex-wrap items-center justify-between gap-2">
            <div>
              <span className="font-mono text-[#1A1C21]">{scan.path}</span> ·{' '}
              {formatTimestamp(scan.finished)}
              {scan.elapsed_ms ? ` · ${scan.elapsed_ms} ms` : ''}
              {scan.truncated ? ' · part of the folder (max 2000 files per scan)' : ''}
            </div>
            {(scan.misp_hits || scan.mb_hits) ? (
              <div className="font-mono text-[11px] text-[#BD271E]">
                MISP hit: {scan.misp_hits ?? 0} · MalwareBazaar hit: {scan.mb_hits ?? 0}
              </div>
            ) : null}
          </div>

          {scan.analysis_status === 'running' && (
            <WuiCallOut tone="primary" title="Threat intel and AI analysis running">
              Checking hashes against local MISP, checking risky files on VirusTotal and MalwareBazaar, and writing a triage summary with AI.
            </WuiCallOut>
          )}

          {ai && scan.analysis_status !== 'running' && (
            <div className="bg-white border border-[#D3DAE6] rounded-[4px] px-4 py-3 text-[12px]">
              <div className="font-semibold text-[#1A1C21] mb-1">
                AI triage: {ai.verdict} (risk{' '}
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
                      Recommended actions:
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
                  placeholder="Search file name or SHA256..."
                  className="w-full h-7 pl-7 pr-2.5 text-[11px] bg-white border border-[#D3DAE6] rounded-[4px] focus:outline-none focus:border-[#006BB4]"
                />
              </div>
              <div className="inline-flex rounded-[4px] border border-[#D3DAE6] bg-[#F5F7FA] p-0.5 text-[11px]">
                {(
                  [
                    { id: 'all', label: 'All' },
                    { id: 'risky', label: 'Risky / hit' },
                    { id: 'new', label: 'New' },
                    { id: 'known', label: 'Known' },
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
              <span>Show:</span>
              <select
                value={pageSize}
                onChange={(e) => {
                  setPageSize(Number(e.target.value));
                  setPage(1);
                }}
                aria-label="Files per page"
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
                  {canScan && <th className="py-2 px-3 text-right whitespace-nowrap">Action</th>}
                </tr>
              </thead>
              <tbody className="divide-y divide-[#EBEFF5]">
                {visibleFiles.length === 0 ? (
                  <tr>
                    <td colSpan={canScan ? 6 : 5} className="py-6 text-center text-[#69707D]">
                      No files match the current filter.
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
                            href={`https://www.virustotal.com/gui/file/${encodeURIComponent(f.sha256)}`}
                            target="_blank"
                            rel="noreferrer"
                          >
                            {f.sha256.slice(0, 12)}…
                          </a>
                        </td>
                        {canScan && (
                          <td className="py-1.5 px-3 text-right whitespace-nowrap">
                            {f.quarantined ? (
                              <WuiBadge tone="default">Quarantined</WuiBadge>
                            ) : cmdFeedback ? (
                              <span className="text-[10px] text-[#535966]">{cmdFeedback}</span>
                            ) : (
                              <button
                                type="button"
                                onClick={() => setQuarantineTarget(f.path)}
                                className="px-2 py-0.5 rounded border border-[#F3C5C3] text-[#BD271E] hover:bg-[#FDF3F2] text-[10px] font-medium transition-colors cursor-pointer"
                              >
                                Quarantine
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
                : `Showing ${startIdx + 1}-${Math.min(startIdx + visibleFiles.length, totalFiltered)} of ${totalFiltered} files`}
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
                  Previous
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
                  Next
                </button>
              </div>
            )}
          </div>
        </>
      )}

      {quarantineTarget && (
        <WuiModal
          title="Quarantine this scanned file?"
          onClose={() => setQuarantineTarget(null)}
          footer={
            <>
              <button
                type="button"
                onClick={() => setQuarantineTarget(null)}
                className="px-3 py-1.5 border border-[#D3DAE6] rounded-[4px] text-[12px] text-[#535966] hover:bg-[#F5F7FA] cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() => {
                  const target = quarantineTarget;
                  setQuarantineTarget(null);
                  void quarantineFile(target);
                }}
                className="px-3.5 py-1.5 bg-[#BD271E] hover:bg-[#9E1F18] text-white rounded-[4px] text-[12px] font-medium cursor-pointer"
              >
                Quarantine file
              </button>
            </>
          }
        >
          <p className="text-[12px] text-[#343741] leading-relaxed">
            Move this scanned file to the Quarantine Vault on agent <strong className="font-mono">{agentId}</strong>?
          </p>
          <div className="mt-2 p-2 rounded-[4px] bg-[#FAFBFD] border border-[#D3DAE6] font-mono text-[11px] break-all text-[#1A1C21]">
            {quarantineTarget}
          </div>
        </WuiModal>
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
  agentId = '',
  agent,
  onNavigateTab,
  onAgentRevoked,
}: AgentDetailViewProps) {
  const { user } = useAuth();
  const canWrite = user?.role === 'admin' || user?.role === 'analyst';
  const [period, setPeriod] = useState<PeriodValue>(DEFAULT_PERIOD);

  const timeWindow = useMemo(() => periodToWindow(period), [period]);
  const { events } = useEventHistory(
    { since: timeWindow.since, until: timeWindow.until, agentId: agentId || undefined, source: 'all', limit: 500 },
    30000
  );

  const status = agentStatus(agent?.status || 'active');
  const allAgentEvents = useMemo(
    () => events.filter((e) => e.agent_id === agentId),
    [events, agentId]
  );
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

  // Histogram event agent ini mengikuti rentang PeriodFilter (maks 14 bucket).
  const agentDaily = useMemo(() => {
    const endDate = timeWindow.until ? new Date(timeWindow.until) : new Date();
    const endDayMs = new Date(
      endDate.getFullYear(),
      endDate.getMonth(),
      endDate.getDate()
    ).getTime();

    let spanDays = 14;
    if (timeWindow.since) {
      const startDate = new Date(timeWindow.since);
      const startDayMs = new Date(
        startDate.getFullYear(),
        startDate.getMonth(),
        startDate.getDate()
      ).getTime();
      const rawDays = Math.max(1, Math.round((endDayMs - startDayMs) / 86400000) + 1);
      spanDays = Math.min(30, rawDays);
    } else if (allAgentEvents.length > 0) {
      const validTs = allAgentEvents
        .map((e) => new Date(e.ts).getTime())
        .filter((t) => !Number.isNaN(t));
      if (validTs.length > 0) {
        const minDate = new Date(Math.min(...validTs));
        const minDayMs = new Date(
          minDate.getFullYear(),
          minDate.getMonth(),
          minDate.getDate()
        ).getTime();
        spanDays = Math.min(30, Math.max(7, Math.round((endDayMs - minDayMs) / 86400000) + 1));
      }
    }

    const days: { label: string; dayMs: number; count: number }[] = [];
    for (let i = spanDays - 1; i >= 0; i--) {
      const dayMs = endDayMs - i * 86400000;
      const d = new Date(dayMs);
      days.push({ label: `${d.getDate()}/${d.getMonth() + 1}`, dayMs, count: 0 });
    }
    const startMs = days[0]?.dayMs ?? endDayMs;
    allAgentEvents.forEach((e) => {
      const t = new Date(e.ts).getTime();
      if (Number.isNaN(t)) return;
      const d = new Date(t);
      const dayMs = new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime();
      const idx = Math.round((dayMs - startMs) / 86400000);
      if (idx >= 0 && idx < days.length) days[idx].count += 1;
    });
    return days;
  }, [allAgentEvents, timeWindow.since, timeWindow.until]);
  const agentDailyMax = Math.max(1, ...agentDaily.map((d) => d.count));

  if (!agentId) {
    return (
      <WuiCallOut tone="primary" title="No agent selected">
        Choose an endpoint from Agents to see its telemetry, on-demand scans and command history.
      </WuiCallOut>
    );
  }

  const isExternalSource = isExternalAgentId(agentId);

  return (
    <div className="space-y-4">
      {isExternalSource && (
        <WuiCallOut tone="warning" title="External ingested alert source">
          <span className="font-mono">{agentId}</span> is a synthetic external telemetry source, not a managed str8 endpoint. Active Response actions are disabled.
        </WuiCallOut>
      )}
      {/* Top Header, Contextual Navigation Actions & Period Filter */}
      <div className="flex flex-wrap items-center justify-between border-b border-[#D3DAE6] pb-2.5 gap-3">
        <div className="flex items-center gap-2.5 flex-wrap">
          <span className="text-[15px] font-semibold text-[#1A1C21] whitespace-nowrap mr-2">
            {agent?.name || `Agent ${agentId}`}
          </span>
          {onNavigateTab && (
            <>
              <button
                type="button"
                onClick={() => onNavigateTab('Security events', agent?.id || agentId)}
                className="h-7 px-2.5 rounded-[4px] border border-[#D3DAE6] bg-white hover:border-[#006BB4] hover:text-[#006BB4] text-[12px] text-[#343741] font-medium inline-flex items-center gap-1.5 transition-colors cursor-pointer"
              >
                <WuiIcon type="securityAnalyticsApp" size="xs" className="ouiIcon--mono" />
                <span>Security events on this host</span>
              </button>
              <button
                type="button"
                onClick={() => onNavigateTab('Integrity monitoring', agent?.id || agentId)}
                className="h-7 px-2.5 rounded-[4px] border border-[#D3DAE6] bg-white hover:border-[#006BB4] hover:text-[#006BB4] text-[12px] text-[#343741] font-medium inline-flex items-center gap-1.5 transition-colors cursor-pointer"
              >
                <WuiIcon type="sqlApp" size="xs" className="ouiIcon--mono" />
                <span>File inventory on this host</span>
              </button>
              <button
                type="button"
                onClick={() => onNavigateTab('Threat Intel', agent?.id || agentId)}
                className="h-7 px-2.5 rounded-[4px] border border-[#D3DAE6] bg-white hover:border-[#006BB4] hover:text-[#006BB4] text-[12px] text-[#343741] font-medium inline-flex items-center gap-1.5 transition-colors cursor-pointer"
              >
                <WuiIcon type="indexRollupApp" size="xs" className="ouiIcon--mono" />
                <span>Threat Intel</span>
              </button>
            </>
          )}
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
          <div className="text-[#69707D] text-[11px]">Vulnerabilities (7d)</div>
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
            {typeof agent?.cpu_pct === 'number' && agent.cpu_pct >= 0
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
            {allAgentEvents.length} events on this agent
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
                      no events for this agent yet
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
              <span>{agentDaily[Math.floor(agentDaily.length / 2)]?.label}</span>
              <span>{agentDaily[agentDaily.length - 1]?.label}</span>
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
      <ExpandableCard title="Quarantine a file">
        <QuarantinePanel
          agentId={agentId}
          canQuarantine={canWrite && !isExternalSource && agent?.type === 'rust'}
          events={events}
        />
      </ExpandableCard>

      {/* Firewall IP block: queue block_ip command on the endpoint. */}
      <ExpandableCard title="Block an IP address">
        <BlockIpPanel
          agentId={agentId}
          canBlockIp={canWrite && !isExternalSource && agent?.type === 'rust'}
          events={events}
        />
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
            agentOs={agent?.os}
            canManage={user?.role === 'admin'}
            onRevoked={onAgentRevoked}
          />
        </ExpandableCard>
      )}
    </div>
  );
}
