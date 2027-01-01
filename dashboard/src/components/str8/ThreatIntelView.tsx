'use client';

import React, { useEffect, useMemo, useState } from 'react';
import { WuiIcon } from '../wui/WuiIcon';
import { formatTimestamp, isExternalAgentId, isRealFilesystemPath, severityLevel, useEventHistory, periodToWindow } from '@/lib/fleet';
import { copyTextToClipboard } from '@/lib/clipboard';
import { postCommand } from '@/lib/commands';
import {
  DEFAULT_AI_CONFIG,
  DEFAULT_THREAT_INTEL_CONFIG,
  getProviderMeta,
  type AiConfig,
  type ThreatIntelConfig,
} from '@/lib/aiConfig';
import { PeriodFilter } from './PeriodFilter';
import { useAuth } from '../AuthContext';
import {
  WuiBadge,
  WuiCallOut,
  WuiHealth,
  WuiModal,
  WuiPageHeader,
  WuiPanel,
  type WuiTone,
} from '../wui/WuiPrimitives';
import type { FleetEvent, PeriodValue } from '@/lib/fleet';

const DEFAULT_PERIOD: PeriodValue = { preset: '7d', since: null, until: null };

interface ThreatAnalysis {
  model: string;
  isRealAi: boolean;
  verdict: 'MALICIOUS' | 'SUSPICIOUS' | 'BENIGN';
  verdictLabel: string;
  reasoning: string;
  mitreTechnique: string;
  actionRecommendation: string;
}

interface DeduplicatedIocItem {
  hash: string;
  event: FleetEvent;
  analysis: ThreatAnalysis;
  occurrences: number;
  affectedHosts: string[];
  firstSeen: string;
  lastSeen: string;
}

/**
 * Helper ekstraksi nama file dari path.
 * Menangani path Linux (/path/to/file) maupun Windows (C:\path\to\file).
 */
function extractFilename(path?: string, hash?: string): string {
  if (!path || path === '-' || path === 'unknown') {
    return hash ? `sample-${hash.slice(0, 8)}.bin` : 'unknown-artifact';
  }
  const cleanPath = path.replace(/\\/g, '/');
  const name = cleanPath.split('/').pop();
  return name && name.trim().length > 0 ? name : `artifact-${hash?.slice(0, 8) || 'file'}`;
}

function severityTextClass(severity: string): string {
  const s = severity.toUpperCase();
  if (s === 'CRITICAL' || s === 'HIGH') return 'text-[#BD271E]';
  if (s === 'MEDIUM') return 'text-[#9E6400]';
  if (s === 'INFO') return 'text-[#006BB4]';
  return 'text-[#535966]';
}

/**
 * Generate klasifikasi ancaman per IOC.
 * Memisahkan secara jujur antara hasil "Live AI analysis" (bila event.ai tersedia)
 * dengan "Rule / local heuristic classification (not enriched by AI yet)".
 */
function generateThreatAnalysis(event: FleetEvent, activeAi: AiConfig): ThreatAnalysis {
  const filename = extractFilename(event.path, event.hash).toLowerCase();
  const severity = (event.severity || 'INFO').toUpperCase();
  const ruleDesc = (event.rule_desc || '').toLowerCase();

  // 1. Tentukan Model / Mesin Analisis
  let modelName = `${activeAi.model} (${getProviderMeta(activeAi.provider).shortLabel})`;
  const hasRealAi = Boolean(event.ai && event.ai.trim().length > 10);

  if (hasRealAi) {
    const aiText = (event.ai || '').toLowerCase();
    if (aiText.includes('deepseek')) {
      modelName = 'DeepSeek (SOC Triage)';
    } else if (aiText.includes('claude')) {
      modelName = 'Anthropic Claude (SOC Triage)';
    } else if (aiText.includes('gpt')) {
      modelName = 'OpenAI GPT (SOC Triage)';
    } else {
      modelName = `${activeAi.model} (${getProviderMeta(activeAi.provider).shortLabel})`;
    }
  } else {
    modelName = 'str8 rule / local heuristic';
  }

  // 2. Evaluasi Verdict & MITRE ATT&CK
  let verdict: 'MALICIOUS' | 'SUSPICIOUS' | 'BENIGN' = 'BENIGN';
  let verdictLabel = 'Benign (Verified Safe)';
  let mitreTechnique = 'T1565.001 (Data Manipulation / FIM Baseline)';
  let actionRecommendation =
    'No sign of malicious activity. Keep it on the normal watch list.';

  const isRansomwareRelated =
    filename.includes('canary') ||
    filename.includes('ransom') ||
    filename.includes('crypt') ||
    ruleDesc.includes('ransomware') ||
    ruleDesc.includes('canary');

  const isShadowCopyTarget =
    ruleDesc.includes('shadow') ||
    ruleDesc.includes('vssadmin') ||
    ruleDesc.includes('recovery');

  const isPersistence =
    ruleDesc.includes('autostart') ||
    ruleDesc.includes('run key') ||
    ruleDesc.includes('scheduled task') ||
    filename.includes('startup');

  const isExecOrScript =
    filename.endsWith('.exe') ||
    filename.endsWith('.dll') ||
    filename.endsWith('.vbs') ||
    filename.endsWith('.ps1') ||
    filename.endsWith('.bat') ||
    filename.endsWith('.sh');

  if (severity === 'CRITICAL' || isRansomwareRelated || isShadowCopyTarget) {
    verdict = 'MALICIOUS';
    verdictLabel = 'Malicious (Critical Threat)';
    mitreTechnique = isShadowCopyTarget
      ? 'T1490 (Inhibit System Recovery)'
      : 'T1486 (Data Encrypted for Impact)';
    actionRecommendation =
      'Isolate the host from the local network now and quarantine the file through Active Response.';
  } else if (severity === 'HIGH' || isPersistence) {
    verdict = 'MALICIOUS';
    verdictLabel = 'Malicious (High Risk)';
    mitreTechnique = isPersistence
      ? 'T1547.001 (Registry Run Keys / Startup Folder)'
      : 'T1059.001 (Command and Scripting Interpreter)';
    actionRecommendation =
      'Move the file to quarantine and check the history of its parent process (PPID).';
  } else if (severity === 'MEDIUM' || (isExecOrScript && severity !== 'INFO')) {
    verdict = 'SUSPICIOUS';
    verdictLabel = 'Suspicious (Needs Review)';
    mitreTechnique = 'T1036.007 (Double Extension / Masquerading)';
    actionRecommendation =
      'Review outbound connections closely and check the hash reputation in external OSINT.';
  } else {
    verdict = 'BENIGN';
    verdictLabel = 'Benign / Clean';
    mitreTechnique = 'T1565.001 (Integrity Monitoring)';
    actionRecommendation =
      'The file matches routine system activity. No isolation needed.';
  }

  // 3. Teks ringkasan jujur: AI live vs klasifikasi rule lokal (tanpa mengarang narasi AI)
  let reasoning = '';
  if (hasRealAi) {
    reasoning = (event.ai || '').trim();
  } else {
    const ruleMeta = event.rule_id ? `Rule ${event.rule_id}` : `Severity ${severity}`;
    if (event.rule_desc && event.rule_desc.trim().length > 0) {
      reasoning = `Not enriched by AI yet. Local classification (${ruleMeta}): ${event.rule_desc.trim()}`;
    } else {
      reasoning = `Not enriched by AI yet. Classified by a local heuristic (${ruleMeta}) for ${filename}; use the external OSINT links or run an AI Agent investigation for a deeper analysis.`;
    }
  }

  return {
    model: modelName,
    isRealAi: hasRealAi,
    verdict,
    verdictLabel,
    reasoning,
    mitreTechnique,
    actionRecommendation,
  };
}

interface ThreatIntelViewProps {
  onOpenAiSettings?: () => void;
}

interface AgentInvestigation {
  id: string;
  ts: string;
  title: string;
  agent_source: string;
  model?: string;
  verdict: 'MALICIOUS' | 'SUSPICIOUS' | 'BENIGN' | 'NEEDS_REVIEW';
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
  summary: string;
  analysis: string;
  recommendations?: string;
  mitre_techniques: string[];
  target_agent_ids: string[];
  target_hashes: string[];
  target_paths: string[];
  created_by?: string;
}

export function ThreatIntelView({ onOpenAiSettings }: ThreatIntelViewProps) {
  const { user } = useAuth();
  const isAdmin = user?.role === 'admin';
  const canWrite = user?.role === 'admin' || user?.role === 'analyst';
  const isViewer = user?.role === 'viewer';

  const [activeTab, setActiveTab] = useState<'pipeline' | 'agent'>('pipeline');
  const [period, setPeriod] = useState<PeriodValue>(DEFAULT_PERIOD);
  const [filterSeverity, setFilterSeverity] = useState<'ALL' | 'MALICIOUS' | 'SUSPICIOUS' | 'BENIGN'>('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [visibleLimit, setVisibleLimit] = useState(50);
  const [copiedHash, setCopiedHash] = useState<string | null>(null);
  const [quarantineStatus, setQuarantineStatus] = useState<Record<string, string>>({});
  const [isQuarantining, setIsQuarantining] = useState<string | null>(null);
  const [aiConfig, setAiConfig] = useState<AiConfig>(DEFAULT_AI_CONFIG);
  const [tiConfig, setTiConfig] = useState<ThreatIntelConfig>(DEFAULT_THREAT_INTEL_CONFIG);

  const [confirmQuarantine, setConfirmQuarantine] = useState<{
    actionKey: string;
    agentId: string;
    path: string;
    hash: string;
  } | null>(null);
  const [confirmDeleteInv, setConfirmDeleteInv] = useState<AgentInvestigation | null>(null);

  const [investigations, setInvestigations] = useState<AgentInvestigation[]>([]);
  const [invLoading, setInvLoading] = useState(true);
  const [invError, setInvError] = useState<string | null>(null);
  const [invVerdictFilter, setInvVerdictFilter] = useState<'ALL' | 'MALICIOUS' | 'SUSPICIOUS' | 'NEEDS_REVIEW' | 'BENIGN'>('ALL');
  const [invSearch, setInvSearch] = useState('');
  const [deletingInvId, setDeletingInvId] = useState<string | null>(null);

  const loadInvestigations = React.useCallback(async () => {
    try {
      setInvLoading(true);
      const res = await fetch('/api/investigations?limit=100', { cache: 'no-store' });
      const data = await res.json().catch(() => null);
      if (!res.ok) {
        setInvError((data && data.error) || `HTTP ${res.status}`);
        return;
      }
      setInvestigations(Array.isArray(data?.investigations) ? data.investigations : []);
      setInvError(null);
    } catch (err: unknown) {
      setInvError(err instanceof Error ? err.message : String(err));
    } finally {
      setInvLoading(false);
    }
  }, []);

  // Hanya muat /api/settings/threat-intel untuk non-viewer agar tidak memicu HTTP 403 di console
  useEffect(() => {
    if (!user?.role || isViewer) return;
    let ignore = false;
    async function loadSettings() {
      try {
        const res = await fetch('/api/settings/threat-intel', { cache: 'no-store' });
        if (!res.ok || ignore) return;
        const data = await res.json();
        if (ignore) return;
        if (data.ai_config) setAiConfig({ ...DEFAULT_AI_CONFIG, ...data.ai_config });
        if (data.threat_intel_config) setTiConfig(data.threat_intel_config);
      } catch {
        // Pertahankan default jika endpoint settings belum tersedia
      }
    }
    void loadSettings();
    return () => {
      ignore = true;
    };
  }, [user?.role, isViewer]);

  useEffect(() => {
    let ignore = false;
    async function initInvestigations() {
      try {
        const res = await fetch('/api/investigations?limit=100', { cache: 'no-store' });
        const data = await res.json().catch(() => null);
        if (ignore) return;
        if (!res.ok) {
          setInvError((data && data.error) || `HTTP ${res.status}`);
          return;
        }
        setInvestigations(Array.isArray(data?.investigations) ? data.investigations : []);
        setInvError(null);
      } catch (err: unknown) {
        if (!ignore) setInvError(err instanceof Error ? err.message : String(err));
      } finally {
        if (!ignore) setInvLoading(false);
      }
    }
    void initInvestigations();
    return () => {
      ignore = true;
    };
  }, []);

  const timeWindow = useMemo(() => periodToWindow(period), [period]);
  const historyQuery = useMemo(
    () => ({ since: timeWindow.since, until: timeWindow.until, source: 'all' as const, limit: 500 }),
    [timeWindow.since, timeWindow.until]
  );
  const { events, loading, error: eventsError, refresh } = useEventHistory(historyQuery, 30000);

  // Deduplikasi per hash unik + hitung counter KPI & verdict langsung dari analyzedList
  const intel = useMemo(() => {
    const withHash = events.filter((e) => e.hash && e.hash.trim().length > 0 && e.hash.trim() !== '-');
    const grouped = new Map<
      string,
      {
        canonicalHash: string;
        bestEvent: FleetEvent;
        occurrences: number;
        hosts: Set<string>;
        firstSeen: string;
        lastSeen: string;
      }
    >();

    for (const ev of withHash) {
      const hashTrim = ev.hash.trim();
      const key = hashTrim.toLowerCase();
      const hostName = (ev.agent || ev.agent_id || '').trim();
      const existing = grouped.get(key);
      if (!existing) {
        const hosts = new Set<string>();
        if (hostName && hostName !== '-') hosts.add(hostName);
        grouped.set(key, {
          canonicalHash: hashTrim,
          bestEvent: ev,
          occurrences: 1,
          hosts,
          firstSeen: ev.ts,
          lastSeen: ev.ts,
        });
      } else {
        existing.occurrences += 1;
        if (hostName && hostName !== '-') existing.hosts.add(hostName);
        if (ev.ts && (!existing.lastSeen || ev.ts > existing.lastSeen)) {
          existing.lastSeen = ev.ts;
        }
        if (ev.ts && (!existing.firstSeen || ev.ts < existing.firstSeen)) {
          existing.firstSeen = ev.ts;
        }
        // Prioritaskan event yang punya teks AI asli, lalu severity tertinggi, lalu path valid
        const curHasAi = Boolean(existing.bestEvent.ai && existing.bestEvent.ai.trim().length > 10);
        const nextHasAi = Boolean(ev.ai && ev.ai.trim().length > 10);
        const curSev = severityLevel(existing.bestEvent.severity);
        const nextSev = severityLevel(ev.severity);
        if (
          (!curHasAi && nextHasAi) ||
          (curHasAi === nextHasAi && nextSev > curSev) ||
          (curHasAi === nextHasAi &&
            nextSev === curSev &&
            (!existing.bestEvent.agent_id || existing.bestEvent.agent_id === '-') &&
            Boolean(ev.agent_id && ev.agent_id !== '-'))
        ) {
          existing.bestEvent = ev;
        }
      }
    }

    const analyzedList: DeduplicatedIocItem[] = Array.from(grouped.values()).map((entry) => ({
      hash: entry.canonicalHash,
      event: entry.bestEvent,
      analysis: generateThreatAnalysis(entry.bestEvent, aiConfig),
      occurrences: entry.occurrences,
      affectedHosts: Array.from(entry.hosts),
      firstSeen: entry.firstSeen,
      lastSeen: entry.lastSeen,
    }));

    // Urutkan: Malicious -> Suspicious -> Benign, lalu lastSeen terbaru
    const verdictRank: Record<ThreatAnalysis['verdict'], number> = {
      MALICIOUS: 3,
      SUSPICIOUS: 2,
      BENIGN: 1,
    };
    analyzedList.sort((a, b) => {
      const rankDiff = verdictRank[b.analysis.verdict] - verdictRank[a.analysis.verdict];
      if (rankDiff !== 0) return rankDiff;
      return (b.lastSeen || '').localeCompare(a.lastSeen || '');
    });

    let maliciousCount = 0;
    let suspiciousCount = 0;
    let benignCount = 0;
    let liveAiCount = 0;
    for (const item of analyzedList) {
      if (item.analysis.verdict === 'MALICIOUS') maliciousCount += 1;
      else if (item.analysis.verdict === 'SUSPICIOUS') suspiciousCount += 1;
      else benignCount += 1;
      if (item.analysis.isRealAi) liveAiCount += 1;
    }

    return {
      totalEvents: withHash.length,
      uniq: analyzedList.length,
      maliciousCount,
      suspiciousCount,
      benignCount,
      liveAiCount,
      items: analyzedList,
    };
  }, [events, aiConfig]);

  const filteredItems = useMemo(() => {
    return intel.items.filter(({ event, analysis, affectedHosts }) => {
      if (filterSeverity === 'MALICIOUS' && analysis.verdict !== 'MALICIOUS') return false;
      if (filterSeverity === 'SUSPICIOUS' && analysis.verdict !== 'SUSPICIOUS') return false;
      if (filterSeverity === 'BENIGN' && analysis.verdict !== 'BENIGN') return false;

      if (searchQuery.trim().length > 0) {
        const q = searchQuery.toLowerCase();
        const fname = extractFilename(event.path, event.hash).toLowerCase();
        const p = (event.path || '').toLowerCase();
        const h = (event.hash || '').toLowerCase();
        const ag = (event.agent || '').toLowerCase();
        const hostsText = affectedHosts.join(' ').toLowerCase();
        const r = analysis.reasoning.toLowerCase();
        const m = analysis.model.toLowerCase();
        return (
          fname.includes(q) ||
          p.includes(q) ||
          h.includes(q) ||
          ag.includes(q) ||
          hostsText.includes(q) ||
          r.includes(q) ||
          m.includes(q)
        );
      }

      return true;
    });
  }, [intel.items, filterSeverity, searchQuery]);

  const handleCopyHash = async (hash: string) => {
    const ok = await copyTextToClipboard(hash);
    if (!ok) return;
    setCopiedHash(hash);
    setTimeout(() => setCopiedHash(null), 2000);
  };

  const requestQuarantine = (event: FleetEvent) => {
    const path = (event.path || '').trim();
    const agentId = (event.agent_id || '').trim();
    const validAgentId = agentId && agentId !== '-' ? agentId : '';
    const actionKey = `${validAgentId || 'none'}-${event.hash}-${path}`;

    if (!validAgentId) {
      setQuarantineStatus((prev) => ({
        ...prev,
        [actionKey]: 'Failed: no agent ID available for direct quarantine.',
      }));
      return;
    }

    if (!path || path === '-' || path === 'unknown') {
      setQuarantineStatus((prev) => ({
        ...prev,
        [actionKey]: 'Failed: the file path is not valid for direct quarantine.',
      }));
      return;
    }

    setConfirmQuarantine({ actionKey, agentId: validAgentId, path, hash: event.hash });
  };

  const executeQuarantine = async (
    actionKey: string,
    agentId: string,
    path: string
  ) => {
    setConfirmQuarantine(null);
    try {
      setIsQuarantining(actionKey);
      const res = await postCommand({
        agent_id: agentId,
        action: 'quarantine',
        target: path,
      });

      if (res.ok) {
        setQuarantineStatus((prev) => ({
          ...prev,
          [actionKey]: 'Success: quarantine command sent to the agent.',
        }));
      } else {
        const errText = await res.text().catch(() => 'Status error');
        setQuarantineStatus((prev) => ({
          ...prev,
          [actionKey]: `Failed (${res.status}): ${errText}`,
        }));
      }
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      setQuarantineStatus((prev) => ({
        ...prev,
        [actionKey]: `Connection error: ${msg}`,
      }));
    } finally {
      setIsQuarantining(null);
    }
  };

  const executeDeleteInvestigation = async (invId: string) => {
    setConfirmDeleteInv(null);
    try {
      setDeletingInvId(invId);
      const res = await fetch('/api/investigations', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'delete', id: invId }),
      });
      if (res.ok) {
        setInvestigations((prev) => prev.filter((item) => item.id !== invId));
      } else {
        const data = await res.json().catch(() => null);
        setInvError((data && data.error) || `Could not delete (HTTP ${res.status})`);
      }
    } catch (err: unknown) {
      setInvError(err instanceof Error ? err.message : String(err));
    } finally {
      setDeletingInvId(null);
    }
  };

  const invStats = useMemo(() => {
    let mal = 0;
    let susp = 0;
    let review = 0;
    let benign = 0;
    for (const inv of investigations) {
      if (inv.verdict === 'MALICIOUS') mal += 1;
      else if (inv.verdict === 'SUSPICIOUS') susp += 1;
      else if (inv.verdict === 'BENIGN') benign += 1;
      else review += 1;
    }
    return { total: investigations.length, mal, susp, review, benign };
  }, [investigations]);

  const filteredInvestigations = useMemo(() => {
    const q = invSearch.trim().toLowerCase();
    return investigations.filter((inv) => {
      if (invVerdictFilter !== 'ALL' && inv.verdict !== invVerdictFilter) return false;
      if (!q) return true;
      return (
        inv.title.toLowerCase().includes(q) ||
        inv.summary.toLowerCase().includes(q) ||
        inv.analysis.toLowerCase().includes(q) ||
        (inv.recommendations || '').toLowerCase().includes(q) ||
        inv.agent_source.toLowerCase().includes(q) ||
        (inv.model || '').toLowerCase().includes(q) ||
        inv.mitre_techniques.some((m) => m.toLowerCase().includes(q)) ||
        inv.target_agent_ids.some((a) => a.toLowerCase().includes(q)) ||
        inv.target_paths.some((p) => p.toLowerCase().includes(q)) ||
        inv.target_hashes.some((h) => h.toLowerCase().includes(q))
      );
    });
  }, [investigations, invVerdictFilter, invSearch]);

  const subtabCls = (active: boolean) =>
    `pb-2.5 -mb-[9px] text-[13px] font-medium transition-colors flex items-center gap-1.5 cursor-pointer ${
      active
        ? 'border-b-2 border-[#006BB4] text-[#006BB4]'
        : 'text-[#5A626F] hover:text-[#1A1C21]'
    }`;

  return (
    <div className="space-y-4">
      <WuiPageHeader
        title="Threat Intelligence"
        description="IOC & Hash Intelligence from the pipeline (str8-flow + LLM), kept apart from investigation reports by external AI agents (agy / MCP)."
        actions={
          <>
            <button
              type="button"
              onClick={() => (activeTab === 'pipeline' ? refresh() : loadInvestigations())}
              disabled={activeTab === 'pipeline' ? loading : invLoading}
              className="h-8 px-3 text-[12px] font-medium text-[#1A1C21] bg-white border border-[#D3DAE6] rounded-[4px] hover:bg-[#FAFBFD] flex items-center gap-1.5 transition disabled:opacity-50 cursor-pointer"
              title="Reload data"
            >
              <WuiIcon
                type="refresh"
                size="s"
                className={(activeTab === 'pipeline' ? loading : invLoading) ? 'animate-spin' : ''}
              />
              <span>Refresh</span>
            </button>
            {activeTab === 'pipeline' && <PeriodFilter value={period} onChange={setPeriod} />}
          </>
        }
      />

      {/* Sub-tab pemisah IOC & Hash Intelligence vs Investigasi AI Agent (agy/MCP) */}
      <div className="flex flex-wrap items-center gap-6 border-b border-[#D3DAE6] pb-2">
        <button
          type="button"
          onClick={() => setActiveTab('pipeline')}
          className={subtabCls(activeTab === 'pipeline')}
        >
          <span>IOC &amp; Hash Intelligence</span>
          <WuiBadge tone={activeTab === 'pipeline' ? 'primary' : 'default'}>{intel.items.length}</WuiBadge>
        </button>
        <button
          type="button"
          onClick={() => setActiveTab('agent')}
          className={subtabCls(activeTab === 'agent')}
        >
          <span>AI Agent investigations (agy / MCP)</span>
          <WuiBadge tone={activeTab === 'agent' ? 'primary' : 'default'}>{investigations.length}</WuiBadge>
        </button>
      </div>

      {activeTab === 'pipeline' && (
        <>
          {eventsError && (
            <WuiCallOut tone="danger" title="Could not load the IOC & hash history">
              {eventsError}
            </WuiCallOut>
          )}

          {/* Panel Status Agent & Model AI (Dinamis dari /api/settings/threat-intel untuk non-viewer) */}
          <WuiPanel
            title="AI agent orchestration status"
            right={
              <div className="flex items-center gap-3">
                {onOpenAiSettings && canWrite && (
                  <button
                    type="button"
                    onClick={onOpenAiSettings}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded-[4px] text-[12px] font-medium bg-white border border-[#D3DAE6] text-[#1A1C21] hover:border-[#006BB4] hover:text-[#006BB4] transition cursor-pointer"
                  >
                    <WuiIcon type="controlsHorizontal" size="s" className="text-[#535966]" />
                    <span>Set model &amp; fallback</span>
                  </button>
                )}
                <WuiHealth tone={aiConfig.enabled ? 'success' : 'default'}>
                  {aiConfig.enabled ? 'Engine online' : 'Enrichment off'}
                </WuiHealth>
              </div>
            }
            bodyClassName="p-0"
          >
            <div className="grid grid-cols-1 md:grid-cols-3 divide-y md:divide-y-0 md:divide-x divide-[#E9EDF3] text-[12px]">
              <div className="px-4 py-3">
                <div className="text-[#535966] text-[11.5px] font-medium">
                  Primary reasoning model
                </div>
                <div className="font-semibold text-[#1A1C21] mt-1 flex flex-wrap items-baseline gap-1.5">
                  <span className="font-mono text-[12.5px]">{aiConfig.model || 'gemini-2.5-flash'}</span>
                  <span className="text-[11.5px] text-[#535966] font-normal">
                    ({getProviderMeta(aiConfig.provider).shortLabel})
                  </span>
                </div>
                <div className="text-[11.5px] text-[#69707D] mt-1">
                  {aiConfig.fallback_enabled
                    ? `Fallback: ${aiConfig.fallback_model} (${getProviderMeta(aiConfig.fallback_provider).shortLabel})`
                    : 'Fallback: off'}
                </div>
              </div>

              <div className="px-4 py-3">
                <div className="text-[#535966] text-[11.5px] font-medium">
                  Enrichment OSINT feeds
                </div>
                <div className="font-semibold text-[#1A1C21] mt-1">
                  {tiConfig.consensus_mode === 'majority'
                    ? 'Majority Vote (Min. 2 Sources)'
                    : tiConfig.consensus_mode === 'vt_first'
                      ? 'Primary VT with Fallback'
                      : 'Multi-Source Synthesis'}
                </div>
                <div className="text-[11.5px] text-[#69707D] mt-1">
                  {[
                    tiConfig.sources?.virustotal?.enabled !== false ? 'VirusTotal' : null,
                    tiConfig.sources?.malwarebazaar?.enabled !== false ? 'MalwareBazaar' : null,
                    tiConfig.sources?.alienvault_otx?.enabled !== false ? 'AlienVault OTX' : null,
                    tiConfig.sources?.misp?.enabled !== false ? 'MISP OSINT' : null,
                    'str8 FIM',
                  ]
                    .filter(Boolean)
                    .join(', ')}
                </div>
              </div>

              <div className="px-4 py-3">
                <div className="text-[#535966] text-[11.5px] font-medium">
                  Response policy
                </div>
                <div className="font-semibold text-[#1A1C21] mt-1">
                  Autonomous AR &amp; 15-minute SLA
                </div>
                <div className="text-[11.5px] text-[#69707D] mt-1 font-mono tabular-nums">
                  VT Critical &ge;{tiConfig.sources?.virustotal?.min_engines_critical ?? 10}, High &ge;
                  {tiConfig.sources?.virustotal?.min_engines_high ?? 2} · TTL{' '}
                  {tiConfig.cache_ttl?.malicious_days ?? 7}d/{tiConfig.cache_ttl?.clean_hours ?? 24}h/
                  {tiConfig.cache_ttl?.unknown_hours ?? 6}h
                </div>
              </div>
            </div>
          </WuiPanel>

          {/* Ringkasan Metrik Intelijen (dihitung dari analyzedList unik per hash agar 100% cocok dengan filter) */}
          <div className="grid grid-cols-2 lg:grid-cols-4 bg-white border border-[#D3DAE6] rounded-[4px] divide-y lg:divide-y-0 lg:divide-x divide-[#E9EDF3] text-center">
            <div className="p-3.5">
              <div className="text-[12px] text-[#535966] font-medium">Unique IOC hashes</div>
              <div className="text-[26px] font-semibold text-[#006BB4] font-mono tabular-nums leading-tight mt-1">
                {intel.uniq}
              </div>
              <div className="text-[11px] text-[#69707D] font-mono tabular-nums mt-0.5">
                {intel.totalEvents} events with a hash · {intel.liveAiCount} AI live
              </div>
            </div>
            <div className="p-3.5">
              <div className="text-[12px] text-[#535966] font-medium">Malicious</div>
              <div className="text-[26px] font-semibold text-[#BD271E] font-mono tabular-nums leading-tight mt-1">
                {intel.maliciousCount}
              </div>
              <div className="text-[11px] text-[#BD271E] mt-0.5">Needs isolation / quarantine</div>
            </div>
            <div className="p-3.5">
              <div className="text-[12px] text-[#535966] font-medium">Suspicious / Review</div>
              <div className="text-[26px] font-semibold text-[#8A5300] font-mono tabular-nums leading-tight mt-1">
                {intel.suspiciousCount}
              </div>
              <div className="text-[11px] text-[#8A5300] mt-0.5">Review activity &amp; OSINT</div>
            </div>
            <div className="p-3.5">
              <div className="text-[12px] text-[#535966] font-medium">Benign</div>
              <div className="text-[26px] font-semibold text-[#017D73] font-mono tabular-nums leading-tight mt-1">
                {intel.benignCount}
              </div>
              <div className="text-[11px] text-[#017D73] mt-0.5">Normal baseline / safe</div>
            </div>
          </div>

          {/* Bar Pencarian & Filter Kategori */}
          <div className="flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-2 bg-white border border-[#D3DAE6] rounded-[4px] p-2.5">
            <div className="relative flex-1">
              <WuiIcon type="search" size="m" className="text-[#69707D] absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                placeholder="Search file name, path, hash, host, AI model or summary..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                className="w-full h-8 pl-9 pr-3 text-[12px] bg-white border border-[#D3DAE6] rounded-[4px] focus:outline-none focus:border-[#006BB4] transition"
              />
            </div>

            <div className="flex items-center gap-1 overflow-x-auto text-[11px]">
              {(
                [
                  {
                    id: 'ALL',
                    label: `All (${intel.items.length})`,
                    color: 'text-[#535966] hover:text-[#1A1C21]',
                  },
                  {
                    id: 'MALICIOUS',
                    label: `Malicious (${intel.maliciousCount})`,
                    color: 'text-[#BD271E]',
                  },
                  {
                    id: 'SUSPICIOUS',
                    label: `Suspicious (${intel.suspiciousCount})`,
                    color: 'text-[#8A5300]',
                  },
                  {
                    id: 'BENIGN',
                    label: `Benign (${intel.benignCount})`,
                    color: 'text-[#017D73]',
                  },
                ] as const
              ).map((chip) => (
                <button
                  key={chip.id}
                  type="button"
                  onClick={() => setFilterSeverity(chip.id)}
                  className={`px-2.5 py-1.5 rounded-[4px] font-medium transition whitespace-nowrap cursor-pointer ${
                    filterSeverity === chip.id
                      ? 'bg-[#006BB4] text-white'
                      : `bg-[#FAFBFD] border border-[#D3DAE6] ${chip.color} hover:bg-[#F5F7FA]`
                  }`}
                >
                  {chip.label}
                </button>
              ))}
            </div>
          </div>

          {/* Konten Daftar Ancaman (Deduplikasi per Hash Unik) */}
          <div className="space-y-3">
            {loading && intel.items.length === 0 ? (
              <WuiPanel>
                <div className="py-6 text-center text-[12px] text-[#535966]">
                  Loading IOC &amp; Hash Intelligence...
                </div>
              </WuiPanel>
            ) : filteredItems.length === 0 ? (
              <WuiPanel>
                <div className="py-6 text-center">
                  <WuiIcon type="securityAnalyticsApp" size={28} className="ouiIcon--mono text-[#69707D] mx-auto mb-2" />
                  <div className="text-[13px] font-semibold text-[#1A1C21]">
                    No matching threats
                  </div>
                  <p className="text-[12px] text-[#535966] mt-1 max-w-md mx-auto">
                    No intelligence data matches the chosen filter or keyword.
                  </p>
                </div>
              </WuiPanel>
            ) : (
              <>
                {filteredItems.slice(0, visibleLimit).map((item) => {
                  const { event, analysis, hash, occurrences, affectedHosts, lastSeen } = item;
                  const filename = extractFilename(event.path, hash);
                  const rawAgentId = (event.agent_id || '').trim();
                  const validAgentId = rawAgentId && rawAgentId !== '-' ? rawAgentId : '';
                  const actionKey = `${validAgentId || 'none'}-${hash}-${event.path || ''}`;
                  const actionMessage = quarantineStatus[actionKey];
                  const isBusy = isQuarantining === actionKey;
                  const severityLabel = (event.severity || 'INFO').toUpperCase();
                  const verdictTone: WuiTone =
                    analysis.verdict === 'MALICIOUS'
                      ? 'danger'
                      : analysis.verdict === 'SUSPICIOUS'
                        ? 'warning'
                        : 'success';

                  return (
                    <div
                      key={hash}
                      className="bg-white border border-[#D3DAE6] rounded-[4px] overflow-hidden"
                    >
                      {/* Header Artefak */}
                      <div className="px-4 py-2.5 bg-[#FAFBFD] border-b border-[#E9EDF3] flex flex-col md:flex-row md:items-center justify-between gap-2">
                        <div className="min-w-0">
                          <div className="flex items-center gap-2 flex-wrap">
                            <span className="text-[13px] font-semibold text-[#1A1C21] font-mono break-all">
                              {filename}
                            </span>
                            {analysis.verdict === 'BENIGN' ? (
                              <span
                                title="Benign"
                                aria-label="Benign"
                                className="inline-flex items-center text-[#017D73]"
                              >
                                <WuiIcon type="checkInCircleFilled" size="s" />
                              </span>
                            ) : (
                              <WuiHealth tone={verdictTone} className="text-[11.5px]">
                                {analysis.verdictLabel}
                              </WuiHealth>
                            )}
                            <WuiBadge tone="default" className="font-mono">
                              seen {occurrences}x
                            </WuiBadge>
                            {affectedHosts.length > 0 && (
                              <span className="text-[11.5px] text-[#535966]">
                                Host ({affectedHosts.length}):{' '}
                                <span className="font-medium text-[#1A1C21]">
                                  {affectedHosts.slice(0, 3).join(', ')}
                                  {affectedHosts.length > 3 ? ` +${affectedHosts.length - 3}` : ''}
                                </span>
                              </span>
                            )}
                          </div>
                          <div className="mt-1 text-[11px] text-[#69707D] font-mono break-all">
                            {event.path && event.path !== '-' ? event.path : '(Path not recorded in the alert)'}
                          </div>
                        </div>

                        <div className="flex items-center gap-2.5 shrink-0 pt-1.5 md:pt-0 border-t md:border-0 border-[#E9EDF3]">
                          <span className={`text-[11px] font-semibold uppercase tracking-wide ${severityTextClass(severityLabel)}`}>
                            {severityLabel}
                          </span>
                          <span className="text-[11px] font-mono tabular-nums text-[#535966]">
                            {formatTimestamp(lastSeen || event.ts)}
                          </span>
                        </div>
                      </div>

                      {/* Body Analisis (Jujur membedakan Live AI analysis vs Rule / Heuristik Lokal) */}
                      <div className="px-4 py-3 space-y-2.5">
                        <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                          <div className="flex items-center gap-2">
                            <WuiBadge tone={analysis.isRealAi ? 'primary' : 'default'}>
                              {analysis.isRealAi
                                ? 'Live AI analysis'
                                : 'Rule / local heuristic classification (not enriched by AI yet)'}
                            </WuiBadge>
                          </div>
                          <span className="text-[#69707D] font-mono">
                            Engine: {analysis.model}
                          </span>
                        </div>

                        <p className="text-[12px] text-[#1A1C21] leading-relaxed">
                          {analysis.reasoning}
                        </p>

                        <div className="pt-2 border-t border-[#F0F2F6] grid grid-cols-1 md:grid-cols-2 gap-x-6 gap-y-1 text-[11.5px]">
                          <div>
                            <span className="text-[#535966]">MITRE ATT&amp;CK: </span>
                            <span className="font-mono font-medium text-[#006BB4]">{analysis.mitreTechnique}</span>
                          </div>
                          <div>
                            <span className="text-[#535966]">Recommendation: </span>
                            <span className="font-medium text-[#1A1C21]">{analysis.actionRecommendation}</span>
                          </div>
                        </div>

                        {actionMessage && (
                          <WuiCallOut tone={actionMessage.startsWith('Success') ? 'success' : 'danger'}>
                            {actionMessage}
                          </WuiCallOut>
                        )}
                      </div>

                      {/* IoC Bar & Controls */}
                      <div className="px-4 py-2 bg-[#FAFBFD] border-t border-[#E9EDF3] flex flex-col lg:flex-row lg:items-center justify-between gap-2 text-[11.5px]">
                        <div className="flex items-center gap-2 flex-wrap">
                          <span className="font-medium text-[#535966]">SHA-256:</span>
                          <code
                            className="bg-white border border-[#D3DAE6] px-1.5 py-0.5 rounded-[4px] font-mono text-[11px] text-[#1A1C21] select-all"
                            title={hash}
                          >
                            {hash.length > 32 ? `${hash.slice(0, 20)}...${hash.slice(-8)}` : hash}
                          </code>
                          <button
                            type="button"
                            onClick={() => handleCopyHash(hash)}
                            className="inline-flex items-center gap-1 text-[11px] font-medium text-[#006BB4] hover:underline transition cursor-pointer"
                            title="Copy the full hash"
                          >
                            <WuiIcon type="copy" size="xs" />
                            <span>{copiedHash === hash ? 'Copied' : 'Copy'}</span>
                          </button>
                        </div>

                        {analysis.verdict !== 'BENIGN' && severityLabel !== 'INFO' && (
                          <div className="flex items-center gap-2.5 flex-wrap">
                            <div className="flex items-center gap-1.5 text-[11px]">
                              <span className="text-[#69707D] font-medium">OSINT:</span>
                              <a
                                href={`https://www.virustotal.com/gui/file/${encodeURIComponent(hash)}`}
                                target="_blank"
                                rel="noopener noreferrer"
                                className="text-[#006BB4] hover:underline inline-flex items-center gap-0.5 font-medium"
                              >
                                VT
                                <WuiIcon type="popout" size="xs" />
                              </a>
                              <span className="text-[#D3DAE6]">|</span>
                              <a
                                href={`https://bazaar.abuse.ch/sample/${encodeURIComponent(hash)}/`}
                                target="_blank"
                                rel="noopener noreferrer"
                                className="text-[#006BB4] hover:underline inline-flex items-center gap-0.5 font-medium"
                              >
                                MB
                                <WuiIcon type="popout" size="xs" />
                              </a>
                              <span className="text-[#D3DAE6]">|</span>
                              <a
                                href={`https://otx.alienvault.com/indicator/file/${encodeURIComponent(hash)}`}
                                target="_blank"
                                rel="noopener noreferrer"
                                className="text-[#006BB4] hover:underline inline-flex items-center gap-0.5 font-medium"
                              >
                                OTX
                                <WuiIcon type="popout" size="xs" />
                              </a>
                            </div>

                            {canWrite && !isExternalAgentId(validAgentId) && isRealFilesystemPath(event.path) && (
                              <button
                                type="button"
                                onClick={() => requestQuarantine(event)}
                                disabled={isBusy || !validAgentId}
                                aria-label={
                                  isBusy
                                    ? 'Quarantining file'
                                    : validAgentId
                                      ? `Quarantine file ${event.path}`
                                      : 'No agent ID available for direct quarantine'
                                }
                                title={
                                  isBusy
                                    ? 'Working...'
                                    : validAgentId
                                      ? `Quarantine ${event.path} on agent ${validAgentId}`
                                      : 'No agent ID available for direct quarantine'
                                }
                                className={`inline-flex items-center justify-center w-7 h-7 rounded-[4px] transition cursor-pointer disabled:cursor-not-allowed ${
                                  analysis.verdict === 'MALICIOUS'
                                    ? 'bg-[#BD271E] hover:bg-[#9E1F18] text-white'
                                    : 'bg-white border border-[#D3DAE6] text-[#535966] hover:text-[#BD271E] hover:border-[#BD271E] hover:bg-[#FAFBFD]'
                                } disabled:opacity-50`}
                              >
                                <WuiIcon
                                  type={isBusy ? 'refresh' : 'lock'}
                                  size="s"
                                  className={isBusy ? 'animate-spin' : ''}
                                />
                              </button>
                            )}
                          </div>
                        )}
                      </div>
                    </div>
                  );
                })}
                {filteredItems.length > visibleLimit && (
                  <div className="flex justify-center pt-1">
                    <button
                      type="button"
                      onClick={() => setVisibleLimit((n) => n + 50)}
                      className="px-4 py-1.5 bg-white border border-[#D3DAE6] rounded-[4px] text-[12px] font-medium text-[#006BB4] hover:bg-[#FAFBFD] cursor-pointer"
                    >
                      Show more ({visibleLimit} of {filteredItems.length})
                    </button>
                  </div>
                )}
              </>
            )}
          </div>

          {/* Footer Penjelas Pipeline */}
          <div className="px-4 py-2.5 text-[11.5px] text-[#535966] bg-white border border-[#D3DAE6] rounded-[4px] flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <WuiIcon type="appCode" size="m" className="ouiIcon--mono text-[#006BB4]" />
              <span>
                The active detection pipeline connects str8 Indexer, str8-flow, the AI reasoning engine and Active Response.
              </span>
            </div>
            <span className="text-[11px] text-[#69707D] hidden sm:inline font-mono">
              WITA (UTC+8)
            </span>
          </div>
        </>
      )}

      {activeTab === 'agent' && (
        <div className="space-y-4">
          {invError && <WuiCallOut tone="danger">{invError}</WuiCallOut>}

          <div className="grid grid-cols-2 lg:grid-cols-4 bg-white border border-[#D3DAE6] rounded-[4px] divide-y lg:divide-y-0 lg:divide-x divide-[#E9EDF3] text-center">
            <div className="p-3.5">
              <div className="text-[12px] text-[#535966] font-medium">Total agent reports</div>
              <div className="text-[26px] font-semibold text-[#006BB4] font-mono tabular-nums leading-tight mt-1">
                {invStats.total}
              </div>
              <div className="text-[11px] text-[#69707D] mt-0.5">Stored in SQLite</div>
            </div>
            <div className="p-3.5">
              <div className="text-[12px] text-[#535966] font-medium">Malicious</div>
              <div className="text-[26px] font-semibold text-[#BD271E] font-mono tabular-nums leading-tight mt-1">
                {invStats.mal}
              </div>
              <div className="text-[11px] text-[#BD271E] mt-0.5">Needs isolation / escalation</div>
            </div>
            <div className="p-3.5">
              <div className="text-[12px] text-[#535966] font-medium">Suspicious / Review</div>
              <div className="text-[26px] font-semibold text-[#8A5300] font-mono tabular-nums leading-tight mt-1">
                {invStats.susp + invStats.review}
              </div>
              <div className="text-[11px] text-[#8A5300] mt-0.5">Analyst follow-up</div>
            </div>
            <div className="p-3.5">
              <div className="text-[12px] text-[#535966] font-medium">Benign</div>
              <div className="text-[26px] font-semibold text-[#017D73] font-mono tabular-nums leading-tight mt-1">
                {invStats.benign}
              </div>
              <div className="text-[11px] text-[#017D73] mt-0.5">False positive / benign</div>
            </div>
          </div>

          <div className="flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-2 bg-white border border-[#D3DAE6] rounded-[4px] p-2.5">
            <div className="relative flex-1">
              <WuiIcon type="search" size="m" className="text-[#69707D] absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                placeholder="Search title, summary, model, MITRE technique, agent_id, path or hash..."
                value={invSearch}
                onChange={(e) => setInvSearch(e.target.value)}
                className="w-full h-8 pl-9 pr-3 text-[12px] bg-white border border-[#D3DAE6] rounded-[4px] focus:outline-none focus:border-[#006BB4] transition"
              />
            </div>

            <div className="flex items-center gap-1 overflow-x-auto text-[11px]">
              {(
                [
                  { id: 'ALL', label: `All (${invStats.total})`, color: 'text-[#535966] hover:text-[#1A1C21]' },
                  { id: 'MALICIOUS', label: `Malicious (${invStats.mal})`, color: 'text-[#BD271E]' },
                  { id: 'SUSPICIOUS', label: `Suspicious (${invStats.susp})`, color: 'text-[#8A5300]' },
                  { id: 'NEEDS_REVIEW', label: `Review (${invStats.review})`, color: 'text-[#535966]' },
                  { id: 'BENIGN', label: `Benign (${invStats.benign})`, color: 'text-[#017D73]' },
                ] as const
              ).map((chip) => (
                <button
                  key={chip.id}
                  type="button"
                  onClick={() => setInvVerdictFilter(chip.id)}
                  className={`px-2.5 py-1.5 rounded-[4px] font-medium transition whitespace-nowrap cursor-pointer ${
                    invVerdictFilter === chip.id
                      ? 'bg-[#006BB4] text-white'
                      : `bg-[#FAFBFD] border border-[#D3DAE6] ${chip.color} hover:bg-[#F5F7FA]`
                  }`}
                >
                  {chip.label}
                </button>
              ))}
            </div>
          </div>

          {invLoading && investigations.length === 0 ? (
            <WuiPanel>
              <div className="py-6 text-center text-[12px] text-[#535966]">
                Loading AI Agent investigation reports...
              </div>
            </WuiPanel>
          ) : filteredInvestigations.length === 0 ? (
            <WuiPanel>
              <div className="py-6 text-center space-y-2">
                <WuiIcon type="machineLearningApp" size={28} className="ouiIcon--mono text-[#69707D] mx-auto" />
                <div className="text-[13px] font-semibold text-[#1A1C21]">
                  No external AI Agent investigation reports yet
                </div>
                <p className="text-[12px] text-[#535966] max-w-xl mx-auto leading-relaxed">
                  Results of interactive investigations from <code className="font-mono text-[#1A1C21]">agy</code> (or another MCP/API client) are stored here, apart from the automatic str8-flow analysis. Use the MCP tool <code className="font-mono text-[#006BB4]">soar_save_investigation</code> or the endpoint <code className="font-mono text-[#006BB4]">POST /api/investigations</code>.
                </p>
              </div>
            </WuiPanel>
          ) : (
            <div className="space-y-3">
              {filteredInvestigations.map((inv) => {
                const vTone: WuiTone =
                  inv.verdict === 'MALICIOUS'
                    ? 'danger'
                    : inv.verdict === 'SUSPICIOUS' || inv.verdict === 'NEEDS_REVIEW'
                      ? 'warning'
                      : 'success';

                return (
                  <div
                    key={inv.id}
                    className="bg-white border border-[#D3DAE6] rounded-[4px] overflow-hidden"
                  >
                    <div className="px-4 py-2.5 bg-[#FAFBFD] border-b border-[#E9EDF3] flex flex-col md:flex-row md:items-center justify-between gap-2">
                      <div className="min-w-0">
                        <div className="flex items-center gap-2 flex-wrap">
                          <span className="text-[13px] font-semibold text-[#1A1C21]">
                            {inv.title}
                          </span>
                          {inv.verdict === 'BENIGN' ? (
                            <span
                              title="Benign"
                              aria-label="Benign"
                              className="inline-flex items-center text-[#017D73]"
                            >
                              <WuiIcon type="checkInCircleFilled" size="s" />
                            </span>
                          ) : (
                            <WuiHealth tone={vTone} className="text-[11.5px]">
                              {inv.verdict}
                            </WuiHealth>
                          )}
                          <span className="text-[#D3DAE6]" aria-hidden="true">|</span>
                          <span className="text-[11.5px] text-[#535966] font-mono">
                            {inv.agent_source}
                            {inv.model ? ` · ${inv.model}` : ''}
                          </span>
                        </div>
                        <p className="mt-1 text-[12px] text-[#535966]">{inv.summary}</p>
                      </div>

                      <div className="flex items-center gap-2.5 shrink-0 pt-1.5 md:pt-0 border-t md:border-0 border-[#E9EDF3]">
                        <span className={`text-[11px] font-semibold uppercase tracking-wide ${severityTextClass(inv.severity)}`}>
                          {inv.severity}
                        </span>
                        <span className="text-[11px] font-mono tabular-nums text-[#535966]">
                          {formatTimestamp(inv.ts)}
                        </span>
                      </div>
                    </div>

                    <div className="px-4 py-3 space-y-2.5">
                      <div className="text-[11px] font-semibold uppercase tracking-wide text-[#535966]">
                        AI Agent analysis &amp; correlation
                      </div>
                      <p className="text-[12px] text-[#1A1C21] leading-relaxed whitespace-pre-line">
                        {inv.analysis}
                      </p>

                      {(inv.recommendations ||
                        inv.mitre_techniques.length > 0 ||
                        inv.target_agent_ids.length > 0 ||
                        inv.target_paths.length > 0 ||
                        inv.target_hashes.length > 0) && (
                        <div className="pt-2 border-t border-[#F0F2F6] space-y-1.5 text-[11.5px]">
                          {inv.recommendations && (
                            <div>
                              <span className="text-[#535966]">Recommendation: </span>
                              <span className="font-medium text-[#1A1C21]">{inv.recommendations}</span>
                            </div>
                          )}
                          <div className="flex flex-wrap items-center gap-2">
                            {inv.mitre_techniques.map((m) => (
                              <WuiBadge key={m} tone="primary" className="font-mono">
                                {m}
                              </WuiBadge>
                            ))}
                            {inv.target_agent_ids.map((aid) => (
                              <WuiBadge key={aid} tone="default" className="font-mono">
                                Agent: {aid}
                              </WuiBadge>
                            ))}
                            {inv.target_paths.map((p) => (
                              <WuiBadge key={p} tone="default" className="font-mono max-w-md truncate">
                                {p}
                              </WuiBadge>
                            ))}
                            {inv.target_hashes.map((h) => (
                              <WuiBadge key={h} tone="default" className="font-mono">
                                {h.slice(0, 16)}...
                              </WuiBadge>
                            ))}
                          </div>
                        </div>
                      )}
                    </div>

                    <div className="px-4 py-2 bg-[#FAFBFD] border-t border-[#E9EDF3] flex items-center justify-between gap-2 text-[11px] text-[#535966]">
                      <div className="font-mono">
                        ID: {inv.id} · Recorded by: {inv.created_by || inv.agent_source}
                      </div>
                      {isAdmin && (
                        <button
                          type="button"
                          onClick={() => setConfirmDeleteInv(inv)}
                          disabled={deletingInvId === inv.id}
                          className="inline-flex items-center gap-1 text-[#BD271E] hover:underline disabled:opacity-50 cursor-pointer"
                        >
                          <WuiIcon type="trash" size="xs" />
                          <span>{deletingInvId === inv.id ? 'Deleting...' : 'Delete'}</span>
                        </button>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}

      {/* Modal Confirm file quarantine */}
      {confirmQuarantine && (
        <WuiModal
          title={
            <>
              <WuiIcon type="alert" size="m" className="text-[#BD271E]" />
              <span>Confirm file quarantine</span>
            </>
          }
          onClose={() => setConfirmQuarantine(null)}
          footer={
            <>
              <button
                type="button"
                onClick={() => setConfirmQuarantine(null)}
                className="px-3 py-1.5 rounded-[4px] border border-[#D3DAE6] text-[12px] font-medium text-[#535966] hover:bg-[#FAFBFD] transition cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() =>
                  executeQuarantine(
                    confirmQuarantine.actionKey,
                    confirmQuarantine.agentId,
                    confirmQuarantine.path
                  )
                }
                className="px-3 py-1.5 rounded-[4px] bg-[#BD271E] hover:bg-[#9E1F18] text-[12px] font-semibold text-white transition cursor-pointer"
              >
                Send quarantine command
              </button>
            </>
          }
        >
          <div className="space-y-3">
            <p className="text-[12px] text-[#535966] leading-relaxed">
              Send the Active Response command <strong className="text-[#1A1C21] font-mono">QUARANTINE</strong> to isolate this file on the endpoint?
            </p>
            <div className="p-2.5 rounded-[4px] bg-[#FAFBFD] border border-[#D3DAE6] text-[11px] font-mono space-y-1">
              <div><span className="text-[#69707D]">Agent ID:</span> {confirmQuarantine.agentId}</div>
              <div className="break-all"><span className="text-[#69707D]">Path:</span> {confirmQuarantine.path}</div>
              <div className="break-all"><span className="text-[#69707D]">SHA-256:</span> {confirmQuarantine.hash}</div>
            </div>
          </div>
        </WuiModal>
      )}

      {/* Modal Konfirmasi Hapus Investigasi */}
      {confirmDeleteInv && (
        <WuiModal
          title={
            <>
              <WuiIcon type="trash" size="m" className="text-[#BD271E]" />
              <span>Delete investigation report</span>
            </>
          }
          onClose={() => setConfirmDeleteInv(null)}
          footer={
            <>
              <button
                type="button"
                onClick={() => setConfirmDeleteInv(null)}
                className="px-3 py-1.5 rounded-[4px] border border-[#D3DAE6] text-[12px] font-medium text-[#535966] hover:bg-[#FAFBFD] transition cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() => executeDeleteInvestigation(confirmDeleteInv.id)}
                className="px-3 py-1.5 rounded-[4px] bg-[#BD271E] hover:bg-[#9E1F18] text-[12px] font-semibold text-white transition cursor-pointer"
              >
                Delete permanently
              </button>
            </>
          }
        >
          <div className="space-y-2.5 text-[12px] text-[#535966]">
            <p className="leading-relaxed">
              Are you sure you want to delete this investigation report? This cannot be undone.
            </p>
            <div className="p-2.5 rounded-[4px] bg-[#FAFBFD] border border-[#D3DAE6] text-[11px] space-y-1">
              <div className="font-semibold text-[#1A1C21]">{confirmDeleteInv.title}</div>
              <div className="font-mono text-[#69707D]">ID: {confirmDeleteInv.id}</div>
            </div>
          </div>
        </WuiModal>
      )}
    </div>
  );
}
