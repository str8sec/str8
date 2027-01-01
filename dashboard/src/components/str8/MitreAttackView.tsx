'use client';

import React, { useEffect, useMemo, useState } from 'react';
import { WuiIcon } from '../wui/WuiIcon';
import { WuiPanel } from '../wui/WuiPrimitives';
import type { FleetEvent, FleetHealth } from '@/lib/fleet';

interface TechniqueItem {
  id: string;
  name: string;
  count: number;
  playbooks: string[];
}

interface TacticColumn {
  id: string;
  name: string;
  techniques: TechniqueItem[];
}

const TACTICS_MATRIX: TacticColumn[] = [
  {
    id: 'TA0001',
    name: 'Initial Access',
    techniques: [
      {
        id: 'T1566.002',
        name: 'Spearphishing Link',
        count: 5,
        playbooks: ['Phishing Detection', 'Proactive Phishing'],
      },
      {
        id: 'T1189',
        name: 'Drive-by Compromise',
        count: 2,
        playbooks: ['Phishing Detection'],
      },
      {
        id: 'T1566',
        name: 'Phishing via Document',
        count: 1,
        playbooks: ['LOLBin Chain Detection'],
      },
    ],
  },
  {
    id: 'TA0002',
    name: 'Execution',
    techniques: [
      {
        id: 'T1204.002',
        name: 'User Execution: Malicious File',
        count: 2,
        playbooks: ['Malware Detection'],
      },
      {
        id: 'T1059.001',
        name: 'PowerShell Interpreter',
        count: 3,
        playbooks: ['LOLBin Chain Detection'],
      },
      {
        id: 'T1059.006',
        name: 'Python Interpreter',
        count: 1,
        playbooks: ['LOLBin Chain Detection'],
      },
      {
        id: 'T1059',
        name: 'Command & Script Interpreter',
        count: 3,
        playbooks: ['Malware Detection', 'LOLBin Chain Detection'],
      },
    ],
  },
  {
    id: 'TA0005',
    name: 'Defense Evasion',
    techniques: [
      {
        id: 'T1027',
        name: 'Obfuscated Files or Info',
        count: 1,
        playbooks: ['Malware Detection'],
      },
      {
        id: 'T1036',
        name: 'Masquerading',
        count: 3,
        playbooks: ['Malware Detection', 'LOLBin Chain Detection'],
      },
      {
        id: 'T1036.007',
        name: 'Double File Extension',
        count: 2,
        playbooks: ['Malware Detection'],
      },
      {
        id: 'T1070.004',
        name: 'File Deletion (FIM, Wazuh mode)',
        count: 1,
        playbooks: ['Malware Detection'],
      },
      {
        id: 'T1218.010',
        name: 'Signed Binary: Regsvr32',
        count: 1,
        playbooks: ['LOLBin Chain Detection'],
      },
      {
        id: 'T1218.011',
        name: 'Signed Binary: Rundll32',
        count: 1,
        playbooks: ['LOLBin Chain Detection'],
      },
    ],
  },
  {
    id: 'TA0040',
    name: 'Impact',
    techniques: [
      {
        id: 'T1486',
        name: 'Data Encrypted for Impact (Ransomware)',
        count: 2,
        playbooks: ['Ransomware & Persistence Detection', 'Malware Detection'],
      },
      {
        id: 'T1565.001',
        name: 'Stored Data Manipulation (FIM)',
        count: 2,
        playbooks: ['Malware Detection'],
      },
      {
        id: 'T1490',
        name: 'Inhibit System Recovery',
        count: 2,
        playbooks: ['Ransomware & Persistence Detection'],
      },
    ],
  },
  {
    id: 'TA0003',
    name: 'Persistence',
    techniques: [
      {
        id: 'T1547.001',
        name: 'Registry Run Keys / Startup',
        count: 2,
        playbooks: ['Ransomware & Persistence Detection'],
      },
      {
        id: 'T1053.005',
        name: 'Scheduled Task Creation',
        count: 2,
        playbooks: ['Ransomware & Persistence Detection'],
      },
    ],
  },
];

const MATRIX_TECH_IDS = new Set(
  TACTICS_MATRIX.flatMap((tac) => tac.techniques.map((t) => t.id.toUpperCase()))
);

const PLAYBOOK_MAP: Array<{
  playbook: string;
  phase: string;
  techniques: Array<{ id: string; name: string; count: number }>;
}> = [
  {
    playbook: 'Malware Detection (FIM + VT)',
    phase: 'Execution, Defense Evasion, Impact',
    techniques: [
      { id: 'T1204.002', name: 'User Execution: Malicious File', count: 2 },
      { id: 'T1059', name: 'Command and Scripting Interpreter', count: 1 },
      { id: 'T1027', name: 'Obfuscated Files or Information', count: 1 },
      { id: 'T1036', name: 'Masquerading', count: 2 },
      { id: 'T1036.007', name: 'Double File Extension (100003, 100005)', count: 2 },
      { id: 'T1565.001', name: 'Stored Data Manipulation / FIM (550, 554)', count: 2 },
      { id: 'T1070.004', name: 'File Deletion / FIM in Wazuh mode (553)', count: 1 },
    ],
  },
  {
    playbook: 'Phishing Detection (URL + GSB/URLScan)',
    phase: 'Initial Access',
    techniques: [
      { id: 'T1566.002', name: 'Spearphishing Link', count: 2 },
      { id: 'T1189', name: 'Drive-by Compromise', count: 2 },
    ],
  },
  {
    playbook: 'Proactive Phishing (URLhaus feed)',
    phase: 'Initial Access (preventive)',
    techniques: [{ id: 'T1566.002', name: 'Spearphishing Link', count: 3 }],
  },
  {
    playbook: 'LOLBin Chain Detection (Sysmon)',
    phase: 'Execution, Defense Evasion',
    techniques: [
      { id: 'T1059.001', name: 'PowerShell (110001-110003)', count: 3 },
      { id: 'T1059.006', name: 'Python (110003)', count: 1 },
      { id: 'T1059', name: 'Script interpreter (110004, 110008)', count: 2 },
      { id: 'T1218.010', name: 'Regsvr32 (110007)', count: 1 },
      { id: 'T1218.011', name: 'Rundll32 (110007)', count: 1 },
      { id: 'T1036', name: 'Masquerading (110005)', count: 1 },
      { id: 'T1566', name: 'Phishing via document (110006)', count: 1 },
    ],
  },
  {
    playbook: 'Ransomware & Persistence Detection (H6)',
    phase: 'Impact & Persistence (Sysmon)',
    techniques: [
      { id: 'T1486', name: 'Data Encrypted for Impact / Canary (100004)', count: 2 },
      { id: 'T1490', name: 'Inhibit System Recovery (110039-110040)', count: 2 },
      { id: 'T1547.001', name: 'Registry Run Keys Autostart (110041-110042)', count: 2 },
      { id: 'T1053.005', name: 'Scheduled Task Creation (110043-110044)', count: 2 },
    ],
  },
];

// ATT&CK mengkatalogkan teknik penyerang; tindakan pertahanan sistem ini memakai D3FEND.
// Selaras dengan docs/ilmiah/MITRE-ATTACK-MAPPING.md bagian 1.1.
const DEFENSE_ACTIONS: Array<{ id: string; name: string; action: string }> = [
  { id: 'D3-FIM', name: 'File Integrity Monitoring', action: 'File monitoring (FIM)' },
  { id: 'D3-FHRA', name: 'File Hash Reputation Analysis', action: 'Lookup hash VT, MalwareBazaar, MISP' },
  { id: 'D3-URA', name: 'URL Reputation Analysis', action: 'Lookup URL GSB, URLScan, URLhaus' },
  { id: 'D3-PSA', name: 'Process Spawn Analysis', action: 'Sensor process-chain' },
  { id: 'D3-CQ', name: 'Content Quarantine', action: 'Quarantine file' },
  { id: 'D3-RF', name: 'Restore File', action: 'Restore a file from quarantine' },
  { id: 'D3-DNSDL', name: 'DNS Denylisting', action: 'Sinkhole domains in the hosts file' },
  { id: 'D3-DF', name: 'Decoy File', action: 'Anti-ransomware canary file' },
  { id: 'D3-SDM', name: 'System Daemon Monitoring', action: 'Health monitor' },
];

interface MitreHitRow {
  technique_id: string;
  count: number;
  max_level?: number;
}

interface MitreHitsState {
  source: string;
  totalEvents: number;
  counts: Map<string, number>;
}

function extractFallbackMitreCounts(events: FleetEvent[]): {
  counts: Map<string, number>;
  totalEvents: number;
} {
  const counts = new Map<string, number>();
  const techRe = /\bT1\d{3}(?:\.\d{3})?\b/gi;
  let totalEvents = 0;
  for (const ev of events) {
    const text = `${ev.mitre || ''} ${ev.rule_desc || ''} ${ev.ai || ''}`;
    const matched = new Set((text.match(techRe) || []).map((m) => m.toUpperCase()));
    if (matched.size > 0) totalEvents += 1;
    for (const id of matched) {
      counts.set(id, (counts.get(id) || 0) + 1);
    }
  }
  return { counts, totalEvents };
}

export function MitreAttackView({
  health,
  onSelectTechnique,
  initialTab,
  navSeq,
}: {
  health?: FleetHealth | null;
  onSelectTechnique?: (techniqueId: string) => void;
  initialTab?: 'matrix' | 'playbooks';
  navSeq?: number;
} = {}) {
  const [activeTab, setActiveTab] = useState<'matrix' | 'playbooks'>(
    () => initialTab || 'matrix'
  );
  const [prevNavSeq, setPrevNavSeq] = useState(navSeq);
  const [prevInitialTab, setPrevInitialTab] = useState(initialTab);

  if (navSeq !== undefined && navSeq !== prevNavSeq) {
    setPrevNavSeq(navSeq);
    setPrevInitialTab(initialTab);
    if (initialTab) setActiveTab(initialTab);
  } else if (navSeq === undefined && initialTab !== prevInitialTab) {
    setPrevInitialTab(initialTab);
    if (initialTab) setActiveTab(initialTab);
  }

  const [hitsState, setHitsState] = useState<MitreHitsState | null>(null);
  const [onlyWithHits, setOnlyWithHits] = useState(false);

  // Hit teknik live dari riwayat 30 hari terakhir (sumber utama: /api/mitre/hits;
  // fallback /api/events/history hanya dipanggil bila /api/mitre/hits gagal).
  const [sinceIso] = useState(() =>
    new Date(Date.now() - 30 * 24 * 3600 * 1000).toISOString()
  );

  useEffect(() => {
    let cancelled = false;
    let activeController: AbortController | null = null;

    async function loadFallback(signal: AbortSignal) {
      try {
        const res = await fetch(
          `/api/events/history?since=${encodeURIComponent(sinceIso)}&limit=500&source=all`,
          { signal, cache: 'no-store' }
        );
        if (!res.ok || cancelled) return;
        const data = (await res.json()) as { events?: FleetEvent[] };
        if (cancelled) return;
        const { counts, totalEvents } = extractFallbackMitreCounts(
          Array.isArray(data.events) ? data.events : []
        );
        setHitsState({
          source: 'client-fallback',
          totalEvents,
          counts,
        });
      } catch {
        // Abaikan error abort / jaringan pada fallback
      }
    }

    async function loadHits() {
      if (typeof document !== 'undefined' && document.visibilityState === 'hidden') return;
      if (activeController) activeController.abort();
      const controller = new AbortController();
      activeController = controller;

      try {
        const res = await fetch(
          `/api/mitre/hits?since=${encodeURIComponent(sinceIso)}&limit=100`,
          { signal: controller.signal, cache: 'no-store' }
        );
        if (!res.ok) {
          await loadFallback(controller.signal);
          return;
        }
        const data = (await res.json()) as {
          source?: string;
          total_events?: number;
          techniques?: MitreHitRow[];
        };
        if (cancelled) return;
        if (!Array.isArray(data.techniques)) {
          await loadFallback(controller.signal);
          return;
        }
        const counts = new Map<string, number>();
        for (const t of data.techniques) {
          if (t?.technique_id) {
            counts.set(t.technique_id.toUpperCase(), Number(t.count || 0));
          }
        }
        setHitsState({
          source: data.source || 'soar-indexer',
          totalEvents: Number(data.total_events || 0),
          counts,
        });
      } catch (err: unknown) {
        if (err instanceof DOMException && err.name === 'AbortError') return;
        if (!cancelled) {
          await loadFallback(controller.signal);
        }
      }
    }

    void loadHits();
    const timer = setInterval(loadHits, 60_000);
    const onVis = () => {
      if (document.visibilityState === 'visible') void loadHits();
    };
    document.addEventListener('visibilitychange', onVis);
    return () => {
      cancelled = true;
      if (activeController) activeController.abort();
      clearInterval(timer);
      document.removeEventListener('visibilitychange', onVis);
    };
  }, [sinceIso]);

  // Agregasikan hit ke sel matrix (sub-teknik yang belum punya sel sendiri diagregasi ke parent)
  const { matrixCounts, matrixTotalHits, unmappedHits } = useMemo(() => {
    const mapped = new Map<string, number>();
    let other = 0;
    if (hitsState) {
      for (const [rawId, count] of hitsState.counts.entries()) {
        const id = rawId.toUpperCase();
        if (MATRIX_TECH_IDS.has(id)) {
          mapped.set(id, (mapped.get(id) || 0) + count);
        } else {
          const parentId = id.includes('.') ? id.split('.')[0] : '';
          if (parentId && MATRIX_TECH_IDS.has(parentId)) {
            mapped.set(parentId, (mapped.get(parentId) || 0) + count);
          } else {
            other += count;
          }
        }
      }
    }
    let total = 0;
    for (const v of mapped.values()) total += v;
    return { matrixCounts: mapped, matrixTotalHits: total, unmappedHits: other };
  }, [hitsState]);

  const isNativeCore = health?.wazuh_enabled === false;
  const sourceLabel = hitsState
    ? hitsState.source === 'soar-indexer'
      ? isNativeCore
        ? 'soar-indexer-rs'
        : 'Indexer'
      : hitsState.source === 'client-fallback'
        ? 'Client sample (500)'
        : 'SQLite str8 fallback'
    : 'Loading...';

  const totalTech = MATRIX_TECH_IDS.size;
  const activeTechCount = useMemo(() => {
    let count = 0;
    for (const v of matrixCounts.values()) {
      if (v > 0) count += 1;
    }
    return count;
  }, [matrixCounts]);

  const maxTechHits = useMemo(() => {
    let max = 1;
    for (const v of matrixCounts.values()) {
      if (v > max) max = v;
    }
    return max;
  }, [matrixCounts]);

  return (
    <div className="space-y-4">
      {/* KPI Header Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 bg-white border border-[#D3DAE6] rounded-[4px] divide-y lg:divide-y-0 lg:divide-x divide-[#E9EDF3] text-center">
        <div className="p-3.5">
          <div className="text-[12px] text-[#535966] font-medium">Live detections (30d)</div>
          <div
            className={`text-[26px] font-semibold font-mono tabular-nums leading-tight mt-1 ${
              matrixTotalHits > 0 ? 'text-[#BD271E]' : 'text-[#1A1C21]'
            }`}
          >
            {matrixTotalHits.toLocaleString('en-US')}
          </div>
          <div className="text-[11px] text-[#69707D] mt-0.5">
            {activeTechCount} of {totalTech} techniques detected
          </div>
        </div>
        <div className="p-3.5">
          <div className="text-[12px] text-[#535966] font-medium">Mapped playbooks</div>
          <div className="text-[26px] font-semibold text-[#006BB4] font-mono tabular-nums leading-tight mt-1">
            {PLAYBOOK_MAP.length}
          </div>
          <div className="text-[11px] text-[#69707D] mt-0.5">Tested str8-flow / Orchestrator workflows</div>
        </div>
        <div className="p-3.5">
          <div className="text-[12px] text-[#535966] font-medium">Unique techniques</div>
          <div className="text-[26px] font-semibold text-[#007871] font-mono tabular-nums leading-tight mt-1">
            {totalTech}
          </div>
          <div className="text-[11px] text-[#69707D] mt-0.5">Matrix v14.1 enterprise</div>
        </div>
        <div className="p-3.5">
          <div className="text-[12px] text-[#535966] font-medium">Tactics covered</div>
          <div className="text-[26px] font-semibold text-[#1A1C21] font-mono tabular-nums leading-tight mt-1">
            {TACTICS_MATRIX.length}
          </div>
          <div className="text-[11px] text-[#69707D] mt-0.5">Attack chain phases</div>
        </div>
      </div>

      {/* Subheader Toolbar & View Switcher */}
      <div className="bg-white border border-[#D3DAE6] rounded-[4px] px-4 py-2.5 flex flex-wrap items-center justify-between gap-3 text-[12px]">
        <div className="flex flex-wrap items-center gap-2">
          <WuiIcon type="grokApp" size={20} />
          <span className="font-semibold text-[#1A1C21]">
            MITRE ATT&amp;CK Framework Navigator
          </span>
          <span className="text-[#98A2B3]">·</span>
          <span className="text-[#535966] text-[11.5px]">
            Last 30 days
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          {activeTab === 'matrix' && (
            <label className="inline-flex items-center gap-1.5 text-[11.5px] text-[#535966] cursor-pointer select-none">
              <input
                type="checkbox"
                checked={onlyWithHits}
                onChange={(e) => setOnlyWithHits(e.target.checked)}
                className="accent-[#006BB4] cursor-pointer"
              />
              <span>Only with hits ({activeTechCount})</span>
            </label>
          )}

          <div className="inline-flex rounded-[4px] border border-[#D3DAE6] bg-[#FAFBFD] p-0.5">
            <button
              type="button"
              onClick={() => setActiveTab('matrix')}
              className={`px-3 py-1 rounded-[2px] text-[11px] font-medium transition-colors flex items-center gap-1.5 cursor-pointer ${
                activeTab === 'matrix'
                  ? 'bg-white text-[#006BB4] font-semibold border border-[#D3DAE6]'
                  : 'text-[#535966] hover:text-[#1A1C21]'
              }`}
            >
              <WuiIcon type="grid" size="s" className="text-[#006BB4]" />
              <span>Enterprise Matrix</span>
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('playbooks')}
              className={`px-3 py-1 rounded-[2px] text-[11px] font-medium transition-colors flex items-center gap-1.5 cursor-pointer ${
                activeTab === 'playbooks'
                  ? 'bg-white text-[#006BB4] font-semibold border border-[#D3DAE6]'
                  : 'text-[#535966] hover:text-[#1A1C21]'
              }`}
            >
              <WuiIcon type="bolt" size="s" className="text-[#017D73]" />
              <span>Playbook Pipeline</span>
            </button>
          </div>
        </div>
      </div>

      {/* VIEW 1: Enterprise Matrix Grid */}
      {activeTab === 'matrix' && (
        <WuiPanel bodyClassName="p-4">
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-5 gap-3">
            {TACTICS_MATRIX.map((tac) => {
              const visibleTechs = onlyWithHits
                ? tac.techniques.filter((t) => (matrixCounts.get(t.id.toUpperCase()) || 0) > 0)
                : tac.techniques;
              const tacticHits = tac.techniques.reduce(
                (sum, t) => sum + (matrixCounts.get(t.id.toUpperCase()) || 0),
                0
              );

              return (
                <div
                  key={tac.id}
                  className="border border-[#D3DAE6] rounded-[4px] bg-[#FAFBFD] overflow-hidden flex flex-col"
                >
                  {/* Header kolom taktik: bersih bergaya OUI */}
                  <div className="bg-white border-b border-[#D3DAE6] px-3 py-2.5">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[10.5px] font-mono font-semibold text-[#006BB4]">
                        {tac.id}
                      </span>
                      <span
                        className={`text-[11px] font-mono tabular-nums ${
                          tacticHits > 0
                            ? 'font-semibold text-[#BD271E]'
                            : 'text-[#98A2B3]'
                        }`}
                        title={`Total 30-day detections in ${tac.name}`}
                      >
                        {tacticHits > 0 ? `${tacticHits.toLocaleString('en-US')} ${tacticHits === 1 ? 'hit' : 'hits'}` : '0 hits'}
                      </span>
                    </div>
                    <div className="text-[13px] font-semibold text-[#1A1C21] mt-0.5 truncate" title={tac.name}>
                      {tac.name}
                    </div>
                    <div className="text-[10.5px] text-[#69707D] mt-0.5">
                      {visibleTechs.length} techniques{onlyWithHits ? ' with hits' : ''}
                    </div>
                  </div>

                  {/* Daftar kartu teknik */}
                  <div className="p-2 space-y-2 flex-1">
                    {visibleTechs.length === 0 ? (
                      <div className="py-6 px-2 text-center text-[11px] text-[#8A94A6]">
                        No detections in this period.
                      </div>
                    ) : (
                      visibleTechs.map((t) => {
                        const hits = matrixCounts.get(t.id.toUpperCase()) || 0;
                        const hasHit = hits > 0;
                        const hitBarPct = hasHit
                          ? Math.max(12, Math.round((hits / maxTechHits) * 100))
                          : 0;
                        return (
                          <button
                            type="button"
                            key={t.id}
                            onClick={() => onSelectTechnique?.(t.id)}
                            title={`Filter Security Events by ${t.id} (${t.name})`}
                            className={`w-full text-left bg-white rounded-[4px] p-2.5 transition-colors cursor-pointer group border ${
                              hasHit
                                ? 'border-[#D3DAE6] border-l-[3px] border-l-[#BD271E] hover:border-[#006BB4] hover:border-l-[#BD271E]'
                                : 'border-[#E9EDF3] hover:border-[#006BB4]'
                            }`}
                          >
                            <div className="flex items-baseline justify-between gap-2">
                              <span className="font-mono text-[11px] font-semibold text-[#006BB4] group-hover:underline">
                                {t.id}
                              </span>
                              <span
                                className={`font-mono text-[11px] tabular-nums shrink-0 ${
                                  hasHit
                                    ? 'font-semibold text-[#BD271E]'
                                    : 'text-[#98A2B3]'
                                }`}
                              >
                                {hasHit ? `${hits.toLocaleString('en-US')} ${hits === 1 ? 'hit' : 'hits'}` : '0'}
                              </span>
                            </div>

                            <div className="text-[12px] font-medium text-[#1A1C21] mt-1 leading-snug">
                              {t.name}
                            </div>

                            {hasHit && (
                              <div className="mt-2 h-1 w-full bg-[#F5F7FA] rounded-[1px] overflow-hidden">
                                <div
                                  className="h-full bg-[#BD271E]/80 rounded-[1px]"
                                  style={{ width: `${hitBarPct}%` }}
                                />
                              </div>
                            )}

                            <div
                              className="mt-2 pt-1.5 border-t border-[#F0F3F7] text-[10.5px] text-[#69707D] truncate"
                              title={t.playbooks.join(', ')}
                            >
                              {t.playbooks.join(' · ')}
                            </div>
                          </button>
                        );
                      })
                    )}
                  </div>
                </div>
              );
            })}
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[#E9EDF3] mt-4 pt-3 text-[11px] text-[#535966]">
            <span>
              Live hits, last 30 days: <strong className="text-[#1A1C21] font-mono tabular-nums">{matrixTotalHits.toLocaleString('en-US')}</strong> detections in the matrix
              {unmappedHits > 0
                ? ` (+${unmappedHits.toLocaleString('en-US')} outside the matrix)`
                : ''}
              {hitsState ? ` (${hitsState.totalEvents.toLocaleString('en-US')} events with a MITRE ID)` : ''} · source:{' '}
              <span className="font-mono text-[#1A1C21]">{sourceLabel}</span>
            </span>
            <span className="text-[#69707D] font-mono">MITRE ATT&amp;CK v14.1 Enterprise Matrix</span>
          </div>
        </WuiPanel>
      )}

      {/* VIEW 2: Playbook Pipeline View */}
      {activeTab === 'playbooks' && (
        <div className="space-y-3">
          {PLAYBOOK_MAP.map((pb) => (
            <WuiPanel
              key={pb.playbook}
              title={
                <span className="flex items-center gap-2 text-[13px] font-semibold text-[#1A1C21]">
                  <WuiIcon type="bolt" size="s" className="text-[#006BB4]" />
                  <span>{pb.playbook}</span>
                </span>
              }
              right={<span className="text-[11px] font-mono text-[#535966]">{pb.phase}</span>}
              bodyClassName="p-3.5 grid grid-cols-1 md:grid-cols-2 gap-3"
            >
              {pb.techniques.map((t) => {
                const hits = matrixCounts.get(t.id.toUpperCase()) || 0;
                return (
                  <button
                    type="button"
                    key={t.id}
                    onClick={() => onSelectTechnique?.(t.id)}
                    className={`text-left border rounded-[4px] p-3 flex items-start gap-2.5 bg-white hover:border-[#006BB4] transition-colors cursor-pointer group ${
                      hits > 0
                        ? 'border-[#D3DAE6] border-l-[3px] border-l-[#BD271E]'
                        : 'border-[#E9EDF3]'
                    }`}
                  >
                    <WuiIcon type="securityAnalyticsApp" size="m" className="ouiIcon--mono text-[#006BB4] mt-0.5 shrink-0" />
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-[12px] font-semibold text-[#006BB4] group-hover:underline">
                          {t.id}
                        </span>
                        <div className="flex items-center gap-2 text-[11px] font-mono tabular-nums shrink-0">
                          <span className={hits > 0 ? 'font-semibold text-[#BD271E]' : 'text-[#98A2B3]'}>
                            {hits > 0 ? `${hits} ${hits === 1 ? 'hit' : 'hits'}` : '0 hits'}
                          </span>
                          <span className="text-[#D3DAE6]">|</span>
                          <span className="text-[#535966]">
                            {t.count} {t.count === 1 ? 'rule' : 'rules'}
                          </span>
                        </div>
                      </div>
                      <div className="text-[12px] text-[#535966] mt-0.5 leading-snug">{t.name}</div>
                    </div>
                  </button>
                );
              })}
            </WuiPanel>
          ))}
          <WuiPanel
            title={
              <span className="text-[13px] font-semibold text-[#1A1C21]">
                Defensive actions (MITRE D3FEND)
              </span>
            }
            bodyClassName="p-3.5"
          >
            <ul className="grid grid-cols-1 md:grid-cols-3 gap-3">
              {DEFENSE_ACTIONS.map((d) => (
                <li key={d.id} className="border border-[#E9EDF3] rounded-[4px] p-3 bg-white">
                  <div className="font-mono text-[12px] font-semibold text-[#007871]">{d.id}</div>
                  <div className="text-[12px] font-medium text-[#1A1C21] mt-0.5">{d.action}</div>
                  <div className="text-[11px] text-[#535966] mt-0.5">{d.name}</div>
                </li>
              ))}
            </ul>
          </WuiPanel>
        </div>
      )}
    </div>
  );
}
