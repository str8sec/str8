'use client';

import React, { useEffect, useMemo, useState } from 'react';
import { WuiIcon } from '../wui/WuiIcon';
import { WuiBadge, WuiPanel } from '../wui/WuiPrimitives';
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
        playbooks: ['Deteksi Phishing', 'Proaktif Phishing'],
      },
      {
        id: 'T1189',
        name: 'Drive-by Compromise',
        count: 2,
        playbooks: ['Deteksi Phishing'],
      },
      {
        id: 'T1566',
        name: 'Phishing via Dokumen',
        count: 1,
        playbooks: ['Deteksi LOLBin Chain'],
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
        playbooks: ['Deteksi Malware'],
      },
      {
        id: 'T1059.001',
        name: 'PowerShell Interpreter',
        count: 3,
        playbooks: ['Deteksi LOLBin Chain'],
      },
      {
        id: 'T1059.006',
        name: 'Python Interpreter',
        count: 1,
        playbooks: ['Deteksi LOLBin Chain'],
      },
      {
        id: 'T1059',
        name: 'Command & Script Interpreter',
        count: 3,
        playbooks: ['Deteksi Malware', 'Deteksi LOLBin Chain'],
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
        playbooks: ['Deteksi Malware'],
      },
      {
        id: 'T1036',
        name: 'Masquerading',
        count: 3,
        playbooks: ['Deteksi Malware', 'Deteksi LOLBin Chain'],
      },
      {
        id: 'T1036.007',
        name: 'Double File Extension',
        count: 2,
        playbooks: ['Deteksi Malware'],
      },
      {
        id: 'T1218.010',
        name: 'Signed Binary: Regsvr32',
        count: 1,
        playbooks: ['Deteksi LOLBin Chain'],
      },
      {
        id: 'T1218.011',
        name: 'Signed Binary: Rundll32',
        count: 1,
        playbooks: ['Deteksi LOLBin Chain'],
      },
    ],
  },
  {
    id: 'TA0040',
    name: 'Impact & Remediation',
    techniques: [
      {
        id: 'T1486',
        name: 'Data Encrypted for Impact (Ransomware)',
        count: 2,
        playbooks: ['Deteksi Ransomware & Persistence', 'Deteksi Malware'],
      },
      {
        id: 'T1565.001',
        name: 'Stored Data Manipulation (FIM)',
        count: 2,
        playbooks: ['Deteksi Malware'],
      },
      {
        id: 'T1070.004',
        name: 'File Deletion (Remediasi)',
        count: 1,
        playbooks: ['Active Response - Quarantine'],
      },
      {
        id: 'T1484',
        name: 'Domain Policy (Sinkhole)',
        count: 3,
        playbooks: ['Active Response - Block Domain'],
      },
      {
        id: 'T1499',
        name: 'Endpoint DoS (Monitoring)',
        count: 1,
        playbooks: ['Health Monitor'],
      },
      {
        id: 'T1490',
        name: 'Inhibit System Recovery',
        count: 2,
        playbooks: ['Deteksi Ransomware & Persistence'],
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
        playbooks: ['Deteksi Ransomware & Persistence'],
      },
      {
        id: 'T1053.005',
        name: 'Scheduled Task Creation',
        count: 2,
        playbooks: ['Deteksi Ransomware & Persistence'],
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
    playbook: 'Deteksi Malware (FIM + VT)',
    phase: 'Execution, Defense Evasion, Impact',
    techniques: [
      { id: 'T1204.002', name: 'User Execution: Malicious File', count: 2 },
      { id: 'T1059', name: 'Command and Scripting Interpreter', count: 1 },
      { id: 'T1027', name: 'Obfuscated Files or Information', count: 1 },
      { id: 'T1036', name: 'Masquerading', count: 2 },
      { id: 'T1036.007', name: 'Double File Extension (100003, 100005)', count: 2 },
      { id: 'T1565.001', name: 'Stored Data Manipulation / FIM (550, 554)', count: 2 },
    ],
  },
  {
    playbook: 'Deteksi Phishing (URL + GSB/URLScan)',
    phase: 'Initial Access',
    techniques: [
      { id: 'T1566.002', name: 'Spearphishing Link', count: 2 },
      { id: 'T1189', name: 'Drive-by Compromise', count: 2 },
    ],
  },
  {
    playbook: 'Proaktif Phishing (URLhaus feed)',
    phase: 'Initial Access (preventif)',
    techniques: [{ id: 'T1566.002', name: 'Spearphishing Link', count: 3 }],
  },
  {
    playbook: 'Deteksi LOLBin Chain (Sysmon)',
    phase: 'Execution, Defense Evasion',
    techniques: [
      { id: 'T1059.001', name: 'PowerShell (110001-110003)', count: 3 },
      { id: 'T1059.006', name: 'Python (110003)', count: 1 },
      { id: 'T1059', name: 'Script interpreter (110004, 110008)', count: 2 },
      { id: 'T1218.010', name: 'Regsvr32 (110007)', count: 1 },
      { id: 'T1218.011', name: 'Rundll32 (110007)', count: 1 },
      { id: 'T1036', name: 'Masquerading (110005)', count: 1 },
      { id: 'T1566', name: 'Phishing via dokumen (110006)', count: 1 },
    ],
  },
  {
    playbook: 'Active Response - Quarantine',
    phase: 'Impact',
    techniques: [
      { id: 'T1070.004', name: 'File Deletion (remediasi)', count: 1 },
    ],
  },
  {
    playbook: 'Active Response - Block Domain',
    phase: 'Initial Access -> Impact',
    techniques: [{ id: 'T1484', name: 'Domain Policy Modification', count: 3 }],
  },
  {
    playbook: 'Deteksi Ransomware & Persistence (H6)',
    phase: 'Impact & Persistence (Sysmon)',
    techniques: [
      { id: 'T1486', name: 'Data Encrypted for Impact / Canary (100004)', count: 2 },
      { id: 'T1490', name: 'Inhibit System Recovery (110039-110040)', count: 2 },
      { id: 'T1547.001', name: 'Registry Run Keys Autostart (110041-110042)', count: 2 },
      { id: 'T1053.005', name: 'Scheduled Task Creation (110043-110044)', count: 2 },
    ],
  },
  {
    playbook: 'Health Monitor',
    phase: 'Impact (availability)',
    techniques: [{ id: 'T1499', name: 'Endpoint DoS (monitoring)', count: 1 }],
  },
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
    : 'Memuat...';

  const totalTech = MATRIX_TECH_IDS.size;

  return (
    <div className="space-y-4">
      {/* KPI Header Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-3 bg-white border border-[#D3DAE6] rounded-[4px] divide-y sm:divide-y-0 sm:divide-x divide-[#E9EDF3] text-center">
        <div className="p-3.5">
          <div className="text-[12px] text-[#535966] font-medium">Playbook dipetakan</div>
          <div className="text-[28px] font-semibold text-[#006BB4] font-mono tabular-nums leading-tight mt-1">
            {PLAYBOOK_MAP.length}
          </div>
          <div className="text-[11px] text-[#69707D] mt-0.5">Workflow teruji str8-flow / Orchestrator</div>
        </div>
        <div className="p-3.5">
          <div className="text-[12px] text-[#535966] font-medium">Teknik unik</div>
          <div className="text-[28px] font-semibold text-[#007871] font-mono tabular-nums leading-tight mt-1">
            {totalTech}
          </div>
          <div className="text-[11px] text-[#69707D] mt-0.5">Matrix v14.1 enterprise</div>
        </div>
        <div className="p-3.5">
          <div className="text-[12px] text-[#535966] font-medium">Taktik tercover</div>
          <div className="text-[28px] font-semibold text-[#1A1C21] font-mono tabular-nums leading-tight mt-1">
            {TACTICS_MATRIX.length}
          </div>
          <div className="text-[11px] text-[#69707D] mt-0.5">Fase rantai serangan</div>
        </div>
      </div>

      {/* Subheader Toolbar & View Switcher */}
      <div className="bg-white border border-[#D3DAE6] rounded-[4px] px-4 py-2.5 flex flex-wrap items-center justify-between gap-3 text-[12px]">
        <div className="flex items-center gap-2">
          <WuiIcon type="grokApp" size={18} />
          <span className="font-semibold text-[#1A1C21]">
            MITRE ATT&amp;CK Framework Navigator
          </span>
          <span className="text-[#69707D] text-[11px]">
            Playbook &amp; Detection Coverage Matrix
          </span>
        </div>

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
            <span>Enterprise Matrix Grid</span>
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
            <span>Playbook Pipeline View</span>
          </button>
        </div>
      </div>

      {/* VIEW 1: Enterprise Matrix Grid */}
      {activeTab === 'matrix' && (
        <WuiPanel bodyClassName="p-4 overflow-x-auto">
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-5 gap-4 min-w-[920px]">
            {TACTICS_MATRIX.map((tac) => (
              <div
                key={tac.id}
                className="border border-[#D3DAE6] rounded-[4px] bg-[#FAFBFD] overflow-hidden flex flex-col"
              >
                <div className="bg-[#EBF5FB] border-b border-[#D3DAE6] px-3.5 py-2.5">
                  <div className="text-[10px] font-mono font-bold text-[#006BB4]">
                    {tac.id}
                  </div>
                  <div className="text-[12px] font-bold text-[#1A1C21] truncate">
                    {tac.name}
                  </div>
                  <div className="text-[10px] text-[#535966] font-mono mt-0.5">
                    {tac.techniques.length} teknik aktif
                  </div>
                </div>

                <div className="p-2.5 space-y-2 flex-1">
                  {tac.techniques.map((t) => {
                    const hits = matrixCounts.get(t.id.toUpperCase()) || 0;
                    return (
                      <button
                        type="button"
                        key={t.id}
                        onClick={() => onSelectTechnique?.(t.id)}
                        className="w-full text-left bg-white border border-[#D3DAE6] rounded-[4px] p-2.5 hover:border-[#006BB4] transition-colors cursor-pointer"
                      >
                        <div className="flex items-center justify-between gap-1">
                          <span className="font-mono text-[11px] font-bold text-[#006BB4]">
                            {t.id}
                          </span>
                          <WuiBadge tone={hits > 0 ? 'danger' : 'default'} className="font-mono text-[10px]">
                            {hits} hits (30d)
                          </WuiBadge>
                        </div>
                        <div className="text-[11px] font-semibold text-[#1A1C21] mt-1 leading-snug">
                          {t.name}
                        </div>
                        <div className="mt-2 pt-1.5 border-t border-[#E9EDF3] flex flex-wrap gap-1">
                          {t.playbooks.map((pb) => (
                            <span
                              key={pb}
                              className="text-[9.5px] px-1.5 py-0.5 rounded-[2px] bg-[#FAFBFD] text-[#535966] border border-[#E9EDF3]"
                            >
                              {pb}
                            </span>
                          ))}
                        </div>
                      </button>
                    );
                  })}
                </div>
              </div>
            ))}
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[#E9EDF3] mt-4 pt-3 text-[11px] text-[#535966]">
            <span>
              Hit live 30 hari terakhir: {matrixTotalHits.toLocaleString('en-US')} deteksi pada matrix
              {unmappedHits > 0
                ? ` (+${unmappedHits.toLocaleString('en-US')} di luar matrix)`
                : ''}
              {hitsState ? ` (${hitsState.totalEvents.toLocaleString('en-US')} event bermitre)` : ''} · sumber:{' '}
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
              accentColor="#006BB4"
              title={
                <span className="flex items-center gap-2 text-[13px] font-semibold text-[#1A1C21]">
                  <WuiIcon type="bolt" size="s" className="text-[#006BB4]" />
                  <span>{pb.playbook}</span>
                </span>
              }
              right={<span className="text-[11px] font-mono text-[#535966]">{pb.phase}</span>}
              bodyClassName="p-3.5 grid grid-cols-1 md:grid-cols-2 gap-3"
            >
              {pb.techniques.map((t) => (
                <div
                  key={t.id}
                  className="border border-[#E9EDF3] rounded-[4px] p-3 flex items-start gap-2.5 bg-white"
                >
                  <WuiIcon type="securityAnalyticsApp" size="m" className="ouiIcon--mono text-[#006BB4] mt-0.5" />
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center justify-between gap-1">
                      <span className="font-mono text-[12px] font-semibold text-[#1A1C21]">{t.id}</span>
                      <span className="text-[11px] font-mono text-[#535966]">{t.count} aturan</span>
                    </div>
                    <div className="text-[12px] text-[#535966] mt-0.5 leading-snug">{t.name}</div>
                  </div>
                </div>
              ))}
            </WuiPanel>
          ))}
        </div>
      )}
    </div>
  );
}
