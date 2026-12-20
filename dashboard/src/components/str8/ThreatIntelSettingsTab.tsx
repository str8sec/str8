'use client';

import React, { useState } from 'react';
import { WuiIcon } from '../wui/WuiIcon';
import { WuiCallOut, WuiPanel } from '../wui/WuiPrimitives';
import type { ThreatIntelConfig, ThreatIntelSource } from '@/lib/aiConfig';

type ThreatIntelSourceWithClear = ThreatIntelSource & { clear_api_key?: boolean };

interface ThreatIntelSettingsTabProps {
  tiConfig: ThreatIntelConfig;
  readOnly?: boolean;
  onChange: (next: ThreatIntelConfig) => void;
}

function clampInt(raw: string, fallback: number, min: number, max: number): number {
  const parsed = parseInt(raw, 10);
  if (Number.isNaN(parsed)) return fallback;
  return Math.min(max, Math.max(min, parsed));
}

export function ThreatIntelSettingsTab({
  tiConfig,
  readOnly = false,
  onChange,
}: ThreatIntelSettingsTabProps) {
  const [showVtKey, setShowVtKey] = useState(false);
  const [showMbKey, setShowMbKey] = useState(false);
  const [showOtxKey, setShowOtxKey] = useState(false);

  // Draft string agar input angka bisa dikosongkan (Backspace) tanpa mental ke default saat mengetik
  const [drafts, setDrafts] = useState<Record<string, string>>({});

  const getNumVal = (key: string, current: number | undefined, fallback: number): string => {
    if (Object.prototype.hasOwnProperty.call(drafts, key)) return drafts[key];
    return String(current ?? fallback);
  };

  const handleNumChange = (key: string, raw: string, apply: (n: number) => void) => {
    setDrafts((prev) => ({ ...prev, [key]: raw }));
    if (raw.trim() === '') return;
    const parsed = parseInt(raw, 10);
    if (!Number.isNaN(parsed)) {
      apply(parsed);
    }
  };

  const handleNumBlur = (
    key: string,
    fallback: number,
    min: number,
    max: number,
    apply: (n: number) => void
  ) => {
    const raw = drafts[key];
    setDrafts((prev) => {
      const next = { ...prev };
      delete next[key];
      return next;
    });
    if (raw === undefined) return;
    apply(clampInt(raw, fallback, min, max));
  };

  const vtHigh = tiConfig.sources.virustotal.min_engines_high ?? 2;
  const vtCritical = tiConfig.sources.virustotal.min_engines_critical ?? 10;
  const thresholdInvalid = vtCritical < vtHigh;

  const updateSource = (
    sourceKey: 'virustotal' | 'malwarebazaar' | 'alienvault_otx' | 'misp',
    patch: Partial<ThreatIntelSourceWithClear>
  ) => {
    onChange({
      ...tiConfig,
      sources: {
        ...tiConfig.sources,
        [sourceKey]: {
          ...tiConfig.sources[sourceKey],
          ...patch,
        } as ThreatIntelSource,
      },
    });
  };

  return (
    <WuiPanel
      title="Multi-Source Threat Intelligence Synthesis (Ensemble)"
      subtitle="Sintesis koroborasi multi-intelijen: VirusTotal, MalwareBazaar, AlienVault OTX, dan MISP OSINT."
      accentColor="#007871"
      right={
        <div className="flex items-center gap-2 text-[12px]">
          <span className="text-[#535966] font-medium">Mode Konsensus:</span>
          <select
            value={tiConfig.consensus_mode}
            disabled={readOnly}
            onChange={(e) => onChange({ ...tiConfig, consensus_mode: e.target.value })}
            className="h-8 px-2.5 border border-[#D3DAE6] rounded-[4px] text-[12px] font-semibold bg-white focus:outline-none focus:border-[#006BB4] disabled:bg-[#F5F7FA] disabled:text-[#535966]"
          >
            <option value="ensemble">Ensemble (Zero False-Negative)</option>
            <option value="majority">Majority Vote (Minimal 2 Sumber)</option>
            <option value="vt_first">Primary VT with Fallback</option>
          </select>
        </div>
      }
      bodyClassName="p-4 space-y-3"
    >
      {thresholdInvalid && (
        <WuiCallOut tone="danger">
          Ambang VirusTotal CRITICAL ({vtCritical}) harus lebih besar atau sama dengan ambang HIGH ({vtHigh}).
        </WuiCallOut>
      )}

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {/* Card VirusTotal */}
        <div className="p-4 border border-[#D3DAE6] rounded-[4px] bg-[#FAFBFD] space-y-3">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <WuiIcon type="globe" size="m" className="text-[#006BB4]" />
              <span className="font-semibold text-[#1A1C21] text-[13px]">1. VirusTotal API (Reputasi Hash Global)</span>
            </div>
            <input
              type="checkbox"
              checked={tiConfig.sources.virustotal.enabled}
              disabled={readOnly}
              aria-label="Aktifkan VirusTotal API"
              onChange={(e) => updateSource('virustotal', { enabled: e.target.checked })}
              className="rounded-[2px] text-[#006BB4] focus:ring-0"
            />
          </div>
          <div className="grid grid-cols-2 gap-2 text-[12px]">
            <div>
              <label className="block text-[#535966] mb-1">Ambang Deteksi HIGH</label>
              <input
                type="number"
                min="1"
                max="50"
                disabled={readOnly}
                value={getNumVal('vt_high', tiConfig.sources.virustotal.min_engines_high, 2)}
                onChange={(e) =>
                  handleNumChange('vt_high', e.target.value, (val) =>
                    updateSource('virustotal', { min_engines_high: val })
                  )
                }
                onBlur={() =>
                  handleNumBlur('vt_high', 2, 1, 50, (val) =>
                    updateSource('virustotal', { min_engines_high: val })
                  )
                }
                className="w-full h-8 px-2.5 border border-[#D3DAE6] rounded-[4px] bg-white text-[12px] disabled:bg-[#F5F7FA] disabled:text-[#535966]"
              />
              <span className="text-[10px] text-[#69707D]">Auto-quarantine (HIGH)</span>
            </div>
            <div>
              <label className="block text-[#535966] mb-1">Ambang CRITICAL</label>
              <input
                type="number"
                min="2"
                max="70"
                disabled={readOnly}
                value={getNumVal('vt_critical', tiConfig.sources.virustotal.min_engines_critical, 10)}
                onChange={(e) =>
                  handleNumChange('vt_critical', e.target.value, (val) =>
                    updateSource('virustotal', { min_engines_critical: val })
                  )
                }
                onBlur={() =>
                  handleNumBlur('vt_critical', 10, 2, 70, (val) =>
                    updateSource('virustotal', { min_engines_critical: val })
                  )
                }
                className={`w-full h-8 px-2.5 border rounded-[4px] bg-white text-[12px] disabled:bg-[#F5F7FA] disabled:text-[#535966] ${
                  thresholdInvalid ? 'border-[#BD271E]' : 'border-[#D3DAE6]'
                }`}
              />
              <span className="text-[10px] text-[#69707D]">Auto-quarantine (CRITICAL)</span>
            </div>
          </div>
          <div>
            <div className="flex items-center justify-between mb-1">
              <label className="block text-[#535966] text-[12px]">API Key VirusTotal</label>
              {!readOnly && tiConfig.sources.virustotal.has_api_key && (
                <button
                  type="button"
                  onClick={() =>
                    updateSource('virustotal', {
                      api_key: '',
                      has_api_key: false,
                      clear_api_key: true,
                    })
                  }
                  className="text-[11px] text-[#BD271E] hover:underline cursor-pointer"
                >
                  Hapus Key
                </button>
              )}
            </div>
            <div className="relative">
              <input
                type={showVtKey ? 'text' : 'password'}
                disabled={readOnly}
                value={tiConfig.sources.virustotal.api_key || ''}
                onChange={(e) =>
                  updateSource('virustotal', {
                    api_key: e.target.value,
                    clear_api_key: false,
                  })
                }
                placeholder={tiConfig.sources.virustotal.has_api_key ? 'Tersimpan di server' : 'API Key VT'}
                className="w-full h-8 pl-2.5 pr-8 border border-[#D3DAE6] rounded-[4px] bg-white text-[12px] font-mono disabled:bg-[#F5F7FA] disabled:text-[#535966]"
              />
              <button
                type="button"
                onClick={() => setShowVtKey(!showVtKey)}
                aria-label={showVtKey ? 'Sembunyikan API Key VirusTotal' : 'Tampilkan API Key VirusTotal'}
                className="absolute right-2 top-1/2 -translate-y-1/2 text-[#69707D] cursor-pointer"
              >
                {showVtKey ? <WuiIcon type="eyeClosed" size="s" /> : <WuiIcon type="eye" size="s" />}
              </button>
            </div>
          </div>
        </div>

        {/* Card MalwareBazaar */}
        <div className="p-4 border border-[#D3DAE6] rounded-[4px] bg-[#FAFBFD] space-y-3">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <WuiIcon type="database" size="m" className="text-[#006BB4]" />
              <span className="font-semibold text-[#1A1C21] text-[13px]">2. MalwareBazaar (Signature Database)</span>
            </div>
            <input
              type="checkbox"
              checked={tiConfig.sources.malwarebazaar.enabled}
              disabled={readOnly}
              aria-label="Aktifkan MalwareBazaar"
              onChange={(e) => updateSource('malwarebazaar', { enabled: e.target.checked })}
              className="rounded-[2px] text-[#006BB4] focus:ring-0"
            />
          </div>
          <div className="text-[12px] space-y-1.5 pt-1">
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={tiConfig.sources.malwarebazaar.auto_escalate ?? true}
                disabled={readOnly}
                onChange={(e) => updateSource('malwarebazaar', { auto_escalate: e.target.checked })}
                className="rounded-[2px] text-[#006BB4] focus:ring-0"
              />
              <span className="text-[#1A1C21]">Eskalasi Otomatis ke HIGH jika signature terdaftar</span>
            </label>
            <p className="text-[11px] text-[#69707D]">
              Mencegah celah false-negative ketika hash sampel baru belum terindeks penuh di engine antivirus VT.
            </p>
          </div>
          <div>
            <div className="flex items-center justify-between mb-1">
              <label className="block text-[#535966] text-[12px]">API Key MalwareBazaar (Auth-Key)</label>
              {!readOnly && tiConfig.sources.malwarebazaar.has_api_key && (
                <button
                  type="button"
                  onClick={() =>
                    updateSource('malwarebazaar', {
                      api_key: '',
                      has_api_key: false,
                      clear_api_key: true,
                    })
                  }
                  className="text-[11px] text-[#BD271E] hover:underline cursor-pointer"
                >
                  Hapus Key
                </button>
              )}
            </div>
            <div className="relative">
              <input
                type={showMbKey ? 'text' : 'password'}
                disabled={readOnly}
                value={tiConfig.sources.malwarebazaar.api_key || ''}
                onChange={(e) =>
                  updateSource('malwarebazaar', {
                    api_key: e.target.value,
                    clear_api_key: false,
                  })
                }
                placeholder={tiConfig.sources.malwarebazaar.has_api_key ? 'Tersimpan di server' : 'API Key MB'}
                className="w-full h-8 pl-2.5 pr-8 border border-[#D3DAE6] rounded-[4px] bg-white text-[12px] font-mono disabled:bg-[#F5F7FA] disabled:text-[#535966]"
              />
              <button
                type="button"
                onClick={() => setShowMbKey(!showMbKey)}
                aria-label={showMbKey ? 'Sembunyikan API Key MalwareBazaar' : 'Tampilkan API Key MalwareBazaar'}
                className="absolute right-2 top-1/2 -translate-y-1/2 text-[#69707D] cursor-pointer"
              >
                {showMbKey ? <WuiIcon type="eyeClosed" size="s" /> : <WuiIcon type="eye" size="s" />}
              </button>
            </div>
          </div>
        </div>

        {/* Card AlienVault OTX */}
        <div className="p-4 border border-[#D3DAE6] rounded-[4px] bg-[#FAFBFD] space-y-3">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <WuiIcon type="memory" size="m" className="text-[#006BB4]" />
              <span className="font-semibold text-[#1A1C21] text-[13px]">3. AlienVault OTX (Open Threat Exchange)</span>
            </div>
            <input
              type="checkbox"
              checked={tiConfig.sources.alienvault_otx.enabled}
              disabled={readOnly}
              aria-label="Aktifkan AlienVault OTX"
              onChange={(e) => updateSource('alienvault_otx', { enabled: e.target.checked })}
              className="rounded-[2px] text-[#006BB4] focus:ring-0"
            />
          </div>
          <div className="text-[12px]">
            <label className="block text-[#535966] mb-1">Ambang Batas Pulses (Threat Pulses)</label>
            <input
              type="number"
              min="1"
              max="10"
              disabled={readOnly}
              value={getNumVal('otx_pulses', tiConfig.sources.alienvault_otx.min_pulses, 1)}
              onChange={(e) =>
                handleNumChange('otx_pulses', e.target.value, (val) =>
                  updateSource('alienvault_otx', { min_pulses: val })
                )
              }
              onBlur={() =>
                handleNumBlur('otx_pulses', 1, 1, 10, (val) =>
                  updateSource('alienvault_otx', { min_pulses: val })
                )
              }
              className="w-full h-8 px-2.5 border border-[#D3DAE6] rounded-[4px] bg-white text-[12px] disabled:bg-[#F5F7FA] disabled:text-[#535966]"
            />
            <span className="text-[10px] text-[#69707D]">Minimal pulse untuk mengindikasikan file berbahaya</span>
          </div>
          <div>
            <div className="flex items-center justify-between mb-1">
              <label className="block text-[#535966] text-[12px]">API Key OTX</label>
              {!readOnly && tiConfig.sources.alienvault_otx.has_api_key && (
                <button
                  type="button"
                  onClick={() =>
                    updateSource('alienvault_otx', {
                      api_key: '',
                      has_api_key: false,
                      clear_api_key: true,
                    })
                  }
                  className="text-[11px] text-[#BD271E] hover:underline cursor-pointer"
                >
                  Hapus Key
                </button>
              )}
            </div>
            <div className="relative">
              <input
                type={showOtxKey ? 'text' : 'password'}
                disabled={readOnly}
                value={tiConfig.sources.alienvault_otx.api_key || ''}
                onChange={(e) =>
                  updateSource('alienvault_otx', {
                    api_key: e.target.value,
                    clear_api_key: false,
                  })
                }
                placeholder={tiConfig.sources.alienvault_otx.has_api_key ? 'Tersimpan di server' : 'API Key OTX'}
                className="w-full h-8 pl-2.5 pr-8 border border-[#D3DAE6] rounded-[4px] bg-white text-[12px] font-mono disabled:bg-[#F5F7FA] disabled:text-[#535966]"
              />
              <button
                type="button"
                onClick={() => setShowOtxKey(!showOtxKey)}
                aria-label={showOtxKey ? 'Sembunyikan API Key OTX' : 'Tampilkan API Key OTX'}
                className="absolute right-2 top-1/2 -translate-y-1/2 text-[#69707D] cursor-pointer"
              >
                {showOtxKey ? <WuiIcon type="eyeClosed" size="s" /> : <WuiIcon type="eye" size="s" />}
              </button>
            </div>
          </div>
        </div>

        {/* Card MISP OSINT & Cache TTL */}
        <div className="p-4 border border-[#D3DAE6] rounded-[4px] bg-[#FAFBFD] space-y-3">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <WuiIcon type="database" size="m" className="text-[#006BB4]" />
              <span className="font-semibold text-[#1A1C21] text-[13px]">4. MISP OSINT &amp; Cache TTL Policy</span>
            </div>
            <label className="inline-flex items-center gap-1.5 text-[11px] text-[#535966] cursor-pointer">
              <span>MISP Feed</span>
              <input
                type="checkbox"
                checked={tiConfig.sources.misp.enabled}
                disabled={readOnly}
                onChange={(e) => updateSource('misp', { enabled: e.target.checked })}
                className="rounded-[2px] text-[#006BB4] focus:ring-0"
              />
            </label>
          </div>
          <div className="grid grid-cols-3 gap-2 text-[12px]">
            <div>
              <label className="block text-[#535966] mb-1">TTL Malicious</label>
              <input
                type="number"
                min="1"
                max="30"
                disabled={readOnly}
                value={getNumVal('ttl_malicious', tiConfig.cache_ttl.malicious_days, 7)}
                onChange={(e) =>
                  handleNumChange('ttl_malicious', e.target.value, (val) =>
                    onChange({
                      ...tiConfig,
                      cache_ttl: { ...tiConfig.cache_ttl, malicious_days: val },
                    })
                  )
                }
                onBlur={() =>
                  handleNumBlur('ttl_malicious', 7, 1, 30, (val) =>
                    onChange({
                      ...tiConfig,
                      cache_ttl: { ...tiConfig.cache_ttl, malicious_days: val },
                    })
                  )
                }
                className="w-full h-8 px-2 border border-[#D3DAE6] rounded-[4px] bg-white text-[11px] disabled:bg-[#F5F7FA] disabled:text-[#535966]"
              />
              <span className="text-[10px] text-[#69707D]">Hari</span>
            </div>
            <div>
              <label className="block text-[#535966] mb-1">TTL Clean</label>
              <input
                type="number"
                min="1"
                max="168"
                disabled={readOnly}
                value={getNumVal('ttl_clean', tiConfig.cache_ttl.clean_hours, 24)}
                onChange={(e) =>
                  handleNumChange('ttl_clean', e.target.value, (val) =>
                    onChange({
                      ...tiConfig,
                      cache_ttl: { ...tiConfig.cache_ttl, clean_hours: val },
                    })
                  )
                }
                onBlur={() =>
                  handleNumBlur('ttl_clean', 24, 1, 168, (val) =>
                    onChange({
                      ...tiConfig,
                      cache_ttl: { ...tiConfig.cache_ttl, clean_hours: val },
                    })
                  )
                }
                className="w-full h-8 px-2 border border-[#D3DAE6] rounded-[4px] bg-white text-[11px] disabled:bg-[#F5F7FA] disabled:text-[#535966]"
              />
              <span className="text-[10px] text-[#69707D]">Jam</span>
            </div>
            <div>
              <label className="block text-[#535966] mb-1">TTL Unknown</label>
              <input
                type="number"
                min="1"
                max="24"
                disabled={readOnly}
                value={getNumVal('ttl_unknown', tiConfig.cache_ttl.unknown_hours, 6)}
                onChange={(e) =>
                  handleNumChange('ttl_unknown', e.target.value, (val) =>
                    onChange({
                      ...tiConfig,
                      cache_ttl: { ...tiConfig.cache_ttl, unknown_hours: val },
                    })
                  )
                }
                onBlur={() =>
                  handleNumBlur('ttl_unknown', 6, 1, 24, (val) =>
                    onChange({
                      ...tiConfig,
                      cache_ttl: { ...tiConfig.cache_ttl, unknown_hours: val },
                    })
                  )
                }
                className="w-full h-8 px-2 border border-[#D3DAE6] rounded-[4px] bg-white text-[11px] disabled:bg-[#F5F7FA] disabled:text-[#535966]"
              />
              <span className="text-[10px] text-[#69707D]">Jam</span>
            </div>
          </div>
          <p className="text-[11px] text-[#69707D] pt-1 leading-relaxed">
            Diferensial TTL melindungi kuota gratis API eksternal (maksimal 4 request/menit pada VT) saat armada 100 endpoint mengalami lonjakan insiden serentak.
          </p>
        </div>
      </div>
    </WuiPanel>
  );
}
