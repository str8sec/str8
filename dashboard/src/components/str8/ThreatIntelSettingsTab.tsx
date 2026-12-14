'use client';

import React, { useState } from 'react';
import { WuiIcon } from '../wui/WuiIcon';
import { WuiPanel } from '../wui/WuiPrimitives';
import type { ThreatIntelConfig } from '@/lib/aiConfig';

interface ThreatIntelSettingsTabProps {
  tiConfig: ThreatIntelConfig;
  onChange: (next: ThreatIntelConfig) => void;
}

export function ThreatIntelSettingsTab({ tiConfig, onChange }: ThreatIntelSettingsTabProps) {
  const [showVtKey, setShowVtKey] = useState(false);
  const [showMbKey, setShowMbKey] = useState(false);
  const [showOtxKey, setShowOtxKey] = useState(false);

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
            onChange={(e) => onChange({ ...tiConfig, consensus_mode: e.target.value })}
            className="h-8 px-2.5 border border-[#D3DAE6] rounded-[4px] text-[12px] font-semibold bg-white focus:outline-none focus:border-[#006BB4]"
          >
            <option value="ensemble">Ensemble (Zero False-Negative)</option>
            <option value="majority">Majority Vote (Minimal 2 Sumber)</option>
            <option value="vt_first">Primary VT with Fallback</option>
          </select>
        </div>
      }
      bodyClassName="p-4"
    >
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
              onChange={(e) =>
                onChange({
                  ...tiConfig,
                  sources: {
                    ...tiConfig.sources,
                    virustotal: { ...tiConfig.sources.virustotal, enabled: e.target.checked },
                  },
                })
              }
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
                value={tiConfig.sources.virustotal.min_engines_high || 2}
                onChange={(e) =>
                  onChange({
                    ...tiConfig,
                    sources: {
                      ...tiConfig.sources,
                      virustotal: {
                        ...tiConfig.sources.virustotal,
                        min_engines_high: parseInt(e.target.value, 10) || 2,
                      },
                    },
                  })
                }
                className="w-full h-8 px-2.5 border border-[#D3DAE6] rounded-[4px] bg-white text-[12px]"
              />
              <span className="text-[10px] text-[#69707D]">Auto-quarantine (HIGH)</span>
            </div>
            <div>
              <label className="block text-[#535966] mb-1">Ambang CRITICAL</label>
              <input
                type="number"
                min="2"
                max="70"
                value={tiConfig.sources.virustotal.min_engines_critical || 10}
                onChange={(e) =>
                  onChange({
                    ...tiConfig,
                    sources: {
                      ...tiConfig.sources,
                      virustotal: {
                        ...tiConfig.sources.virustotal,
                        min_engines_critical: parseInt(e.target.value, 10) || 10,
                      },
                    },
                  })
                }
                className="w-full h-8 px-2.5 border border-[#D3DAE6] rounded-[4px] bg-white text-[12px]"
              />
              <span className="text-[10px] text-[#69707D]">Auto-quarantine (CRITICAL)</span>
            </div>
          </div>
          <div>
            <label className="block text-[#535966] text-[12px] mb-1">API Key VirusTotal</label>
            <div className="relative">
              <input
                type={showVtKey ? 'text' : 'password'}
                value={tiConfig.sources.virustotal.api_key || ''}
                onChange={(e) =>
                  onChange({
                    ...tiConfig,
                    sources: {
                      ...tiConfig.sources,
                      virustotal: { ...tiConfig.sources.virustotal, api_key: e.target.value },
                    },
                  })
                }
                placeholder={tiConfig.sources.virustotal.has_api_key ? 'Tersimpan di server' : 'API Key VT'}
                className="w-full h-8 pl-2.5 pr-8 border border-[#D3DAE6] rounded-[4px] bg-white text-[12px] font-mono"
              />
              <button
                type="button"
                onClick={() => setShowVtKey(!showVtKey)}
                className="absolute right-2 top-1/2 -translate-y-1/2 text-[#69707D]"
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
              onChange={(e) =>
                onChange({
                  ...tiConfig,
                  sources: {
                    ...tiConfig.sources,
                    malwarebazaar: { ...tiConfig.sources.malwarebazaar, enabled: e.target.checked },
                  },
                })
              }
              className="rounded-[2px] text-[#006BB4] focus:ring-0"
            />
          </div>
          <div className="text-[12px] space-y-1.5 pt-1">
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={tiConfig.sources.malwarebazaar.auto_escalate ?? true}
                onChange={(e) =>
                  onChange({
                    ...tiConfig,
                    sources: {
                      ...tiConfig.sources,
                      malwarebazaar: { ...tiConfig.sources.malwarebazaar, auto_escalate: e.target.checked },
                    },
                  })
                }
                className="rounded-[2px] text-[#006BB4] focus:ring-0"
              />
              <span className="text-[#1A1C21]">Eskalasi Otomatis ke HIGH jika signature terdaftar</span>
            </label>
            <p className="text-[11px] text-[#69707D]">
              Mencegah celah false-negative ketika hash sampel baru belum terindeks penuh di engine antivirus VT.
            </p>
          </div>
          <div>
            <label className="block text-[#535966] text-[12px] mb-1">API Key MalwareBazaar (Auth-Key)</label>
            <div className="relative">
              <input
                type={showMbKey ? 'text' : 'password'}
                value={tiConfig.sources.malwarebazaar.api_key || ''}
                onChange={(e) =>
                  onChange({
                    ...tiConfig,
                    sources: {
                      ...tiConfig.sources,
                      malwarebazaar: { ...tiConfig.sources.malwarebazaar, api_key: e.target.value },
                    },
                  })
                }
                placeholder={tiConfig.sources.malwarebazaar.has_api_key ? 'Tersimpan di server' : 'API Key MB'}
                className="w-full h-8 pl-2.5 pr-8 border border-[#D3DAE6] rounded-[4px] bg-white text-[12px] font-mono"
              />
              <button
                type="button"
                onClick={() => setShowMbKey(!showMbKey)}
                className="absolute right-2 top-1/2 -translate-y-1/2 text-[#69707D]"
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
              onChange={(e) =>
                onChange({
                  ...tiConfig,
                  sources: {
                    ...tiConfig.sources,
                    alienvault_otx: { ...tiConfig.sources.alienvault_otx, enabled: e.target.checked },
                  },
                })
              }
              className="rounded-[2px] text-[#006BB4] focus:ring-0"
            />
          </div>
          <div className="text-[12px]">
            <label className="block text-[#535966] mb-1">Ambang Batas Pulses (Threat Pulses)</label>
            <input
              type="number"
              min="1"
              max="10"
              value={tiConfig.sources.alienvault_otx.min_pulses || 1}
              onChange={(e) =>
                onChange({
                  ...tiConfig,
                  sources: {
                    ...tiConfig.sources,
                    alienvault_otx: {
                      ...tiConfig.sources.alienvault_otx,
                      min_pulses: parseInt(e.target.value, 10) || 1,
                    },
                  },
                })
              }
              className="w-full h-8 px-2.5 border border-[#D3DAE6] rounded-[4px] bg-white text-[12px]"
            />
            <span className="text-[10px] text-[#69707D]">Minimal pulse untuk mengindikasikan file berbahaya</span>
          </div>
          <div>
            <label className="block text-[#535966] text-[12px] mb-1">API Key OTX</label>
            <div className="relative">
              <input
                type={showOtxKey ? 'text' : 'password'}
                value={tiConfig.sources.alienvault_otx.api_key || ''}
                onChange={(e) =>
                  onChange({
                    ...tiConfig,
                    sources: {
                      ...tiConfig.sources,
                      alienvault_otx: { ...tiConfig.sources.alienvault_otx, api_key: e.target.value },
                    },
                  })
                }
                placeholder={tiConfig.sources.alienvault_otx.has_api_key ? 'Tersimpan di server' : 'API Key OTX'}
                className="w-full h-8 pl-2.5 pr-8 border border-[#D3DAE6] rounded-[4px] bg-white text-[12px] font-mono"
              />
              <button
                type="button"
                onClick={() => setShowOtxKey(!showOtxKey)}
                className="absolute right-2 top-1/2 -translate-y-1/2 text-[#69707D]"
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
                onChange={(e) =>
                  onChange({
                    ...tiConfig,
                    sources: {
                      ...tiConfig.sources,
                      misp: { ...tiConfig.sources.misp, enabled: e.target.checked },
                    },
                  })
                }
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
                value={tiConfig.cache_ttl.malicious_days}
                onChange={(e) =>
                  onChange({
                    ...tiConfig,
                    cache_ttl: { ...tiConfig.cache_ttl, malicious_days: parseInt(e.target.value, 10) || 7 },
                  })
                }
                className="w-full h-8 px-2 border border-[#D3DAE6] rounded-[4px] bg-white text-[11px]"
              />
              <span className="text-[10px] text-[#69707D]">Hari</span>
            </div>
            <div>
              <label className="block text-[#535966] mb-1">TTL Clean</label>
              <input
                type="number"
                min="1"
                max="168"
                value={tiConfig.cache_ttl.clean_hours}
                onChange={(e) =>
                  onChange({
                    ...tiConfig,
                    cache_ttl: { ...tiConfig.cache_ttl, clean_hours: parseInt(e.target.value, 10) || 24 },
                  })
                }
                className="w-full h-8 px-2 border border-[#D3DAE6] rounded-[4px] bg-white text-[11px]"
              />
              <span className="text-[10px] text-[#69707D]">Jam</span>
            </div>
            <div>
              <label className="block text-[#535966] mb-1">TTL Unknown</label>
              <input
                type="number"
                min="1"
                max="24"
                value={tiConfig.cache_ttl.unknown_hours}
                onChange={(e) =>
                  onChange({
                    ...tiConfig,
                    cache_ttl: { ...tiConfig.cache_ttl, unknown_hours: parseInt(e.target.value, 10) || 6 },
                  })
                }
                className="w-full h-8 px-2 border border-[#D3DAE6] rounded-[4px] bg-white text-[11px]"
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
