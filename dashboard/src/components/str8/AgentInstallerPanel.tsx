'use client';

import React, { useState } from 'react';
import { WuiIcon, type WuiIconType } from '../wui/WuiIcon';
import { WuiCodeBlock } from '../wui/WuiPrimitives';

export type InstallerTarget = 'linux' | 'windows' | 'macos';
export type InstallerMode = 'install' | 'update';

interface AgentInstallerPanelProps {
  installerOrigin: string;
}

const OS_CARDS: Array<{
  id: InstallerTarget;
  label: string;
  sub: string;
  icon: WuiIconType;
}> = [
  { id: 'linux', label: 'Linux', sub: 'DEB, RPM, Arch, Alpine, NixOS', icon: 'osLinux' },
  { id: 'windows', label: 'Windows', sub: 'Windows 10/11 & Server', icon: 'osWindows' },
  { id: 'macos', label: 'macOS', sub: 'Apple Silicon & Intel', icon: 'osMac' },
];

function StepNumber({ num }: { num: number }) {
  return (
    <div className="w-6 h-6 rounded-full bg-[#006BB4] text-white text-[12px] font-semibold tabular-nums flex items-center justify-center shrink-0">
      {num}
    </div>
  );
}

export function AgentInstallerPanel({ installerOrigin }: AgentInstallerPanelProps) {
  const [mode, setMode] = useState<InstallerMode>('install');
  const [targetOs, setTargetOs] = useState<InstallerTarget>('linux');

  const commandsByOs: Record<
    InstallerTarget,
    {
      code: string;
      helper: string;
      verify: string;
      scriptLabel: string;
      binHref: string;
      binFileName: string;
      binLabel: string;
      altBinHref?: string;
      altBinFileName?: string;
      altBinLabel?: string;
    }
  > = {
    linux: {
      code: `curl -sSL "${installerOrigin}/api/enroll/script?os=linux" | sudo bash`,
      helper: 'Jalankan sebagai root atau sudo. Mendukung x86_64 & ARM64 (aarch64), otomatis memasang unit systemd/OpenRC dan menunggu approval Admin.',
      verify: 'sudo systemctl status soar-agent',
      scriptLabel: 'install-soar-agent.sh',
      binHref: '/api/installer/download/soar-agent',
      binFileName: 'soar-agent',
      binLabel: 'soar-agent (Linux x86_64)',
      altBinHref: '/api/installer/download/soar-agent-linux-arm64',
      altBinFileName: 'soar-agent-linux-arm64',
      altBinLabel: 'soar-agent-linux-arm64 (Linux ARM64)',
    },
    windows: {
      code: `irm "${installerOrigin}/api/enroll/script?os=windows" | iex`,
      helper: 'Buka PowerShell sebagai Administrator. Otomatis mengunduh binary, mengunci token, dan mendaftarkan Scheduled Task SYSTEM.',
      verify: 'Get-ScheduledTask -TaskName "SOAR Agent"',
      scriptLabel: 'install-soar-agent.ps1',
      binHref: '/api/installer/download/soar-agent.exe',
      binFileName: 'soar-agent.exe',
      binLabel: 'soar-agent.exe (Windows x64)',
    },
    macos: {
      code: `curl -sSL "${installerOrigin}/api/enroll/script?os=macos" | sudo bash`,
      helper: 'Jalankan di Terminal dengan sudo. Mendukung Apple Silicon (arm64) dan Intel (x86_64) melalui LaunchDaemon launchd.',
      verify: 'sudo launchctl print system/io.soar.agent',
      scriptLabel: 'install-soar-agent-macos.sh',
      binHref: '/api/installer/download/soar-agent-macos-arm64',
      binFileName: 'soar-agent-macos-arm64',
      binLabel: 'soar-agent-macos-arm64 (Apple Silicon)',
      altBinHref: '/api/installer/download/soar-agent-macos-x86_64',
      altBinFileName: 'soar-agent-macos-x86_64',
      altBinLabel: 'soar-agent-macos-x86_64 (Intel)',
    },
  };

  const updateCommandsByOs: Record<
    InstallerTarget,
    {
      code: string;
      helper: string;
      verify: string;
      scriptLabel: string;
      binHref: string;
      binFileName: string;
      binLabel: string;
      altBinHref?: string;
      altBinFileName?: string;
      altBinLabel?: string;
    }
  > = {
    linux: {
      code: `curl -sSL "${installerOrigin}/api/enroll/script?os=linux&action=update" | sudo bash`,
      helper: 'Jalankan sebagai root atau sudo. Mendukung x86_64 & ARM64 (aarch64), memperbarui biner soar-agent di /usr/local/bin/soar-agent dan me-restart service tanpa mengubah token.',
      verify: 'sudo systemctl status soar-agent',
      scriptLabel: 'update-soar-agent.sh',
      binHref: '/api/installer/download/soar-agent',
      binFileName: 'soar-agent',
      binLabel: 'soar-agent (Linux x86_64)',
      altBinHref: '/api/installer/download/soar-agent-linux-arm64',
      altBinFileName: 'soar-agent-linux-arm64',
      altBinLabel: 'soar-agent-linux-arm64 (Linux ARM64)',
    },
    windows: {
      code: `irm "${installerOrigin}/api/enroll/script?os=windows&action=update" | iex`,
      helper: 'Buka PowerShell sebagai Administrator. Menghentikan sementara Scheduled Task, mengganti soar-agent.exe di Program Files, dan menjalankan kembali task tanpa menyentuh token.',
      verify: 'Get-ScheduledTask -TaskName "SOAR Agent"',
      scriptLabel: 'update-soar-agent.ps1',
      binHref: '/api/installer/download/soar-agent.exe',
      binFileName: 'soar-agent.exe',
      binLabel: 'soar-agent.exe (Windows x64)',
    },
    macos: {
      code: `curl -sSL "${installerOrigin}/api/enroll/script?os=macos&action=update" | sudo bash`,
      helper: 'Jalankan di Terminal dengan sudo. Memperbarui biner LaunchDaemon dan memuat ulang service tanpa mengubah token pendaftaran.',
      verify: 'sudo launchctl print system/io.soar.agent',
      scriptLabel: 'update-soar-agent-macos.sh',
      binHref: '/api/installer/download/soar-agent-macos-arm64',
      binFileName: 'soar-agent-macos-arm64',
      binLabel: 'soar-agent-macos-arm64 (Apple Silicon)',
      altBinHref: '/api/installer/download/soar-agent-macos-x86_64',
      altBinFileName: 'soar-agent-macos-x86_64',
      altBinLabel: 'soar-agent-macos-x86_64 (Intel)',
    },
  };

  const activeCommandsByOs = mode === 'update' ? updateCommandsByOs : commandsByOs;
  const serverDisplay = installerOrigin.replace(/^https?:\/\//, '');
  const activeVerify = activeCommandsByOs[targetOs].verify;

  return (
    <section className="bg-white border border-[#D3DAE6] rounded-[4px] p-6 space-y-6">
      {/* Mode Switcher Tabs */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#D3DAE6] pb-4">
        <div className="flex items-center gap-1.5 p-0.5 bg-[#F4F5F7] border border-[#D3DAE6] rounded-[4px]">
          <button
            type="button"
            onClick={() => setMode('install')}
            className={`h-7 px-3 text-[12px] font-medium rounded-[3px] transition-all cursor-pointer flex items-center gap-1.5 ${
              mode === 'install'
                ? 'bg-[#006BB4] text-white shadow-xs'
                : 'text-[#535966] hover:text-[#1A1C21] hover:bg-white/60'
            }`}
          >
            <span>Instalasi Baru (New Agent)</span>
          </button>
          <button
            type="button"
            onClick={() => setMode('update')}
            className={`h-7 px-3 text-[12px] font-medium rounded-[3px] transition-all cursor-pointer flex items-center gap-1.5 ${
              mode === 'update'
                ? 'bg-[#006BB4] text-white shadow-xs'
                : 'text-[#535966] hover:text-[#1A1C21] hover:bg-white/60'
            }`}
          >
            <WuiIcon type="refresh" size="s" />
            <span>Pembaruan Agen (Update Agent)</span>
          </button>
        </div>
        <div className="text-[12px] text-[#535966]">
          {mode === 'install'
            ? 'Mendaftarkan endpoint baru ke cluster str8'
            : 'Perbarui biner endpoint aktif tanpa menghapus token atau approval ulang'}
        </div>
      </div>

      {mode === 'update' && (
        <div className="p-3.5 bg-[#F4F9FD] border border-[#006BB4]/30 rounded-[4px] text-[12px] text-[#1A1C21] flex items-start gap-2.5">
          <WuiIcon type="check" size="m" className="text-[#006BB4] mt-0.5 shrink-0" />
          <div className="space-y-0.5">
            <div className="font-semibold text-[#006BB4]">Pembaruan In-Place Cepat (One-Line Command)</div>
            <div className="text-[#535966] leading-relaxed">
              Perintah pembaruan akan mengunduh biner <span className="font-mono text-[#1A1C21]">soar-agent</span> versi terbaru, memvalidasi integritas checksum SHA-256, dan me-restart background service. Konfigurasi token pendaftaran (<span className="font-mono text-[#1A1C21]">fleet.token</span>) dan Agent ID di endpoint tetap terjaga aman tanpa memerlukan persetujuan (approval) ulang dari Admin.
            </div>
          </div>
        </div>
      )}

      <div className="space-y-6">
        {/* Step 1: Select OS */}
        <div className="flex gap-4">
          <div className="flex flex-col items-center">
            <StepNumber num={1} />
            <div className="w-px flex-1 bg-[#D3DAE6] mt-2" />
          </div>
          <div className="flex-1 min-w-0 pb-2 space-y-3">
            <div>
              <h2 className="text-[14px] font-semibold text-[#1A1C21]">
                Pilih sistem operasi target
              </h2>
              <p className="text-[12px] text-[#535966] mt-0.5">
                {mode === 'install'
                  ? 'Pilih platform target endpoint yang akan dihubungkan ke str8 Control Plane.'
                  : 'Pilih sistem operasi endpoint yang ingin diperbarui biner agent-nya.'}
              </p>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3" role="radiogroup" aria-label="Sistem operasi target">
              {OS_CARDS.map((card) => {
                const selected = targetOs === card.id;
                return (
                  <label
                    key={card.id}
                    className={`text-left p-3 rounded-[4px] border transition-colors cursor-pointer flex items-start gap-2.5 focus-within:ring-2 focus-within:ring-[#006BB4] ${
                      selected
                        ? 'border-[#006BB4] bg-[#F4F9FD] ring-1 ring-[#006BB4]'
                        : 'border-[#D3DAE6] bg-white hover:border-[#98A2B3]'
                    }`}
                  >
                    <input
                      type="radio"
                      name="str8-agent-os"
                      value={card.id}
                      checked={selected}
                      onChange={() => setTargetOs(card.id)}
                      className="mt-1 accent-[#006BB4] cursor-pointer"
                    />
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-1.5 text-[13px] font-semibold text-[#1A1C21]">
                        <WuiIcon type={card.icon} size="s" />
                        <span>{card.label}</span>
                      </div>
                      <div className="text-[11px] text-[#535966] mt-0.5 leading-snug">
                        {card.sub}
                      </div>
                    </div>
                  </label>
                );
              })}
            </div>
          </div>
        </div>

        {/* Step 2: Server & Policy */}
        <div className="flex gap-4">
          <div className="flex flex-col items-center">
            <StepNumber num={2} />
            <div className="w-px flex-1 bg-[#D3DAE6] mt-2" />
          </div>
          <div className="flex-1 min-w-0 pb-2 space-y-2.5">
            <div>
              <h2 className="text-[14px] font-semibold text-[#1A1C21]">
                {mode === 'install'
                  ? 'Alamat server & kebijakan enrollment'
                  : 'Alamat server & kebijakan token'}
              </h2>
              <p className="text-[12px] text-[#535966] mt-0.5">
                {mode === 'install'
                  ? 'Alamat server tujuan yang disisipkan ke skrip instalasi.'
                  : 'Alamat server tujuan untuk pengunduhan biner dan verifikasi checksum.'}
              </p>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 max-w-2xl text-[12px]">
              <div>
                <div className="text-[#535966] font-medium mb-1">Alamat Server</div>
                <div className="h-8 px-3 bg-[#FAFBFD] border border-[#D3DAE6] rounded-[4px] flex items-center font-mono text-[#1A1C21]">
                  {serverDisplay}
                </div>
              </div>
              <div>
                <div className="text-[#535966] font-medium mb-1">
                  {mode === 'install' ? 'Otorisasi pendaftaran' : 'Kebijakan pendaftaran'}
                </div>
                <div className="h-8 px-3 bg-[#FAFBFD] border border-[#D3DAE6] rounded-[4px] flex items-center text-[#1A1C21]">
                  {mode === 'install'
                    ? 'Persetujuan Admin (Pending Approvals)'
                    : 'Pertahankan Token & ID Lama (Tanpa Approval)'}
                </div>
              </div>
            </div>
          </div>
        </div>

        {/* Step 3: Run Command */}
        <div className="flex gap-4">
          <div className="flex flex-col items-center">
            <StepNumber num={3} />
            <div className="w-px flex-1 bg-[#D3DAE6] mt-2" />
          </div>
          <div className="flex-1 min-w-0 pb-2 space-y-2.5">
            <div>
              <h2 className="text-[14px] font-semibold text-[#1A1C21]">
                {mode === 'install'
                  ? 'Jalankan perintah instalasi sebagai administrator'
                  : 'Jalankan perintah pembaruan sebagai administrator'}
              </h2>
              <p className="text-[12px] text-[#535966] mt-0.5">
                {mode === 'install'
                  ? 'Salin dan jalankan perintah berikut pada perangkat target untuk memasang dan mendaftarkan agent.'
                  : 'Salin dan jalankan perintah berikut pada perangkat target untuk memperbarui biner dan me-restart service.'}
              </p>
            </div>

            <div className="space-y-2">
              <WuiCodeBlock
                code={activeCommandsByOs[targetOs].code}
                helperText={activeCommandsByOs[targetOs].helper}
              />
              <div className="flex flex-wrap items-center gap-4 text-[12px] pt-1">
                <span className="text-[#535966]">Unduhan langsung:</span>
                <a
                  href={
                    mode === 'update'
                      ? `/api/enroll/script?os=${targetOs}&action=update`
                      : `/api/enroll/script?os=${targetOs}`
                  }
                  download={activeCommandsByOs[targetOs].scriptLabel}
                  className="text-[#006BB4] hover:underline font-mono text-[11.5px] inline-flex items-center gap-1"
                >
                  <WuiIcon type="download" size="s" />
                  <span>{activeCommandsByOs[targetOs].scriptLabel}</span>
                </a>
                <a
                  href={activeCommandsByOs[targetOs].binHref}
                  download={activeCommandsByOs[targetOs].binFileName}
                  className="text-[#006BB4] hover:underline font-mono text-[11.5px] inline-flex items-center gap-1"
                >
                  <WuiIcon type="download" size="s" />
                  <span>{activeCommandsByOs[targetOs].binLabel}</span>
                </a>
                {activeCommandsByOs[targetOs].altBinHref && (
                  <a
                    href={activeCommandsByOs[targetOs].altBinHref}
                    download={activeCommandsByOs[targetOs].altBinFileName}
                    className="text-[#006BB4] hover:underline font-mono text-[11.5px] inline-flex items-center gap-1"
                  >
                    <WuiIcon type="download" size="s" />
                    <span>{activeCommandsByOs[targetOs].altBinLabel}</span>
                  </a>
                )}
              </div>
            </div>
          </div>
        </div>

        {/* Step 4: Verify & Approve */}
        <div className="flex gap-4">
          <div className="flex flex-col items-center">
            <StepNumber num={4} />
          </div>
          <div className="flex-1 min-w-0 space-y-2.5">
            <div>
              <h2 className="text-[14px] font-semibold text-[#1A1C21]">
                {mode === 'install'
                  ? 'Setujui (Approve) dan verifikasi koneksi agent'
                  : 'Verifikasi koneksi agent setelah pembaruan'}
              </h2>
              <p className="text-[12px] text-[#535966] mt-0.5">
                {mode === 'install'
                  ? `Saat skrip menunggu persetujuan, buka menu Deploy agent -> Pending approvals di dashboard admin (${serverDisplay}) lalu klik Approve. Setelah disetujui, cek status service dengan perintah:`
                  : 'Pembaruan biner diterapkan langsung pada background service. Pastikan service agent berjalan aktif dengan perintah berikut (endpoint akan otomatis mengirim heartbeat versi baru ke server):'}
              </p>
            </div>
            <div className="max-w-xl">
              <WuiCodeBlock code={activeVerify} />
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
