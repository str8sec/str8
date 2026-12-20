'use client';

import React, { useState } from 'react';
import { WuiIcon } from '../wui/WuiIcon';
import { WuiCallOut, WuiPanel } from '../wui/WuiPrimitives';
import type { TelegramConfig } from '@/lib/aiConfig';

interface TelegramSettingsTabProps {
  tgConfig: TelegramConfig;
  userRole?: string;
  readOnly?: boolean;
  onChange: (next: TelegramConfig) => void;
}

export function TelegramSettingsTab({
  tgConfig,
  userRole,
  readOnly,
  onChange,
}: TelegramSettingsTabProps) {
  const isReadOnly = readOnly ?? (userRole !== undefined && userRole !== 'admin');
  const [showToken, setShowToken] = useState(false);
  const [testing, setTesting] = useState(false);
  const [testStatus, setTestStatus] = useState<{
    ok: boolean;
    message: string;
  } | null>(null);

  const handleTest = async () => {
    setTesting(true);
    setTestStatus(null);
    try {
      const tokenVal = tgConfig.bot_token && !tgConfig.bot_token.includes('•') ? tgConfig.bot_token : '';
      const res = await fetch('/api/settings/telegram/test', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          bot_token: tokenVal,
          chat_id: tgConfig.chat_id,
          send_test_message: true,
        }),
      });
      const data = (await res.json().catch(() => ({}))) as {
        success?: boolean;
        bot_username?: string;
        chat_id?: string;
        sent_test_message?: boolean;
        error?: string;
      };
      if (!res.ok || !data.success) {
        setTestStatus({
          ok: false,
          message: data.error || `Gagal menguji bot Telegram (HTTP ${res.status})`,
        });
        return;
      }
      const msg = data.sent_test_message
        ? `Terhubung ke @${data.bot_username || 'bot'} dan pesan uji terkirim ke chat ${data.chat_id}.`
        : `Terhubung ke @${data.bot_username || 'bot'}. Isi Chat ID untuk menguji pengiriman pesan.`;
      setTestStatus({ ok: true, message: msg });
    } catch (err) {
      setTestStatus({
        ok: false,
        message: err instanceof Error ? err.message : 'Gagal menghubungi endpoint test Telegram',
      });
    } finally {
      setTesting(false);
    }
  };

  return (
    <WuiPanel
      title="Konfigurasi Telegram HITL dan Notifikasi Kesehatan"
      subtitle="Atur token Bot Telegram, Chat ID tujuan, serta allowlist pengirim callback tanpa akses SSH. Digunakan oleh 2FA Admin, health-monitor, dan tg-callback-poller."
      right={
        !isReadOnly && (
          <button
            type="button"
            disabled={testing}
            onClick={handleTest}
            className="h-7 px-3 bg-white hover:bg-[#F5F7FA] text-[#006BB4] border border-[#D3DAE6] rounded-[4px] text-[12px] font-medium flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
          >
            {testing ? <WuiIcon type="refresh" size="xs" className="animate-spin" /> : <WuiIcon type="play" size="xs" />}
            <span>{testing ? 'Menguji...' : 'Test Bot & Kirim Pesan'}</span>
          </button>
        )
      }
    >
      <div className="space-y-4">
        {testStatus && (
          <WuiCallOut tone={testStatus.ok ? 'success' : 'danger'}>
            {testStatus.message}
          </WuiCallOut>
        )}

        <label className="inline-flex items-center gap-2 text-[13px] font-medium text-[#1A1C21] cursor-pointer">
          <input
            type="checkbox"
            checked={Boolean(tgConfig.enabled)}
            disabled={isReadOnly}
            onChange={(e) => onChange({ ...tgConfig, enabled: e.target.checked })}
            className="rounded-[2px] text-[#006BB4] focus:ring-0"
          />
          <span>Aktifkan Integrasi Telegram HITL &amp; Alerting</span>
        </label>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-[13px]">
          <div>
            <label className="block text-[#1A1C21] font-medium mb-1">Telegram Bot Token</label>
            <div className="flex items-center gap-1.5">
              <div className="relative flex-1">
                <input
                  type={showToken ? 'text' : 'password'}
                  disabled={isReadOnly}
                  value={tgConfig.bot_token || ''}
                  onChange={(e) =>
                    onChange({ ...tgConfig, bot_token: e.target.value, clear_bot_token: false })
                  }
                  placeholder={tgConfig.has_bot_token ? 'Tersimpan di server' : '123456789:AA...'}
                  className="w-full h-8 pl-2.5 pr-8 border border-[#D3DAE6] rounded-[4px] bg-white text-[12px] font-mono outline-none focus:border-[#006BB4] disabled:bg-[#F5F7FA] disabled:text-[#535966]"
                />
                <button
                  type="button"
                  onClick={() => setShowToken((prev) => !prev)}
                  aria-label={showToken ? 'Sembunyikan Telegram Bot Token' : 'Tampilkan Telegram Bot Token'}
                  className="absolute right-2 top-1/2 -translate-y-1/2 text-[#69707D] cursor-pointer"
                >
                  {showToken ? <WuiIcon type="eyeClosed" size="s" /> : <WuiIcon type="eye" size="s" />}
                </button>
              </div>
              {!isReadOnly && tgConfig.has_bot_token && (
                <button
                  type="button"
                  onClick={() =>
                    onChange({
                      ...tgConfig,
                      bot_token: '',
                      has_bot_token: false,
                      clear_bot_token: true,
                    })
                  }
                  className="h-8 px-2.5 border border-[#D3DAE6] bg-white hover:bg-[#FFF5F5] text-[#BD271E] rounded-[4px] text-[11px] cursor-pointer"
                >
                  Hapus
                </button>
              )}
            </div>
            <p className="text-[11px] text-[#69707D] mt-1">
              Terenkripsi di SQLite saat disimpan. Kosongkan atau biarkan bertanda titik untuk mempertahankan token yang tersimpan.
            </p>
          </div>

          <div>
            <label className="block text-[#1A1C21] font-medium mb-1">Default Chat ID (Tujuan Alert)</label>
            <input
              type="text"
              disabled={isReadOnly}
              value={tgConfig.chat_id || ''}
              onChange={(e) => onChange({ ...tgConfig, chat_id: e.target.value })}
              placeholder="-1001234567890 atau user chat ID"
              className="w-full h-8 px-2.5 border border-[#D3DAE6] rounded-[4px] bg-white text-[12px] font-mono outline-none focus:border-[#006BB4] disabled:bg-[#F5F7FA] disabled:text-[#535966]"
            />
            <p className="text-[11px] text-[#69707D] mt-1">
              ID grup SOC atau akun analis yang menerima notifikasi health-monitor dan OTP 2FA.
            </p>
          </div>

          <div>
            <label className="block text-[#1A1C21] font-medium mb-1">Allowed Chat IDs (Callback Poller)</label>
            <input
              type="text"
              disabled={isReadOnly}
              value={tgConfig.allowed_chat_ids || ''}
              onChange={(e) => onChange({ ...tgConfig, allowed_chat_ids: e.target.value })}
              placeholder="-1001234567890, 987654321"
              className="w-full h-8 px-2.5 border border-[#D3DAE6] rounded-[4px] bg-white text-[12px] font-mono outline-none focus:border-[#006BB4] disabled:bg-[#F5F7FA] disabled:text-[#535966]"
            />
            <p className="text-[11px] text-[#69707D] mt-1">
              Dipisah koma. Default mengikuti Chat ID di atas bila dikosongkan.
            </p>
          </div>

          <div>
            <label className="block text-[#1A1C21] font-medium mb-1">Allowed User IDs (Opsional)</label>
            <input
              type="text"
              disabled={isReadOnly}
              value={tgConfig.allowed_user_ids || ''}
              onChange={(e) => onChange({ ...tgConfig, allowed_user_ids: e.target.value })}
              placeholder="111222333, 444555666"
              className="w-full h-8 px-2.5 border border-[#D3DAE6] rounded-[4px] bg-white text-[12px] font-mono outline-none focus:border-[#006BB4] disabled:bg-[#F5F7FA] disabled:text-[#535966]"
            />
            <p className="text-[11px] text-[#69707D] mt-1">
              Batasi tombol inline callback Telegram hanya untuk ID pengguna Telegram tertentu.
            </p>
          </div>
        </div>
      </div>
    </WuiPanel>
  );
}
