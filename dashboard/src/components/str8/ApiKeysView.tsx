'use client';

import React, { useState, useEffect, useCallback } from 'react';
import { WuiIcon } from '../wui/WuiIcon';
import { formatTimestamp } from '@/lib/fleet';
import { copyTextToClipboard } from '@/lib/clipboard';
import { useAuth } from '../AuthContext';
import {
  WuiBadge,
  WuiCallOut,
  WuiCodeBlock,
  WuiHealth,
  WuiModal,
  WuiPageHeader,
  WuiPanel,
} from '../wui/WuiPrimitives';

interface ApiKeyItem {
  id: string;
  name: string;
  prefix: string;
  scopes: string[];
  created_at: string;
  last_used_at: string | null;
  revoked: boolean;
}

interface CreatedKeyResponse {
  id: string;
  name: string;
  token: string;
  prefix: string;
  scopes: string[];
  created_at: string;
  rotated_from?: string;
}

function buildAiAgentSetupPrompt(opts?: {
  token?: string;
  keyName?: string;
  scopes?: string[];
  origin?: string;
}): string {
  const token = opts?.token || '<SOAR_API_KEY>';
  const origin = (opts?.origin || '<SOAR_API_URL>').replace(/\/+$/, '');
  const scopes = opts?.scopes && opts.scopes.length > 0
    ? opts.scopes
    : ['read:fleet', 'read:intel', 'write:investigations', 'write:actions'];
  const nameLine = opts?.keyName ? `\nNama Key: ${opts.keyName}` : '';

  const endpoints: string[] = [];
  if (scopes.includes('read:fleet')) {
    endpoints.push(`   - [read:fleet] GET ${origin}/api/fleet`);
    endpoints.push('     Cek status armada endpoint, agent_id, OS, IP, dan metrik CPU/RAM.');
  }
  if (scopes.includes('read:intel')) {
    endpoints.push(`   - [read:intel] GET ${origin}/api/events/history?limit=20&severity=CRITICAL,HIGH`);
    endpoints.push('     Ambil riwayat deteksi ancaman, SHA-256 hash, MITRE ATT&CK, dan reasoning AI.');
  }
  if (scopes.includes('write:investigations') || scopes.includes('write:actions')) {
    endpoints.push(`   - [investigations] GET/POST ${origin}/api/investigations`);
    endpoints.push('     Baca/simpan laporan investigasi agar tampil di tab Investigasi AI Agent.');
  }
  if (scopes.includes('write:actions')) {
    endpoints.push(`   - [write:actions] POST ${origin}/api/commands (Content-Type: application/json)`);
    endpoints.push('     Body: {"agent_id":"<id>","action":"quarantine|sinkhole|unsinkhole|scan|restore","target":"<path_absolut_atau_domain>"}');
  }

  return `Tolong hubungkan workspace/lingkungan ini ke str8 Fleet Control Plane menggunakan kredensial API Key berikut (jangan commit kredensial ke Git):${nameLine}
SOAR_API_URL="${origin}"
SOAR_API_KEY="${token}"
Scopes aktif: ${scopes.join(', ')}

Langkah setup yang harus kamu lakukan:
1. Simpan SOAR_API_URL dan SOAR_API_KEY di environment variable, shell profile, .env lokal (ter-ignore Git), atau konfigurasi MCP client aktif (Claude Code / Codex / Cursor / OpenCode / Antigravity):
   - Jika memakai MCP SOAR repo (scripts/soar_mcp_server.py), set env server MCP:
     SOAR_API_URL="${origin}"
     SOAR_API_KEY="${token}"
   - Jika memakai HTTP REST langsung, kirim header di setiap request:
     Authorization: Bearer ${token}

2. Verifikasi koneksi sekarang dengan menjalankan pengecekan read-only:
   curl -fsS -H "Authorization: Bearer ${token}" "${origin}/api/${scopes.includes('read:fleet') ? 'fleet' : 'events/history?limit=1'}"

3. Endpoint yang diizinkan untuk key ini:
${endpoints.join('\n')}

4. Aturan operasional & keamanan:
   - Selalu verifikasi agent_id, severity, dan target via GET /api/fleet atau GET /api/events/history sebelum aksi mitigasi.
   - Dilarang mengeksekusi quarantine pada event INFO/Benign atau di luar path watch root.
   - Minta konfirmasi operator sebelum memanggil POST /api/commands pada target produksi.`;
}

export function ApiKeysView() {
  const { authenticated, refreshAuth } = useAuth();
  const [keys, setKeys] = useState<ApiKeyItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [modalError, setModalError] = useState<string | null>(null);
  const [isAuthRequired, setIsAuthRequired] = useState(false);

  // State panduan integrasi (default tertutup agar UI utama tetap bersih)
  const [isGuideOpen, setIsGuideOpen] = useState(false);

  // State pembuatan key baru
  const [isCreateModalOpen, setIsCreateModalOpen] = useState(false);
  const [keyName, setKeyName] = useState('');
  const [selectedScopes, setSelectedScopes] = useState<string[]>([
    'read:fleet',
    'read:intel',
  ]);
  const [isSubmitting, setIsSubmitting] = useState(false);

  // State one-time reveal
  const [revealedKey, setRevealedKey] = useState<CreatedKeyResponse | null>(null);
  const [copiedToken, setCopiedToken] = useState(false);
  const [copiedPrompt, setCopiedPrompt] = useState(false);
  const [showPromptPreview, setShowPromptPreview] = useState(false);

  // State revoke & rotate
  const [revokingId, setRevokingId] = useState<string | null>(null);
  const [revokeTarget, setRevokeTarget] = useState<{ id: string; name: string } | null>(null);
  const [rotatingId, setRotatingId] = useState<string | null>(null);
  const [rotateTarget, setRotateTarget] = useState<{ id: string; name: string } | null>(null);

  const loadKeys = useCallback(async () => {
    try {
      setError(null);
      const res = await fetch('/api/keys', { cache: 'no-store' });
      if (res.status === 401) {
        setIsAuthRequired(true);
        setLoading(false);
        return;
      }
      setIsAuthRequired(false);
      if (!res.ok) {
        const errData = await res.json().catch(() => ({}));
        setError(errData.error || `HTTP ${res.status}`);
        return;
      }
      const data = await res.json();
      setKeys(data.keys || []);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      setError(`Gagal memuat API Keys: ${msg}`);
    } finally {
      setLoading(false);
    }
  }, []);

  const handleRefresh = () => {
    setLoading(true);
    loadKeys();
  };

  useEffect(() => {
    let cancelled = false;
    fetch('/api/keys', { cache: 'no-store' })
      .then(async (res) => {
        if (res.status === 401) {
          if (!cancelled) {
            setIsAuthRequired(true);
            setLoading(false);
          }
          return null;
        }
        if (!res.ok) {
          const errData = await res.json().catch(() => ({}));
          throw new Error(errData.error || `HTTP ${res.status}`);
        }
        return res.json();
      })
      .then((data) => {
        if (!cancelled && data) {
          setKeys(data.keys || []);
          setIsAuthRequired(false);
          setLoading(false);
        }
      })
      .catch((err) => {
        if (!cancelled) {
          setError(String(err.message || err));
          setLoading(false);
        }
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const handleToggleScope = (scope: string) => {
    setSelectedScopes((prev) =>
      prev.includes(scope) ? prev.filter((s) => s !== scope) : [...prev, scope]
    );
  };

  const handleCreateKey = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!keyName.trim()) {
      setModalError('Nama Token / Agent wajib diisi.');
      return;
    }

    try {
      setIsSubmitting(true);
      setModalError(null);
      const res = await fetch('/api/keys', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: keyName.trim(),
          scopes: selectedScopes,
        }),
      });

      if (res.status === 401) {
        setIsAuthRequired(true);
        setIsCreateModalOpen(false);
        return;
      }

      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        setModalError(err.error || `Gagal membuat API Key (HTTP ${res.status})`);
        return;
      }

      const created: CreatedKeyResponse = await res.json();
      setCopiedToken(false);
      setCopiedPrompt(false);
      setShowPromptPreview(false);
      setRevealedKey(created);
      setIsCreateModalOpen(false);
      setModalError(null);
      setKeyName('');
      setSelectedScopes(['read:fleet', 'read:intel']);
      loadKeys();
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      setModalError(`Error membuat API Key: ${msg}`);
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleRevokeKey = (id: string, name: string) => {
    setModalError(null);
    setRevokeTarget({ id, name });
  };

  const executeRevokeKey = async () => {
    if (!revokeTarget) return;

    try {
      setRevokingId(revokeTarget.id);
      setModalError(null);
      const res = await fetch('/api/keys', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'revoke', id: revokeTarget.id }),
      });

      if (res.status === 401) {
        setIsAuthRequired(true);
        setRevokeTarget(null);
        return;
      }

      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        setModalError(err.error || `Gagal mencabut API Key (HTTP ${res.status})`);
        return;
      }

      setRevokeTarget(null);
      setModalError(null);
      loadKeys();
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      setModalError(`Error saat revoke: ${msg}`);
    } finally {
      setRevokingId(null);
    }
  };

  const handleRotateKey = (id: string, name: string) => {
    setModalError(null);
    setRotateTarget({ id, name });
  };

  const executeRotateKey = async () => {
    if (!rotateTarget) return;

    try {
      setRotatingId(rotateTarget.id);
      setModalError(null);
      const res = await fetch('/api/keys', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'rotate', id: rotateTarget.id }),
      });

      if (res.status === 401) {
        setIsAuthRequired(true);
        setRotateTarget(null);
        return;
      }

      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        setModalError(err.error || `Gagal melakukan rotate API Key (HTTP ${res.status})`);
        return;
      }

      const rotated: CreatedKeyResponse = await res.json();
      setRotateTarget(null);
      setModalError(null);
      setCopiedToken(false);
      setCopiedPrompt(false);
      setShowPromptPreview(false);
      setRevealedKey(rotated);
      loadKeys();
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      setModalError(`Error saat rotate: ${msg}`);
    } finally {
      setRotatingId(null);
    }
  };

  const handleCopyModalToken = async (text: string) => {
    const ok = await copyTextToClipboard(text);
    if (ok) {
      setCopiedToken(true);
      setTimeout(() => setCopiedToken(false), 2000);
    }
  };

  const handleCopySetupPrompt = async (text: string) => {
    const ok = await copyTextToClipboard(text);
    if (ok) {
      setCopiedPrompt(true);
      setTimeout(() => setCopiedPrompt(false), 2200);
    }
  };

  const closeRevealModal = () => {
    setRevealedKey(null);
    setCopiedToken(false);
    setCopiedPrompt(false);
    setShowPromptPreview(false);
  };

  const liveOrigin =
    typeof window !== 'undefined' && window.location?.origin
      ? window.location.origin
      : '<SOAR_API_URL>';
  const guideSetupPrompt = buildAiAgentSetupPrompt({ origin: liveOrigin });

  const visibleKeys = keys.filter((k) => !k.revoked);
  const activeKeysCount = visibleKeys.length;
  const canCreateKey = authenticated && !isAuthRequired;

  return (
    <div className="space-y-4">
      <WuiPageHeader
        title="API Keys &amp; Machine Access"
        description="Kelola kunci akses machine-to-machine untuk AI Agent dan automasi mitigasi str8."
        actions={
          <>
            <button
              type="button"
              onClick={handleRefresh}
              disabled={loading}
              className="h-8 px-3 text-[12px] font-medium text-[#1A1C21] bg-white border border-[#D3DAE6] rounded-[4px] hover:bg-[#FAFBFD] inline-flex items-center gap-1.5 transition disabled:opacity-50 cursor-pointer"
              title="Segarkan daftar API Key"
            >
              <WuiIcon type="refresh" size="s" className={loading ? 'animate-spin' : ''} />
              <span>Refresh</span>
            </button>
            <button
              type="button"
              disabled={!canCreateKey}
              onClick={() => {
                setModalError(null);
                setIsCreateModalOpen(true);
              }}
              className="h-8 px-3 text-[12px] font-medium text-white bg-[#006BB4] hover:bg-[#00538C] rounded-[4px] inline-flex items-center gap-1.5 transition cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
            >
              <WuiIcon type="plus" size="s" />
              <span>Generate New Key</span>
            </button>
          </>
        }
      />

      {/* WUI Unified Summary Bar */}
      <div className="bg-white border border-[#D3DAE6] rounded-[4px] grid grid-cols-1 md:grid-cols-3 divide-y md:divide-y-0 md:divide-x divide-[#E9EDF3]">
        <div className="px-4 py-3">
          <div className="text-[12px] font-medium text-[#535966]">
            Active Keys
          </div>
          <div className="text-[22px] font-semibold text-[#007871] font-mono tabular-nums mt-0.5 leading-tight">
            {activeKeysCount}{' '}
            <span className="text-[12px] font-sans font-normal text-[#535966]">
              aktif
            </span>
          </div>
        </div>

        <div className="px-4 py-3">
          <div className="text-[12px] font-medium text-[#535966]">
            Hashing Algorithm
          </div>
          <div className="text-[13px] font-semibold text-[#1A1C21] mt-1">
            SHA-256 One-Way Hash
          </div>
          <div className="text-[11px] text-[#69707D] mt-0.5">
            Token mentah tidak pernah disimpan di database
          </div>
        </div>

        <div className="px-4 py-3">
          <div className="text-[12px] font-medium text-[#535966]">
            Telemetry Audit
          </div>
          <div className="text-[13px] font-semibold text-[#1A1C21] mt-1">
            Per-Agent Scope &amp; Last Used
          </div>
          <div className="text-[11px] text-[#69707D] mt-0.5">
            Timestamp last_used otomatis tercatat
          </div>
        </div>
      </div>

      {/* Callout Sesi Berakhir (401) */}
      {isAuthRequired && (
        <WuiCallOut tone="warning" title="Sesi Autentikasi Berakhir">
          <div className="flex flex-wrap items-center justify-between gap-3 mt-1">
            <span>
              Sesi login dashboard Anda telah berakhir atau belum terautentikasi. Silakan login ulang untuk mengelola API Keys.
            </span>
            <button
              type="button"
              onClick={() => void refreshAuth()}
              className="h-8 px-3 text-[12px] font-medium text-white bg-[#006BB4] hover:bg-[#00538C] rounded-[4px] transition cursor-pointer shrink-0"
            >
              Login Ulang
            </button>
          </div>
        </WuiCallOut>
      )}

      {error && !isAuthRequired && <WuiCallOut tone="danger">{error}</WuiCallOut>}

      {/* Tabel Daftar Kunci */}
      <WuiPanel
        title="Daftar API Access Keys"
        accentColor="#006BB4"
        right={<span className="text-[11px] font-mono text-[#535966]">{visibleKeys.length} keys</span>}
        bodyClassName="p-0"
      >
        {loading ? (
          <div className="p-8 text-center text-[#535966] text-[12px]">Memuat data API Keys...</div>
        ) : visibleKeys.length === 0 ? (
          <div className="p-8 text-center">
            <WuiIcon type="lock" size="l" className="text-[#69707D] mx-auto mb-2" />
            <div className="text-[13px] font-semibold text-[#1A1C21]">Belum ada API Key</div>
            <p className="text-[12px] text-[#535966] mt-1 max-w-sm mx-auto">
              Klik tombol &quot;Generate New Key&quot; untuk membuat kunci akses machine-to-machine pertama.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-[12px]">
              <thead>
                <tr className="text-left text-[12px] text-[#535966] border-b border-[#D3DAE6]">
                  <th className="px-4 py-2.5 font-semibold">Nama Token / Agent</th>
                  <th className="px-4 py-2.5 font-semibold">Prefix</th>
                  <th className="px-4 py-2.5 font-semibold">Scopes</th>
                  <th className="px-4 py-2.5 font-semibold">Dibuat Pada</th>
                  <th className="px-4 py-2.5 font-semibold">Terakhir Digunakan</th>
                  <th className="px-4 py-2.5 font-semibold">Status</th>
                  <th className="px-4 py-2.5 font-semibold text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#E9EDF3]">
                {visibleKeys.map((k) => (
                  <tr key={k.id} className="hover:bg-[#FAFBFD] transition-colors">
                    <td className="px-4 py-2.5 font-medium text-[#1A1C21]">
                      <div className="flex items-center gap-1.5">
                        <WuiIcon type="lock" size="s" className="text-[#006BB4]" />
                        <span>{k.name}</span>
                      </div>
                    </td>
                    <td className="px-4 py-2.5 font-mono text-[11px] text-[#535966]">
                      <code>{k.prefix}</code>
                    </td>
                    <td className="px-4 py-2.5">
                      <div className="flex items-center gap-1 flex-wrap">
                        {k.scopes.map((s) => (
                          <WuiBadge
                            key={s}
                            tone="default"
                            className="font-mono text-[10px]"
                          >
                            {s}
                          </WuiBadge>
                        ))}
                      </div>
                    </td>
                    <td className="px-4 py-2.5 font-mono tabular-nums text-[11px] text-[#535966]">
                      {formatTimestamp(k.created_at)}
                    </td>
                    <td className="px-4 py-2.5 font-mono tabular-nums text-[11px] text-[#535966]">
                      {k.last_used_at ? formatTimestamp(k.last_used_at) : '(Belum pernah)'}
                    </td>
                    <td className="px-4 py-2.5">
                      <WuiHealth tone="success">Active</WuiHealth>
                    </td>
                    <td className="px-4 py-2.5 text-right whitespace-nowrap">
                      <div className="inline-flex items-center justify-end gap-1.5">
                        <button
                          type="button"
                          onClick={() => handleRotateKey(k.id, k.name)}
                          disabled={rotatingId === k.id || revokingId === k.id}
                          className="inline-flex items-center gap-1 px-2 py-1 text-[11px] font-medium text-[#006BB4] hover:bg-[#EBF5FB] rounded-[4px] transition disabled:opacity-50 cursor-pointer"
                          title="Putar (rotate) token ini dengan token baru"
                        >
                          <WuiIcon type="refresh" size="s" className={rotatingId === k.id ? 'animate-spin' : ''} />
                          <span>{rotatingId === k.id ? 'Rotating...' : 'Rotate'}</span>
                        </button>
                        <button
                          type="button"
                          onClick={() => handleRevokeKey(k.id, k.name)}
                          disabled={revokingId === k.id || rotatingId === k.id}
                          className="inline-flex items-center gap-1 px-2 py-1 text-[11px] font-medium text-[#BD271E] hover:bg-[#FBECEB] rounded-[4px] transition disabled:opacity-50 cursor-pointer"
                          title="Cabut dan hapus akses token ini"
                        >
                          <WuiIcon type="trash" size="s" />
                          <span>{revokingId === k.id ? 'Memproses...' : 'Revoke'}</span>
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </WuiPanel>

      {/* Panduan Cuplikan Kode Integrasi */}
      <div className="bg-white border border-[#D3DAE6] rounded-[4px] overflow-hidden">
        <button
          type="button"
          onClick={() => setIsGuideOpen(!isGuideOpen)}
          className="w-full px-4 py-2.5 bg-[#FAFBFD] hover:bg-[#F0F4F8] flex items-center justify-between text-left transition cursor-pointer"
        >
          <div className="flex items-center gap-2">
            <WuiIcon type="appCode" size="m" className="ouiIcon--mono text-[#006BB4]" />
            <span className="text-[13px] font-semibold text-[#1A1C21]">
              Panduan Integrasi AI Agent, Prompt Setup &amp; Cuplikan Kode
            </span>
            <span className="text-[11px] text-[#535966] hidden sm:inline">
              (Format Bearer Token, cuplikan cURL, dan template prompt untuk agent otonom)
            </span>
          </div>
          <div className="flex items-center gap-1 text-[12px] text-[#006BB4] font-medium">
            <span>{isGuideOpen ? 'Sembunyikan' : 'Lihat Panduan'}</span>
            <WuiIcon type={isGuideOpen ? 'arrowUp' : 'arrowDown'} size="m" />
          </div>
        </button>

        {isGuideOpen && (
          <div className="p-4 space-y-4 border-t border-[#E9EDF3] bg-white">
            <p className="text-[12px] text-[#535966]">
              Salin cuplikan atau prompt di bawah ini untuk menghubungkan skrip automasi maupun AI Agent Anda ke str8 Control Plane:
            </p>

            <WuiCodeBlock
              label="1. Format Header HTTP Autentikasi (Bearer Token):"
              code="Authorization: Bearer soar_live_xxxxxxxxxxxxxxxxxxxxxxxx"
              helperText="Gunakan header ini di setiap panggilan API untuk mengidentifikasi agen."
            />

            <WuiCodeBlock
              label="2. Cuplikan cURL Baca Riwayat Ancaman & IoC (Scope: read:intel):"
              code={`curl -s -H "Authorization: Bearer <API_KEY>" "${liveOrigin}/api/events/history?limit=10"`}
              helperText="Mengembalikan ringkasan deteksi FIM, reputasi multi-sumber, dan analisis reasoning."
            />

            <WuiCodeBlock
              label="3. Cuplikan cURL Eksekusi Karantina File (Scope: write:actions):"
              code={`curl -s -X POST -H "Authorization: Bearer <API_KEY>" -H "Content-Type: application/json" -d '{"agent_id":"003","action":"quarantine","target":"/tmp/malware.exe"}' "${liveOrigin}/api/commands"`}
              helperText="Mengirimkan instruksi isolasi file langsung ke agen endpoint via Active Response."
            />

            <WuiCodeBlock
              label="4. Panduan Prompt Setup AI Agent (System / Setup Prompt):"
              code={guideSetupPrompt}
              multiline
              helperText="Tempelkan prompt ini ke instruksi sistem AI Agent (MCP, str8-flow AI Agent, Claude, atau bot otonom) lalu ganti <SOAR_API_KEY> dengan token yang baru dibuat."
            />
          </div>
        )}
      </div>

      {/* Modal Buat Key Baru */}
      {isCreateModalOpen && (
        <WuiModal
          title={
            <>
              <WuiIcon type="lock" size="m" className="text-[#006BB4]" />
              <span>Generate New API Key</span>
            </>
          }
          onClose={() => {
            setIsCreateModalOpen(false);
            setModalError(null);
          }}
          footer={
            <>
              <button
                type="button"
                onClick={() => {
                  setIsCreateModalOpen(false);
                  setModalError(null);
                }}
                className="px-3 py-1.5 text-[12px] font-medium text-[#535966] border border-[#D3DAE6] bg-white hover:bg-[#FAFBFD] rounded-[4px] transition cursor-pointer"
              >
                Batal
              </button>
              <button
                type="submit"
                form="create-api-key-form"
                disabled={isSubmitting || selectedScopes.length === 0}
                className="px-3.5 py-1.5 text-[12px] font-medium text-white bg-[#006BB4] hover:bg-[#00538C] rounded-[4px] transition disabled:opacity-50 cursor-pointer"
              >
                {isSubmitting ? 'Membuat...' : 'Buat API Key'}
              </button>
            </>
          }
        >
          <form id="create-api-key-form" onSubmit={handleCreateKey} className="space-y-4">
            {modalError && <WuiCallOut tone="danger">{modalError}</WuiCallOut>}
            <div>
              <label className="block text-[12px] font-medium text-[#1A1C21] mb-1">
                Nama Token / Agent
              </label>
              <input
                type="text"
                required
                placeholder="str8 Triage Agent, Auto Containment Bot"
                value={keyName}
                onChange={(e) => setKeyName(e.target.value)}
                className="w-full h-8 px-3 text-[12px] bg-white border border-[#D3DAE6] rounded-[4px] focus:outline-none focus:border-[#006BB4]"
              />
            </div>

            <div>
              <label className="block text-[12px] font-medium text-[#1A1C21] mb-2">
                Cakupan Izin (Scopes)
              </label>
              <div className="space-y-2 text-[12px]">
                <label className="flex items-start gap-2 p-2 border border-[#E9EDF3] rounded-[4px] hover:bg-[#FAFBFD] cursor-pointer">
                  <input
                    type="checkbox"
                    checked={selectedScopes.includes('read:fleet')}
                    onChange={() => handleToggleScope('read:fleet')}
                    className="mt-0.5 rounded-[2px]"
                  />
                  <div>
                    <div className="font-semibold text-[#1A1C21] font-mono text-[11.5px]">read:fleet</div>
                    <div className="text-[11px] text-[#535966]">
                      Membaca status roster agen endpoint, metrik CPU/RAM, dan telemetri kesehatan.
                    </div>
                  </div>
                </label>

                <label className="flex items-start gap-2 p-2 border border-[#E9EDF3] rounded-[4px] hover:bg-[#FAFBFD] cursor-pointer">
                  <input
                    type="checkbox"
                    checked={selectedScopes.includes('read:intel')}
                    onChange={() => handleToggleScope('read:intel')}
                    className="mt-0.5 rounded-[2px]"
                  />
                  <div>
                    <div className="font-semibold text-[#1A1C21] font-mono text-[11.5px]">read:intel</div>
                    <div className="text-[11px] text-[#535966]">
                      Membaca riwayat deteksi ancaman, analisis reasoning AI, dan korelasi hash IoC.
                    </div>
                  </div>
                </label>

                <label className="flex items-start gap-2 p-2 border border-[#E9EDF3] rounded-[4px] hover:bg-[#FAFBFD] cursor-pointer">
                  <input
                    type="checkbox"
                    checked={selectedScopes.includes('write:investigations')}
                    onChange={() => handleToggleScope('write:investigations')}
                    className="mt-0.5 rounded-[2px]"
                  />
                  <div>
                    <div className="font-semibold text-[#006BB4] font-mono text-[11.5px]">write:investigations</div>
                    <div className="text-[11px] text-[#535966]">
                      Membaca dan menulis laporan investigasi AI Agent (POST /api/investigations) tanpa izin eksekusi Active Response.
                    </div>
                  </div>
                </label>

                <label className="flex items-start gap-2 p-2 border border-[#E9EDF3] rounded-[4px] hover:bg-[#FAFBFD] cursor-pointer">
                  <input
                    type="checkbox"
                    checked={selectedScopes.includes('write:actions')}
                    onChange={() => handleToggleScope('write:actions')}
                    className="mt-0.5 rounded-[2px]"
                  />
                  <div>
                    <div className="font-semibold text-[#BD271E] font-mono text-[11.5px]">write:actions</div>
                    <div className="text-[11px] text-[#535966]">
                      Mengeksekusi tindakan mitigasi aktif (Karantina file, isolasi sinkhole, scan).
                    </div>
                  </div>
                </label>
              </div>
            </div>
          </form>
        </WuiModal>
      )}

      {/* Modal One-Time Reveal */}
      {revealedKey && (() => {
        const readyPrompt = buildAiAgentSetupPrompt({
          token: revealedKey.token,
          keyName: revealedKey.name,
          scopes: revealedKey.scopes,
          origin: liveOrigin,
        });
        return (
        <WuiModal
          title={
            <>
              <WuiIcon type="checkInCircleFilled" size="m" className="text-[#017D73]" />
              <span>{revealedKey.rotated_from ? 'API Key Berhasil Dirotate' : 'API Key Berhasil Dibuat'}</span>
            </>
          }
          maxWidth="max-w-xl"
          onClose={closeRevealModal}
          footer={
            <button
              type="button"
              onClick={closeRevealModal}
              className="px-4 py-1.5 text-[12px] font-medium text-white bg-[#006BB4] hover:bg-[#00538C] rounded-[4px] transition cursor-pointer"
            >
              Selesai &amp; Tutup
            </button>
          }
        >
          <div className="space-y-4">
            <WuiCallOut tone="warning">
              <strong>Penting:</strong> Salin API Key atau AI Setup Prompt di bawah ini sekarang. Demi keamanan, token rahasia ini tidak akan ditampilkan lagi setelah dialog ditutup.
            </WuiCallOut>

            <div className="space-y-1.5">
              <div className="text-[12px] font-medium text-[#1A1C21]">
                Token Akses untuk <strong>{revealedKey.name}</strong>:
              </div>
              <div className="bg-[#F5F7FA] border border-[#D3DAE6] rounded-[4px] px-3.5 py-2.5 flex items-center justify-between gap-3">
                <code className="font-mono text-[12.5px] text-[#1A1C21] select-all break-all leading-relaxed">
                  {revealedKey.token}
                </code>
                <button
                  type="button"
                  onClick={() => handleCopyModalToken(revealedKey.token)}
                  className="p-1.5 rounded-[4px] bg-white border border-[#D3DAE6] text-[#535966] hover:text-[#006BB4] hover:border-[#006BB4] transition shrink-0 cursor-pointer"
                  title="Salin API Key ke clipboard"
                >
                  {copiedToken ? (
                    <WuiIcon type="check" size="m" className="text-[#017D73]" />
                  ) : (
                    <WuiIcon type="copy" size="m" />
                  )}
                </button>
              </div>
            </div>

            {/* One-Click AI Agent Onboarding Prompt Box */}
            <div className="rounded-[4px] border border-[#D3DAE6] bg-[#FAFBFD] p-3 space-y-2.5">
              <div className="bg-white border border-[#D3DAE6] rounded-[4px] px-3 py-2 flex flex-wrap items-center justify-between gap-2.5">
                <div className="flex items-center gap-2.5 min-w-0">
                  <span className="text-[12px] font-medium text-[#1A1C21]">
                    Let your AI agent set it up for you
                  </span>
                  <div className="flex items-center gap-2 shrink-0" aria-label="Compatible AI Agents">
                    {/* Claude (Anthropic public SVG) */}
                    <span title="Claude / Claude Code" className="inline-flex items-center">
                      <svg viewBox="0 0 24 24" className="w-4 h-4" aria-hidden="true">
                        <path
                          d="M4.709 15.955l4.72-2.647.08-.23-.08-.128H9.2l-.79-.048-2.698-.073-2.339-.097-2.266-.122-.571-.121L0 11.784l.055-.352.48-.321.686.06 1.52.103 2.278.158 1.652.097 2.449.255h.389l.055-.157-.134-.098-.103-.097-2.358-1.596-2.552-1.688-1.336-.972-.724-.491-.364-.462-.158-1.008.656-.722.881.06.225.061.893.686 1.908 1.476 2.491 1.833.365.304.145-.103.019-.073-.164-.274-1.355-2.446-1.446-2.49-.644-1.032-.17-.619a2.97 2.97 0 01-.104-.729L6.283.134 6.696 0l.996.134.42.364.62 1.414 1.002 2.229 1.555 3.03.456.898.243.832.091.255h.158V9.01l.128-1.706.237-2.095.23-2.695.08-.76.376-.91.747-.492.584.28.48.685-.067.444-.286 1.851-.559 2.903-.364 1.942h.212l.243-.242.985-1.306 1.652-2.064.73-.82.85-.904.547-.431h1.033l.76 1.129-.34 1.166-1.064 1.347-.881 1.142-1.264 1.7-.79 1.36.073.11.188-.02 2.856-.606 1.543-.28 1.841-.315.833.388.091.395-.328.807-1.969.486-2.309.462-3.439.813-.042.03.049.061 1.549.146.662.036h1.622l3.02.225.79.522.474.638-.079.485-1.215.62-1.64-.389-3.829-.91-1.312-.329h-.182v.11l1.093 1.068 2.006 1.81 2.509 2.33.127.578-.322.455-.34-.049-2.205-1.657-.851-.747-1.926-1.62h-.128v.17l.444.649 2.345 3.521.122 1.08-.17.353-.608.213-.668-.122-1.374-1.925-1.415-2.167-1.143-1.943-.14.08-.674 7.254-.316.37-.729.28-.607-.461-.322-.747.322-1.476.389-1.924.315-1.53.286-1.9.17-.632-.012-.042-.14.018-1.434 1.967-2.18 2.945-1.726 1.845-.414.164-.717-.37.067-.662.401-.589 2.388-3.036 1.44-1.882.93-1.086-.006-.158h-.055L4.132 18.56l-1.13.146-.487-.456.061-.746.231-.243 1.908-1.312-.006.006z"
                          fill="#D97757"
                        />
                      </svg>
                    </span>
                    {/* Google Antigravity (antigravity.google official SVG) */}
                    <span title="Google Antigravity" className="inline-flex items-center">
                      <svg viewBox="10 14 92 86" className="w-4 h-4" fill="none" aria-hidden="true">
                        <defs>
                          <linearGradient id="soar-ag-grad" x1="14" y1="90" x2="96" y2="20" gradientUnits="userSpaceOnUse">
                            <stop offset="0%" stopColor="#00B95C" />
                            <stop offset="38%" stopColor="#3186FF" />
                            <stop offset="72%" stopColor="#FBBC04" />
                            <stop offset="100%" stopColor="#FC413D" />
                          </linearGradient>
                        </defs>
                        <path
                          d="M89.6992 93.695C94.3659 97.195 101.366 94.8617 94.9492 88.445C75.6992 69.7783 79.7825 18.445 55.8659 18.445C31.9492 18.445 36.0325 69.7783 16.7825 88.445C9.78251 95.445 17.3658 97.195 22.0325 93.695C40.1159 81.445 38.9492 59.8617 55.8659 59.8617C72.7825 59.8617 71.6159 81.445 89.6992 93.695Z"
                          fill="url(#soar-ag-grad)"
                        />
                      </svg>
                    </span>
                    {/* OpenCode (opencode.ai official SVG) */}
                    <span title="OpenCode" className="inline-flex items-center">
                      <svg viewBox="0 0 240 300" className="w-3.5 h-4" fill="none" aria-hidden="true">
                        <path d="M180 240H60V120H180V240Z" fill="#B5BBC6" />
                        <path d="M180 60H60V240H180V60ZM240 300H0V0H240V300Z" fill="#1A1C21" />
                      </svg>
                    </span>
                    {/* Cursor (public SVG) */}
                    <span title="Cursor" className="inline-flex items-center">
                      <svg viewBox="0 0 24 24" className="w-4 h-4 text-[#1A1C21]" fill="currentColor" fillRule="evenodd" aria-hidden="true">
                        <path d="M22.106 5.68L12.5.135a.998.998 0 00-.998 0L1.893 5.68a.84.84 0 00-.419.726v11.186c0 .3.16.577.42.727l9.607 5.547a.999.999 0 00.998 0l9.608-5.547a.84.84 0 00.42-.727V6.407a.84.84 0 00-.42-.726zm-.603 1.176L12.228 22.92c-.063.108-.228.064-.228-.061V12.34a.59.59 0 00-.295-.51l-9.11-5.26c-.107-.062-.063-.228.062-.228h18.55c.264 0 .428.286.296.514z" />
                      </svg>
                    </span>
                  </div>
                </div>

                <button
                  type="button"
                  onClick={() => handleCopySetupPrompt(readyPrompt)}
                  className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[4px] text-[11px] font-semibold transition shrink-0 cursor-pointer ${
                    copiedPrompt
                      ? 'bg-[#017D73] text-white'
                      : 'bg-[#006BB4] hover:bg-[#00538C] text-white'
                  }`}
                  title="Salin prompt setup berisi API Key dan URL live untuk langsung ditempel ke AI Agent"
                >
                  <WuiIcon type={copiedPrompt ? 'check' : 'copy'} size="s" />
                  <span>{copiedPrompt ? 'Tersalin!' : 'Copy Setup Prompt'}</span>
                </button>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-[#535966] px-1">
                <span>
                  Sudah otomatis berisi token baru dan endpoint <code className="font-mono text-[#1A1C21]">{liveOrigin}</code> (siap tempel tanpa edit manual).
                </span>
                <button
                  type="button"
                  onClick={() => setShowPromptPreview((prev) => !prev)}
                  className="text-[#006BB4] hover:underline font-medium shrink-0 cursor-pointer"
                >
                  {showPromptPreview ? 'Sembunyikan prompt' : 'Lihat isi prompt'}
                </button>
              </div>

              {showPromptPreview && (
                <pre className="max-h-48 overflow-y-auto bg-white border border-[#D3DAE6] rounded-[4px] p-2.5 font-mono text-[10.5px] text-[#1A1C21] whitespace-pre-wrap break-all leading-relaxed select-all">
                  {readyPrompt}
                </pre>
              )}
            </div>
          </div>
        </WuiModal>
        );
      })()}

      {/* Rotate API Key Confirmation Modal */}
      {rotateTarget && (
        <WuiModal
          title={
            <>
              <WuiIcon type="refresh" size="m" className="text-[#006BB4]" />
              <span>Rotate API Key</span>
            </>
          }
          onClose={() => {
            setRotateTarget(null);
            setModalError(null);
          }}
          footer={
            <>
              <button
                type="button"
                onClick={() => {
                  setRotateTarget(null);
                  setModalError(null);
                }}
                className="px-3 py-1.5 border border-[#D3DAE6] rounded-[4px] text-[12px] font-medium text-[#535966] hover:bg-[#FAFBFD] transition cursor-pointer"
              >
                Batal
              </button>
              <button
                type="button"
                onClick={executeRotateKey}
                disabled={rotatingId === rotateTarget.id}
                className="px-3 py-1.5 rounded-[4px] text-[12px] font-semibold text-white bg-[#006BB4] hover:bg-[#00538C] transition flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
              >
                {rotatingId === rotateTarget.id ? <WuiIcon type="refresh" size="s" className="animate-spin" /> : null}
                <span>Rotate Kunci</span>
              </button>
            </>
          }
        >
          <div className="space-y-3">
            {modalError && <WuiCallOut tone="danger">{modalError}</WuiCallOut>}
            <p className="text-[12px] text-[#535966] leading-relaxed">
              Apakah Anda yakin ingin memutar (rotate) API Key{' '}
              <strong className="text-[#1A1C21] font-mono">{rotateTarget.name}</strong>? Token lama akan langsung dicabut dan digantikan token baru dengan nama serta scope yang sama.
            </p>
          </div>
        </WuiModal>
      )}

      {/* Revoke API Key Confirmation Modal */}
      {revokeTarget && (
        <WuiModal
          title={
            <>
              <WuiIcon type="alert" size="m" className="text-[#BD271E]" />
              <span>Cabut API Key</span>
            </>
          }
          onClose={() => {
            setRevokeTarget(null);
            setModalError(null);
          }}
          footer={
            <>
              <button
                type="button"
                onClick={() => {
                  setRevokeTarget(null);
                  setModalError(null);
                }}
                className="px-3 py-1.5 border border-[#D3DAE6] rounded-[4px] text-[12px] font-medium text-[#535966] hover:bg-[#FAFBFD] transition cursor-pointer"
              >
                Batal
              </button>
              <button
                type="button"
                onClick={executeRevokeKey}
                disabled={revokingId === revokeTarget.id}
                className="px-3 py-1.5 rounded-[4px] text-[12px] font-semibold text-white bg-[#BD271E] hover:bg-[#9E1F18] transition flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
              >
                {revokingId === revokeTarget.id ? <WuiIcon type="refresh" size="s" className="animate-spin" /> : null}
                <span>Cabut Kunci</span>
              </button>
            </>
          }
        >
          <div className="space-y-3">
            {modalError && <WuiCallOut tone="danger">{modalError}</WuiCallOut>}
            <p className="text-[12px] text-[#535966] leading-relaxed">
              Apakah Anda yakin ingin mencabut (revoke) API Key{' '}
              <strong className="text-[#1A1C21] font-mono">{revokeTarget.name}</strong>? Akses mesin atau agen yang menggunakan token ini akan langsung terputus dan key dihapus dari daftar aktif. Tindakan ini tidak dapat dibatalkan.
            </p>
          </div>
        </WuiModal>
      )}
    </div>
  );
}
