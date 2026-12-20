'use client';

import React, { useCallback, useEffect, useRef, useState } from 'react';
import { WuiIcon } from '../wui/WuiIcon';
import { WuiCallOut, WuiHealth, WuiModal, WuiPanel } from '../wui/WuiPrimitives';
import { formatTimestamp } from '@/lib/fleet';
import { postCommand } from '@/lib/commands';
import { copyTextToClipboard } from '@/lib/clipboard';

export interface CommandRecord {
  id: string;
  agent_id: string;
  action: string;
  target: string;
  status: 'queued' | 'delivered' | 'succeeded' | 'failed' | 'expired' | string;
  requested_by: string;
  created_at: string;
  delivered_at?: string;
  completed_at?: string;
  output?: string;
}

export interface AuditRecord {
  id: number;
  ts: string;
  actor: string;
  role: string;
  action: string;
  target: string;
  status: string;
  ip: string;
  detail: string;
  prev_hash: string;
  entry_hash: string;
}

export interface HitlDecisionRecord {
  did: string;
  hash: string;
  agent_id: string;
  agent_name?: string;
  filepath: string;
  filename?: string;
  severity?: string;
  tier?: string;
  action_kind?: string;
  title?: string;
  status: 'pending' | 'escalated' | 'resolved' | 'expired' | string;
  created_at?: string;
  age_secs?: number;
  overdue_secs?: number;
  action?: string;
  by?: string;
}

function statusBadgeStyle(status: string): string {
  switch (status) {
    case 'succeeded':
    case 'ok':
      return 'bg-white text-[#017D73] border-[#D3DAE6]';
    case 'delivered':
    case 'investigating':
      return 'bg-white text-[#006BB4] border-[#D3DAE6]';
    case 'queued':
    case 'pending':
      return 'bg-white text-[#B25E09] border-[#D3DAE6]';
    case 'failed':
    case 'denied':
    case 'error':
    case 'escalated':
      return 'bg-white text-[#BD271E] border-[#D3DAE6]';
    default:
      return 'bg-white text-[#535966] border-[#D3DAE6]';
  }
}


export function CommandQueueHistoryPanel({
  agentIdFilter,
  compact = false,
}: {
  agentIdFilter?: string;
  compact?: boolean;
}) {
  const [commands, setCommands] = useState<CommandRecord[]>([]);
  const [counts, setCounts] = useState<Record<string, number>>({});
  const [statusFilter, setStatusFilter] = useState<string>('all');
  const [actionFilter, setActionFilter] = useState<string>('all');
  const [loading, setLoading] = useState<boolean>(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [pollingStopped, setPollingStopped] = useState<boolean>(false);
  const abortRef = useRef<AbortController | null>(null);

  const load = useCallback((isManual = false) => {
    if (!isManual && typeof document !== 'undefined' && document.visibilityState === 'hidden') return;
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    const params = new URLSearchParams();
    if (agentIdFilter) params.set('agent_id', agentIdFilter);
    if (statusFilter && statusFilter !== 'all') params.set('status', statusFilter);
    if (actionFilter && actionFilter !== 'all') params.set('action', actionFilter);
    params.set('limit', compact ? '25' : '100');

    fetch(`/api/commands/history?${params.toString()}`, {
      cache: 'no-store',
      signal: controller.signal,
    })
      .then(async (r) => {
        const d = await r.json().catch(() => null);
        if (controller.signal.aborted) return;
        if (r.status === 401 || r.status === 403) {
          setPollingStopped(true);
          setLoadError(
            (d && typeof d.error === 'string' && d.error) ||
              (r.status === 401
                ? 'Sesi berakhir. Silakan muat ulang atau login kembali untuk melihat riwayat command.'
                : 'Akses ditolak untuk melihat riwayat command queue.')
          );
          return;
        }
        if (!r.ok || !d) {
          setLoadError(
            (d && typeof d.error === 'string' && d.error) ||
              `Gagal memuat riwayat command queue (HTTP ${r.status}).`
          );
          return;
        }
        setPollingStopped(false);
        setLoadError(null);
        setCommands(Array.isArray(d.commands) ? d.commands : []);
        setCounts(d.counts || {});
      })
      .catch((err) => {
        if (controller.signal.aborted) return;
        setLoadError(
          err instanceof Error && err.message
            ? `Gagal memuat riwayat command: ${err.message}`
            : 'Tidak dapat menghubungi endpoint command queue.'
        );
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });
  }, [agentIdFilter, statusFilter, actionFilter, compact]);

  useEffect(() => {
    load(true);
    return () => {
      abortRef.current?.abort();
    };
  }, [load]);

  useEffect(() => {
    if (pollingStopped) return;
    const id = setInterval(() => load(false), 15000);
    return () => clearInterval(id);
  }, [load, pollingStopped]);

  const tableColSpan = agentIdFilter ? 7 : 8;

  return (
    <div className="space-y-3 text-[12px]">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          {(['all', 'queued', 'delivered', 'succeeded', 'failed', 'expired'] as const).map((st) => {
            const count = st === 'all'
              ? Object.values(counts).reduce((a, b) => a + b, 0)
              : counts[st] || 0;
            const active = statusFilter === st;
            return (
              <button
                key={st}
                type="button"
                onClick={() => setStatusFilter(st)}
                className={`px-2.5 py-1 rounded-[4px] border text-[11px] font-medium transition cursor-pointer ${
                  active
                    ? 'bg-[#006BB4] text-white border-[#006BB4]'
                    : 'bg-white text-[#535966] border-[#D3DAE6] hover:bg-[#FAFBFD]'
                }`}
              >
                <span className="uppercase">{st}</span>
                {!agentIdFilter && <span className="ml-1.5 font-mono opacity-80">({count})</span>}
              </button>
            );
          })}
        </div>
        <div className="flex items-center gap-2">
          <select
            value={actionFilter}
            onChange={(e) => setActionFilter(e.target.value)}
            aria-label="Filter aksi command"
            className="h-7 px-2 rounded-[4px] border border-[#D3DAE6] bg-white text-[11px] text-[#343741] focus:outline-none focus:border-[#006BB4] cursor-pointer"
          >
            <option value="all">Semua Aksi</option>
            <option value="quarantine">Quarantine</option>
            <option value="restore">Restore</option>
            <option value="sinkhole">Sinkhole</option>
            <option value="unsinkhole">Unsinkhole</option>
            <option value="scan">Scan</option>
          </select>
          <button
            type="button"
            onClick={() => load(true)}
            className="px-2.5 py-1 rounded-[4px] border border-[#D3DAE6] text-[11px] text-[#535966] hover:bg-[#FAFBFD] cursor-pointer"
          >
            Muat ulang
          </button>
        </div>
      </div>

      {loadError && <WuiCallOut tone="danger">{loadError}</WuiCallOut>}

      <div className="overflow-x-auto border border-[#D3DAE6] rounded-[4px] bg-white">
        <table className="w-full text-left text-[11.5px]">
          <thead>
            <tr className="border-b border-[#D3DAE6] bg-[#FAFBFD] text-[#535966] font-semibold">
              <th className="py-2 px-3">Waktu</th>
              <th className="py-2 px-3">Command ID</th>
              {!agentIdFilter && <th className="py-2 px-3">Agent</th>}
              <th className="py-2 px-3">Aksi</th>
              <th className="py-2 px-3">Target</th>
              <th className="py-2 px-3">Status ACK</th>
              <th className="py-2 px-3">Oleh</th>
              <th className="py-2 px-3">Output / Detail Eksekusi</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#EBEFF5]">
            {loading && commands.length === 0 ? (
              <tr>
                <td colSpan={tableColSpan} className="py-6 text-center text-[#8A94A6]">
                  Memuat riwayat command queue...
                </td>
              </tr>
            ) : commands.length === 0 ? (
              <tr>
                <td colSpan={tableColSpan} className="py-6 text-center text-[#8A94A6]">
                  Belum ada riwayat perintah Active Response untuk filter ini.
                </td>
              </tr>
            ) : (
              commands.map((c) => (
                <tr key={c.id} className="hover:bg-[#FAFBFD]">
                  <td className="py-2 px-3 whitespace-nowrap text-[#5A626F] font-mono">
                    {formatTimestamp(c.created_at)}
                  </td>
                  <td className="py-2 px-3 font-mono text-[#1A1C21]">{c.id}</td>
                  {!agentIdFilter && (
                    <td className="py-2 px-3 font-mono font-semibold text-[#006BB4]">{c.agent_id}</td>
                  )}
                  <td className="py-2 px-3 font-mono uppercase font-semibold text-[#1A1C21]">
                    {c.action}
                  </td>
                  <td className="py-2 px-3 font-mono text-[#1A1C21] max-w-[240px] truncate" title={c.target}>
                    {c.target}
                  </td>
                  <td className="py-2 px-3">
                    <span
                      className={`inline-block px-2 py-0.5 rounded border text-[10.5px] font-semibold uppercase ${statusBadgeStyle(
                        c.status
                      )}`}
                    >
                      {c.status}
                    </span>
                  </td>
                  <td className="py-2 px-3 text-[#5A626F]">{c.requested_by || '-'}</td>
                  <td className="py-2 px-3 font-mono text-[11px] text-[#535966] max-w-[280px] truncate" title={c.output || ''}>
                    {c.output || (c.status === 'queued' ? 'Menunggu agent poll' : c.status === 'delivered' ? 'Sedang dieksekusi agent' : '-')}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export interface QuarantinedFileRecord {
  command_id: string;
  agent_id: string;
  agent_name?: string;
  target: string;
  quarantined_at: string;
  requested_by: string;
  output?: string;
}

export function QuarantineVaultPanel({ canWrite = false }: { canWrite?: boolean }) {
  const [files, setFiles] = useState<QuarantinedFileRecord[]>([]);
  const [total, setTotal] = useState<number>(0);
  const [search, setSearch] = useState<string>('');
  const [loading, setLoading] = useState<boolean>(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [pollingStopped, setPollingStopped] = useState<boolean>(false);
  const [restoringKey, setRestoringKey] = useState<string | null>(null);
  const [restoreTarget, setRestoreTarget] = useState<QuarantinedFileRecord | null>(null);
  const [feedback, setFeedback] = useState<{ key: string; text: string; ok: boolean } | null>(null);
  const abortRef = useRef<AbortController | null>(null);

  const load = useCallback((isManual = false) => {
    if (!isManual && typeof document !== 'undefined' && document.visibilityState === 'hidden') return;
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    fetch('/api/quarantine?limit=200', { cache: 'no-store', signal: controller.signal })
      .then(async (r) => {
        const d = await r.json().catch(() => null);
        if (controller.signal.aborted) return;
        if (r.status === 401 || r.status === 403) {
          setPollingStopped(true);
          setLoadError(
            (d && typeof d.error === 'string' && d.error) ||
              (r.status === 401
                ? 'Sesi berakhir. Silakan login ulang untuk melihat Quarantine Vault.'
                : 'Akses ditolak untuk melihat Quarantine Vault.')
          );
          return;
        }
        if (!r.ok || !d) {
          setLoadError(
            (d && typeof d.error === 'string' && d.error) ||
              `Gagal memuat Quarantine Vault (HTTP ${r.status}).`
          );
          return;
        }
        setPollingStopped(false);
        setLoadError(null);
        setFiles(Array.isArray(d.files) ? d.files : []);
        setTotal(typeof d.total === 'number' ? d.total : 0);
      })
      .catch((err) => {
        if (controller.signal.aborted) return;
        setLoadError(
          err instanceof Error && err.message
            ? `Gagal memuat Quarantine Vault: ${err.message}`
            : 'Tidak dapat menghubungi endpoint Quarantine Vault.'
        );
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });
  }, []);

  useEffect(() => {
    load(true);
    return () => {
      abortRef.current?.abort();
    };
  }, [load]);

  useEffect(() => {
    if (pollingStopped) return;
    const id = setInterval(() => load(false), 20000);
    return () => clearInterval(id);
  }, [load, pollingStopped]);

  const executeRestore = async (rec: QuarantinedFileRecord) => {
    const rowKey = `${rec.agent_id}:${rec.target}`;
    setRestoringKey(rowKey);
    setFeedback(null);
    try {
      const res = await postCommand({
        agent_id: rec.agent_id,
        action: 'restore',
        target: rec.target,
      });
      const body = await res.json().catch(() => ({}) as Record<string, unknown>);
      if (!res.ok) {
        const errMsg =
          (typeof body?.error === 'string' && body.error) || `HTTP ${res.status}`;
        throw new Error(errMsg);
      }
      const cmdStatus =
        typeof body?.status === 'string' && body.status ? body.status : 'queued';
      setRestoreTarget(null);
      setFeedback({
        key: rowKey,
        ok: true,
        text: `Perintah pulihkan dikirim ke agent ${rec.agent_id} (${cmdStatus}).`,
      });
      setTimeout(() => load(true), 2500);
    } catch (err) {
      setRestoreTarget(null);
      setFeedback({
        key: rowKey,
        ok: false,
        text: err instanceof Error ? err.message : 'Gagal mengirim perintah restore.',
      });
    } finally {
      setRestoringKey(null);
    }
  };

  const q = search.trim().toLowerCase();
  const visibleFiles = q
    ? files.filter((f) =>
        [f.agent_id, f.agent_name || '', f.target, f.command_id, f.requested_by]
          .join(' ')
          .toLowerCase()
          .includes(q)
      )
    : files;

  return (
    <div className="space-y-3 text-[12px]">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 flex-1 min-w-[220px]">
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Cari path berkas, agent ID, atau nama host..."
            className="w-full max-w-sm h-7 px-2.5 rounded-[4px] border border-[#D3DAE6] bg-white text-[11.5px] focus:outline-none focus:border-[#006BB4]"
          />
          <span className="text-[11px] text-[#535966] font-mono">
            {visibleFiles.length} / {total} berkas aktif
          </span>
        </div>
        <button
          type="button"
          onClick={() => load(true)}
          className="px-2.5 py-1 rounded-[4px] border border-[#D3DAE6] text-[11px] text-[#535966] hover:bg-[#FAFBFD] cursor-pointer"
        >
          Muat ulang
        </button>
      </div>

      {loadError && <WuiCallOut tone="danger">{loadError}</WuiCallOut>}

      {feedback && (
        <div
          className={`px-3 py-2 rounded-[4px] border text-[11.5px] ${
            feedback.ok
              ? 'bg-[#F1FAF9] border-[#BBDEDB] text-[#017D73]'
              : 'bg-[#FDF5F5] border-[#F3C5C3] text-[#BD271E]'
          }`}
        >
          {feedback.text}
        </div>
      )}

      <div className="overflow-x-auto border border-[#D3DAE6] rounded-[4px] bg-white">
        <table className="w-full text-left text-[11.5px]">
          <thead>
            <tr className="border-b border-[#D3DAE6] bg-[#FAFBFD] text-[#535966] font-semibold">
              <th className="py-2 px-3">Waktu Karantina</th>
              <th className="py-2 px-3">Agent</th>
              <th className="py-2 px-3">Path Berkas</th>
              <th className="py-2 px-3">Command ID</th>
              <th className="py-2 px-3">Output Eksekusi</th>
              <th className="py-2 px-3 text-right">Aksi</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#EBEFF5]">
            {loading && files.length === 0 ? (
              <tr>
                <td colSpan={6} className="py-6 text-center text-[#8A94A6]">
                  Memuat daftar berkas terkarantina...
                </td>
              </tr>
            ) : visibleFiles.length === 0 ? (
              <tr>
                <td colSpan={6} className="py-6 text-center text-[#8A94A6]">
                  Tidak ada berkas aktif dalam status terkarantina.
                </td>
              </tr>
            ) : (
              visibleFiles.map((f) => {
                const rowKey = `${f.agent_id}:${f.target}`;
                return (
                  <tr key={rowKey} className="hover:bg-[#FAFBFD]">
                    <td className="py-2 px-3 whitespace-nowrap text-[#5A626F] font-mono">
                      {formatTimestamp(f.quarantined_at)}
                    </td>
                    <td className="py-2 px-3 whitespace-nowrap">
                      <span className="font-mono font-semibold text-[#006BB4]">{f.agent_id}</span>
                      {f.agent_name && (
                        <span className="ml-1.5 text-[#535966]">({f.agent_name})</span>
                      )}
                    </td>
                    <td className="py-2 px-3 font-mono text-[#1A1C21] max-w-[320px] truncate" title={f.target}>
                      {f.target}
                    </td>
                    <td className="py-2 px-3 font-mono text-[#535966]">{f.command_id}</td>
                    <td className="py-2 px-3 font-mono text-[11px] text-[#535966] max-w-[260px] truncate" title={f.output || ''}>
                      {f.output || '-'}
                    </td>
                    <td className="py-2 px-3 text-right whitespace-nowrap">
                      {canWrite ? (
                        <button
                          type="button"
                          disabled={restoringKey === rowKey}
                          onClick={() => setRestoreTarget(f)}
                          className="text-[11px] font-medium text-[#006BB4] border border-[#B8D5E5] bg-[#F0F7FC] hover:bg-[#E1EFF8] px-2 py-0.5 rounded-[4px] disabled:opacity-50 cursor-pointer"
                        >
                          {restoringKey === rowKey ? 'Mengirim...' : 'Pulihkan'}
                        </button>
                      ) : (
                        <span className="text-[#8A94A6]">-</span>
                      )}
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>

      {restoreTarget && (
        <WuiModal
          title={
            <>
              <WuiIcon type="alert" size="m" className="text-[#B25E09]" />
              <span>Konfirmasi Pemulihan Berkas Karantina</span>
            </>
          }
          onClose={() => {
            if (!restoringKey) setRestoreTarget(null);
          }}
          footer={
            <>
              <button
                type="button"
                disabled={Boolean(restoringKey)}
                onClick={() => setRestoreTarget(null)}
                className="px-3 py-1.5 border border-[#D3DAE6] rounded-[4px] text-[12px] font-medium text-[#535966] hover:bg-[#FAFBFD] transition cursor-pointer disabled:opacity-50"
              >
                Batal
              </button>
              <button
                type="button"
                disabled={Boolean(restoringKey)}
                onClick={() => executeRestore(restoreTarget)}
                className="px-3 py-1.5 rounded-[4px] text-[12px] font-semibold text-white bg-[#B25E09] hover:bg-[#914C07] transition inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
              >
                {restoringKey ? <WuiIcon type="refresh" size="s" className="animate-spin" /> : null}
                <span>Ya, Pulihkan Berkas</span>
              </button>
            </>
          }
        >
          <div className="space-y-3 text-[12px] text-[#535966]">
            <WuiCallOut tone="warning">
              Memulihkan berkas dari Quarantine Vault akan mengembalikan berkas tersebut ke lokasi aslinya di endpoint dan dapat kembali dieksekusi jika benar-benar berbahaya. Pastikan berkas ini telah terverifikasi sebagai false positive.
            </WuiCallOut>
            <div className="p-2.5 rounded-[4px] bg-[#FAFBFD] border border-[#D3DAE6] font-mono text-[11px] space-y-1 text-[#1A1C21]">
              <div>
                <span className="text-[#69707D]">Agent:</span> {restoreTarget.agent_id}
                {restoreTarget.agent_name ? ` (${restoreTarget.agent_name})` : ''}
              </div>
              <div className="break-all">
                <span className="text-[#69707D]">Path:</span> {restoreTarget.target}
              </div>
              <div>
                <span className="text-[#69707D]">Command ID:</span> {restoreTarget.command_id}
              </div>
            </div>
          </div>
        </WuiModal>
      )}
    </div>
  );
}

export function AuditTrailPanel() {
  const [logs, setLogs] = useState<AuditRecord[]>([]);
  const [chainValid, setChainValid] = useState<boolean | null>(null);
  const [verifiedCount, setVerifiedCount] = useState<number>(0);
  const [brokenAtId, setBrokenAtId] = useState<number | null>(null);
  const [query, setQuery] = useState<string>('');
  const [debouncedQuery, setDebouncedQuery] = useState<string>('');
  const [actionFilter, setActionFilter] = useState<string>('all');
  const [actionsList, setActionsList] = useState<{ action: string; count: number }[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [authBlocked, setAuthBlocked] = useState<boolean>(false);
  const abortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    const timer = setTimeout(() => {
      setDebouncedQuery(query.trim());
    }, 300);
    return () => clearTimeout(timer);
  }, [query]);

  const load = useCallback((force = false) => {
    if (!force && authBlocked) return;
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    const params = new URLSearchParams();
    params.set('verify', '1');
    params.set('limit', '150');
    if (actionFilter && actionFilter !== 'all') params.set('action', actionFilter);
    if (debouncedQuery) params.set('q', debouncedQuery);

    fetch(`/api/audit?${params.toString()}`, {
      cache: 'no-store',
      signal: controller.signal,
    })
      .then(async (r) => {
        const d = await r.json().catch(() => null);
        if (controller.signal.aborted) return;
        if (r.status === 401 || r.status === 403) {
          setAuthBlocked(true);
          setChainValid(null);
          setLoadError(
            (d && typeof d.error === 'string' && d.error) ||
              (r.status === 401
                ? 'Sesi berakhir. Silakan login ulang untuk memverifikasi audit trail.'
                : 'Akses ditolak untuk melihat audit trail.')
          );
          return;
        }
        if (!r.ok || !d) {
          setChainValid(null);
          setLoadError(
            (d && typeof d.error === 'string' && d.error) ||
              `Gagal memverifikasi audit trail (HTTP ${r.status}).`
          );
          return;
        }
        setAuthBlocked(false);
        setLoadError(null);
        setLogs(Array.isArray(d.logs) ? d.logs : []);
        setChainValid(typeof d.chain_valid === 'boolean' ? d.chain_valid : null);
        setVerifiedCount(Number(d.verified_count || 0));
        setBrokenAtId(d.broken_at_id ?? null);
        if (Array.isArray(d.actions)) setActionsList(d.actions);
      })
      .catch((err) => {
        if (controller.signal.aborted) return;
        setChainValid(null);
        setLoadError(
          err instanceof Error && err.message
            ? `Gagal memuat audit trail: ${err.message}`
            : 'Tidak dapat menghubungi server untuk verifikasi audit trail.'
        );
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });
  }, [actionFilter, debouncedQuery, authBlocked]);

  useEffect(() => {
    load(false);
    return () => {
      abortRef.current?.abort();
    };
  }, [load]);

  const bannerState: 'loading' | 'error' | 'valid' | 'tampered' = loadError
    ? 'error'
    : chainValid === true
      ? 'valid'
      : chainValid === false
        ? 'tampered'
        : 'loading';

  return (
    <div className="space-y-4">
      {bannerState === 'error' ? (
        <WuiCallOut tone="danger" title="Verifikasi Integritas Audit Trail Gagal">
          {loadError}
        </WuiCallOut>
      ) : (
        <div
          className={`border rounded-[4px] p-4 flex flex-wrap items-center justify-between gap-4 ${
            bannerState === 'tampered'
              ? 'bg-[#FDF5F5] border-[#F3C5C3]'
              : 'bg-white border-[#D3DAE6]'
          }`}
        >
          <div className="flex items-center gap-3">
            {bannerState === 'loading' ? (
              <WuiIcon type="refresh" size="m" className="text-[#006BB4] animate-spin" />
            ) : (
              <WuiIcon
                type={bannerState === 'valid' ? 'checkInCircleFilled' : 'crossInCircleFilled'}
                size="m"
                className={bannerState === 'valid' ? 'text-[#017D73]' : 'text-[#BD271E]'}
              />
            )}
            <div>
              <div className="text-[13px] font-semibold text-[#1A1C21]">
                {bannerState === 'loading'
                  ? 'Memverifikasi Integritas Audit Trail (SHA-256 Hash Chain)...'
                  : bannerState === 'valid'
                    ? 'Integritas Audit Trail Terverifikasi (SHA-256 Hash Chain OK)'
                    : `Peringatan Integritas: Rantai Hash Rusak pada Entri #${brokenAtId ?? '?'}`}
              </div>
              <div className="text-[11.5px] text-[#535966]">
                {bannerState === 'loading'
                  ? 'Menunggu hasil verifikasi rantai hash dari server.'
                  : `${verifiedCount} entri berantai diverifikasi dari anchor GENESIS. Setiap perubahan database tanpa otorisasi memutus rantai hash.`}
              </div>
            </div>
          </div>
          <WuiHealth
            tone={
              bannerState === 'valid'
                ? 'success'
                : bannerState === 'tampered'
                  ? 'danger'
                  : 'default'
            }
          >
            {bannerState === 'loading'
              ? 'Memverifikasi...'
              : bannerState === 'valid'
                ? `Verified (${verifiedCount} blocks)`
                : 'Tamper Detected'}
          </WuiHealth>
        </div>
      )}

      <WuiPanel
        title="Centralized SOC Audit Trail"
        accentColor="#006BB4"
        right={
          <div className="flex flex-wrap items-center gap-2">
            <select
              value={actionFilter}
              onChange={(e) => setActionFilter(e.target.value)}
              className="h-7 px-2 rounded border border-[#D3DAE6] text-[11.5px] bg-white"
            >
              <option value="all">Semua Aksi</option>
              {actionsList.map((a) => (
                <option key={a.action} value={a.action}>
                  {a.action} ({a.count})
                </option>
              ))}
            </select>
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Cari actor, target, IP..."
              className="h-7 px-2.5 rounded border border-[#D3DAE6] text-[11.5px] bg-white w-48"
            />
            <button
              type="button"
              onClick={() => {
                setLoading(true);
                setChainValid(null);
                setLoadError(null);
                load(true);
              }}
              className="h-7 px-2.5 rounded border border-[#D3DAE6] text-[11.5px] text-[#535966] hover:bg-[#FAFBFD] cursor-pointer"
            >
              Verifikasi Ulang
            </button>
          </div>
        }
        bodyClassName="p-0"
      >
        <div className="overflow-x-auto">
          <table className="w-full text-left text-[11.5px]">
            <thead>
              <tr className="border-b border-[#D3DAE6] bg-[#FAFBFD] text-[#535966] font-semibold">
                <th className="py-2 px-3">#</th>
                <th className="py-2 px-3">Waktu</th>
                <th className="py-2 px-3">Actor</th>
                <th className="py-2 px-3">Aksi</th>
                <th className="py-2 px-3">Target</th>
                <th className="py-2 px-3">Status</th>
                <th className="py-2 px-3">Detail</th>
                <th className="py-2 px-3">SHA-256 Chain</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#E9EDF3]">
              {loading && logs.length === 0 ? (
                <tr>
                  <td colSpan={8} className="py-6 text-center text-[#8A94A6]">
                    Memuat audit trail...
                  </td>
                </tr>
              ) : logs.length === 0 ? (
                <tr>
                  <td colSpan={8} className="py-6 text-center text-[#8A94A6]">
                    Belum ada entri audit log yang cocok.
                  </td>
                </tr>
              ) : (
                logs.map((row) => (
                  <tr key={row.id} className="hover:bg-[#FAFBFD]">
                    <td className="py-2 px-3 font-mono text-[#8A94A6]">{row.id}</td>
                    <td className="py-2 px-3 whitespace-nowrap font-mono text-[#5A626F]">
                      {formatTimestamp(row.ts)}
                    </td>
                    <td className="py-2 px-3">
                      <span className="font-medium text-[#1A1C21]">{row.actor}</span>
                      {row.role && (
                        <span className="ml-1.5 px-1.5 py-0.5 rounded bg-[#F0F4F8] text-[#535966] text-[10px] uppercase">
                          {row.role}
                        </span>
                      )}
                    </td>
                    <td className="py-2 px-3 font-mono font-semibold text-[#006BB4]">{row.action}</td>
                    <td className="py-2 px-3 font-mono text-[#1A1C21] max-w-[180px] truncate" title={row.target}>
                      {row.target || '-'}
                    </td>
                    <td className="py-2 px-3">
                      <span
                        className={`inline-block px-2 py-0.5 rounded border text-[10px] font-semibold uppercase ${statusBadgeStyle(
                          row.status
                        )}`}
                      >
                        {row.status}
                      </span>
                    </td>
                    <td className="py-2 px-3 font-mono text-[11px] text-[#535966] max-w-[260px] truncate" title={row.detail}>
                      {row.detail || '-'}
                    </td>
                    <td
                      className="py-2 px-3 font-mono text-[10.5px] text-[#8A94A6]"
                      title={`prev: ${row.prev_hash}\ncurr: ${row.entry_hash}`}
                    >
                      {row.entry_hash.slice(0, 12)}...
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </WuiPanel>
    </div>
  );
}

function buildTokenUpdateCommand(token: string, agentOs?: string): { label: string; command: string } {
  const osLower = String(agentOs || '').toLowerCase();
  if (osLower.includes('win')) {
    return {
      label: 'Perbarui di endpoint Windows (PowerShell Admin):',
      command: `Set-Content -Path 'C:\\ProgramData\\soar-agent\\fleet.token' -Value '${token}' -NoNewline; Stop-ScheduledTask -TaskName 'SOAR Agent' -ErrorAction SilentlyContinue; Start-ScheduledTask -TaskName 'SOAR Agent'`,
    };
  }
  if (osLower.includes('mac') || osLower.includes('darwin')) {
    return {
      label: 'Perbarui di endpoint macOS (Terminal sudo):',
      command: `printf '%s\\n' '${token}' | sudo tee /etc/soar-agent/fleet.token >/dev/null && sudo launchctl kickstart -k system/io.soar.agent`,
    };
  }
  return {
    label: 'Perbarui di endpoint Linux (systemd):',
    command: `printf '%s\\n' '${token}' | sudo tee /etc/soar-agent/fleet.token >/dev/null && sudo systemctl restart soar-agent`,
  };
}

export function AgentCredentialLifecyclePanel({
  agentId,
  agentName,
  agentOs,
  canManage,
  onRevoked,
}: {
  agentId: string;
  agentName: string;
  agentOs?: string;
  canManage: boolean;
  onRevoked?: () => void;
}) {
  const [rotatedToken, setRotatedToken] = useState<string | null>(null);
  const [statusMsg, setStatusMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [busy, setBusy] = useState<boolean>(false);
  const [copied, setCopied] = useState<boolean>(false);
  const [copyError, setCopyError] = useState<string | null>(null);
  const [rotateModalOpen, setRotateModalOpen] = useState<boolean>(false);
  const [revokeModalOpen, setRevokeModalOpen] = useState<boolean>(false);
  const [revokeReason, setRevokeReason] = useState<string>('Token compromised / decommissioned');
  const [modalError, setModalError] = useState<string | null>(null);

  if (!canManage) return null;

  async function executeRotate() {
    setBusy(true);
    setModalError(null);
    setRotatedToken(null);
    try {
      const res = await fetch('/api/enroll', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'rotate', agent_id: agentId }),
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok && data.success && data.result?.poll_token) {
        setRotatedToken(data.result.poll_token);
        setRotateModalOpen(false);
        setStatusMsg({
          ok: true,
          text: 'Token berhasil dirotasi. Simpan token di bawah ini ke endpoint.',
        });
      } else {
        setModalError(`Gagal rotasi: ${data.error || `HTTP ${res.status}`}`);
      }
    } catch {
      setModalError('Gagal menghubungi server.');
    } finally {
      setBusy(false);
    }
  }

  async function executeRevoke(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setModalError(null);
    setRotatedToken(null);
    try {
      const res = await fetch('/api/enroll', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          action: 'revoke',
          agent_id: agentId,
          reason: revokeReason.trim() || 'Revoked by administrator',
          remove_heartbeat: true,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok && data.success) {
        setRevokeModalOpen(false);
        setStatusMsg({
          ok: true,
          text: `Akses agent ${agentId} telah dicabut (revoked) dan antrean command dibatalkan.`,
        });
        onRevoked?.();
      } else {
        setModalError(`Gagal mencabut token: ${data.error || `HTTP ${res.status}`}`);
      }
    } catch {
      setModalError('Gagal menghubungi server.');
    } finally {
      setBusy(false);
    }
  }

  const updateCmd = rotatedToken ? buildTokenUpdateCommand(rotatedToken, agentOs) : null;

  return (
    <div className="space-y-3 text-[12px]">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="text-[#535966]">
          Kelola kredensial autentikasi <span className="font-mono">poll_token</span> untuk agent Rust{' '}
          <strong className="text-[#1A1C21]">{agentName} ({agentId})</strong>.
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            disabled={busy}
            onClick={() => {
              setModalError(null);
              setRotateModalOpen(true);
            }}
            className="px-3 py-1.5 rounded-[4px] border border-[#006BB4] text-[#006BB4] hover:bg-[#EBF5FB] text-[11.5px] font-medium transition cursor-pointer disabled:opacity-50"
          >
            Rotate Poll Token
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={() => {
              setModalError(null);
              setRevokeReason('Token compromised / decommissioned');
              setRevokeModalOpen(true);
            }}
            className="px-3 py-1.5 rounded-[4px] border border-[#BD271E] text-[#BD271E] hover:bg-[#FDF3F2] text-[11.5px] font-medium transition cursor-pointer disabled:opacity-50"
          >
            Revoke Agent Access
          </button>
        </div>
      </div>

      {statusMsg && (
        <WuiCallOut tone={statusMsg.ok ? 'success' : 'danger'}>
          {statusMsg.text}
        </WuiCallOut>
      )}

      {rotatedToken && updateCmd && (
        <div className="p-3 rounded-[4px] bg-[#FEF6E8] border border-[#F5D9A8] space-y-2">
          <div className="flex items-center justify-between gap-2">
            <span className="text-[11.5px] font-semibold text-[#935E00]">
              Token Baru (Hanya Ditampilkan Sekali):
            </span>
            <button
              type="button"
              onClick={async () => {
                setCopyError(null);
                const ok = await copyTextToClipboard(rotatedToken);
                if (ok) {
                  setCopied(true);
                  setTimeout(() => setCopied(false), 2000);
                } else {
                  setCopyError('Clipboard tidak tersedia. Salin token secara manual dari kotak di bawah.');
                }
              }}
              className="px-2 py-0.5 rounded bg-white border border-[#D3DAE6] text-[11px] font-medium text-[#1A1C21] cursor-pointer"
            >
              {copied ? 'Tersalin' : 'Salin Token'}
            </button>
          </div>
          {copyError && (
            <div className="text-[11px] text-[#BD271E]">{copyError}</div>
          )}
          <div className="font-mono text-[11.5px] bg-white border border-[#D3DAE6] rounded px-2.5 py-1.5 break-all select-all">
            {rotatedToken}
          </div>
          <div className="text-[11px] text-[#535966] space-y-1">
            <div>{updateCmd.label}</div>
            <div className="font-mono bg-white border border-[#D3DAE6] rounded px-2.5 py-1.5 break-all select-all text-[#1A1C21]">
              {updateCmd.command}
            </div>
          </div>
        </div>
      )}

      {rotateModalOpen && (
        <WuiModal
          title={
            <>
              <WuiIcon type="refresh" size="m" className="text-[#006BB4]" />
              <span>Konfirmasi Rotasi Poll Token</span>
            </>
          }
          onClose={() => {
            if (!busy) setRotateModalOpen(false);
          }}
          footer={
            <>
              <button
                type="button"
                disabled={busy}
                onClick={() => setRotateModalOpen(false)}
                className="px-3 py-1.5 border border-[#D3DAE6] rounded-[4px] text-[12px] font-medium text-[#535966] hover:bg-[#FAFBFD] cursor-pointer disabled:opacity-50"
              >
                Batal
              </button>
              <button
                type="button"
                disabled={busy}
                onClick={executeRotate}
                className="px-3 py-1.5 rounded-[4px] text-[12px] font-semibold text-white bg-[#006BB4] hover:bg-[#00538C] inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
              >
                {busy ? <WuiIcon type="refresh" size="s" className="animate-spin" /> : null}
                <span>Rotasi Token</span>
              </button>
            </>
          }
        >
          <div className="space-y-3 text-[12px] text-[#535966]">
            {modalError && <WuiCallOut tone="danger">{modalError}</WuiCallOut>}
            <p className="leading-relaxed">
              Rotasi <code className="font-mono text-[#1A1C21]">poll_token</code> untuk agent{' '}
              <strong className="text-[#1A1C21]">{agentName} ({agentId})</strong>? Token lama akan langsung tidak berlaku dan Anda perlu memperbarui berkas token di endpoint.
            </p>
          </div>
        </WuiModal>
      )}

      {revokeModalOpen && (
        <WuiModal
          title={
            <>
              <WuiIcon type="alert" size="m" className="text-[#BD271E]" />
              <span>Cabut Akses Agent (Revoke)</span>
            </>
          }
          onClose={() => {
            if (!busy) setRevokeModalOpen(false);
          }}
          footer={
            <>
              <button
                type="button"
                disabled={busy}
                onClick={() => setRevokeModalOpen(false)}
                className="px-3 py-1.5 border border-[#D3DAE6] rounded-[4px] text-[12px] font-medium text-[#535966] hover:bg-[#FAFBFD] cursor-pointer disabled:opacity-50"
              >
                Batal
              </button>
              <button
                type="submit"
                form={`revoke-agent-form-${agentId}`}
                disabled={busy}
                className="px-3 py-1.5 rounded-[4px] text-[12px] font-semibold text-white bg-[#BD271E] hover:bg-[#9E1F18] inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
              >
                {busy ? <WuiIcon type="refresh" size="s" className="animate-spin" /> : null}
                <span>Cabut Akses</span>
              </button>
            </>
          }
        >
          <form id={`revoke-agent-form-${agentId}`} onSubmit={executeRevoke} className="space-y-3 text-[12px]">
            {modalError && <WuiCallOut tone="danger">{modalError}</WuiCallOut>}
            <p className="text-[#535966] leading-relaxed">
              Cabut akses <code className="font-mono text-[#1A1C21]">poll_token</code> untuk agent{' '}
              <strong className="text-[#1A1C21]">{agentName} ({agentId})</strong>? Agent tidak akan bisa melapor atau menerima command lagi hingga didaftarkan ulang.
            </p>
            <div>
              <label className="block text-[#1A1C21] font-medium mb-1">Alasan Pencabutan</label>
              <input
                type="text"
                required
                value={revokeReason}
                onChange={(e) => setRevokeReason(e.target.value)}
                placeholder="Token compromised / decommissioned"
                className="w-full h-8 px-2.5 border border-[#D3DAE6] rounded-[4px] text-[12px] bg-white focus:outline-none focus:border-[#006BB4]"
              />
            </div>
          </form>
        </WuiModal>
      )}
    </div>
  );
}

export function HitlPendingQueuePanel({
  canWrite,
  onResolved,
}: {
  canWrite: boolean;
  onResolved?: () => void;
}) {
  const [decisions, setDecisions] = useState<HitlDecisionRecord[]>([]);
  const [pendingCount, setPendingCount] = useState<number>(0);
  const [showHistory, setShowHistory] = useState<boolean>(false);
  const [busyDid, setBusyDid] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ ok: boolean; text: string } | null>(null);
  const [loadError, setLoadError] = useState<string>('');
  const [pollingStopped, setPollingStopped] = useState<boolean>(false);
  const abortRef = useRef<AbortController | null>(null);

  const load = useCallback((isManual = false) => {
    if (!isManual && typeof document !== 'undefined' && document.visibilityState === 'hidden') return;
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    fetch(`/api/hitl?all=${showHistory ? '1' : '0'}&limit=30`, {
      cache: 'no-store',
      signal: controller.signal,
    })
      .then(async (r) => {
        const d = await r.json().catch(() => null);
        if (controller.signal.aborted) return;
        if (r.status === 401 || r.status === 403) {
          setPollingStopped(true);
          setLoadError(
            (d && typeof d.error === 'string' && d.error) ||
              `Akses antrean HITL ditolak atau sesi berakhir (HTTP ${r.status})`
          );
          return;
        }
        if (!r.ok || !d || d.ok === false) {
          setLoadError(
            (d && typeof d.error === 'string' && d.error) ||
              `Gagal memuat antrean HITL (HTTP ${r.status})`
          );
          return;
        }
        setPollingStopped(false);
        setLoadError('');
        if (Array.isArray(d.decisions)) {
          setDecisions(d.decisions);
          setPendingCount(Number(d.pending_count || 0));
        }
      })
      .catch(() => {
        if (!controller.signal.aborted) {
          setLoadError('Tidak dapat menghubungi endpoint antrean HITL.');
        }
      });
  }, [showHistory]);

  useEffect(() => {
    load(true);
    return () => {
      abortRef.current?.abort();
    };
  }, [load]);

  useEffect(() => {
    if (pollingStopped) return;
    const id = setInterval(() => load(false), 15000);
    return () => clearInterval(id);
  }, [load, pollingStopped]);

  async function resolveDecision(
    rec: HitlDecisionRecord,
    action: 'quarantine' | 'sinkhole' | 'false_positive' | 'acknowledged'
  ) {
    setBusyDid(rec.did || rec.hash);
    setFeedback(null);
    try {
      const res = await fetch('/api/hitl', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          did: rec.did,
          hash: rec.hash,
          agent_id: rec.agent_id,
          action,
          note: `Resolved via SOC Web Dashboard (${action})`,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok && data.ok) {
        const arMsg = data.ar_dispatched?.command_id
          ? ` (Command AR ${data.ar_dispatched.command_id} diantrekan ke agent ${rec.agent_id})`
          : '';
        setFeedback({
          ok: true,
          text: `Keputusan HITL '${action}' untuk ${rec.filename || rec.filepath} tercatat${arMsg}.`,
        });
        load(true);
        onResolved?.();
      } else {
        setFeedback({
          ok: false,
          text: `Gagal memproses HITL: ${data.resolved?.error || data.error || res.status}`,
        });
      }
    } catch {
      setFeedback({
        ok: false,
        text: 'Gagal menghubungi endpoint HITL.',
      });
    } finally {
      setBusyDid(null);
    }
  }

  if (pendingCount === 0 && !showHistory && !feedback && !loadError) {
    return (
      <div className="bg-white border border-[#D3DAE6] rounded-[4px] px-4 py-2.5 flex flex-wrap items-center justify-between gap-2 text-[12px]">
        <div className="flex items-center gap-2 text-[#535966]">
          <WuiIcon type="checkInCircleFilled" size="s" className="text-[#017D73]" />
          <span>
            <strong className="text-[#1A1C21]">Antrean Persetujuan HITL Bersih:</strong> Tidak ada insiden HIGH yang menunggu keputusan analis saat ini.
          </span>
        </div>
        <button
          type="button"
          onClick={() => setShowHistory(true)}
          className="text-[11.5px] text-[#006BB4] hover:underline font-medium cursor-pointer"
        >
          Lihat Riwayat Keputusan HITL
        </button>
      </div>
    );
  }

  return (
    <div className="bg-white border border-[#D3DAE6] rounded-[4px] overflow-hidden">
      <div
        className="px-4 py-2.5 border-b border-[#D3DAE6] flex flex-wrap items-center justify-between gap-2 bg-[#FAFBFD]"
      >
        <div className="flex items-center gap-2 text-[12.5px] font-semibold text-[#1A1C21]">
          <WuiIcon
            type="alert"
            size="s"
            className={pendingCount > 0 ? 'text-[#B25E09]' : 'text-[#006BB4]'}
          />
          <span>
            Human-in-the-Loop (HITL) Decision Queue ({pendingCount} menunggu persetujuan)
          </span>
        </div>
        <div className="flex items-center gap-3 text-[11.5px]">
          <button
            type="button"
            onClick={() => setShowHistory((s) => !s)}
            className="text-[#006BB4] hover:underline font-medium cursor-pointer"
          >
            {showHistory ? 'Hanya Tampilkan Pending' : 'Tampilkan Semua Riwayat'}
          </button>
          <button
            type="button"
            onClick={() => load(true)}
            className="text-[#535966] hover:text-[#1A1C21] cursor-pointer"
          >
            Refresh
          </button>
        </div>
      </div>

      {loadError && (
        <div className="px-4 py-2 bg-[#FCEAE8] border-b border-[#F5C2BC] text-[11.5px] text-[#BD271E] font-medium">
          {loadError}
        </div>
      )}

      {feedback && (
        <div
          className={`px-4 py-2 border-b text-[11.5px] font-medium ${
            feedback.ok
              ? 'bg-[#E6F4F3] border-[#B2DFDB] text-[#017D73]'
              : 'bg-[#FCEAE8] border-[#F5C2BC] text-[#BD271E]'
          }`}
        >
          {feedback.text}
        </div>
      )}

      <div className="overflow-x-auto">
        <table className="w-full text-left text-[11.5px]">
          <thead>
            <tr className="border-b border-[#E9EDF3] bg-[#FAFBFD] text-[#535966] font-semibold">
              <th className="py-2 px-3">ID / Waktu</th>
              <th className="py-2 px-3">Agent</th>
              <th className="py-2 px-3">Path Berkas / Target</th>
              <th className="py-2 px-3">Severity</th>
              <th className="py-2 px-3">Status SLA</th>
              <th className="py-2 px-3 text-right">Keputusan Analis (Dashboard HITL)</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#E9EDF3]">
            {decisions.length === 0 ? (
              <tr>
                <td colSpan={6} className="py-4 text-center text-[#8A94A6]">
                  Tidak ada data keputusan HITL.
                </td>
              </tr>
            ) : (
              decisions.map((d, idx) => {
                const isPending = d.status === 'pending' || d.status === 'escalated';
                const isBusy = busyDid === (d.did || d.hash);
                return (
                  <tr key={d.did || `${d.agent_id}-${d.hash}-${d.created_at || idx}`} className="hover:bg-[#FAFBFD]">
                    <td className="py-2 px-3 font-mono text-[#5A626F]">
                      <div className="font-semibold text-[#1A1C21]">{d.did || d.hash.slice(0, 12)}</div>
                      <div className="text-[10.5px]">{d.created_at ? formatTimestamp(d.created_at) : '-'}</div>
                    </td>
                    <td className="py-2 px-3">
                      <span className="font-mono font-semibold text-[#006BB4]">{d.agent_id}</span>
                      {d.agent_name && <span className="ml-1 text-[#535966]">({d.agent_name})</span>}
                    </td>
                    <td className="py-2 px-3 font-mono text-[#1A1C21] max-w-[320px] truncate" title={d.filepath}>
                      {d.filepath}
                    </td>
                    <td className="py-2 px-3 font-semibold text-[#1A1C21] uppercase text-[11px]">
                      {d.severity || 'HIGH'}
                    </td>
                    <td className="py-2 px-3 text-[11px] text-[#1A1C21]">
                      <span className="font-semibold uppercase">{d.status}</span>
                      {isPending && typeof d.age_secs === 'number' && (
                        <span className="ml-1.5 font-mono text-[#535966]">
                          ({Math.round(d.age_secs / 60)}m)
                        </span>
                      )}
                    </td>
                    <td className="py-2 px-3 text-right whitespace-nowrap">
                      {isPending && canWrite ? (
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            type="button"
                            disabled={isBusy}
                            onClick={() => resolveDecision(d, d.action_kind === 'sinkhole' ? 'sinkhole' : 'quarantine')}
                            className="px-2 py-1 rounded border border-[#D3DAE6] bg-white text-[#BD271E] hover:bg-[#FAFBFD] hover:border-[#BD271E] text-[11px] font-semibold cursor-pointer disabled:opacity-50"
                          >
                            {d.action_kind === 'sinkhole' ? 'Blokir Domain (Approve)' : 'Karantina (Approve)'}
                          </button>
                          <button
                            type="button"
                            disabled={isBusy}
                            onClick={() => resolveDecision(d, 'false_positive')}
                            className="px-2 py-1 rounded border border-[#D3DAE6] bg-white text-[#535966] hover:bg-[#FAFBFD] hover:text-[#1A1C21] text-[11px] font-medium cursor-pointer disabled:opacity-50"
                          >
                            False Positive
                          </button>
                          <button
                            type="button"
                            disabled={isBusy}
                            onClick={() => resolveDecision(d, 'acknowledged')}
                            className="px-2 py-1 rounded border border-[#D3DAE6] bg-white text-[#006BB4] hover:bg-[#FAFBFD] hover:border-[#006BB4] text-[11px] font-medium cursor-pointer disabled:opacity-50"
                          >
                            Acknowledge
                          </button>
                        </div>
                      ) : (
                        <span className="text-[11px] text-[#535966] font-mono">
                          {d.action ? `${d.action} (${d.by || 'analis'})` : '-'}
                        </span>
                      )}
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
