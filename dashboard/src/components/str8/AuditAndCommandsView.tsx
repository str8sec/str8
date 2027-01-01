'use client';

import React, { useCallback, useEffect, useRef, useState } from 'react';
import { WuiIcon } from '../wui/WuiIcon';
import { WuiCallOut, WuiHealth, WuiModal, WuiPanel } from '../wui/WuiPrimitives';
import { useAuth } from '../AuthContext';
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
  const { user } = useAuth();
  const canWrite = user?.role === 'admin' || user?.role === 'analyst';
  const [commands, setCommands] = useState<CommandRecord[]>([]);
  const [counts, setCounts] = useState<Record<string, number>>({});
  const [statusFilter, setStatusFilter] = useState<string>('all');
  const [actionFilter, setActionFilter] = useState<string>('all');
  const [loading, setLoading] = useState<boolean>(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [pollingStopped, setPollingStopped] = useState<boolean>(false);
  const [unblockingId, setUnblockingId] = useState<string | null>(null);
  const [unblockTarget, setUnblockTarget] = useState<CommandRecord | null>(null);
  const [actionFeedback, setActionFeedback] = useState<{ ok: boolean; text: string } | null>(null);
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
                ? 'Your session has expired. Refresh or sign in again to see the command history.'
                : 'You do not have access to the command history.')
          );
          return;
        }
        if (!r.ok || !d) {
          setLoadError(
            (d && typeof d.error === 'string' && d.error) ||
              `Could not load the command history (HTTP ${r.status}).`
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
            ? `Could not load the command history: ${err.message}`
            : 'Could not reach the command queue endpoint.'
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

  const executeUnblockIp = async (rec: CommandRecord) => {
    setUnblockingId(rec.id);
    setActionFeedback(null);
    try {
      const res = await postCommand({
        agent_id: rec.agent_id,
        action: 'unblock_ip',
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
      setUnblockTarget(null);
      setActionFeedback({
        ok: true,
        text: `Unblock IP command for ${rec.target} sent to agent ${rec.agent_id} (${cmdStatus}).`,
      });
      setTimeout(() => load(true), 1500);
    } catch (err) {
      setUnblockTarget(null);
      setActionFeedback({
        ok: false,
        text: err instanceof Error ? err.message : 'Could not send the unblock IP command.',
      });
    } finally {
      setUnblockingId(null);
    }
  };

  const tableColSpan = (agentIdFilter ? 7 : 8) + (canWrite ? 1 : 0);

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
            aria-label="Filter by command action"
            className="h-7 px-2 rounded-[4px] border border-[#D3DAE6] bg-white text-[11px] text-[#343741] focus:outline-none focus:border-[#006BB4] cursor-pointer"
          >
            <option value="all">All actions</option>
            <option value="quarantine">Quarantine</option>
            <option value="restore">Restore</option>
            <option value="sinkhole">Sinkhole</option>
            <option value="unsinkhole">Unsinkhole</option>
            <option value="block_ip">Block IP</option>
            <option value="unblock_ip">Unblock IP</option>
            <option value="scan">Scan</option>
          </select>
          <button
            type="button"
            onClick={() => load(true)}
            className="px-2.5 py-1 rounded-[4px] border border-[#D3DAE6] text-[11px] text-[#535966] hover:bg-[#FAFBFD] cursor-pointer"
          >
            Refresh
          </button>
        </div>
      </div>

      {loadError && <WuiCallOut tone="danger">{loadError}</WuiCallOut>}

      {actionFeedback && (
        <div
          className={`px-3 py-2 rounded-[4px] border text-[11.5px] ${
            actionFeedback.ok
              ? 'bg-[#F1FAF9] border-[#BBDEDB] text-[#017D73]'
              : 'bg-[#FDF5F5] border-[#F3C5C3] text-[#BD271E]'
          }`}
        >
          {actionFeedback.text}
        </div>
      )}

      <div className="overflow-x-auto border border-[#D3DAE6] rounded-[4px] bg-white">
        <table className="w-full text-left text-[11.5px]">
          <thead>
            <tr className="border-b border-[#D3DAE6] bg-[#FAFBFD] text-[#535966] font-semibold">
              <th className="py-2 px-3">Time</th>
              <th className="py-2 px-3">Command ID</th>
              {!agentIdFilter && <th className="py-2 px-3">Agent</th>}
              <th className="py-2 px-3">Action</th>
              <th className="py-2 px-3">Target</th>
              <th className="py-2 px-3">Status ACK</th>
              <th className="py-2 px-3">By</th>
              <th className="py-2 px-3">Output / details</th>
              {canWrite && <th className="py-2 px-3 text-right">Follow-up</th>}
            </tr>
          </thead>
          <tbody className="divide-y divide-[#EBEFF5]">
            {loading && commands.length === 0 ? (
              <tr>
                <td colSpan={tableColSpan} className="py-6 text-center text-[#8A94A6]">
                  Loading command history...
                </td>
              </tr>
            ) : commands.length === 0 ? (
              <tr>
                <td colSpan={tableColSpan} className="py-6 text-center text-[#8A94A6]">
                  No Active Response commands match this filter.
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
                    {c.output || (c.status === 'queued' ? 'Waiting for the agent to check in' : c.status === 'delivered' ? 'The agent is running it' : '-')}
                  </td>
                  {canWrite && (
                    <td className="py-2 px-3 text-right whitespace-nowrap">
                      {c.action === 'block_ip' && c.status === 'succeeded' && c.target ? (
                        <button
                          type="button"
                          disabled={unblockingId === c.id}
                          onClick={() => setUnblockTarget(c)}
                          className="text-[11px] font-medium text-[#006BB4] border border-[#B8D5E5] bg-[#F0F7FC] hover:bg-[#E1EFF8] px-2 py-0.5 rounded-[4px] disabled:opacity-50 cursor-pointer"
                        >
                          {unblockingId === c.id ? 'Sending...' : 'Unblock IP'}
                        </button>
                      ) : (
                        <span className="text-[#8A94A6]">-</span>
                      )}
                    </td>
                  )}
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {unblockTarget && (
        <WuiModal
          title={
            <>
              <WuiIcon type="alert" size="m" className="text-[#006BB4]" />
              <span>Unblock this IP address?</span>
            </>
          }
          onClose={() => setUnblockTarget(null)}
          footer={
            <>
              <button
                type="button"
                onClick={() => setUnblockTarget(null)}
                className="px-3 py-1.5 rounded-[4px] border border-[#D3DAE6] text-[12px] font-medium text-[#535966] hover:bg-[#FAFBFD] cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={unblockingId === unblockTarget.id}
                onClick={() => void executeUnblockIp(unblockTarget)}
                className="px-3 py-1.5 rounded-[4px] bg-[#006BB4] hover:bg-[#00538C] text-[12px] font-semibold text-white cursor-pointer disabled:opacity-50"
              >
                {unblockingId === unblockTarget.id ? 'Sending...' : 'Unblock IP'}
              </button>
            </>
          }
        >
          <div className="space-y-2.5 text-[12px] text-[#535966]">
            <p className="leading-relaxed">
              Send an <strong className="font-mono text-[#1A1C21]">UNBLOCK_IP</strong> command to remove the firewall block on this endpoint?
            </p>
            <div className="p-2.5 rounded-[4px] bg-[#FAFBFD] border border-[#D3DAE6] text-[11px] font-mono space-y-1">
              <div><span className="text-[#69707D]">Agent ID:</span> {unblockTarget.agent_id}</div>
              <div className="break-all"><span className="text-[#69707D]">IP target:</span> {unblockTarget.target}</div>
            </div>
          </div>
        </WuiModal>
      )}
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
                ? 'Your session has expired. Sign in again to see the Quarantine Vault.'
                : 'You do not have access to the Quarantine Vault.')
          );
          return;
        }
        if (!r.ok || !d) {
          setLoadError(
            (d && typeof d.error === 'string' && d.error) ||
              `Could not load the Quarantine Vault (HTTP ${r.status}).`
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
            ? `Could not load the Quarantine Vault: ${err.message}`
            : 'Could not reach the Quarantine Vault endpoint.'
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
        text: `Restore command sent to agent ${rec.agent_id} (${cmdStatus}).`,
      });
      setTimeout(() => load(true), 2500);
    } catch (err) {
      setRestoreTarget(null);
      setFeedback({
        key: rowKey,
        ok: false,
        text: err instanceof Error ? err.message : 'Could not send the restore command.',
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
            placeholder="Search file path, agent ID or host name..."
            className="w-full max-w-sm h-7 px-2.5 rounded-[4px] border border-[#D3DAE6] bg-white text-[11.5px] focus:outline-none focus:border-[#006BB4]"
          />
          <span className="text-[11px] text-[#535966] font-mono">
            {visibleFiles.length} / {total} active files
          </span>
        </div>
        <button
          type="button"
          onClick={() => load(true)}
          className="px-2.5 py-1 rounded-[4px] border border-[#D3DAE6] text-[11px] text-[#535966] hover:bg-[#FAFBFD] cursor-pointer"
        >
          Refresh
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
              <th className="py-2 px-3">Quarantined at</th>
              <th className="py-2 px-3">Agent</th>
              <th className="py-2 px-3">File path</th>
              <th className="py-2 px-3">Command ID</th>
              <th className="py-2 px-3">Output</th>
              <th className="py-2 px-3 text-right">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#EBEFF5]">
            {loading && files.length === 0 ? (
              <tr>
                <td colSpan={6} className="py-6 text-center text-[#8A94A6]">
                  Loading quarantined files...
                </td>
              </tr>
            ) : visibleFiles.length === 0 ? (
              <tr>
                <td colSpan={6} className="py-6 text-center text-[#8A94A6]">
                  No files are in quarantine.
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
                          {restoringKey === rowKey ? 'Sending...' : 'Restore'}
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
              <span>Restore this quarantined file?</span>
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
                Cancel
              </button>
              <button
                type="button"
                disabled={Boolean(restoringKey)}
                onClick={() => executeRestore(restoreTarget)}
                className="px-3 py-1.5 rounded-[4px] text-[12px] font-semibold text-white bg-[#B25E09] hover:bg-[#914C07] transition inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
              >
                {restoringKey ? <WuiIcon type="refresh" size="s" className="animate-spin" /> : null}
                <span>Restore file</span>
              </button>
            </>
          }
        >
          <div className="space-y-3 text-[12px] text-[#535966]">
            <WuiCallOut tone="warning">
              Restoring puts the file back in its original place on the endpoint. If it is malicious, it can run again. Make sure you have confirmed it is a false positive.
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
                ? 'Your session has expired. Sign in again to verify the audit trail.'
                : 'You do not have access to the audit trail.')
          );
          return;
        }
        if (!r.ok || !d) {
          setChainValid(null);
          setLoadError(
            (d && typeof d.error === 'string' && d.error) ||
              `Could not verify the audit trail (HTTP ${r.status}).`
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
            ? `Could not load the audit trail: ${err.message}`
            : 'Could not reach the server to verify the audit trail.'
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
        <WuiCallOut tone="danger" title="Audit trail integrity check failed">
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
                  ? 'Verifying audit trail integrity (SHA-256 hash chain)...'
                  : bannerState === 'valid'
                    ? 'Audit trail integrity verified (SHA-256 hash chain OK)'
                    : `Integrity warning: hash chain broken at entry #${brokenAtId ?? '?'}`}
              </div>
              <div className="text-[11.5px] text-[#535966]">
                {bannerState === 'loading'
                  ? 'Waiting for the server to verify the hash chain.'
                  : `${verifiedCount} chained entries verified from the GENESIS anchor. Any unauthorized database change breaks the chain.`}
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
              ? 'Verifying...'
              : bannerState === 'valid'
                ? `Verified (${verifiedCount} blocks)`
                : 'Tamper Detected'}
          </WuiHealth>
        </div>
      )}

      <WuiPanel
        title="Centralized SOC Audit Trail"
        right={
          <div className="flex flex-wrap items-center gap-2">
            <select
              value={actionFilter}
              onChange={(e) => setActionFilter(e.target.value)}
              className="h-7 px-2 rounded border border-[#D3DAE6] text-[11.5px] bg-white"
            >
              <option value="all">All actions</option>
              {actionsList.map((a) => (
                <option key={a.action} value={a.action}>
                  {a.action} ({a.count})
                </option>
              ))}
            </select>
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search actor, target, IP..."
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
              Verify again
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
                <th className="py-2 px-3">Time</th>
                <th className="py-2 px-3">Actor</th>
                <th className="py-2 px-3">Action</th>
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
                    Loading the audit trail...
                  </td>
                </tr>
              ) : logs.length === 0 ? (
                <tr>
                  <td colSpan={8} className="py-6 text-center text-[#8A94A6]">
                    No audit log entries match.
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
      label: 'Update on a Windows endpoint (PowerShell as admin):',
      command: `Set-Content -Path 'C:\\ProgramData\\soar-agent\\fleet.token' -Value '${token}' -NoNewline; Stop-ScheduledTask -TaskName 'SOAR Agent' -ErrorAction SilentlyContinue; Start-ScheduledTask -TaskName 'SOAR Agent'`,
    };
  }
  if (osLower.includes('mac') || osLower.includes('darwin')) {
    return {
      label: 'Update on a macOS endpoint (Terminal with sudo):',
      command: `printf '%s\\n' '${token}' | sudo tee /etc/soar-agent/fleet.token >/dev/null && sudo launchctl kickstart -k system/io.soar.agent`,
    };
  }
  return {
    label: 'Update on a Linux endpoint (systemd):',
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
          text: 'Token rotated. Save the token below on the endpoint.',
        });
      } else {
        setModalError(`Rotation failed: ${data.error || `HTTP ${res.status}`}`);
      }
    } catch {
      setModalError('Could not reach the server.');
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
          text: `Access for agent ${agentId} was revoked and its queued commands were cancelled.`,
        });
        onRevoked?.();
      } else {
        setModalError(`Could not revoke the token: ${data.error || `HTTP ${res.status}`}`);
      }
    } catch {
      setModalError('Could not reach the server.');
    } finally {
      setBusy(false);
    }
  }

  const updateCmd = rotatedToken ? buildTokenUpdateCommand(rotatedToken, agentOs) : null;

  return (
    <div className="space-y-3 text-[12px]">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="text-[#535966]">
          Manage the <span className="font-mono">poll_token</span> credential for the Rust agent{' '}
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
              New token (shown only once):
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
                  setCopyError('The clipboard is not available. Copy the token from the box below.');
                }
              }}
              className="px-2 py-0.5 rounded bg-white border border-[#D3DAE6] text-[11px] font-medium text-[#1A1C21] cursor-pointer"
            >
              {copied ? 'Copied' : 'Copy token'}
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
              <span>Rotate this poll token?</span>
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
                Cancel
              </button>
              <button
                type="button"
                disabled={busy}
                onClick={executeRotate}
                className="px-3 py-1.5 rounded-[4px] text-[12px] font-semibold text-white bg-[#006BB4] hover:bg-[#00538C] inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
              >
                {busy ? <WuiIcon type="refresh" size="s" className="animate-spin" /> : null}
                <span>Rotate token</span>
              </button>
            </>
          }
        >
          <div className="space-y-3 text-[12px] text-[#535966]">
            {modalError && <WuiCallOut tone="danger">{modalError}</WuiCallOut>}
            <p className="leading-relaxed">
              Rotate the <code className="font-mono text-[#1A1C21]">poll_token</code> for agent{' '}
              <strong className="text-[#1A1C21]">{agentName} ({agentId})</strong>? The old token stops working immediately, and you need to update the token file on the endpoint.
            </p>
          </div>
        </WuiModal>
      )}

      {revokeModalOpen && (
        <WuiModal
          title={
            <>
              <WuiIcon type="alert" size="m" className="text-[#BD271E]" />
              <span>Revoke agent access</span>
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
                Cancel
              </button>
              <button
                type="submit"
                form={`revoke-agent-form-${agentId}`}
                disabled={busy}
                className="px-3 py-1.5 rounded-[4px] text-[12px] font-semibold text-white bg-[#BD271E] hover:bg-[#9E1F18] inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
              >
                {busy ? <WuiIcon type="refresh" size="s" className="animate-spin" /> : null}
                <span>Revoke access</span>
              </button>
            </>
          }
        >
          <form id={`revoke-agent-form-${agentId}`} onSubmit={executeRevoke} className="space-y-3 text-[12px]">
            {modalError && <WuiCallOut tone="danger">{modalError}</WuiCallOut>}
            <p className="text-[#535966] leading-relaxed">
              Revoke the <code className="font-mono text-[#1A1C21]">poll_token</code> for agent{' '}
              <strong className="text-[#1A1C21]">{agentName} ({agentId})</strong>? The agent cannot report or receive commands until it is enrolled again.
            </p>
            <div>
              <label className="block text-[#1A1C21] font-medium mb-1">Reason</label>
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
              `Access to the approval queue was denied or your session ended (HTTP ${r.status})`
          );
          return;
        }
        if (!r.ok || !d || d.ok === false) {
          setLoadError(
            (d && typeof d.error === 'string' && d.error) ||
              `Could not load the approval queue (HTTP ${r.status})`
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
          setLoadError('Could not reach the approval queue endpoint.');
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
          ? ` (Command AR ${data.ar_dispatched.command_id} queued for agent ${rec.agent_id})`
          : '';
        setFeedback({
          ok: true,
          text: `Decision '${action}' for ${rec.filename || rec.filepath} recorded${arMsg}.`,
        });
        load(true);
        onResolved?.();
      } else {
        setFeedback({
          ok: false,
          text: `Could not process the decision: ${data.resolved?.error || data.error || res.status}`,
        });
      }
    } catch {
      setFeedback({
        ok: false,
        text: 'Could not reach the approval endpoint.',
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
            <strong className="text-[#1A1C21]">Approval queue clear:</strong> No HIGH incidents are waiting for an analyst.
          </span>
        </div>
        <button
          type="button"
          onClick={() => setShowHistory(true)}
          className="text-[11.5px] text-[#006BB4] hover:underline font-medium cursor-pointer"
        >
          View past decisions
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
            type="securitySignalDetected"
            size="m"
            className={pendingCount > 0 ? 'text-[#935E00]' : 'text-[#006BB4]'}
          />
          <span>
            Human-in-the-Loop (HITL) Decision Queue ({pendingCount} waiting for approval)
          </span>
        </div>
        <div className="flex items-center gap-3 text-[11.5px]">
          <button
            type="button"
            onClick={() => setShowHistory((s) => !s)}
            className="text-[#006BB4] hover:underline font-medium cursor-pointer"
          >
            {showHistory ? 'Show pending only' : 'Show full history'}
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
              <th className="py-2 px-3">ID / Time</th>
              <th className="py-2 px-3">Agent</th>
              <th className="py-2 px-3">File path / Target</th>
              <th className="py-2 px-3">Severity</th>
              <th className="py-2 px-3">SLA status</th>
              <th className="py-2 px-3 text-right">Analyst decision</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#E9EDF3]">
            {decisions.length === 0 ? (
              <tr>
                <td colSpan={6} className="py-4 text-center text-[#8A94A6]">
                  No decisions recorded.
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
                            {d.action_kind === 'sinkhole' ? 'Block domain (approve)' : 'Quarantine (approve)'}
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
                          {d.action ? `${d.action} (${d.by || 'analyst'})` : '-'}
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
