'use client';

import React, { useMemo, useState } from 'react';
import { WuiIcon } from '../wui/WuiIcon';
import {
  formatTimestamp,
  isExternalAgentId,
  isRealFilesystemPath,
  severityLevel,
  useEventHistory,
  periodToWindow,
} from '@/lib/fleet';
import type { EventHistoryQuery, PeriodValue, FleetEvent } from '@/lib/fleet';
import { copyTextToClipboard } from '@/lib/clipboard';
import { postCommand } from '@/lib/commands';
import { useAuth } from '../AuthContext';
import { PeriodFilter } from './PeriodFilter';
import { WuiBadge, WuiCallOut, WuiHealth, WuiModal } from '../wui/WuiPrimitives';

const DEFAULT_PERIOD: PeriodValue = { preset: '7d', since: null, until: null };

interface FimDashboardProps {
  /** Mode tertanam (misal di dalam tab SecurityEventsDashboard). */
  embedded?: boolean;
  /** Filter agent awal (opsional). */
  initialAgentId?: string;
}

function fileCompositeKey(e: Pick<FleetEvent, 'agent_id' | 'agent' | 'path'>): string {
  return `${e.agent_id || e.agent || '-'}:${e.path}`;
}

const EXTERNAL_NON_FIM_SOURCES = new Set(['falco', 'suricata', 'generic', 'external']);

function isFimEvent(e: FleetEvent): boolean {
  if (!isRealFilesystemPath(e.path)) return false;
  if (isExternalAgentId(e.agent_id)) return false;
  const src = (e.source || '').trim().toLowerCase();
  const evType = (e.type || '').trim().toLowerCase();
  if (EXTERNAL_NON_FIM_SOURCES.has(src) || (src && src !== 'soar' && src !== 'wazuh')) {
    if (evType !== 'fim' && evType !== 'syscheck') return false;
  }
  return true;
}

function verdictTextClass(verdict: string): string {
  const v = verdict.trim().toUpperCase().replace(/-/g, '_');
  if (
    v === 'AMAN' ||
    v.includes('BENIGN') ||
    v.includes('CLEAN') ||
    v.includes('SAFE') ||
    v.includes('FALSE_POSITIVE') ||
    v.includes('NO_INDICATOR')
  ) {
    return 'text-[#017D73]';
  }
  if (
    v.includes('SUSPICIOUS') ||
    v.includes('REVIEW') ||
    v.includes('UNVERIFIED') ||
    v.includes('WARNING') ||
    v.includes('MEDIUM') ||
    v.includes('HITL') ||
    v.includes('WEAK_INDICATOR') ||
    v.includes('UNKNOWN_EXECUTABLE') ||
    v.includes('SYSTEM_FILE')
  ) {
    return 'text-[#9E6400]';
  }
  if (
    v.includes('MALICIOUS') ||
    v.includes('THREAT') ||
    v.includes('CRITICAL') ||
    v.includes('HIGH') ||
    v.includes('QUARANTINED') ||
    v.includes('INFECTED') ||
    v.includes('CONFIRMED')
  ) {
    return 'text-[#BD271E]';
  }
  if (v === 'INFO' || v === 'OBSERVE') {
    return 'text-[#006BB4]';
  }
  return 'text-[#1A1C21]';
}

function formatFileSize(bytes: number | string | undefined): string {
  if (bytes === undefined || bytes === null || bytes === '' || bytes === '-') return '-';
  const n = typeof bytes === 'number' ? bytes : parseInt(String(bytes), 10);
  if (isNaN(n) || n < 0) return String(bytes);
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

function resolveFileMetadata(e: FleetEvent | undefined) {
  const lastAnalysis = e?.ts ? formatTimestamp(e.ts) : '-';
  const lastModified = e?.mtime
    ? formatTimestamp(e.mtime)
    : e?.ts
    ? formatTimestamp(e.ts)
    : '-';
  const user = e?.uname || 'N/A';
  const userId =
    e?.uid !== undefined && e?.uid !== '' && e?.uid !== null ? String(e.uid) : 'N/A';
  const group = e?.gname || 'N/A';
  const groupId =
    e?.gid !== undefined && e?.gid !== '' && e?.gid !== null ? String(e.gid) : 'N/A';
  const size = formatFileSize(e?.size);
  const inode = e?.inode ? String(e.inode) : '-';

  const md5 = e?.md5 || '-';
  const sha1 = e?.sha1 || '-';
  const sha256 = e?.hash || '-';
  const permissions = e?.perm || '-';

  return {
    lastAnalysis,
    lastModified,
    user,
    userId,
    group,
    groupId,
    size,
    inode,
    md5,
    sha1,
    sha256,
    permissions,
  };
}

export function FimDashboard({ embedded = false, initialAgentId }: FimDashboardProps = {}) {
  const { user } = useAuth();
  const canWrite = user?.role === 'admin' || user?.role === 'analyst';

  const [selectedFileKey, setSelectedFileKey] = useState('');
  const [searchTerm, setSearchTerm] = useState('');
  const [period, setPeriod] = useState<PeriodValue>(DEFAULT_PERIOD);
  const [agentFilter, setAgentFilter] = useState<string>(initialAgentId || '');
  const [prevInitialAgentId, setPrevInitialAgentId] = useState(initialAgentId);

  if (initialAgentId !== prevInitialAgentId) {
    setPrevInitialAgentId(initialAgentId);
    setAgentFilter(initialAgentId || '');
    setSelectedFileKey('');
  }

  /** Status antrean AR per `${fileKey}:${action}` agar quarantine & restore tidak saling kunci. */
  const [arState, setArState] = useState<Record<string, string>>({});
  const [copiedHash, setCopiedHash] = useState(false);
  const [confirmAction, setConfirmAction] = useState<{
    fileKey: string;
    agentId: string;
    action: 'quarantine' | 'restore';
    target: string;
  } | null>(null);

  const handleCopyHash = async (hash: string) => {
    if (!hash || hash === '-') return;
    const ok = await copyTextToClipboard(hash);
    if (!ok) return;
    setCopiedHash(true);
    setTimeout(() => setCopiedHash(false), 2000);
  };

  const timeWindow = useMemo(() => periodToWindow(period), [period]);
  const historyQuery = useMemo<EventHistoryQuery>(
    () => ({
      since: timeWindow.since,
      until: timeWindow.until,
      agentId: agentFilter || undefined,
      source: 'all',
      limit: 500,
    }),
    [timeWindow.since, timeWindow.until, agentFilter]
  );

  const { events, loading, error, refresh } = useEventHistory(historyQuery, 30000);

  // Filter hanya event berbasis file/FIM dari endpoint valid (kecualikan alert eksternal & non-path)
  const fimEvents = useMemo(
    () => events.filter(isFimEvent),
    [events]
  );

  // Satu baris per kombinasi (agent_id, path) unik agar path sama di agent berbeda tidak saling menimpa.
  const files = useMemo(() => {
    const seen = new Map<string, FleetEvent>();
    for (const e of fimEvents) {
      const key = fileCompositeKey(e);
      if (!seen.has(key)) {
        seen.set(key, e);
      }
    }
    return [...seen.values()];
  }, [fimEvents]);

  const filteredFiles = useMemo(() => {
    const q = searchTerm.trim().toLowerCase();
    if (!q) return files;
    return files.filter((f) => {
      const p = (f.path || '').toLowerCase();
      const ag = (f.agent || '').toLowerCase();
      const aid = (f.agent_id || '').toLowerCase();
      return p.includes(q) || ag.includes(q) || aid.includes(q);
    });
  }, [files, searchTerm]);

  const currentFile =
    files.find((f) => fileCompositeKey(f) === selectedFileKey) ||
    filteredFiles[0] ||
    files[0];
  const currentFileKey = currentFile ? fileCompositeKey(currentFile) : '';
  const currentPath = currentFile?.path || '-';
  const fileEvents = useMemo(
    () =>
      currentFile
        ? fimEvents.filter((e) => fileCompositeKey(e) === currentFileKey)
        : [],
    [fimEvents, currentFile, currentFileKey]
  );

  const latestEvent = fileEvents[0] || currentFile;
  const latestLevel = latestEvent ? severityLevel(latestEvent.severity) : 0;
  const latestSeverity = (latestEvent?.severity || 'INFO').toUpperCase();
  const fileHash = latestEvent?.hash || currentFile?.hash || '';
  const rawAgentId = (latestEvent?.agent_id || currentFile?.agent_id || '').trim();
  const validAgentId = rawAgentId && rawAgentId !== '-' ? rawAgentId : '';
  const agentLabel = latestEvent?.agent || currentFile?.agent || validAgentId || '-';

  const metadata = resolveFileMetadata(latestEvent);

  const quarantineKey = `${currentFileKey}:quarantine`;
  const restoreKey = `${currentFileKey}:restore`;
  const quarantineStatus = arState[quarantineKey];
  const restoreStatus = arState[restoreKey];
  const activeArStatus = quarantineStatus || restoreStatus;

  /** Buka dialog konfirmasi aksi karantina atau pemulihan ke agent. */
  function handleQueueAction(
    fileKey: string,
    agentId: string,
    action: 'quarantine' | 'restore',
    target: string
  ) {
    if (!agentId) return;
    setConfirmAction({ fileKey, agentId, action, target });
  }

  /** Eksekusi perintah Active Response setelah dikonfirmasi in-app. */
  async function executeQueuedAction(
    fileKey: string,
    agentId: string,
    action: 'quarantine' | 'restore',
    target: string
  ) {
    const stateKey = `${fileKey}:${action}`;
    setConfirmAction(null);
    setArState((s) => ({ ...s, [stateKey]: 'sending...' }));
    try {
      const r = await postCommand({ agent_id: agentId, action, target });
      const j = await r.json().catch(() => ({}));
      setArState((s) => ({
        ...s,
        [stateKey]:
          r.ok && j.status === 'queued' ? 'queued' : `failed: ${j.error || r.status}`,
      }));
    } catch {
      setArState((s) => ({ ...s, [stateKey]: 'failed: network' }));
    }
  }

  return (
    <div className="space-y-4">
      {/* Header & kontrol periode */}
      <div
        className={`flex flex-wrap items-center justify-between gap-3 ${
          embedded ? '' : 'border-b border-[#D3DAE6] pb-3'
        }`}
      >
        <div className="flex flex-wrap items-center gap-2.5">
          <div>
            <h2 className="text-[14px] font-semibold text-[#1A1C21]">
              File Integrity Inventory
            </h2>
            {!embedded && (
              <p className="text-[12px] text-[#535966]">
                File integrity per host, with FIM metadata and OSINT links.
              </p>
            )}
          </div>
          {agentFilter && (
            <div className="flex items-center gap-1.5 bg-[#EBF5FB] border border-[#B2D7F0] px-2.5 py-1 rounded-[4px] text-[12px] text-[#006BB4]">
              <span className="text-[11px] font-semibold text-[#535966]">Agent:</span>
              <span className="font-mono">{agentFilter}</span>
              <button
                type="button"
                onClick={() => {
                  setAgentFilter('');
                  setSelectedFileKey('');
                }}
                title="Clear agent filter"
                aria-label="Clear agent filter"
                className="text-[#5A626F] hover:text-[#BD271E] font-bold ml-1 cursor-pointer"
              >
                ×
              </button>
            </div>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <PeriodFilter value={period} onChange={setPeriod} />
          <button
            type="button"
            onClick={() => refresh()}
            disabled={loading}
            className="h-9 px-3 text-[12px] font-medium text-[#1A1C21] bg-white border border-[#D3DAE6] rounded-[4px] hover:bg-[#FAFBFD] flex items-center gap-1.5 transition disabled:opacity-50 cursor-pointer"
            title="Reload the file inventory"
          >
            <WuiIcon type="refresh" size="s" className={loading ? 'animate-spin' : ''} />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      {error && (
        <WuiCallOut tone="danger" title="Could not load the file integrity history">
          {error}
        </WuiCallOut>
      )}

      <div className="grid grid-cols-1 md:grid-cols-4 gap-4 items-start">
        {/* Left Files List Sidebar */}
        <div className="bg-white border border-[#D3DAE6] rounded p-3 space-y-3">
          <div className="flex items-center justify-between text-[13px] font-semibold text-[#1A1C21]">
            <span>Files ({files.length})</span>
            {loading && <span className="text-[11px] font-normal text-[#69707D]">Loading...</span>}
          </div>

          <div className="relative flex items-center">
            <input
              type="text"
              placeholder="Search path or agent..."
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              className="w-full pl-2 pr-7 py-1 border border-[#D3DAE6] rounded text-[12px] outline-none focus:border-[#006BB4]"
            />
            {searchTerm.length > 0 && (
              <button
                type="button"
                onClick={() => setSearchTerm('')}
                title="Clear search"
                aria-label="Clear search"
                className="absolute right-1.5 text-[#69707D] hover:text-[#1A1C21] px-1 cursor-pointer"
              >
                ×
              </button>
            )}
          </div>

          <div className="text-[11px] font-semibold text-[#69707D]">File &amp; Host</div>

          <div className="space-y-1 overflow-y-auto max-h-[600px] text-[12px]">
            {filteredFiles.map((file) => {
              const key = fileCompositeKey(file);
              const isSelected = currentFileKey === key;
              const hostBadge = file.agent || file.agent_id || '-';
              return (
                <button
                  type="button"
                  key={key}
                  onClick={() => setSelectedFileKey(key)}
                  className={`w-full text-left px-2 py-1.5 rounded transition-colors cursor-pointer space-y-1 ${
                    isSelected
                      ? 'bg-[#EBF5FB] text-[#006BB4] font-semibold'
                      : 'text-[#5A626F] hover:bg-[#FAFBFD]'
                  }`}
                  title={`${file.path} (${hostBadge})`}
                >
                  <div className="font-mono truncate">{file.path}</div>
                  <div className="flex items-center justify-between gap-1.5">
                    <WuiBadge
                      tone={isSelected ? 'primary' : 'default'}
                      className="text-[10px] font-mono max-w-full truncate"
                    >
                      {file.agent_id ? `${file.agent_id} · ${file.agent || '-'}` : hostBadge}
                    </WuiBadge>
                  </div>
                </button>
              );
            })}
            {!filteredFiles.length && (
              <div className="px-2 py-3 text-[#8A94A6]">
                {loading ? 'Loading files...' : 'No files recorded in this period.'}
              </div>
            )}
          </div>

          <div className="pt-2 border-t border-[#EBEFF5] text-[11px] text-[#8A94A6]">
            Total: {filteredFiles.length} file
          </div>
        </div>

        {/* Right Detail Pane */}
        <div className="md:col-span-3 space-y-4">
          {/* File Header and Details */}
          <div className="bg-white border border-[#D3DAE6] rounded p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#EBEFF5] pb-3">
              <div className="min-w-0 space-y-1">
                <div className="text-[16px] font-semibold text-[#1A1C21] font-mono break-all">
                  {currentPath}
                </div>
                {currentFile && (
                  <div className="text-[11.5px] text-[#535966] flex items-center gap-2">
                    <WuiBadge tone="primary" className="font-mono">
                      Agent {validAgentId || '-'} ({agentLabel})
                    </WuiBadge>
                  </div>
                )}
              </div>
              {searchTerm.length > 0 && (
                <button
                  type="button"
                  onClick={() => setSearchTerm('')}
                  title="Clear the search"
                  aria-label="Clear the search"
                  className="text-[#69707D] hover:text-[#1A1C21] p-1 cursor-pointer"
                >
                  <WuiIcon type="cross" size="m" />
                </button>
              )}
            </div>

            <div className="text-[13px] font-semibold text-[#1A1C21]">Details</div>

            {/* Metadata 3-Column Grid */}
            <div className="grid grid-cols-1 md:grid-cols-3 gap-y-4 gap-x-6 text-[12px]">
              <div className="flex items-start gap-2.5">
                <WuiIcon type="clock" size="m" className="text-[#006BB4] mt-0.5" />
                <div>
                  <div className="text-[#69707D]">Last analysis</div>
                  <div className="font-medium text-[#1A1C21]">{metadata.lastAnalysis}</div>
                </div>
              </div>

              <div className="flex items-start gap-2.5">
                <WuiIcon type="clock" size="m" className="text-[#006BB4] mt-0.5" />
                <div>
                  <div className="text-[#69707D]">Last modified</div>
                  <div className="font-medium text-[#1A1C21]">{metadata.lastModified}</div>
                </div>
              </div>

              <div className="flex items-start gap-2.5">
                <WuiIcon type="user" size="m" className="text-[#006BB4] mt-0.5" />
                <div>
                  <div className="text-[#69707D]">User</div>
                  <div className="font-medium text-[#1A1C21]">{metadata.user}</div>
                </div>
              </div>

              <div className="flex items-start gap-2.5">
                <WuiIcon type="user" size="m" className="text-[#006BB4] mt-0.5" />
                <div>
                  <div className="text-[#69707D]">User ID</div>
                  <div className="font-medium text-[#1A1C21]">{metadata.userId}</div>
                </div>
              </div>

              <div className="flex items-start gap-2.5">
                <WuiIcon type="usersRolesApp" size="m" className="ouiIcon--mono text-[#006BB4] mt-0.5" />
                <div>
                  <div className="text-[#69707D]">Group</div>
                  <div className="font-medium text-[#1A1C21]">{metadata.group}</div>
                </div>
              </div>

              <div className="flex items-start gap-2.5">
                <WuiIcon type="usersRolesApp" size="m" className="ouiIcon--mono text-[#006BB4] mt-0.5" />
                <div>
                  <div className="text-[#69707D]">Group ID</div>
                  <div className="font-medium text-[#1A1C21]">{metadata.groupId}</div>
                </div>
              </div>

              <div className="flex items-start gap-2.5">
                <WuiIcon type="storage" size="m" className="text-[#006BB4] mt-0.5" />
                <div>
                  <div className="text-[#69707D]">Size</div>
                  <div className="font-medium text-[#1A1C21]">{metadata.size}</div>
                </div>
              </div>

              <div className="flex items-start gap-2.5">
                <WuiIcon type="document" size="m" className="text-[#006BB4] mt-0.5" />
                <div>
                  <div className="text-[#69707D]">Inode</div>
                  <div className="font-medium text-[#1A1C21]">{metadata.inode}</div>
                </div>
              </div>

              <div className="flex items-start gap-2.5">
                <WuiIcon type="lock" size="m" className="text-[#006BB4] mt-0.5" />
                <div>
                  <div className="text-[#69707D]">MD5</div>
                  <div className="font-mono text-[#1A1C21] text-[11px] truncate max-w-[180px]">
                    {metadata.md5}
                  </div>
                </div>
              </div>

              <div className="flex items-start gap-2.5">
                <WuiIcon type="lock" size="m" className="text-[#006BB4] mt-0.5" />
                <div>
                  <div className="text-[#69707D]">SHA1</div>
                  <div className="font-mono text-[#1A1C21] text-[11px] truncate max-w-[180px]">
                    {metadata.sha1}
                  </div>
                </div>
              </div>

              <div className="flex items-start gap-2.5 md:col-span-2">
                <WuiIcon type="lock" size="m" className="text-[#006BB4] mt-0.5" />
                <div className="min-w-0">
                  <div className="text-[#69707D]">SHA256</div>
                  <div className="font-mono text-[#1A1C21] text-[11px] truncate" title={metadata.sha256}>
                    {metadata.sha256}
                  </div>
                </div>
              </div>

              <div className="flex items-start gap-2.5">
                <WuiIcon type="securityApp" size="m" className="ouiIcon--mono text-[#006BB4] mt-0.5" />
                <div>
                  <div className="text-[#69707D]">Permissions</div>
                  <div className="font-mono text-[#1A1C21]">{metadata.permissions}</div>
                </div>
              </div>
            </div>
          </div>

          {/* Threat Intelligence & Security Assessment Card */}
          <div className="bg-white border border-[#D3DAE6] rounded-[4px] p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#EBEFF5] pb-3">
              <div className="flex items-center gap-2">
                <span className="text-[13px] font-semibold text-[#1A1C21]">
                  Threat Intelligence &amp; Security Assessment
                </span>
                {latestEvent && (
                  <span
                    className={`text-[12px] font-semibold ${
                      latestLevel >= 7
                        ? 'text-[#BD271E]'
                        : latestLevel >= 4
                        ? 'text-[#935E00]'
                        : 'text-[#535966]'
                    }`}
                  >
                    · Level {latestLevel} ({latestSeverity})
                  </span>
                )}
              </div>

              {/* Action Toolbar for Active Response (hanya untuk admin/analyst dan bukan INFO) */}
              {canWrite &&
                currentPath !== '-' &&
                (latestSeverity !== 'INFO' || Boolean(latestEvent?.verdict)) && (
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-[11px] text-[#8A94A6] hidden sm:inline">Active Response:</span>
                    <button
                      type="button"
                      disabled={quarantineStatus === 'sending...' || !validAgentId}
                      onClick={() =>
                        handleQueueAction(currentFileKey, validAgentId, 'quarantine', currentPath)
                      }
                      title={
                        validAgentId
                          ? `Quarantine ${currentPath} on agent ${validAgentId}`
                          : 'No agent ID available for Active Response'
                      }
                      className={`text-[11px] font-medium px-2.5 py-1 rounded transition-colors disabled:opacity-50 cursor-pointer disabled:cursor-not-allowed ${
                        latestLevel >= 7
                          ? 'text-white bg-[#BD271E] hover:bg-[#9E1F18] font-semibold'
                          : 'text-[#5A626F] border border-[#D3DAE6] bg-white hover:bg-[#F5F7FA] hover:text-[#1A1C21]'
                      }`}
                    >
                      {quarantineStatus === 'sending...'
                        ? 'Sending...'
                        : quarantineStatus?.startsWith('failed')
                        ? 'Retry quarantine'
                        : 'Quarantine file'}
                    </button>
                    <button
                      type="button"
                      disabled={restoreStatus === 'sending...' || !validAgentId}
                      onClick={() =>
                        handleQueueAction(currentFileKey, validAgentId, 'restore', currentPath)
                      }
                      title={
                        validAgentId
                          ? `Restore ${currentPath} from quarantine on agent ${validAgentId}`
                          : 'No agent ID available for Active Response'
                      }
                      className="text-[11px] font-medium text-[#5A626F] border border-[#D3DAE6] bg-white hover:bg-[#F5F7FA] hover:text-[#1A1C21] px-2.5 py-1 rounded transition-colors disabled:opacity-50 cursor-pointer disabled:cursor-not-allowed"
                    >
                      {restoreStatus === 'sending...'
                        ? 'Sending...'
                        : restoreStatus?.startsWith('failed')
                        ? 'Retry restore'
                        : 'Restore'}
                    </button>
                    {activeArStatus && (
                      <span
                        role="status"
                        aria-live="polite"
                        className={`text-[11px] font-mono ${
                          activeArStatus.startsWith('failed') ? 'text-[#BD271E]' : 'text-[#5A626F]'
                        }`}
                      >
                        {quarantineStatus ? `quarantine: ${quarantineStatus}` : ''}
                        {quarantineStatus && restoreStatus ? ' | ' : ''}
                        {restoreStatus ? `restore: ${restoreStatus}` : ''}
                      </span>
                    )}
                  </div>
                )}
            </div>

            {/* Assessment Panel */}
            <div className="p-3.5 rounded border border-[#E1E6EB] bg-[#FAFBFD] space-y-1.5">
              {latestEvent?.ai ? (
                <div className="space-y-1.5">
                  <div className="text-[12px] font-semibold text-[#1A1C21]">
                    Threat correlation (str8 Threat Intel)
                  </div>
                  <p className="text-[12px] text-[#343741] leading-relaxed">
                    {latestEvent.ai}
                  </p>
                </div>
              ) : (
                <div className="flex items-start gap-2.5">
                  {latestLevel >= 7 ? (
                    <WuiIcon type="crossInCircleFilled" size="m" className="text-[#BD271E] mt-0.5" />
                  ) : latestLevel >= 4 ? (
                    <WuiIcon type="alert" size="m" className="text-[#935E00] mt-0.5" />
                  ) : (
                    <WuiIcon type="checkInCircleFilled" size="m" className="text-[#017D73] mt-0.5" />
                  )}
                  <div className="space-y-1">
                    <div className="text-[12px] font-semibold text-[#1A1C21] flex items-center gap-1.5">
                      <span>
                        {latestLevel >= 7
                          ? 'Critical change'
                          : latestLevel >= 4
                          ? 'Integrity change detected'
                          : 'File integrity verified'}
                      </span>
                      {latestEvent?.rule_id && (
                        <span className="text-[11px] font-mono font-normal text-[#69707D]">
                          (Rule {latestEvent.rule_id})
                        </span>
                      )}
                    </div>
                    <p className="text-[12px] text-[#535966] leading-relaxed">
                      {latestEvent?.rule_desc
                        ? latestEvent.rule_desc
                        : latestLevel >= 7
                        ? `This integrity change looks high risk (Level ${latestLevel}). Check the hash history against threat databases and verify the process that created the file.`
                        : latestLevel >= 4
                        ? `The str8 FIM Engine saw this file's attributes or content change (Level ${latestLevel}). Make sure the configuration still matches your baseline.`
                        : 'The file matches the local str8 FIM Engine baseline, with no attribute anomalies and no threat indicator (IoC) match.'}
                    </p>
                  </div>
                </div>
              )}
            </div>

            {/* Assessment Status & Detection Source Grid */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-[12px]">
              <div className="bg-[#FAFBFD] border border-[#EBEFF5] rounded-[4px] p-3 space-y-1">
                <div className="text-[11px] font-medium text-[#69707D]">Assessment &amp; reputation</div>
                <div className="flex items-center gap-2 pt-0.5">
                  {latestEvent?.verdict ? (
                    <span className={`font-semibold ${verdictTextClass(latestEvent.verdict)}`}>
                      {latestEvent.verdict}
                    </span>
                  ) : latestLevel >= 7 ? (
                    <WuiHealth tone="danger">High Risk Anomaly</WuiHealth>
                  ) : latestLevel >= 4 ? (
                    <WuiHealth tone="warning">Suspicious / Changed</WuiHealth>
                  ) : (
                    <WuiHealth tone="success">Clean / Normal Baseline</WuiHealth>
                  )}
                  {latestEvent?.status && latestEvent.status !== 'detected' && (
                    <span className="text-[#5A626F] text-[11px] font-mono">
                      Event: {latestEvent.status}
                    </span>
                  )}
                </div>
              </div>

              <div className="bg-[#FAFBFD] border border-[#EBEFF5] rounded p-3 space-y-1">
                <div className="text-[11px] font-medium text-[#8A94A6]">Detection source &amp; agent ID</div>
                <div className="flex items-center gap-2 pt-0.5 text-[#1A1C21]">
                  <span className="font-mono font-medium">
                    Agent {validAgentId || '-'} ({agentLabel})
                  </span>
                  <span className="text-[#8A94A6]">&middot;</span>
                  <span className="text-[#5A626F]">
                    {latestEvent?.source === 'wazuh' ? 'str8 Indexer' : 'str8 FIM Pipeline'}
                  </span>
                </div>
              </div>
            </div>

            {/* External Threat Intel OSINT Pivots */}
            {(latestSeverity !== 'INFO' || Boolean(latestEvent?.verdict)) && (
              <div className="bg-[#FAFBFD] border border-[#D3DAE6] rounded p-3 space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="text-[12px] font-semibold text-[#343741]">
                    External Threat Intel Pivot (OSINT)
                  </div>
                  {fileHash && fileHash !== '-' && (
                    <button
                      type="button"
                      onClick={() => handleCopyHash(fileHash)}
                      className="inline-flex items-center gap-1 text-[11px] text-[#006BB4] hover:underline cursor-pointer"
                      title="Copy hash"
                    >
                      {copiedHash ? (
                        <>
                          <WuiIcon type="check" size="xs" className="text-[#017D73]" />
                          <span className="text-[#017D73] font-medium">Copied</span>
                        </>
                      ) : (
                        <>
                          <WuiIcon type="copy" size="xs" className="text-[#535966]" />
                          <span>Copy hash</span>
                        </>
                      )}
                    </button>
                  )}
                </div>

                {fileHash && fileHash !== '-' ? (
                  <div className="flex flex-wrap items-center gap-2 text-[11px]">
                    <a
                      href={`https://www.virustotal.com/gui/file/${fileHash}`}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-[4px] border border-[#D3DAE6] bg-white text-[#1A1C21] hover:border-[#006BB4] hover:text-[#006BB4] transition-colors"
                      title="Check the file reputation on VirusTotal"
                    >
                      <span className="font-medium">VirusTotal</span>
                      <WuiIcon type="popout" size="xs" className="text-[#69707D]" />
                    </a>

                    <a
                      href={`https://bazaar.abuse.ch/sample/${fileHash}/`}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-[4px] border border-[#D3DAE6] bg-white text-[#1A1C21] hover:border-[#006BB4] hover:text-[#006BB4] transition-colors"
                      title="Look up the sample on MalwareBazaar (abuse.ch)"
                    >
                      <span className="font-medium">MalwareBazaar</span>
                      <WuiIcon type="popout" size="xs" className="text-[#69707D]" />
                    </a>

                    <a
                      href={`https://otx.alienvault.com/indicator/file/${fileHash}`}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-[4px] border border-[#D3DAE6] bg-white text-[#1A1C21] hover:border-[#006BB4] hover:text-[#006BB4] transition-colors"
                      title="Investigate on AlienVault Open Threat Exchange"
                    >
                      <span className="font-medium">AlienVault OTX</span>
                      <WuiIcon type="popout" size="xs" className="text-[#69707D]" />
                    </a>
                  </div>
                ) : (
                  <div className="text-[11px] text-[#69707D] italic">
                    The agent has not calculated a hash for external OSINT lookups yet.
                  </div>
                )}
              </div>
            )}
          </div>

          {/* Recent Events Table */}
          <div className="bg-white border border-[#D3DAE6] rounded-[4px] p-4 space-y-3">
            <div className="flex items-center justify-between border-b border-[#EBEFF5] pb-2">
              <div className="text-[13px] font-semibold text-[#1A1C21]">Recent events</div>
              <div className="text-[12px] text-[#5A626F]">{fileEvents.length} hits</div>
            </div>

            <div className="overflow-x-auto text-[12px]">
              <table className="w-full text-left">
                <thead>
                  <tr className="border-b border-[#D3DAE6] text-[#5A626F] font-semibold bg-[#FAFBFD]">
                    <th className="py-2 px-3">Time</th>
                    <th className="py-2 px-3">Status</th>
                    <th className="py-2 px-3">Description</th>
                    <th className="py-2 px-3 text-center">Level</th>
                    <th className="py-2 px-3 text-right">Severity</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#EBEFF5]">
                  {fileEvents.map((e, i) => {
                    const level = severityLevel(e.severity);
                    return (
                      <tr key={`${e.ts}-${e.id || i}`}>
                        <td className="py-2 px-3 text-[#5A626F] whitespace-nowrap">{formatTimestamp(e.ts)}</td>
                        <td className="py-2 px-3 font-medium text-[#1A1C21]">{e.status || '-'}</td>
                        <td className="py-2 px-3 text-[#1A1C21]">
                          {e.ai || e.rule_desc || 'Integrity event'}
                        </td>
                        <td
                          className={`py-2 px-3 text-center font-semibold ${
                            level >= 7 ? 'text-[#BD271E]' : 'text-[#006BB4]'
                          }`}
                        >
                          {level}
                        </td>
                        <td className="py-2 px-3 text-right font-medium text-[#006BB4]">
                          {(e.severity || 'INFO').toUpperCase()}
                        </td>
                      </tr>
                    );
                  })}
                  {!fileEvents.length && (
                    <tr>
                      <td colSpan={5} className="py-4 text-center text-[#8A94A6]">
                        {loading ? 'Loading events...' : 'No events for this file yet.'}
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      </div>

      {/* In-App Active Response Confirmation Modal */}
      {confirmAction && (
        <WuiModal
          title={
            <>
              <WuiIcon
                type="alert"
                size="m"
                className={confirmAction.action === 'quarantine' ? 'text-[#BD271E]' : 'text-[#006BB4]'}
              />
              <span>Confirm Active Response</span>
            </>
          }
          onClose={() => setConfirmAction(null)}
          footer={
            <>
              <button
                type="button"
                onClick={() => setConfirmAction(null)}
                className="px-3 py-1.5 rounded-[4px] border border-[#D3DAE6] text-[12px] font-medium text-[#535966] hover:bg-[#FAFBFD] transition cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() =>
                  executeQueuedAction(
                    confirmAction.fileKey,
                    confirmAction.agentId,
                    confirmAction.action,
                    confirmAction.target
                  )
                }
                className={`px-3 py-1.5 rounded-[4px] text-[12px] font-semibold text-white transition cursor-pointer ${
                  confirmAction.action === 'quarantine'
                    ? 'bg-[#BD271E] hover:bg-[#9E1F18]'
                    : 'bg-[#006BB4] hover:bg-[#00538C]'
                }`}
              >
                Run command
              </button>
            </>
          }
        >
          <div className="space-y-3">
            <p className="text-[12px] text-[#535966] leading-relaxed">
              Are you sure you want to run{' '}
              <strong className="text-[#1A1C21] uppercase font-mono">{confirmAction.action}</strong> on this file?
            </p>
            <div className="p-2.5 rounded-[4px] bg-[#FAFBFD] border border-[#D3DAE6] text-[11px] font-mono space-y-1">
              <div><span className="text-[#69707D]">Agent ID:</span> {confirmAction.agentId}</div>
              <div><span className="text-[#69707D]">Action:</span> {confirmAction.action}</div>
              <div className="break-all"><span className="text-[#69707D]">Target:</span> {confirmAction.target}</div>
            </div>
          </div>
        </WuiModal>
      )}
    </div>
  );
}
