'use client';

import React, { useMemo, useState } from 'react';
import { agentRiskMeta, agentStatus, formatTimestamp, osType } from '@/lib/fleet';
import { copyTextToClipboard } from '@/lib/clipboard';
import { HostRiskBadge, WuiHealth } from '../wui/WuiPrimitives';
import { WuiIcon } from '../wui/WuiIcon';
import { NetworkMapView } from './NetworkMapView';
import { AgentDeploymentView } from './AgentDeploymentView';
import type { FleetAgent, FleetHealth } from '@/lib/fleet';

export type AgentsTabId = 'inventory' | 'deploy';
export type AgentsViewMode = 'table' | 'grid';
type SortKey = 'id' | 'name' | 'status' | 'lastKeepAlive';

interface AgentsManagementProps {
  onSelectAgent: (agentId: string) => void;
  /** Fleet live dari /api/fleet. */
  agents: FleetAgent[];
  health?: FleetHealth;
  online?: boolean;
  userRole?: 'admin' | 'analyst' | 'viewer';
  initialTab?: AgentsTabId;
  initialViewMode?: AgentsViewMode;
  navSeq?: number;
  onTabChange?: (tab: AgentsTabId, viewMode: AgentsViewMode) => void;
  /** Buka view Settings (opsional; tombol gear disembunyikan bila tak ada). */
  onOpenSettings?: () => void;
  /** Muat ulang snapshot fleet (poll /api/fleet + /api/events). */
  onRefresh?: () => void;
  /** Buka portal pemasangan & persetujuan agent (opsional, default pindah ke tab Deploy). */
  onOpenDeployment?: () => void;
}

/** Keliling donut status (r=38). */
const DONUT_CIRCUMFERENCE = 240;

export function AgentsManagement({
  onSelectAgent,
  onOpenSettings,
  onRefresh,
  onOpenDeployment,
  agents: fleetAgents,
  health,
  online = true,
  userRole = 'viewer',
  initialTab = 'inventory',
  initialViewMode = 'table',
  navSeq = 0,
  onTabChange,
}: AgentsManagementProps) {
  const [activeTab, setActiveTab] = useState<AgentsTabId>(initialTab);
  const [viewMode, setViewMode] = useState<AgentsViewMode>(initialViewMode);
  const [prevSyncKey, setPrevSyncKey] = useState(`${navSeq}:${initialTab}:${initialViewMode}`);
  const [pendingApprovalsCount, setPendingApprovalsCount] = useState<number>(0);

  const syncKey = `${navSeq}:${initialTab}:${initialViewMode}`;
  if (syncKey !== prevSyncKey) {
    setPrevSyncKey(syncKey);
    setActiveTab(initialTab);
    setViewMode(initialViewMode);
  }

  const [searchTerm, setSearchTerm] = useState('');
  const [sortKey, setSortKey] = useState<SortKey>('id');
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('asc');
  const [page, setPage] = useState(0);
  const [rowsPerPage, setRowsPerPage] = useState(15);
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [copiedSshId, setCopiedSshId] = useState<string | null>(null);

  const selectTab = (nextTab: AgentsTabId) => {
    setActiveTab(nextTab);
    onTabChange?.(nextTab, viewMode);
  };

  const selectViewMode = (nextMode: AgentsViewMode) => {
    setViewMode(nextMode);
    onTabChange?.(activeTab, nextMode);
  };

  const toggleSort = (key: SortKey) => {
    if (sortKey === key) {
      setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortKey(key);
      setSortDir('asc');
    }
    setPage(0);
  };

  const handleRefresh = () => {
    setIsRefreshing(true);
    onRefresh?.();
    setTimeout(() => setIsRefreshing(false), 600);
  };

  const handleSearch = (v: string) => {
    setSearchTerm(v);
    setPage(0);
  };

  // Petakan agent fleet -> bentuk tabel inventory.
  const agents = useMemo(
    () =>
      fleetAgents.map((a) => ({
        id: a.id,
        name: a.name,
        ip: a.ip || 'any',
        groups: ['default', a.type === 'rust' ? 'soar-agent' : 'endpoint'],
        os: a.os && a.os !== 'unknown' ? a.os : '-',
        osType: osType(a.os),
        version: a.version || '-',
        regDate: a.regDate && a.regDate !== '-' ? formatTimestamp(a.regDate) : '-',
        lastKeepAliveRaw: a.lastKeepAlive || '',
        lastKeepAlive: formatTimestamp(a.lastKeepAlive),
        status: agentStatus(a.status),
        risk: a.risk,
      })),
    [fleetAgents]
  );

  const filteredAgents = useMemo(() => {
    const q = searchTerm.trim().toLowerCase();
    const list = q
      ? agents.filter(
          (a) =>
            a.name.toLowerCase().includes(q) ||
            a.id.toLowerCase().includes(q) ||
            a.ip.toLowerCase().includes(q) ||
            a.os.toLowerCase().includes(q)
        )
      : [...agents];

    list.sort((a, b) => {
      let cmp = 0;
      if (sortKey === 'id') {
        const na = Number(a.id);
        const nb = Number(b.id);
        cmp =
          !Number.isNaN(na) && !Number.isNaN(nb)
            ? na - nb
            : a.id.localeCompare(b.id);
      } else if (sortKey === 'name') {
        cmp = a.name.localeCompare(b.name);
      } else if (sortKey === 'status') {
        cmp = a.status.localeCompare(b.status);
      } else {
        cmp = a.lastKeepAliveRaw.localeCompare(b.lastKeepAliveRaw);
      }
      return sortDir === 'asc' ? cmp : -cmp;
    });
    return list;
  }, [agents, searchTerm, sortKey, sortDir]);

  /** Unduh tabel agent terfilter sebagai CSV (dengan proteksi CSV formula injection). */
  const exportCsv = () => {
    const cell = (v: string) => {
      const safe = /^[=+\-@\t\r]/.test(v) ? `'${v}` : v;
      return `"${safe.replace(/"/g, '""')}"`;
    };
    const lines = filteredAgents.map((a) =>
      [
        a.id,
        a.name,
        a.ip,
        a.groups.join(';'),
        a.os,
        a.version,
        a.regDate,
        a.lastKeepAlive,
        a.status,
        agentRiskMeta(a.risk).label,
      ]
        .map(cell)
        .join(',')
    );
    const blob = new Blob(
      [
        [
          ['id', 'name', 'ip', 'groups', 'os', 'version', 'reg_date', 'last_keep_alive', 'status', 'risk'].join(','),
          ...lines,
        ].join('\n'),
      ],
      { type: 'text/csv' }
    );
    const url = URL.createObjectURL(blob);
    const el = document.createElement('a');
    el.href = url;
    el.download = 'agents.csv';
    el.click();
    URL.revokeObjectURL(url);
  };

  const total = agents.length;
  const activeCount = agents.filter((a) => a.status === 'active').length;
  const disconnectedCount = agents.filter((a) => a.status === 'disconnected').length;
  const neverCount = agents.filter((a) => a.status === 'never_connected').length;
  const linuxCount = agents.filter((a) => a.osType === 'linux').length;
  const windowsCount = agents.filter((a) => a.osType === 'windows').length;
  const macCount = agents.filter((a) => a.osType === 'mac').length;
  const osMax = Math.max(1, linuxCount, windowsCount, macCount);
  const coverage = total ? ((activeCount / total) * 100).toFixed(2) : '0.00';
  const arc = (n: number) =>
    total ? Math.round((n / total) * DONUT_CIRCUMFERENCE) : 0;
  const arcNever = arc(neverCount);
  const arcActive = arc(activeCount);
  const arcDisconnected = arc(disconnectedCount);
  const sshUser = (a: { os?: string }) =>
    a.os?.toLowerCase().includes('windows') ? 'Administrator' : 'root';

  const lastRegistered = agents.length ? agents[agents.length - 1] : null;
  const mostActive = useMemo(() => {
    const activeList = agents.filter((a) => a.status === 'active');
    if (activeList.length === 0) return null;
    return [...activeList].sort((a, b) => {
      const scoreA = (a.risk?.critical || 0) * 100 + (a.risk?.high || 0) * 10 + (a.risk?.medium || 0);
      const scoreB = (b.risk?.critical || 0) * 100 + (b.risk?.high || 0) * 10 + (b.risk?.medium || 0);
      if (scoreB !== scoreA) return scoreB - scoreA;
      return b.lastKeepAliveRaw.localeCompare(a.lastKeepAliveRaw);
    })[0];
  }, [agents]);

  // Pagination: potong hasil filter per halaman.
  const pageCount = Math.max(1, Math.ceil(filteredAgents.length / rowsPerPage));
  const safePage = Math.min(page, pageCount - 1);
  const pagedAgents = filteredAgents.slice(safePage * rowsPerPage, safePage * rowsPerPage + rowsPerPage);

  const sortIndicator = (key: SortKey) =>
    sortKey === key ? (sortDir === 'asc' ? ' ↑' : ' ↓') : '';

  return (
    <div className="space-y-4">
      {/* Sub-tabs konsolidasi: Inventory (Table | Grid & Subnets) + Deploy & Approvals */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#D3DAE6] text-[13px]">
        <div className="flex items-center gap-6">
          <button
            type="button"
            onClick={() => selectTab('inventory')}
            className={`flex items-center gap-1.5 pb-2.5 -mb-px font-medium transition-colors cursor-pointer border-b-2 ${
              activeTab === 'inventory'
                ? 'border-[#006BB4] text-[#006BB4] font-semibold'
                : 'border-transparent text-[#535966] hover:text-[#1A1C21]'
            }`}
          >
            <WuiIcon type="spacesApp" size="s" className="ouiIcon--mono" />
            <span>Fleet Inventory ({total})</span>
          </button>
          <button
            type="button"
            onClick={() => selectTab('deploy')}
            className={`flex items-center gap-1.5 pb-2.5 -mb-px font-medium transition-colors cursor-pointer border-b-2 ${
              activeTab === 'deploy'
                ? 'border-[#006BB4] text-[#006BB4] font-semibold'
                : 'border-transparent text-[#535966] hover:text-[#1A1C21]'
            }`}
          >
            <WuiIcon type="indexPatternApp" size="s" className="ouiIcon--mono" />
            <span>Deploy &amp; Approvals</span>
            {pendingApprovalsCount > 0 && (
              <span className="px-1.5 py-0.5 rounded-[3px] bg-[#FFF5E6] border border-[#F5D08A] text-[#935E00] text-[10.5px] font-mono font-semibold">
                {pendingApprovalsCount}
              </span>
            )}
          </button>
        </div>

        {activeTab === 'inventory' && (
          <div className="inline-flex border border-[#D3DAE6] rounded-[4px] overflow-hidden divide-x divide-[#D3DAE6] text-[12px] mb-1.5">
            <button
              type="button"
              onClick={() => selectViewMode('table')}
              className={`h-7 px-3 font-medium flex items-center gap-1.5 cursor-pointer transition-colors ${
                viewMode === 'table'
                  ? 'bg-[#EBF5FB] text-[#006BB4]'
                  : 'bg-white text-[#535966] hover:bg-[#FAFBFD]'
              }`}
            >
              <WuiIcon type="list" size="xs" />
              <span>Tabel</span>
            </button>
            <button
              type="button"
              onClick={() => selectViewMode('grid')}
              className={`h-7 px-3 font-medium flex items-center gap-1.5 cursor-pointer transition-colors ${
                viewMode === 'grid'
                  ? 'bg-[#EBF5FB] text-[#006BB4]'
                  : 'bg-white text-[#535966] hover:bg-[#FAFBFD]'
              }`}
            >
              <WuiIcon type="graphApp" size="xs" className="ouiIcon--mono" />
              <span>Grid &amp; Subnet</span>
            </button>
          </div>
        )}
      </div>

      {activeTab === 'deploy' ? (
        <AgentDeploymentView
          embedded
          userRole={userRole}
          onBackToAgents={() => selectTab('inventory')}
          onPendingCountChange={setPendingApprovalsCount}
        />
      ) : (
        <>
      {/* 3 Top Cards: Status, Details, OS Distribution */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {/* Status Donut */}
        <div className="bg-white border border-[#D3DAE6] rounded-[4px] overflow-hidden flex flex-col">
          <div className="flex items-center justify-between border-b border-[#E9EDF3] px-4 py-2.5">
            <span className="text-[13px] font-semibold text-[#1A1C21]">
              Status
            </span>
            <span className="text-[11px] font-mono text-[#69707D]">{total} endpoints</span>
          </div>

          <div className="p-4 flex items-center justify-center gap-6 h-36">
            <div className="relative w-28 h-28 flex items-center justify-center">
              <svg viewBox="0 0 100 100" className="w-full h-full -rotate-90">
                <circle
                  cx="50"
                  cy="50"
                  r="38"
                  fill="none"
                  stroke="#007871"
                  strokeWidth="16"
                  strokeDasharray={`${arcActive} ${DONUT_CIRCUMFERENCE - arcActive}`}
                  strokeDashoffset="0"
                />
                <circle
                  cx="50"
                  cy="50"
                  r="38"
                  fill="none"
                  stroke="#BD271E"
                  strokeWidth="16"
                  strokeDasharray={`${arcDisconnected} ${DONUT_CIRCUMFERENCE - arcDisconnected}`}
                  strokeDashoffset={`-${arcActive}`}
                />
                <circle
                  cx="50"
                  cy="50"
                  r="38"
                  fill="none"
                  stroke="#98A2B3"
                  strokeWidth="16"
                  strokeDasharray={`${arcNever} ${DONUT_CIRCUMFERENCE - arcNever}`}
                  strokeDashoffset={`-${arcActive + arcDisconnected}`}
                />
              </svg>
              <div className="absolute inset-0 flex flex-col items-center justify-center">
                <span className="text-[18px] font-bold tabular-nums text-[#1A1C21]">
                  {total}
                </span>
                <span className="text-[11px] text-[#69707D]">Total</span>
              </div>
            </div>

            <div className="text-[12px] space-y-1.5 text-[#535966]">
              <div className="flex items-center gap-2">
                <span className="w-2.5 h-2.5 rounded-[2px] bg-[#007871]"></span>
                <span>Active ({activeCount})</span>
              </div>
              <div className="flex items-center gap-2">
                <span className="w-2.5 h-2.5 rounded-[2px] bg-[#BD271E]"></span>
                <span>Disconnected ({disconnectedCount})</span>
              </div>
              <div className="flex items-center gap-2">
                <span className="w-2.5 h-2.5 rounded-[2px] bg-[#98A2B3]"></span>
                <span>Never ({neverCount})</span>
              </div>
            </div>
          </div>
        </div>

        {/* Details Grid */}
        <div className="bg-white border border-[#D3DAE6] rounded-[4px] overflow-hidden flex flex-col">
          <div className="flex items-center justify-between border-b border-[#E9EDF3] px-4 py-2.5">
            <span className="text-[13px] font-semibold text-[#1A1C21]">
              Details
            </span>
            <span className="text-[11px] font-mono text-[#69707D]">Coverage {coverage}%</span>
          </div>

          <div className="p-4 flex-1 flex flex-col justify-between">
            <div className="grid grid-cols-4 gap-2 text-center border-b border-[#EBEFF5] pb-3">
              <div>
                <div className="text-[11px] text-[#5A626F]">Active</div>
                <div className="text-[20px] font-semibold text-[#006BB4] font-mono tabular-nums">{activeCount}</div>
              </div>
              <div>
                <div className="text-[11px] text-[#5A626F]">Disconnected</div>
                <div className="text-[20px] font-semibold text-[#BD271E] font-mono tabular-nums">{disconnectedCount}</div>
              </div>
              <div>
                <div className="text-[11px] text-[#5A626F]">Never</div>
                <div className="text-[20px] font-semibold text-[#8A94A6] font-mono tabular-nums">{neverCount}</div>
              </div>
              <div>
                <div className="text-[11px] text-[#5A626F]">Coverage</div>
                <div className="text-[16px] font-semibold text-[#1A1C21] font-mono tabular-nums mt-0.5">{coverage}%</div>
              </div>
            </div>

            <div className="grid grid-cols-2 gap-2 pt-2 text-[12px]">
              <div>
                <div className="text-[#8A94A6] text-[10.5px]">Last registered agent</div>
                {lastRegistered ? (
                  <button
                    onClick={() => onSelectAgent(lastRegistered.id)}
                    className="font-medium text-[#006BB4] hover:underline cursor-pointer truncate block max-w-full"
                  >
                    {lastRegistered.name}
                  </button>
                ) : (
                  <div className="font-medium text-[#8A94A6]">-</div>
                )}
              </div>
              <div>
                <div className="text-[#8A94A6] text-[10.5px]">Most active agent</div>
                {mostActive ? (
                  <button
                    onClick={() => onSelectAgent(mostActive.id)}
                    className="font-medium text-[#006BB4] hover:underline cursor-pointer truncate block max-w-full"
                  >
                    {mostActive.name}
                  </button>
                ) : (
                  <div className="font-medium text-[#8A94A6]">-</div>
                )}
              </div>
            </div>
          </div>
        </div>

        {/* OS Distribution */}
        <div className="bg-white border border-[#D3DAE6] rounded-[4px] overflow-hidden flex flex-col">
          <div className="flex items-center justify-between border-b border-[#E9EDF3] px-4 py-2.5">
            <span className="text-[13px] font-semibold text-[#1A1C21]">
              OS distribution
            </span>
            <span className="text-[11px] font-mono text-[#69707D]">Platform fleet</span>
          </div>

          <div className="p-4 flex-1 flex flex-col justify-center gap-2.5">
            {[
              { label: 'Linux', count: linuxCount, color: '#007871' },
              { label: 'Windows', count: windowsCount, color: '#006BB4' },
              { label: 'macOS', count: macCount, color: '#9B51E0' },
            ].map((o) => (
              <div key={o.label}>
                <div className="flex items-center justify-between text-[11px] mb-1">
                  <span className="text-[#1A1C21] font-medium">{o.label}</span>
                  <span className="font-semibold text-[#5A626F] font-mono tabular-nums">{o.count}</span>
                </div>
                <div className="h-2 bg-[#F0F4F8] rounded overflow-hidden">
                  <div
                    className="h-2 rounded transition-[width] duration-300"
                    style={{ width: `${Math.round((o.count / osMax) * 100)}%`, backgroundColor: o.color }}
                  />
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>

      {viewMode === 'grid' ? (
        <NetworkMapView
          embedded
          agents={fleetAgents}
          health={health}
          online={online}
          onSelectAgent={onSelectAgent}
        />
      ) : (
        <>
      {/* Filter and Search Bar */}
      <div className="flex items-center gap-2">
        <div className="flex-1 flex items-center bg-white border border-[#D3DAE6] rounded h-9 px-3">
          <input
            type="text"
            placeholder="Cari nama host, ID agent, IP, atau OS..."
            value={searchTerm}
            onChange={(e) => handleSearch(e.target.value)}
            className="w-full text-[13px] bg-transparent outline-none placeholder-[#8A94A6]"
          />
        </div>
        <button
          onClick={handleRefresh}
          className="h-9 px-4 bg-[#006BB4] hover:bg-[#005593] text-white rounded-[4px] font-medium text-[13px] flex items-center gap-2 transition-colors cursor-pointer"
        >
          <WuiIcon type="refresh" size="s" className={isRefreshing ? 'animate-spin' : ''} />
          <span>Refresh</span>
        </button>
      </div>

      {/* Agents Table Card */}
      <div className="bg-white border border-[#D3DAE6] rounded-[4px] p-4">
        <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
          <div className="text-[14px] font-semibold text-[#1A1C21]">
            Agents ({filteredAgents.length}
            {filteredAgents.length !== agents.length ? ` dari ${agents.length}` : ''})
          </div>
          <div className="flex items-center gap-4 text-[12px]">
            <button
              type="button"
              onClick={() => (onOpenDeployment ? onOpenDeployment() : selectTab('deploy'))}
              className="flex items-center gap-1 text-[#006BB4] hover:underline font-medium cursor-pointer"
            >
              <WuiIcon type="plusInCircle" size="s" />
              <span>Deploy agent</span>
            </button>
            <button
              type="button"
              onClick={exportCsv}
              className="flex items-center gap-1 text-[#006BB4] hover:underline font-medium cursor-pointer"
            >
              <WuiIcon type="download" size="s" />
              <span>Export CSV</span>
            </button>
            {onOpenSettings && (
              <button
                type="button"
                onClick={onOpenSettings}
                className="text-[#535966] hover:text-[#1A1C21] cursor-pointer"
                aria-label="Pengaturan fleet"
              >
                <WuiIcon type="gear" size="m" />
              </button>
            )}
          </div>
        </div>

        <div className="overflow-x-auto border border-[#EBEFF5] rounded">
          <table className="w-full text-left border-collapse text-[12px]">
            <thead>
              <tr className="bg-[#FAFBFD] border-b border-[#D3DAE6] text-[#5A626F] font-semibold">
                <th className="py-2.5 px-3">
                  <button
                    type="button"
                    onClick={() => toggleSort('id')}
                    className="hover:text-[#006BB4] cursor-pointer font-semibold"
                  >
                    ID{sortIndicator('id')}
                  </button>
                </th>
                <th className="py-2.5 px-3">
                  <button
                    type="button"
                    onClick={() => toggleSort('name')}
                    className="hover:text-[#006BB4] cursor-pointer font-semibold"
                  >
                    Nama Host{sortIndicator('name')}
                  </button>
                </th>
                <th className="py-2.5 px-3">IP</th>
                <th className="py-2.5 px-3">Grup</th>
                <th className="py-2.5 px-3">OS</th>
                <th className="py-2.5 px-3">Versi</th>
                <th className="py-2.5 px-3">Terdaftar</th>
                <th className="py-2.5 px-3">
                  <button
                    type="button"
                    onClick={() => toggleSort('lastKeepAlive')}
                    className="hover:text-[#006BB4] cursor-pointer font-semibold"
                  >
                    Keep Alive{sortIndicator('lastKeepAlive')}
                  </button>
                </th>
                <th className="py-2.5 px-3">
                  <button
                    type="button"
                    onClick={() => toggleSort('status')}
                    className="hover:text-[#006BB4] cursor-pointer font-semibold"
                  >
                    Status{sortIndicator('status')}
                  </button>
                </th>
                <th className="py-2.5 px-3">Risiko</th>
                <th className="py-2.5 px-3 text-right">Aksi</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#EBEFF5]">
              {pagedAgents.length === 0 ? (
                <tr>
                  <td colSpan={11} className="py-8 text-center text-[#69707D]">
                    {agents.length === 0
                      ? 'Belum ada agent terdaftar. Gunakan tab Deploy & Approvals untuk menambahkan endpoint.'
                      : `Tidak ada agent yang cocok dengan pencarian "${searchTerm}".`}
                  </td>
                </tr>
              ) : (
                pagedAgents.map((agent) => {
                  const hasValidIp = agent.ip && agent.ip !== 'any' && agent.ip !== '-';
                  return (
                    <tr
                      key={agent.id}
                      className="hover:bg-[#FAFBFD] transition-colors cursor-pointer"
                      onClick={() => onSelectAgent(agent.id)}
                    >
                      <td className="py-2 px-3 font-medium text-[#006BB4] hover:underline">{agent.id}</td>
                      <td className="py-2 px-3 font-medium text-[#1A1C21]">{agent.name}</td>
                      <td className="py-2 px-3 text-[#5A626F] font-mono">{agent.ip}</td>
                      <td className="py-2 px-3">
                        <div className="flex flex-wrap gap-1">
                          {agent.groups.map((grp) => (
                            <span
                              key={grp}
                              className="bg-[#F5F7FA] border border-[#D3DAE6] text-[#343741] px-1.5 py-0.5 rounded-[4px] text-[11px]"
                            >
                              {grp}
                            </span>
                          ))}
                        </div>
                      </td>
                      <td className="py-2 px-3 text-[#1A1C21] whitespace-nowrap">
                        <span className="inline-flex items-center gap-1.5">
                          <WuiIcon
                            type={
                              osType(agent.os) === 'windows'
                                ? 'osWindows'
                                : osType(agent.os) === 'mac'
                                ? 'osMac'
                                : 'osLinux'
                            }
                            size="s"
                          />
                          <span>{agent.os}</span>
                        </span>
                      </td>
                      <td className="py-2 px-3 text-[#5A626F] font-mono">{agent.version}</td>
                      <td className="py-2 px-3 text-[#5A626F] whitespace-nowrap">{agent.regDate}</td>
                      <td className="py-2 px-3 text-[#5A626F] whitespace-nowrap">{agent.lastKeepAlive}</td>
                      <td className="py-2 px-3 whitespace-nowrap">
                        <WuiHealth
                          tone={
                            agent.status === 'active'
                              ? 'success'
                              : agent.status === 'disconnected'
                              ? 'danger'
                              : 'default'
                          }
                          className="capitalize"
                        >
                          {agent.status.replace('_', ' ')}
                        </WuiHealth>
                      </td>
                      <td className="py-2 px-3 whitespace-nowrap">
                        <HostRiskBadge risk={agent.risk} showCount />
                      </td>
                      <td className="py-2 px-3 text-right">
                        <div className="flex items-center justify-end gap-2 text-[#006BB4]">
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              onSelectAgent(agent.id);
                            }}
                            title="Lihat detail agent"
                            aria-label={`Lihat detail ${agent.name}`}
                            className="hover:text-[#005593] cursor-pointer"
                          >
                            <WuiIcon type="eye" size="s" />
                          </button>
                          <button
                            type="button"
                            disabled={!hasValidIp}
                            onClick={async (e) => {
                              e.stopPropagation();
                              if (!hasValidIp) return;
                              const cmd = `ssh ${sshUser(agent)}@${agent.ip}`;
                              const ok = await copyTextToClipboard(cmd);
                              if (ok) {
                                setCopiedSshId(agent.id);
                                setTimeout(() => setCopiedSshId((cur) => (cur === agent.id ? null : cur)), 1800);
                              }
                            }}
                            title={
                              !hasValidIp
                                ? 'IP endpoint belum tersedia'
                                : copiedSshId === agent.id
                                  ? 'Perintah SSH tersalin ke clipboard'
                                  : `Salin perintah SSH (ssh ${sshUser(agent)}@${agent.ip})`
                            }
                            aria-label={`Salin perintah SSH ${agent.name}`}
                            className={`transition-colors ${
                              !hasValidIp
                                ? 'text-[#98A2B3] cursor-not-allowed'
                                : copiedSshId === agent.id
                                  ? 'text-[#017D73] cursor-pointer'
                                  : 'hover:text-[#017D73] cursor-pointer'
                            }`}
                          >
                            {copiedSshId === agent.id ? (
                              <WuiIcon type="check" size="s" className="text-[#017D73]" />
                            ) : (
                              <WuiIcon type="console" size="s" />
                            )}
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>

        {/* Pagination footer */}
        <div className="flex items-center justify-between mt-3 text-[12px] text-[#5A626F]">
          <div className="flex items-center gap-2">
            <span>Rows per page:</span>
            <select
              value={rowsPerPage}
              onChange={(e) => {
                setRowsPerPage(Number(e.target.value));
                setPage(0);
              }}
              className="border border-[#D3DAE6] rounded px-1.5 py-0.5 bg-white text-[#1A1C21] outline-none"
            >
              <option value={10}>10</option>
              <option value={15}>15</option>
              <option value={25}>25</option>
              <option value={50}>50</option>
            </select>
            <span>
              {filteredAgents.length === 0
                ? '0'
                : `${safePage * rowsPerPage + 1}-${Math.min(safePage * rowsPerPage + rowsPerPage, filteredAgents.length)}`}{' '}
              dari {filteredAgents.length}
            </span>
          </div>
          <div className="flex items-center gap-1">
            <button
              type="button"
              onClick={() => setPage((p) => Math.max(0, p - 1))}
              disabled={safePage === 0}
              className="px-2 py-0.5 rounded hover:bg-[#F5F7FA] disabled:opacity-40 disabled:hover:bg-transparent cursor-pointer"
              aria-label="Halaman sebelumnya"
            >
              ‹
            </button>
            <span className="font-semibold text-[#006BB4] px-1">
              {safePage + 1} / {pageCount}
            </span>
            <button
              type="button"
              onClick={() => setPage((p) => Math.min(pageCount - 1, p + 1))}
              disabled={safePage >= pageCount - 1}
              className="px-2 py-0.5 rounded hover:bg-[#F5F7FA] disabled:opacity-40 disabled:hover:bg-transparent cursor-pointer"
              aria-label="Halaman berikut"
            >
              ›
            </button>
          </div>
        </div>
      </div>
        </>
      )}
        </>
      )}
    </div>
  );
}
