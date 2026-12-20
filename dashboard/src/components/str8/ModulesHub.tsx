'use client';

import React, { useMemo } from 'react';
import { WuiIcon, type WuiIconType } from '../wui/WuiIcon';
import { HostRiskBadge, WuiHealth, WuiPanel } from '../wui/WuiPrimitives';
import { HitlPendingQueuePanel } from './AuditAndCommandsView';
import {
  agentStatus,
  formatClock,
  periodToWindow,
  useEventHistory,
  type FleetAgent,
  type FleetHealth,
  type FleetStats,
  type HistorySource,
  type PeriodPreset,
} from '@/lib/fleet';
import type { SecurityEventsTabId } from './SecurityEventsDashboard';
import type { SettingsTabId } from './SettingsView';

interface ModulesHubProps {
  onNavigate: (
    moduleKey: string,
    options?: {
      severity?: string[];
      agentId?: string;
      tab?: SecurityEventsTabId;
      period?: PeriodPreset;
      source?: HistorySource;
      stab?: SettingsTabId;
      agentsTab?: 'inventory' | 'deploy';
      agentsView?: 'table' | 'grid';
      mitreTab?: 'matrix' | 'playbooks';
    }
  ) => void;
  /** Ringkasan fleet dari /api/fleet (live). */
  stats: FleetStats;
  agents: FleetAgent[];
  health?: FleetHealth;
  online?: boolean;
  userRole?: 'admin' | 'analyst' | 'viewer';
}

export const ModulesHub = React.memo(function ModulesHub({
  onNavigate,
  stats,
  agents,
  health,
  online = true,
  userRole = 'viewer',
}: ModulesHubProps) {
  const isAdmin = userRole === 'admin';
  const canOperate = userRole === 'admin' || userRole === 'analyst';
  const isSoarFlow = health?.orchestrator_engine === 'soar-flow';
  const isNativeCore = health?.wazuh_enabled === false;

  const window24h = useMemo(
    () => periodToWindow({ preset: '24h', since: null, until: null }),
    []
  );
  const { events: recentEvents, loading: eventsLoading } = useEventHistory(
    { since: window24h.since, until: null, source: 'soar', limit: 30 },
    30000
  );

  const urgentEvents = useMemo(() => {
    const highPriority = recentEvents.filter((e) => {
      const sev = (e.severity || '').toUpperCase();
      return sev === 'CRITICAL' || sev === 'HIGH';
    });
    return (highPriority.length > 0 ? highPriority : recentEvents).slice(0, 6);
  }, [recentEvents]);

  const prioritizedHosts = useMemo(() => {
    return [...agents]
      .sort((a, b) => {
        const riskScore = (ag: FleetAgent) =>
          (ag.risk?.critical || 0) * 100 +
          (ag.risk?.high || 0) * 10 +
          (ag.risk?.medium || 0) +
          (agentStatus(ag.status) !== 'active' ? 5 : 0);
        return riskScore(b) - riskScore(a);
      })
      .slice(0, 6);
  }, [agents]);

  const services = useMemo(
    () => [
      {
        name: isSoarFlow ? 'soar-flow Orchestrator' : 'n8n Orchestrator',
        ok: online && Boolean(health?.n8n),
      },
      {
        name: isNativeCore ? 'str8 Native Indexer' : 'OpenSearch Indexer',
        ok: online && Boolean(isNativeCore ? health?.indexer : health?.wazuh_api),
      },
      {
        name: 'AI Reasoning Engine',
        ok: online && Boolean(health?.gemini),
      },
      {
        name: 'MISP Threat Intel Cache',
        ok: online && Boolean(health?.misp),
      },
      {
        name: 'Telegram HITL / Alert Log',
        ok: online && Boolean(health?.alert_log),
      },
    ],
    [health, online, isSoarFlow, isNativeCore]
  );

  const healthyCount = services.filter((s) => s.ok).length;

  const shortcuts: Array<{
    id: string;
    label: string;
    desc: string;
    icon: WuiIconType;
    action: () => void;
  }> = [
    {
      id: 'events',
      label: 'Security Events & FIM',
      desc: 'Filter alert, triase insiden, File Inventory, dan Quarantine Vault',
      icon: 'securityAnalyticsApp',
      action: () => onNavigate('security-events', { tab: 'events' }),
    },
    {
      id: 'intel',
      label: 'Threat Intel & Investigasi AI',
      desc: 'Reputasi hash unik OSINT dan laporan investigasi MCP / AI Agent',
      icon: 'indexRollupApp',
      action: () => onNavigate('threat-intel'),
    },
    {
      id: 'mitre',
      label: 'MITRE ATT&CK & Playbooks',
      desc: 'Peta cakupan teknik serangan 30 hari dan pipeline respons otomatis',
      icon: 'grokApp',
      action: () => onNavigate('mitre', { mitreTab: 'playbooks' }),
    },
    {
      id: 'deploy',
      label: 'Deploy & Approvals Agent',
      desc: 'Instalasi satu baris soar-agent (Linux/Windows/macOS) dan antrean approval',
      icon: 'indexPatternApp',
      action: () => onNavigate('agents', { agentsTab: 'deploy' }),
    },
    ...(canOperate
      ? [
          {
            id: 'audit',
            label: 'Audit Trail & Command Queue',
            desc: 'Verifikasi rantai SHA-256 audit log dan status ACK perintah endpoint',
            icon: 'sqlApp' as WuiIconType,
            action: () => onNavigate('settings', { stab: 'audit' }),
          },
        ]
      : []),
    ...(isAdmin
      ? [
          {
            id: 'keys',
            label: 'Users & API Keys',
            desc: 'Kelola personel RBAC dan token M2M untuk integrasi eksternal',
            icon: 'usersRolesApp' as WuiIconType,
            action: () => onNavigate('settings', { stab: 'keys' }),
          },
        ]
      : []),
  ];

  return (
    <div className="space-y-4">
      {/* KPI Metrics Strip */}
      <div className="grid grid-cols-2 sm:grid-cols-4 bg-white border border-[#D3DAE6] rounded-[4px] divide-y sm:divide-y-0 sm:divide-x divide-[#E9EDF3] text-center">
        <div
          className="cursor-pointer hover:bg-[#FAFBFD] py-3 px-3 transition-colors"
          onClick={() => onNavigate('agents', { agentsTab: 'inventory' })}
        >
          <div className="text-[12px] text-[#535966] font-medium">Total Agents</div>
          <div className="text-[24px] font-semibold text-[#1A1C21] font-mono tabular-nums leading-tight mt-1">
            {stats.total}
          </div>
          <div className="text-[11px] text-[#69707D] font-mono tabular-nums mt-0.5">
            {stats.rust} Rust endpoints
          </div>
        </div>

        <div
          className="cursor-pointer hover:bg-[#FAFBFD] py-3 px-3 transition-colors"
          onClick={() => onNavigate('agents', { agentsTab: 'inventory' })}
        >
          <div className="text-[12px] text-[#535966] font-medium">Active Agents</div>
          <div className="text-[24px] font-semibold text-[#007871] font-mono tabular-nums leading-tight mt-1">
            {stats.active}
          </div>
          <div className="text-[11px] text-[#69707D] font-mono tabular-nums mt-0.5">
            {stats.total > 0 ? Math.round((stats.active / stats.total) * 100) : 0}% operational
          </div>
        </div>

        <div
          className="cursor-pointer hover:bg-[#FAFBFD] py-3 px-3 transition-colors"
          onClick={() => onNavigate('agents', { agentsTab: 'inventory', agentsView: 'grid' })}
        >
          <div className="text-[12px] text-[#535966] font-medium">Disconnected</div>
          <div className="text-[24px] font-semibold text-[#BD271E] font-mono tabular-nums leading-tight mt-1">
            {stats.disconnected}
          </div>
          <div className="text-[11px] text-[#69707D] font-mono tabular-nums mt-0.5">
            {stats.disconnected > 0 && stats.total > 0
              ? `${Math.round((stats.disconnected / stats.total) * 100)}% offline`
              : 'Semua terhubung'}
          </div>
        </div>

        <div
          className="cursor-pointer hover:bg-[#FAFBFD] py-3 px-3 transition-colors"
          onClick={() =>
            onNavigate('security-events', { tab: 'events', period: '24h', source: 'soar' })
          }
        >
          <div className="text-[12px] text-[#535966] font-medium">Threat Events (24h)</div>
          <div className="text-[24px] font-semibold text-[#1A1C21] font-mono tabular-nums leading-tight mt-1">
            {stats.events_total.toLocaleString('en-US')}
          </div>
          <div className="flex items-center justify-center gap-2 mt-0.5 text-[11px] text-[#535966]">
            <span
              onClick={(e) => {
                e.stopPropagation();
                onNavigate('security-events', {
                  severity: ['CRITICAL'],
                  tab: 'events',
                  period: '24h',
                  source: 'soar',
                });
              }}
              className="hover:underline cursor-pointer"
              title="Filter alert Critical (24h)"
            >
              <span className="font-semibold text-[#BD271E] font-mono tabular-nums">
                {stats.severity?.CRITICAL || 0}
              </span>{' '}
              critical
            </span>
            <span className="text-[#D3DAE6]">·</span>
            <span
              onClick={(e) => {
                e.stopPropagation();
                onNavigate('security-events', {
                  severity: ['HIGH'],
                  tab: 'events',
                  period: '24h',
                  source: 'soar',
                });
              }}
              className="hover:underline cursor-pointer"
              title="Filter alert High (24h)"
            >
              <span className="font-semibold text-[#8A5300] font-mono tabular-nums">
                {stats.severity?.HIGH || 0}
              </span>{' '}
              high
            </span>
          </div>
        </div>
      </div>

      {/* HITL Pending Queue (hanya muncul bila ada keputusan pending) */}
      <HitlPendingQueuePanel canWrite={canOperate} />

      {/* Actionable Row 1: Alert Kritis Terbaru + Host Berisiko / Armada */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <WuiPanel
          title="Alert Prioritas Terbaru (24 Jam)"
          right={
            <button
              type="button"
              onClick={() =>
                onNavigate('security-events', { tab: 'events', period: '24h', source: 'soar' })
              }
              className="text-[12px] text-[#006BB4] hover:underline font-medium cursor-pointer"
            >
              Buka semua events &rarr;
            </button>
          }
          bodyClassName="p-0"
        >
          {eventsLoading && urgentEvents.length === 0 ? (
            <div className="py-8 text-center text-[12px] text-[#69707D]">
              Memuat alert 24 jam terakhir...
            </div>
          ) : urgentEvents.length === 0 ? (
            <div className="py-8 text-center text-[12px] text-[#69707D]">
              Tidak ada alert prioritas dalam 24 jam terakhir.
            </div>
          ) : (
            <div className="divide-y divide-[#E9EDF3]">
              {urgentEvents.map((ev, idx) => {
                const sev = (ev.severity || 'INFO').toUpperCase();
                const sevTextClass =
                  sev === 'CRITICAL'
                    ? 'text-[#BD271E]'
                    : sev === 'HIGH'
                      ? 'text-[#935E00]'
                      : sev === 'MEDIUM'
                        ? 'text-[#006BB4]'
                        : 'text-[#535966]';
                return (
                  <div
                    key={`${ev.ts}-${ev.agent_id}-${idx}`}
                    onClick={() =>
                      onNavigate('security-events', {
                        tab: 'events',
                        period: '24h',
                        source: 'soar',
                        agentId: ev.agent_id && ev.agent_id !== '-' ? ev.agent_id : undefined,
                      })
                    }
                    className="px-4 py-2.5 hover:bg-[#FAFBFD] transition-colors cursor-pointer flex items-start justify-between gap-3"
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex items-baseline gap-2">
                        <span className={`text-[11px] font-semibold tracking-wide shrink-0 ${sevTextClass}`}>
                          {sev}
                        </span>
                        <span className="text-[12px] font-semibold text-[#1A1C21] truncate">
                          {ev.agent || ev.agent_id || 'Unknown host'}
                        </span>
                        <span className="text-[11px] font-mono text-[#69707D] shrink-0">
                          {formatClock(ev.ts)}
                        </span>
                      </div>
                      <div className="text-[11.5px] text-[#535966] truncate mt-1 font-mono">
                        {ev.path || ev.url || ev.rule_desc || ev.status || '-'}
                      </div>
                    </div>
                    <span className="text-[11px] text-[#006BB4] shrink-0 mt-0.5">Tinjau</span>
                  </div>
                );
              })}
            </div>
          )}
        </WuiPanel>

        <WuiPanel
          title="Host Berisiko &amp; Status Armada"
          right={
            <button
              type="button"
              onClick={() => onNavigate('agents', { agentsTab: 'inventory' })}
              className="text-[12px] text-[#006BB4] hover:underline font-medium cursor-pointer"
            >
              Semua agents ({stats.total}) &rarr;
            </button>
          }
          bodyClassName="p-0"
        >
          <div className="px-4 py-2.5 border-b border-[#E9EDF3] bg-[#FAFBFD]">
            <div className="flex items-center justify-between text-[11px] text-[#535966] mb-1.5">
              <span>
                Konektivitas armada: <strong className="text-[#1A1C21]">{stats.active}/{stats.total}</strong> online
              </span>
              <button
                type="button"
                onClick={() => onNavigate('agents', { agentsTab: 'inventory', agentsView: 'grid' })}
                className="text-[#006BB4] hover:underline cursor-pointer"
              >
                Lihat Grid &amp; Subnet
              </button>
            </div>
            <div className="h-1.5 w-full bg-[#E9EDF3] rounded-[2px] overflow-hidden flex">
              <div
                className="bg-[#017D73] h-full transition-[width]"
                style={{ width: `${stats.total > 0 ? (stats.active / stats.total) * 100 : 0}%` }}
              />
              <div
                className="bg-[#BD271E] h-full transition-[width]"
                style={{ width: `${stats.total > 0 ? (stats.disconnected / stats.total) * 100 : 0}%` }}
              />
            </div>
          </div>

          {prioritizedHosts.length === 0 ? (
            <div className="py-8 text-center text-[12px] text-[#69707D]">
              Belum ada agent terdaftar.
            </div>
          ) : (
            <div className="divide-y divide-[#E9EDF3]">
              {prioritizedHosts.map((ag) => {
                const st = agentStatus(ag.status);
                return (
                  <div
                    key={ag.id}
                    onClick={() => onNavigate('agent-detail', { agentId: ag.id })}
                    className="px-4 py-2.5 hover:bg-[#FAFBFD] transition-colors cursor-pointer flex items-center justify-between gap-3 text-[12px]"
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-[11px] text-[#006BB4]">#{ag.id}</span>
                        <span className="font-semibold text-[#1A1C21] truncate">{ag.name}</span>
                      </div>
                      <div className="text-[11px] text-[#69707D] font-mono truncate">
                        {ag.ip || '-'} · {ag.os || '-'}
                      </div>
                    </div>
                    <div className="grid grid-cols-[88px_64px] items-center gap-3 shrink-0">
                      <div className="whitespace-nowrap">
                        <HostRiskBadge risk={ag.risk} showCount />
                      </div>
                      <WuiHealth
                        tone={st === 'active' ? 'success' : 'danger'}
                        className="whitespace-nowrap"
                      >
                        {st === 'active' ? 'Active' : 'Offline'}
                      </WuiHealth>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </WuiPanel>
      </div>

      {/* Actionable Row 2: Kesehatan Stack + Pintasan Cepat Modul Inti */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <WuiPanel
          title="Kesehatan Layanan"
          right={
            <button
              type="button"
              onClick={() => onNavigate('settings', { stab: 'general' })}
              className="text-[12px] text-[#006BB4] hover:underline font-medium cursor-pointer"
            >
              Diagnostik &rarr;
            </button>
          }
          bodyClassName="p-0"
        >
          <div className="px-4 py-2 bg-[#FAFBFD] border-b border-[#E9EDF3] text-[11.5px] text-[#535966] flex items-center justify-between">
            <span>Status operasional stack</span>
            <span className="font-mono font-semibold text-[#1A1C21]">
              {healthyCount}/{services.length} online
            </span>
          </div>
          <div className="divide-y divide-[#E9EDF3] text-[12px]">
            {services.map((svc) => (
              <div key={svc.name} className="px-4 py-2 flex items-center justify-between gap-2">
                <span className="text-[#1A1C21]">{svc.name}</span>
                <WuiHealth tone={svc.ok ? 'success' : 'danger'}>
                  {svc.ok ? 'Online' : 'Offline'}
                </WuiHealth>
              </div>
            ))}
          </div>
        </WuiPanel>

        <WuiPanel
          title="Pintasan Operasi"
          className="lg:col-span-2"
          bodyClassName="p-4 grid grid-cols-1 sm:grid-cols-2 gap-3"
        >
          {shortcuts.map((item) => (
            <button
              type="button"
              key={item.id}
              onClick={item.action}
              className="text-left border border-[#E9EDF3] rounded-[4px] p-3 flex items-start gap-3 bg-white hover:border-[#006BB4] hover:bg-[#FAFBFD] transition-colors cursor-pointer group"
            >
              <WuiIcon type={item.icon} size={20} className="mt-0.5 text-[#343741] shrink-0" />
              <div className="min-w-0 flex-1">
                <div className="text-[13px] font-semibold text-[#1A1C21] group-hover:text-[#006BB4] transition-colors">
                  {item.label}
                </div>
                <div className="text-[11.5px] text-[#535966] mt-0.5 leading-snug">
                  {item.desc}
                </div>
              </div>
            </button>
          ))}
        </WuiPanel>
      </div>
    </div>
  );
});
