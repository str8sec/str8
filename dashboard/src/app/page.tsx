'use client';

import React, { useCallback, useEffect, useMemo, useRef, useState, useSyncExternalStore } from 'react';
import dynamic from 'next/dynamic';
import { AuthProvider, FirstRunSetupGate, LoginGate, MfaChallengeGate, useAuth } from '@/components/AuthContext';
import { Str8Header } from '@/components/str8/Str8Header';
import { Str8Sidebar } from '@/components/str8/Str8Sidebar';
import { ModulesHub } from '@/components/str8/ModulesHub';
import type { SettingsTabId } from '@/components/str8/SettingsView';
import type { SecurityEventsTabId } from '@/components/str8/SecurityEventsDashboard';
import type { AgentsTabId, AgentsViewMode } from '@/components/str8/AgentsManagement';
import { isExternalAgentId, useFleet } from '@/lib/fleet';
import type { HistorySource, PeriodPreset } from '@/lib/fleet';

function ViewSkeleton() {
  return (
    <div className="p-8 text-center text-[#535966] text-sm bg-white border border-[#D3DAE6] rounded-[4px]">
      Loading module...
    </div>
  );
}

const SecurityEventsDashboard = dynamic(
  () => import('@/components/str8/SecurityEventsDashboard').then((m) => m.SecurityEventsDashboard),
  { loading: () => <ViewSkeleton /> }
);
const AgentsManagement = dynamic(
  () => import('@/components/str8/AgentsManagement').then((m) => m.AgentsManagement),
  { loading: () => <ViewSkeleton /> }
);
const AgentDetailView = dynamic(
  () => import('@/components/str8/AgentDetailView').then((m) => m.AgentDetailView),
  { loading: () => <ViewSkeleton /> }
);
const ThreatIntelView = dynamic(
  () => import('@/components/str8/ThreatIntelView').then((m) => m.ThreatIntelView),
  { loading: () => <ViewSkeleton /> }
);
const MitreAttackView = dynamic(
  () => import('@/components/str8/MitreAttackView').then((m) => m.MitreAttackView),
  { loading: () => <ViewSkeleton /> }
);
const SettingsView = dynamic(
  () => import('@/components/str8/SettingsView').then((m) => m.SettingsView),
  { loading: () => <ViewSkeleton /> }
);

export default function Home() {
  return (
    <AuthProvider>
      <DashboardShell />
    </AuthProvider>
  );
}

function DashboardShell() {
  const { authenticated, mfaRequired, setupRequired, loading: authLoading, role } = useAuth();
  if (authLoading) {
    return (
      <div className="min-h-screen bg-[#FAFBFD] flex items-center justify-center text-[13px] text-[#535966]">
        Checking your session...
      </div>
    );
  }
  if (mfaRequired) {
    return <MfaChallengeGate />;
  }
  if (setupRequired) {
    return <FirstRunSetupGate />;
  }
  if (!authenticated || !role) {
    return <LoginGate />;
  }
  return <AuthenticatedDashboard userRole={role} />;
}

interface ParsedRouteState {
  view: string;
  agentId: string;
  eventsAgent?: string;
  eventsSeverity?: string[];
  eventsTab?: SecurityEventsTabId;
  eventsPeriod?: PeriodPreset;
  eventsSource?: HistorySource;
  eventsQuery?: string;
  settingsTab: SettingsTabId;
  agentsTab: AgentsTabId;
  agentsView: AgentsViewMode;
  mitreTab: 'matrix' | 'playbooks';
}

const VALID_PRIMARY_VIEWS = new Set([
  'modules',
  'security-events',
  'agents',
  'agent-detail',
  'threat-intel',
  'mitre',
  'settings',
]);

function parseUrlState(search: string): ParsedRouteState {
  const params = new URLSearchParams(search);
  const rawView = params.get('view') || 'modules';
  const rawStab = params.get('stab');
  const rawTab = params.get('tab');
  const rawPeriod = params.get('period');
  const rawSource = params.get('source');
  const rawSev = params.get('severity');
  const rawAtab = params.get('atab');
  const rawAview = params.get('aview');
  const rawMtab = params.get('mtab');

  let view = VALID_PRIMARY_VIEWS.has(rawView) ? rawView : 'modules';
  let settingsTab: SettingsTabId =
    rawStab === 'general' ||
    rawStab === 'dynamic-config' ||
    rawStab === 'users' ||
    rawStab === 'keys' ||
    rawStab === 'audit' ||
    rawStab === 'security'
      ? rawStab
      : 'general';
  let eventsTab: SecurityEventsTabId | undefined =
    rawTab === 'dashboard' ||
    rawTab === 'events' ||
    rawTab === 'fim' ||
    rawTab === 'quarantine'
      ? rawTab
      : undefined;
  let agentsTab: AgentsTabId = rawAtab === 'deploy' ? 'deploy' : 'inventory';
  let agentsView: AgentsViewMode = rawAview === 'grid' ? 'grid' : 'table';
  const mitreTab: 'matrix' | 'playbooks' = rawMtab === 'playbooks' ? 'playbooks' : 'matrix';

  // Backward-compatible URL aliases untuk bookmark lama
  if (rawView === 'api-keys') {
    view = 'settings';
    settingsTab = 'keys';
  } else if (rawView === 'users') {
    view = 'settings';
    settingsTab = 'users';
  } else if (rawView === 'integrity-monitoring') {
    view = 'security-events';
    eventsTab = 'fim';
  } else if (rawView === 'network-map') {
    view = 'agents';
    agentsTab = 'inventory';
    agentsView = 'grid';
  } else if (rawView === 'agent-deployment') {
    view = 'agents';
    agentsTab = 'deploy';
  } else if (
    (rawView === 'security-events' && (rawTab === 'commands' || rawTab === 'audit')) ||
    (rawView === 'settings' && (rawStab === 'command-history' || rawStab === 'audit-trail'))
  ) {
    view = 'settings';
    settingsTab = 'audit';
  }

  const severityList = rawSev
    ? rawSev
        .split(',')
        .map((s) => s.trim().toUpperCase())
        .filter(Boolean)
    : [];

  return {
    view,
    agentId: params.get('agent') || '',
    eventsAgent: params.get('events_agent') || undefined,
    eventsSeverity: severityList.length > 0 ? severityList : undefined,
    eventsTab,
    eventsPeriod:
      rawPeriod === '24h' ||
      rawPeriod === '7d' ||
      rawPeriod === '30d' ||
      rawPeriod === '90d' ||
      rawPeriod === 'all'
        ? rawPeriod
        : undefined,
    eventsSource:
      rawSource === 'all' || rawSource === 'soar' || rawSource === 'wazuh'
        ? rawSource
        : undefined,
    eventsQuery: params.get('q') || undefined,
    settingsTab,
    agentsTab,
    agentsView,
    mitreTab,
  };
}

interface NavigateOptions {
  severity?: string[];
  agentId?: string;
  tab?: SecurityEventsTabId;
  period?: PeriodPreset;
  source?: HistorySource;
  stab?: SettingsTabId;
  query?: string;
  agentsTab?: AgentsTabId;
  agentsView?: AgentsViewMode;
  mitreTab?: 'matrix' | 'playbooks';
}

function AuthenticatedDashboard({ userRole }: { userRole: 'admin' | 'analyst' | 'viewer' }) {
  const initialRoute = useMemo(
    () =>
      parseUrlState(typeof window !== 'undefined' ? window.location.search : ''),
    []
  );

  const [isSidebarOpen, setIsSidebarOpen] = useState(false);
  const [currentView, setCurrentView] = useState<string>(initialRoute.view);
  const [selectedAgentId, setSelectedAgentId] = useState<string>(initialRoute.agentId);
  const [eventsAgentFilter, setEventsAgentFilter] = useState<string | undefined>(
    initialRoute.eventsAgent
  );
  const [eventsSeverityFilter, setEventsSeverityFilter] = useState<string[] | undefined>(
    initialRoute.eventsSeverity
  );
  const [eventsActiveTab, setEventsActiveTab] = useState<SecurityEventsTabId | undefined>(
    initialRoute.eventsTab
  );
  const [eventsPeriod, setEventsPeriod] = useState<PeriodPreset | undefined>(
    initialRoute.eventsPeriod
  );
  const [eventsSource, setEventsSource] = useState<HistorySource | undefined>(
    initialRoute.eventsSource
  );
  const [eventsQuery, setEventsQuery] = useState<string | undefined>(
    initialRoute.eventsQuery
  );
  const [settingsInitialTab, setSettingsInitialTab] = useState<SettingsTabId>(
    initialRoute.settingsTab
  );
  const [agentsTab, setAgentsTab] = useState<AgentsTabId>(initialRoute.agentsTab);
  const [agentsViewMode, setAgentsViewMode] = useState<AgentsViewMode>(initialRoute.agentsView);
  const [mitreTab, setMitreTab] = useState<'matrix' | 'playbooks'>(initialRoute.mitreTab);
  const [navSeq, setNavSeq] = useState(0);

  // Lacak apakah perubahan URL berikutnya harus pushState (navigasi view baru) vs replaceState.
  const shouldPushHistoryRef = useRef(false);
  const isPoppingRef = useRef(false);

  useEffect(() => {
    if (typeof window === 'undefined') return;
    if (isPoppingRef.current) {
      isPoppingRef.current = false;
      return;
    }

    const params = new URLSearchParams();
    if (currentView && currentView !== 'modules') params.set('view', currentView);
    if (currentView === 'agent-detail' && selectedAgentId) params.set('agent', selectedAgentId);
    if (currentView === 'security-events') {
      if (eventsAgentFilter) params.set('events_agent', eventsAgentFilter);
      if (eventsSeverityFilter && eventsSeverityFilter.length > 0) {
        params.set('severity', eventsSeverityFilter.join(','));
      }
      if (eventsActiveTab) params.set('tab', eventsActiveTab);
      if (eventsPeriod) params.set('period', eventsPeriod);
      if (eventsSource && eventsSource !== 'all') params.set('source', eventsSource);
      if (eventsQuery) params.set('q', eventsQuery);
    }
    if (currentView === 'settings' && settingsInitialTab !== 'general') {
      params.set('stab', settingsInitialTab);
    }
    if (currentView === 'agents') {
      if (agentsTab !== 'inventory') params.set('atab', agentsTab);
      if (agentsTab === 'inventory' && agentsViewMode !== 'table') {
        params.set('aview', agentsViewMode);
      }
    }
    if (currentView === 'mitre' && mitreTab !== 'matrix') {
      params.set('mtab', mitreTab);
    }

    const qs = params.toString();
    const nextUrl = `${window.location.pathname}${qs ? `?${qs}` : ''}`;
    const currUrl = `${window.location.pathname}${window.location.search}`;
    if (currUrl !== nextUrl) {
      if (shouldPushHistoryRef.current) {
        window.history.pushState(null, '', nextUrl);
      } else {
        window.history.replaceState(null, '', nextUrl);
      }
    }
    shouldPushHistoryRef.current = false;
  }, [
    currentView,
    selectedAgentId,
    eventsAgentFilter,
    eventsSeverityFilter,
    eventsActiveTab,
    eventsPeriod,
    eventsSource,
    eventsQuery,
    settingsInitialTab,
    agentsTab,
    agentsViewMode,
    mitreTab,
  ]);

  useEffect(() => {
    if (typeof window === 'undefined') return;
    const onPopState = () => {
      const parsed = parseUrlState(window.location.search);
      isPoppingRef.current = true;
      setCurrentView(parsed.view);
      setSelectedAgentId(parsed.agentId);
      setEventsAgentFilter(parsed.eventsAgent);
      setEventsSeverityFilter(parsed.eventsSeverity);
      setEventsActiveTab(parsed.eventsTab);
      setEventsPeriod(parsed.eventsPeriod);
      setEventsSource(parsed.eventsSource);
      setEventsQuery(parsed.eventsQuery);
      setSettingsInitialTab(parsed.settingsTab);
      setAgentsTab(parsed.agentsTab);
      setAgentsViewMode(parsed.agentsView);
      setMitreTab(parsed.mitreTab);
      setNavSeq((n) => n + 1);
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  // Baca preferensi refreshMs via useSyncExternalStore (deterministik SSR=5000, bebas hydration mismatch).
  const [refreshOverride, setRefreshOverride] = useState<number | null>(null);
  const storedRefreshMs = useSyncExternalStore(
    (cb) => {
      if (typeof window === 'undefined') return () => {};
      window.addEventListener('storage', cb);
      return () => window.removeEventListener('storage', cb);
    },
    () => {
      try {
        const saved = Number(localStorage.getItem('soar:refreshMs'));
        return saved && saved >= 2000 ? saved : 5000;
      } catch {
        return 5000;
      }
    },
    () => 5000
  );
  const refreshMs = refreshOverride ?? storedRefreshMs;
  const updateRefreshMs = (ms: number) => {
    setRefreshOverride(ms);
    try {
      localStorage.setItem('soar:refreshMs', String(ms));
    } catch {}
  };

  // Data live dari scripts/fleet-monitor.py (poll sesuai preferensi).
  const { snapshot, online, error, refresh } = useFleet(refreshMs);
  const { stats, agents, health } = snapshot;

  const selectedAgent = useMemo(() => {
    if (!agents.length) return undefined;
    if (!selectedAgentId) return agents[0];
    if (isExternalAgentId(selectedAgentId)) return undefined;
    return (
      agents.find((a) => a.id === selectedAgentId) ||
      agents.find((a) => a.id === selectedAgentId.replace(/^0+/, ''))
    );
  }, [agents, selectedAgentId]);
  const effectiveAgentId = selectedAgent?.id || selectedAgentId;

  const handleNavigate = useCallback(
    (viewId: string, options?: NavigateOptions) => {
      shouldPushHistoryRef.current = true;
      setNavSeq((n) => n + 1);

      // Tangani shortcut sidebar seperti 'settings:users', 'settings:keys', 'settings:audit'
      if (viewId.startsWith('settings:')) {
        const sub = viewId.slice('settings:'.length) as SettingsTabId;
        setSettingsInitialTab(sub);
        setCurrentView('settings');
        return;
      }

      // Backward-compatible aliases bila ada komponen memanggil ID lama
      if (viewId === 'account-security') {
        setSettingsInitialTab('security');
        setCurrentView('settings');
        return;
      }
      if (viewId === 'api-keys') {
        setSettingsInitialTab('keys');
        setCurrentView('settings');
        return;
      }
      if (viewId === 'users') {
        setSettingsInitialTab('users');
        setCurrentView('settings');
        return;
      }
      if (viewId === 'integrity-monitoring') {
        setEventsAgentFilter(options?.agentId);
        setEventsSeverityFilter(undefined);
        setEventsActiveTab('fim');
        setEventsPeriod(options?.period);
        setEventsSource(options?.source);
        setEventsQuery(undefined);
        setCurrentView('security-events');
        return;
      }
      if (viewId === 'network-map') {
        setAgentsTab('inventory');
        setAgentsViewMode('grid');
        setCurrentView('agents');
        return;
      }
      if (viewId === 'agent-deployment') {
        setAgentsTab('deploy');
        setCurrentView('agents');
        return;
      }

      if (viewId === 'security-events') {
        setEventsSeverityFilter(options?.severity);
        setEventsAgentFilter(options?.agentId);
        setEventsActiveTab(options?.tab);
        setEventsPeriod(options?.period);
        setEventsSource(options?.source);
        setEventsQuery(options?.query);
      } else if (viewId === 'agent-detail') {
        if (options?.agentId) setSelectedAgentId(options.agentId);
      } else if (viewId === 'agents') {
        setAgentsTab(options?.agentsTab ?? 'inventory');
        if (options?.agentsView) setAgentsViewMode(options.agentsView);
      } else if (viewId === 'mitre') {
        setMitreTab(options?.mitreTab ?? 'matrix');
      } else if (viewId === 'settings') {
        setSettingsInitialTab(options?.stab ?? 'general');
      }

      setCurrentView(viewId);
    },
    []
  );

  const handleSelectAgent = useCallback(
    (agentId: string) => {
      handleNavigate('agent-detail', { agentId });
    },
    [handleNavigate]
  );

  // Breadcrumbs construction
  const getBreadcrumbs = () => {
    if (currentView === 'modules') {
      return [{ label: 'Overview', onClick: () => handleNavigate('modules') }];
    }
    if (currentView === 'security-events') {
      return [
        { label: 'Overview', onClick: () => handleNavigate('modules') },
        { label: 'Security Events' },
      ];
    }
    if (currentView === 'threat-intel') {
      return [
        { label: 'Overview', onClick: () => handleNavigate('modules') },
        { label: 'Threat Intel' },
      ];
    }
    if (currentView === 'mitre') {
      return [
        { label: 'Overview', onClick: () => handleNavigate('modules') },
        { label: 'MITRE ATT&CK' },
      ];
    }
    if (currentView === 'agents') {
      return [
        { label: 'Overview', onClick: () => handleNavigate('modules') },
        { label: 'Agents' },
      ];
    }
    if (currentView === 'settings') {
      return [
        { label: 'Overview', onClick: () => handleNavigate('modules') },
        { label: 'Settings' },
      ];
    }
    if (currentView === 'agent-detail') {
      return [
        { label: 'Overview', onClick: () => handleNavigate('modules') },
        { label: 'Agents', onClick: () => handleNavigate('agents') },
        { label: selectedAgent?.name || (effectiveAgentId ? `Agent ${effectiveAgentId}` : 'Detail Agent') },
      ];
    }
    return [{ label: 'Overview', onClick: () => handleNavigate('modules') }];
  };

  return (
    <div className="min-h-screen bg-[#F5F7FA] text-[#1A1C21] flex flex-col font-sans antialiased">
      {/* Top str8 Global Header */}
      <Str8Header
        breadcrumbs={getBreadcrumbs()}
        onToggleSidebar={() => setIsSidebarOpen((v) => !v)}
        online={online}
        stats={stats}
        health={health}
        activeView={currentView}
        onNavigate={handleNavigate}
        onRefresh={refresh}
      />

      {/* Slide-out Sidebar Drawer */}
      <Str8Sidebar
        isOpen={isSidebarOpen}
        onClose={() => setIsSidebarOpen(false)}
        activeView={
          currentView === 'settings' && settingsInitialTab !== 'general'
            ? `settings:${settingsInitialTab}`
            : currentView
        }
        onSelectView={handleNavigate}
        agentCount={stats.total}
      />

      {/* Main Content Area */}
      <main className="flex-1 p-4 lg:p-6 max-w-[1600px] w-full mx-auto">
        {!online && error && (
          <div className="mb-4 border border-[#F5C2C0] bg-[#FDF3F2] text-[#BD271E] text-[12px] rounded px-3 py-2">
            Fleet backend unreachable ({error}). Showing the last data received.
          </div>
        )}

        {currentView === 'modules' && (
          <ModulesHub
            stats={stats}
            agents={agents}
            health={health}
            online={online}
            userRole={userRole}
            onNavigate={handleNavigate}
          />
        )}

        {currentView === 'security-events' && (
          <SecurityEventsDashboard
            onSelectAgent={handleSelectAgent}
            onOpenAgents={() => handleNavigate('agents')}
            onRefresh={refresh}
            initialAgentId={eventsAgentFilter}
            initialSeverity={eventsSeverityFilter}
            initialTab={eventsActiveTab}
            onTabChange={setEventsActiveTab}
            initialPeriod={eventsPeriod}
            initialSource={eventsSource}
            initialQuery={eventsQuery}
            navSeq={navSeq}
            hideAdminTabs
          />
        )}

        {currentView === 'agents' && (
          <AgentsManagement
            agents={agents}
            health={health}
            online={online}
            userRole={userRole}
            initialTab={agentsTab}
            initialViewMode={agentsViewMode}
            navSeq={navSeq}
            onTabChange={(nextTab, nextViewMode) => {
              setAgentsTab(nextTab);
              setAgentsViewMode(nextViewMode);
            }}
            onSelectAgent={handleSelectAgent}
            onOpenSettings={() => handleNavigate('settings', { stab: 'general' })}
            onOpenDeployment={() => handleNavigate('agents', { agentsTab: 'deploy' })}
            onRefresh={refresh}
          />
        )}

        {currentView === 'agent-detail' && (
          <AgentDetailView
            key={effectiveAgentId || 'empty'}
            agentId={effectiveAgentId}
            agent={selectedAgent}
            onAgentRevoked={() => {
              refresh();
              handleNavigate('agents');
            }}
            onNavigateTab={(tab, agentId) => {
              if (tab === 'Security events') {
                handleNavigate('security-events', {
                  agentId,
                  tab: 'events',
                });
              } else if (tab === 'Integrity monitoring') {
                handleNavigate('security-events', {
                  agentId,
                  tab: 'fim',
                });
              } else if (tab === 'Threat Intel') {
                handleNavigate('threat-intel');
              }
            }}
          />
        )}

        {currentView === 'mitre' && (
          <MitreAttackView
            health={health}
            initialTab={mitreTab}
            navSeq={navSeq}
            onSelectTechnique={(techId) =>
              handleNavigate('security-events', {
                tab: 'events',
                period: '30d',
                source: 'all',
                query: techId,
              })
            }
          />
        )}

        {currentView === 'threat-intel' && (
          <ThreatIntelView
            onOpenAiSettings={() => handleNavigate('settings', { stab: 'dynamic-config' })}
          />
        )}

        {currentView === 'settings' && (
          <SettingsView
            health={health}
            stats={stats}
            generatedAt={snapshot.generated_at}
            online={online}
            refreshMs={refreshMs}
            onRefreshMsChange={updateRefreshMs}
            initialTab={settingsInitialTab}
            navSeq={navSeq}
            onTabChange={setSettingsInitialTab}
            userRole={userRole}
          />
        )}
      </main>
    </div>
  );
}
