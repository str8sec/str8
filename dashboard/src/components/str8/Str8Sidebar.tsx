'use client';

import React, { useEffect } from 'react';
import { WuiIcon, type WuiIconType } from '../wui/WuiIcon';
import { Str8Logo } from './Str8Logo';
import { useAuth } from '../AuthContext';

interface Str8SidebarProps {
  isOpen: boolean;
  onClose: () => void;
  activeView: string;
  onSelectView: (viewId: string) => void;
  /** Jumlah agent dari /api/fleet, dipakai untuk badge di menu Agents. */
  agentCount?: number;
}

export const Str8Sidebar = React.memo(function Str8Sidebar({
  isOpen,
  onClose,
  activeView,
  onSelectView,
  agentCount = 0,
}: Str8SidebarProps) {
  const { user } = useAuth();

  useEffect(() => {
    if (!isOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        onClose();
      }
    };
    document.addEventListener('keydown', onKeyDown);
    return () => document.removeEventListener('keydown', onKeyDown);
  }, [isOpen, onClose]);

  if (!isOpen) return null;

  const isAdmin = user?.role === 'admin';
  const canOperate = user?.role === 'admin' || user?.role === 'analyst';

  const sections: Array<{
    title: string;
    items: Array<{ id: string; label: string; icon: WuiIconType; badge?: string }>;
  }> = [
    {
      title: 'Workspace',
      items: [
        { id: 'modules', label: 'Overview', icon: 'lensApp' },
        { id: 'security-events', label: 'Security Events', icon: 'securityAnalyticsApp' },
        { id: 'agents', label: 'Agents', icon: 'spacesApp', badge: String(agentCount) },
      ],
    },
    {
      title: 'Threat Detection & Intelligence',
      items: [
        { id: 'threat-intel', label: 'Threat Intel', icon: 'indexRollupApp' },
        { id: 'mitre', label: 'MITRE ATT&CK', icon: 'grokApp' },
      ],
    },
    {
      title: 'Administration',
      items: [
        { id: 'settings', label: 'Settings & Health', icon: 'managementApp' },
        ...(canOperate
          ? [
              { id: 'settings:audit', label: 'Audit & Commands', icon: 'sqlApp' as WuiIconType },
            ]
          : []),
        ...(isAdmin
          ? [
              { id: 'settings:users', label: 'Users & Access', icon: 'usersRolesApp' as WuiIconType },
              { id: 'settings:keys', label: 'API Keys', icon: 'securityApp' as WuiIconType },
            ]
          : []),
      ],
    },
  ];

  return (
    <div className="fixed inset-0 z-50 flex" role="dialog" aria-modal="true" aria-label="Main navigation">
      {/* Backdrop */}
      <div
        className="fixed inset-0 bg-black/40 transition-opacity"
        onClick={onClose}
      />

      {/* Drawer */}
      <div className="relative w-72 max-w-[85vw] bg-white h-full shadow-[4px_0_24px_rgba(0,0,0,0.16)] border-r border-[#D3DAE6] flex flex-col z-10 animate-in slide-in-from-left duration-200">
        {/* Drawer Header */}
        <div className="h-12 border-b border-[#D3DAE6] flex items-center justify-between px-4">
          <div className="flex items-center gap-2">
            <Str8Logo size="sm" className="text-[#1A1C21]" />
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1 rounded-[4px] hover:bg-[#F5F7FA] text-[#535966] transition-colors cursor-pointer"
            aria-label="Close menu"
          >
            <WuiIcon type="cross" size="m" />
          </button>
        </div>

        {/* Drawer Nav Content */}
        <div className="flex-1 overflow-y-auto py-3 px-2 space-y-4">
          {sections.map((section) => (
            <div key={section.title} className="space-y-1">
              <div className="px-3 text-[11px] font-semibold text-[#69707D]">
                {section.title}
              </div>
              <div className="space-y-0.5">
                {section.items.map((item) => {
                  const isActive =
                    activeView === item.id ||
                    (item.id === 'agents' && activeView === 'agent-detail');
                  return (
                    <button
                      type="button"
                      key={item.id}
                      onClick={() => {
                        onSelectView(item.id);
                        onClose();
                      }}
                      className={`w-full flex items-center justify-between px-3 py-2 rounded-[4px] text-[13px] transition-colors cursor-pointer ${
                        isActive
                          ? 'bg-[#EBF5FB] text-[#006BB4] font-semibold'
                          : 'text-[#1A1C21] hover:bg-[#F5F7FA]'
                      }`}
                    >
                      <div className="flex items-center gap-2.5">
                        <WuiIcon
                          type={item.icon}
                          size="m"
                          className={isActive ? 'ouiIcon--mono text-[#006BB4]' : 'text-[#535966]'}
                        />
                        <span>{item.label}</span>
                      </div>
                      {item.badge && (
                        <span className="text-[11px] font-mono font-semibold px-1.5 py-0.5 rounded-[4px] bg-[#F5F7FA] text-[#535966]">
                          {item.badge}
                        </span>
                      )}
                    </button>
                  );
                })}
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
});
