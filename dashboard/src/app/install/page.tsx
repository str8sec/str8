'use client';

import React, { useEffect, useState } from 'react';
import { WuiIcon } from '@/components/wui/WuiIcon';
import { Str8Logo } from '@/components/str8/Str8Logo';
import { AgentInstallerPanel } from '@/components/str8/AgentInstallerPanel';

function resolveDashboardUrl(rawUrl: unknown, currentOrigin: string, currentPath: string): string | null {
  if (typeof rawUrl !== 'string') return null;
  const trimmed = rawUrl.trim();
  if (!trimmed || trimmed === '/') return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
    const normalizedCurrentPath = currentPath.replace(/\/+$/, '') || '/';
    const normalizedTargetPath = parsed.pathname.replace(/\/+$/, '') || '/';
    if (currentOrigin && parsed.origin === currentOrigin && normalizedTargetPath === normalizedCurrentPath) {
      return null;
    }
    return parsed.toString();
  } catch {
    return null;
  }
}

export default function PublicAgentInstallPage() {
  const [origin, setOrigin] = useState('https://soar-agent.example.com');
  const [dashboardUrl, setDashboardUrl] = useState<string | null>(null);

  useEffect(() => {
    const fallbackOrigin =
      typeof window !== 'undefined' && window.location.origin
        ? window.location.origin
        : 'https://soar-agent.example.com';
    const currentPath =
      typeof window !== 'undefined' && window.location.pathname
        ? window.location.pathname
        : '/install';

    fetch('/api/config/public', { cache: 'no-store' })
      .then((r) => (r.ok ? r.json() : null))
      .then((d) => {
        setOrigin(d?.publicEnrollUrl ? String(d.publicEnrollUrl) : fallbackOrigin);
        setDashboardUrl(resolveDashboardUrl(d?.publicSoarUrl, fallbackOrigin, currentPath));
      })
      .catch(() => {
        setOrigin(fallbackOrigin);
        setDashboardUrl(null);
      });
  }, []);

  return (
    <div className="min-h-screen bg-[#FAFBFD] text-[#1A1C21] flex flex-col">
      <header className="h-12 bg-white border-b border-[#D3DAE6] flex items-center justify-between px-4 sticky top-0 z-40">
        <div className="flex items-center gap-3 min-w-0">
          <Str8Logo size="sm" className="text-[#1A1C21] shrink-0" />
          <div className="flex items-center gap-1.5 text-[13px] text-[#5A626F] truncate">
            <span className="text-[#8A94A6]">/</span>
            <span>Agents</span>
            <span className="text-[#8A94A6]">/</span>
            <span className="text-[#1A1C21] font-medium">Deploy new agent</span>
          </div>
        </div>

        {dashboardUrl && (
          <a
            href={dashboardUrl}
            className="text-[12px] font-medium text-[#006BB4] hover:underline inline-flex items-center gap-1 shrink-0"
          >
            <span>Dashboard Admin</span>
            <WuiIcon type="popout" size="s" />
          </a>
        )}
      </header>

      <main className="flex-1 w-full max-w-6xl mx-auto px-4 sm:px-6 py-6 space-y-5">
        <div>
          <h1 className="text-[22px] font-semibold text-[#1A1C21] leading-tight">
            Deploy new agent
          </h1>
          <p className="text-[13px] text-[#535966] mt-1">
            Ikuti langkah berikut untuk memasang baru atau memperbarui endpoint agent str8 (Linux, Windows, dan macOS).
          </p>
        </div>

        <AgentInstallerPanel installerOrigin={origin} />
      </main>
    </div>
  );
}
