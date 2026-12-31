'use client';

import React, { useState } from 'react';
import { WuiIcon } from '../wui/WuiIcon';
import { WuiCallOut, WuiPanel } from '../wui/WuiPrimitives';
import type { NotificationChannelsConfig, NotificationSeverity } from '@/lib/aiConfig';

interface NotificationChannelsTabProps {
  config: NotificationChannelsConfig;
  readOnly?: boolean;
  onChange: (next: NotificationChannelsConfig) => void;
}

const SEVERITY_OPTIONS: NotificationSeverity[] = ['INFO', 'UNVERIFIED', 'MEDIUM', 'HIGH', 'CRITICAL'];

type ChannelKey = keyof NotificationChannelsConfig;

function cleanSecret(val?: string): string | undefined {
  return val && !val.includes('•') ? val : undefined;
}

export function NotificationChannelsTab({
  config,
  readOnly = false,
  onChange,
}: NotificationChannelsTabProps) {
  const [visibleSecrets, setVisibleSecrets] = useState<Record<string, boolean>>({});
  const [testingChannel, setTestingChannel] = useState<ChannelKey | null>(null);
  const [channelFeedback, setChannelFeedback] = useState<
    Partial<Record<ChannelKey, { ok: boolean; message: string }>>
  >({});

  const toggleVisible = (key: string) =>
    setVisibleSecrets((prev) => ({ ...prev, [key]: !prev[key] }));

  const handleTest = async (channel: ChannelKey) => {
    setTestingChannel(channel);
    setChannelFeedback((prev) => ({ ...prev, [channel]: undefined }));
    try {
      const chCfg = config[channel];
      const draft: Record<string, unknown> = { ...chCfg };
      for (const secretField of ['webhook_url', 'signing_secret', 'routing_key', 'hmac_secret']) {
        if (secretField in draft) {
          const cleaned = cleanSecret(typeof draft[secretField] === 'string' ? draft[secretField] : undefined);
          if (cleaned === undefined) {
            delete draft[secretField];
          } else {
            draft[secretField] = cleaned;
          }
        }
      }
      const res = await fetch('/api/settings/notifications/test', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ channel, config: draft }),
      });
      const data = (await res.json().catch(() => ({}))) as {
        success?: boolean;
        ok?: boolean;
        status?: number;
        error?: string;
      };
      if (!res.ok || (!data.success && !data.ok)) {
        setChannelFeedback((prev) => ({
          ...prev,
          [channel]: {
            ok: false,
            message: data.error || `Test delivery failed (HTTP ${res.status}).`,
          },
        }));
        return;
      }
      setChannelFeedback((prev) => ({
        ...prev,
        [channel]: {
          ok: true,
          message: `Test alert delivered to ${channel} (HTTP ${data.status ?? 200}).`,
        },
      }));
    } catch (err) {
      setChannelFeedback((prev) => ({
        ...prev,
        [channel]: {
          ok: false,
          message: err instanceof Error ? err.message : 'Network error during test delivery.',
        },
      }));
    } finally {
      setTestingChannel(null);
    }
  };

  const renderTestButton = (channel: ChannelKey) =>
    !readOnly && (
      <button
        type="button"
        disabled={testingChannel !== null}
        onClick={() => handleTest(channel)}
        className="h-7 px-3 bg-white hover:bg-[#F5F7FA] text-[#006BB4] border border-[#D3DAE6] rounded-[4px] text-[12px] font-medium flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
      >
        {testingChannel === channel ? (
          <WuiIcon type="refresh" size="xs" className="animate-spin" />
        ) : (
          <WuiIcon type="play" size="xs" />
        )}
        <span>{testingChannel === channel ? 'Testing...' : 'Send test alert'}</span>
      </button>
    );

  const renderSeveritySelect = (value: string, onSelect: (next: string) => void) => (
    <div>
      <label className="block text-[#1A1C21] font-medium mb-1">Minimum severity</label>
      <select
        disabled={readOnly}
        value={value || 'MEDIUM'}
        onChange={(e) => onSelect(e.target.value)}
        className="w-full h-8 px-2.5 border border-[#D3DAE6] rounded-[4px] bg-white text-[12px] outline-none focus:border-[#006BB4] disabled:bg-[#F5F7FA] disabled:text-[#535966]"
      >
        {SEVERITY_OPTIONS.map((sev) => (
          <option key={sev} value={sev}>
            {sev}
          </option>
        ))}
      </select>
    </div>
  );

  return (
    <div className="space-y-4">
      <WuiCallOut tone="primary" title="Multi-channel SOC routing">
        Configure Slack (with interactive Block Kit HITL buttons), Discord, Microsoft Teams, PagerDuty, or a generic HMAC-signed webhook. Outbound URLs are validated against SSRF and all secrets are encrypted at rest in SQLite.
      </WuiCallOut>

      {/* Slack */}
      <WuiPanel
        title="Slack (Incoming Webhook + Interactive Block Kit HITL)"
        subtitle="Delivers structured alerts with optional Approve Quarantine / Acknowledge / False Positive buttons."
        right={renderTestButton('slack')}
      >
        <div className="space-y-4 text-[13px]">
          {channelFeedback.slack && (
            <WuiCallOut tone={channelFeedback.slack.ok ? 'success' : 'danger'}>
              {channelFeedback.slack.message}
            </WuiCallOut>
          )}
          <div className="flex flex-wrap items-center gap-6">
            <label className="inline-flex items-center gap-2 font-medium text-[#1A1C21] cursor-pointer">
              <input
                type="checkbox"
                checked={Boolean(config.slack.enabled)}
                disabled={readOnly}
                onChange={(e) =>
                  onChange({ ...config, slack: { ...config.slack, enabled: e.target.checked } })
                }
                className="rounded-[2px] text-[#006BB4] focus:ring-0"
              />
              <span>Enable Slack alerts</span>
            </label>
            <label className="inline-flex items-center gap-2 font-medium text-[#1A1C21] cursor-pointer">
              <input
                type="checkbox"
                checked={Boolean(config.slack.interactive_hitl)}
                disabled={readOnly}
                onChange={(e) =>
                  onChange({
                    ...config,
                    slack: { ...config.slack, interactive_hitl: e.target.checked },
                  })
                }
                className="rounded-[2px] text-[#006BB4] focus:ring-0"
              />
              <span>Include interactive Block Kit HITL buttons</span>
            </label>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div>
              <label className="block text-[#1A1C21] font-medium mb-1">Slack Webhook URL</label>
              <div className="flex items-center gap-1.5">
                <div className="relative flex-1">
                  <input
                    type={visibleSecrets.slack_url ? 'text' : 'password'}
                    disabled={readOnly}
                    value={config.slack.webhook_url || ''}
                    onChange={(e) =>
                      onChange({
                        ...config,
                        slack: {
                          ...config.slack,
                          webhook_url: e.target.value,
                          clear_webhook_url: false,
                        },
                      })
                    }
                    placeholder={
                      config.slack.has_webhook_url
                        ? 'Saved on the server'
                        : 'https://hooks.slack.com/services/...'
                    }
                    className="w-full h-8 pl-2.5 pr-8 border border-[#D3DAE6] rounded-[4px] bg-white text-[12px] font-mono outline-none focus:border-[#006BB4] disabled:bg-[#F5F7FA]"
                  />
                  <button
                    type="button"
                    onClick={() => toggleVisible('slack_url')}
                    aria-label="Toggle Slack webhook URL visibility"
                    className="absolute right-2 top-1/2 -translate-y-1/2 text-[#69707D] cursor-pointer"
                  >
                    <WuiIcon type={visibleSecrets.slack_url ? 'eyeClosed' : 'eye'} size="s" />
                  </button>
                </div>
                {!readOnly && config.slack.has_webhook_url && (
                  <button
                    type="button"
                    onClick={() =>
                      onChange({
                        ...config,
                        slack: {
                          ...config.slack,
                          webhook_url: '',
                          has_webhook_url: false,
                          clear_webhook_url: true,
                        },
                      })
                    }
                    className="h-8 px-2 border border-[#D3DAE6] bg-white hover:bg-[#FFF5F5] text-[#BD271E] rounded-[4px] text-[11px] cursor-pointer"
                  >
                    Delete
                  </button>
                )}
              </div>
            </div>

            <div>
              <label className="block text-[#1A1C21] font-medium mb-1">
                Slack Signing Secret (for HITL callbacks)
              </label>
              <div className="flex items-center gap-1.5">
                <div className="relative flex-1">
                  <input
                    type={visibleSecrets.slack_secret ? 'text' : 'password'}
                    disabled={readOnly}
                    value={config.slack.signing_secret || ''}
                    onChange={(e) =>
                      onChange({
                        ...config,
                        slack: {
                          ...config.slack,
                          signing_secret: e.target.value,
                          clear_signing_secret: false,
                        },
                      })
                    }
                    placeholder={
                      config.slack.has_signing_secret ? 'Saved on the server' : 'Slack App Signing Secret'
                    }
                    className="w-full h-8 pl-2.5 pr-8 border border-[#D3DAE6] rounded-[4px] bg-white text-[12px] font-mono outline-none focus:border-[#006BB4] disabled:bg-[#F5F7FA]"
                  />
                  <button
                    type="button"
                    onClick={() => toggleVisible('slack_secret')}
                    aria-label="Toggle Slack signing secret visibility"
                    className="absolute right-2 top-1/2 -translate-y-1/2 text-[#69707D] cursor-pointer"
                  >
                    <WuiIcon type={visibleSecrets.slack_secret ? 'eyeClosed' : 'eye'} size="s" />
                  </button>
                </div>
                {!readOnly && config.slack.has_signing_secret && (
                  <button
                    type="button"
                    onClick={() =>
                      onChange({
                        ...config,
                        slack: {
                          ...config.slack,
                          signing_secret: '',
                          has_signing_secret: false,
                          clear_signing_secret: true,
                        },
                      })
                    }
                    className="h-8 px-2 border border-[#D3DAE6] bg-white hover:bg-[#FFF5F5] text-[#BD271E] rounded-[4px] text-[11px] cursor-pointer"
                  >
                    Delete
                  </button>
                )}
              </div>
              <p className="text-[11px] text-[#69707D] mt-1">
                Point Slack Interactivity Request URL to <code>/api/integrations/slack/interact</code>.
              </p>
            </div>

            {renderSeveritySelect(config.slack.min_severity, (min_severity) =>
              onChange({ ...config, slack: { ...config.slack, min_severity } })
            )}
          </div>
        </div>
      </WuiPanel>

      {/* Discord & Microsoft Teams */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <WuiPanel
          title="Discord Webhook"
          subtitle="Sends severity-colored Embeds to a Discord SOC channel."
          right={renderTestButton('discord')}
        >
          <div className="space-y-3 text-[13px]">
            {channelFeedback.discord && (
              <WuiCallOut tone={channelFeedback.discord.ok ? 'success' : 'danger'}>
                {channelFeedback.discord.message}
              </WuiCallOut>
            )}
            <label className="inline-flex items-center gap-2 font-medium text-[#1A1C21] cursor-pointer">
              <input
                type="checkbox"
                checked={Boolean(config.discord.enabled)}
                disabled={readOnly}
                onChange={(e) =>
                  onChange({
                    ...config,
                    discord: { ...config.discord, enabled: e.target.checked },
                  })
                }
                className="rounded-[2px] text-[#006BB4] focus:ring-0"
              />
              <span>Enable Discord alerts</span>
            </label>
            <div>
              <label className="block text-[#1A1C21] font-medium mb-1">Discord Webhook URL</label>
              <div className="flex items-center gap-1.5">
                <div className="relative flex-1">
                  <input
                    type={visibleSecrets.discord_url ? 'text' : 'password'}
                    disabled={readOnly}
                    value={config.discord.webhook_url || ''}
                    onChange={(e) =>
                      onChange({
                        ...config,
                        discord: {
                          ...config.discord,
                          webhook_url: e.target.value,
                          clear_webhook_url: false,
                        },
                      })
                    }
                    placeholder={
                      config.discord.has_webhook_url
                        ? 'Saved on the server'
                        : 'https://discord.com/api/webhooks/...'
                    }
                    className="w-full h-8 pl-2.5 pr-8 border border-[#D3DAE6] rounded-[4px] bg-white text-[12px] font-mono outline-none focus:border-[#006BB4] disabled:bg-[#F5F7FA]"
                  />
                  <button
                    type="button"
                    onClick={() => toggleVisible('discord_url')}
                    aria-label="Toggle Discord webhook URL visibility"
                    className="absolute right-2 top-1/2 -translate-y-1/2 text-[#69707D] cursor-pointer"
                  >
                    <WuiIcon type={visibleSecrets.discord_url ? 'eyeClosed' : 'eye'} size="s" />
                  </button>
                </div>
                {!readOnly && config.discord.has_webhook_url && (
                  <button
                    type="button"
                    onClick={() =>
                      onChange({
                        ...config,
                        discord: {
                          ...config.discord,
                          webhook_url: '',
                          has_webhook_url: false,
                          clear_webhook_url: true,
                        },
                      })
                    }
                    className="h-8 px-2 border border-[#D3DAE6] bg-white hover:bg-[#FFF5F5] text-[#BD271E] rounded-[4px] text-[11px] cursor-pointer"
                  >
                    Delete
                  </button>
                )}
              </div>
            </div>
            {renderSeveritySelect(config.discord.min_severity, (min_severity) =>
              onChange({ ...config, discord: { ...config.discord, min_severity } })
            )}
          </div>
        </WuiPanel>

        <WuiPanel
          title="Microsoft Teams"
          subtitle="Sends Adaptive Cards via a Teams Incoming Webhook / Workflow URL."
          right={renderTestButton('teams')}
        >
          <div className="space-y-3 text-[13px]">
            {channelFeedback.teams && (
              <WuiCallOut tone={channelFeedback.teams.ok ? 'success' : 'danger'}>
                {channelFeedback.teams.message}
              </WuiCallOut>
            )}
            <label className="inline-flex items-center gap-2 font-medium text-[#1A1C21] cursor-pointer">
              <input
                type="checkbox"
                checked={Boolean(config.teams.enabled)}
                disabled={readOnly}
                onChange={(e) =>
                  onChange({ ...config, teams: { ...config.teams, enabled: e.target.checked } })
                }
                className="rounded-[2px] text-[#006BB4] focus:ring-0"
              />
              <span>Enable Microsoft Teams alerts</span>
            </label>
            <div>
              <label className="block text-[#1A1C21] font-medium mb-1">Teams Webhook URL</label>
              <div className="flex items-center gap-1.5">
                <div className="relative flex-1">
                  <input
                    type={visibleSecrets.teams_url ? 'text' : 'password'}
                    disabled={readOnly}
                    value={config.teams.webhook_url || ''}
                    onChange={(e) =>
                      onChange({
                        ...config,
                        teams: {
                          ...config.teams,
                          webhook_url: e.target.value,
                          clear_webhook_url: false,
                        },
                      })
                    }
                    placeholder={
                      config.teams.has_webhook_url
                        ? 'Saved on the server'
                        : 'https://prod-xx.westus.logic.azure.com/...'
                    }
                    className="w-full h-8 pl-2.5 pr-8 border border-[#D3DAE6] rounded-[4px] bg-white text-[12px] font-mono outline-none focus:border-[#006BB4] disabled:bg-[#F5F7FA]"
                  />
                  <button
                    type="button"
                    onClick={() => toggleVisible('teams_url')}
                    aria-label="Toggle Teams webhook URL visibility"
                    className="absolute right-2 top-1/2 -translate-y-1/2 text-[#69707D] cursor-pointer"
                  >
                    <WuiIcon type={visibleSecrets.teams_url ? 'eyeClosed' : 'eye'} size="s" />
                  </button>
                </div>
                {!readOnly && config.teams.has_webhook_url && (
                  <button
                    type="button"
                    onClick={() =>
                      onChange({
                        ...config,
                        teams: {
                          ...config.teams,
                          webhook_url: '',
                          has_webhook_url: false,
                          clear_webhook_url: true,
                        },
                      })
                    }
                    className="h-8 px-2 border border-[#D3DAE6] bg-white hover:bg-[#FFF5F5] text-[#BD271E] rounded-[4px] text-[11px] cursor-pointer"
                  >
                    Delete
                  </button>
                )}
              </div>
            </div>
            {renderSeveritySelect(config.teams.min_severity, (min_severity) =>
              onChange({ ...config, teams: { ...config.teams, min_severity } })
            )}
          </div>
        </WuiPanel>
      </div>

      {/* PagerDuty & Generic Signed Webhook */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <WuiPanel
          title="PagerDuty (Events API v2)"
          subtitle="Triggers deduplicated on-call incidents for HIGH and CRITICAL detections."
          right={renderTestButton('pagerduty')}
        >
          <div className="space-y-3 text-[13px]">
            {channelFeedback.pagerduty && (
              <WuiCallOut tone={channelFeedback.pagerduty.ok ? 'success' : 'danger'}>
                {channelFeedback.pagerduty.message}
              </WuiCallOut>
            )}
            <label className="inline-flex items-center gap-2 font-medium text-[#1A1C21] cursor-pointer">
              <input
                type="checkbox"
                checked={Boolean(config.pagerduty.enabled)}
                disabled={readOnly}
                onChange={(e) =>
                  onChange({
                    ...config,
                    pagerduty: { ...config.pagerduty, enabled: e.target.checked },
                  })
                }
                className="rounded-[2px] text-[#006BB4] focus:ring-0"
              />
              <span>Enable PagerDuty escalation</span>
            </label>
            <div>
              <label className="block text-[#1A1C21] font-medium mb-1">Integration Routing Key</label>
              <div className="flex items-center gap-1.5">
                <div className="relative flex-1">
                  <input
                    type={visibleSecrets.pd_key ? 'text' : 'password'}
                    disabled={readOnly}
                    value={config.pagerduty.routing_key || ''}
                    onChange={(e) =>
                      onChange({
                        ...config,
                        pagerduty: {
                          ...config.pagerduty,
                          routing_key: e.target.value,
                          clear_routing_key: false,
                        },
                      })
                    }
                    placeholder={
                      config.pagerduty.has_routing_key ? 'Saved on the server' : '32-char Events v2 routing key'
                    }
                    className="w-full h-8 pl-2.5 pr-8 border border-[#D3DAE6] rounded-[4px] bg-white text-[12px] font-mono outline-none focus:border-[#006BB4] disabled:bg-[#F5F7FA]"
                  />
                  <button
                    type="button"
                    onClick={() => toggleVisible('pd_key')}
                    aria-label="Toggle PagerDuty routing key visibility"
                    className="absolute right-2 top-1/2 -translate-y-1/2 text-[#69707D] cursor-pointer"
                  >
                    <WuiIcon type={visibleSecrets.pd_key ? 'eyeClosed' : 'eye'} size="s" />
                  </button>
                </div>
                {!readOnly && config.pagerduty.has_routing_key && (
                  <button
                    type="button"
                    onClick={() =>
                      onChange({
                        ...config,
                        pagerduty: {
                          ...config.pagerduty,
                          routing_key: '',
                          has_routing_key: false,
                          clear_routing_key: true,
                        },
                      })
                    }
                    className="h-8 px-2 border border-[#D3DAE6] bg-white hover:bg-[#FFF5F5] text-[#BD271E] rounded-[4px] text-[11px] cursor-pointer"
                  >
                    Delete
                  </button>
                )}
              </div>
            </div>
            {renderSeveritySelect(config.pagerduty.min_severity, (min_severity) =>
              onChange({ ...config, pagerduty: { ...config.pagerduty, min_severity } })
            )}
          </div>
        </WuiPanel>

        <WuiPanel
          title="Generic Signed Webhook"
          subtitle="POSTs JSON event envelopes with optional X-Str8-Signature (HMAC-SHA256) header."
          right={renderTestButton('webhook')}
        >
          <div className="space-y-3 text-[13px]">
            {channelFeedback.webhook && (
              <WuiCallOut tone={channelFeedback.webhook.ok ? 'success' : 'danger'}>
                {channelFeedback.webhook.message}
              </WuiCallOut>
            )}
            <label className="inline-flex items-center gap-2 font-medium text-[#1A1C21] cursor-pointer">
              <input
                type="checkbox"
                checked={Boolean(config.webhook.enabled)}
                disabled={readOnly}
                onChange={(e) =>
                  onChange({
                    ...config,
                    webhook: { ...config.webhook, enabled: e.target.checked },
                  })
                }
                className="rounded-[2px] text-[#006BB4] focus:ring-0"
              />
              <span>Enable generic webhook</span>
            </label>
            <div>
              <label className="block text-[#1A1C21] font-medium mb-1">Destination URL (HTTPS)</label>
              <input
                type="text"
                disabled={readOnly}
                value={config.webhook.url || ''}
                onChange={(e) =>
                  onChange({ ...config, webhook: { ...config.webhook, url: e.target.value } })
                }
                placeholder="https://soc.example.com/webhooks/str8"
                className="w-full h-8 px-2.5 border border-[#D3DAE6] rounded-[4px] bg-white text-[12px] font-mono outline-none focus:border-[#006BB4] disabled:bg-[#F5F7FA]"
              />
            </div>
            <div>
              <label className="block text-[#1A1C21] font-medium mb-1">HMAC-SHA256 Secret (optional)</label>
              <div className="flex items-center gap-1.5">
                <div className="relative flex-1">
                  <input
                    type={visibleSecrets.wh_secret ? 'text' : 'password'}
                    disabled={readOnly}
                    value={config.webhook.hmac_secret || ''}
                    onChange={(e) =>
                      onChange({
                        ...config,
                        webhook: {
                          ...config.webhook,
                          hmac_secret: e.target.value,
                          clear_hmac_secret: false,
                        },
                      })
                    }
                    placeholder={
                      config.webhook.has_hmac_secret ? 'Saved on the server' : 'Optional signing secret'
                    }
                    className="w-full h-8 pl-2.5 pr-8 border border-[#D3DAE6] rounded-[4px] bg-white text-[12px] font-mono outline-none focus:border-[#006BB4] disabled:bg-[#F5F7FA]"
                  />
                  <button
                    type="button"
                    onClick={() => toggleVisible('wh_secret')}
                    aria-label="Toggle generic webhook secret visibility"
                    className="absolute right-2 top-1/2 -translate-y-1/2 text-[#69707D] cursor-pointer"
                  >
                    <WuiIcon type={visibleSecrets.wh_secret ? 'eyeClosed' : 'eye'} size="s" />
                  </button>
                </div>
                {!readOnly && config.webhook.has_hmac_secret && (
                  <button
                    type="button"
                    onClick={() =>
                      onChange({
                        ...config,
                        webhook: {
                          ...config.webhook,
                          hmac_secret: '',
                          has_hmac_secret: false,
                          clear_hmac_secret: true,
                        },
                      })
                    }
                    className="h-8 px-2 border border-[#D3DAE6] bg-white hover:bg-[#FFF5F5] text-[#BD271E] rounded-[4px] text-[11px] cursor-pointer"
                  >
                    Delete
                  </button>
                )}
              </div>
            </div>
            {renderSeveritySelect(config.webhook.min_severity, (min_severity) =>
              onChange({ ...config, webhook: { ...config.webhook, min_severity } })
            )}
          </div>
        </WuiPanel>
      </div>
    </div>
  );
}
