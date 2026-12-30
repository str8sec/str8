'use client';

import React from 'react';
import { WuiIcon } from '../wui/WuiIcon';
import {
  AI_PROVIDERS,
  getProviderMeta,
  type DiscoveredAiModel,
  type SavedAiKey,
} from '@/lib/aiConfig';

export interface ProviderFieldsProps {
  title: string;
  subtitle: string;
  provider: string;
  model: string;
  apiKey?: string;
  hasApiKey?: boolean;
  baseUrl?: string;
  showKey: boolean;
  readOnly?: boolean;
  savedKeys: SavedAiKey[];
  selectedSavedKeyId?: string;
  availableModels: DiscoveredAiModel[];
  loadingModels?: boolean;
  modelsStatus?: string | null;
  onToggleShowKey: () => void;
  onProviderChange: (nextProvider: string, defaultModel: string) => void;
  onModelChange: (nextModel: string) => void;
  onApiKeyChange: (nextKey: string) => void;
  onClearApiKey: () => void;
  onBaseUrlChange: (nextUrl: string) => void;
  onSelectSavedKey: (savedKeyId: string) => void;
  onFetchModels: () => void;
  onSaveCurrentToSavedKeys: () => void;
}

export function ProviderConfigFields({
  title,
  subtitle,
  provider,
  model,
  apiKey,
  hasApiKey,
  baseUrl,
  showKey,
  readOnly = false,
  savedKeys,
  selectedSavedKeyId,
  availableModels,
  loadingModels,
  modelsStatus,
  onToggleShowKey,
  onProviderChange,
  onModelChange,
  onApiKeyChange,
  onClearApiKey,
  onBaseUrlChange,
  onSelectSavedKey,
  onFetchModels,
  onSaveCurrentToSavedKeys,
}: ProviderFieldsProps) {
  const meta = getProviderMeta(provider);
  const canSaveProfile = !readOnly && Boolean((apiKey && apiKey.trim()) || hasApiKey);

  return (
    <div className="p-4 bg-[#FAFBFD] border border-[#E1E6EB] rounded space-y-3">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <div className="text-[13px] font-semibold text-[#1A1C21]">{title}</div>
          <div className="text-[11px] text-[#5A626F]">{subtitle}</div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {savedKeys.length > 0 && !readOnly && (
            <select
              value={selectedSavedKeyId || ''}
              disabled={readOnly}
              onChange={(e) => {
                if (e.target.value) onSelectSavedKey(e.target.value);
              }}
              aria-label={`Switch the saved LLM profile for ${title}`}
              className="h-7 px-2 border border-[#D3DAE6] rounded-[4px] text-[11px] bg-white text-[#1A1C21] max-w-[240px] disabled:opacity-60"
            >
              <option value="">Switch Saved Profile...</option>
              {savedKeys.map((sk) => (
                <option key={sk.id} value={sk.id}>
                  {sk.name} ({getProviderMeta(sk.provider).shortLabel})
                </option>
              ))}
            </select>
          )}
          {canSaveProfile && (
            <button
              type="button"
              onClick={onSaveCurrentToSavedKeys}
              className="h-7 px-2.5 bg-white hover:bg-[#F5F7FA] text-[#006BB4] border border-[#D3DAE6] rounded-[4px] text-[11px] font-medium flex items-center gap-1 cursor-pointer"
            >
              <WuiIcon type="listAdd" size="xs" />
              <span>Save to profiles</span>
            </button>
          )}
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-[13px]">
        <div>
          <label className="block text-[#1A1C21] font-medium mb-1">Provider Platform</label>
          <select
            value={provider}
            disabled={readOnly}
            onChange={(e) => {
              const nextMeta = getProviderMeta(e.target.value);
              onProviderChange(e.target.value, nextMeta.defaultModel);
            }}
            className="w-full px-3 py-1.5 border border-[#D3DAE6] rounded outline-none focus:border-[#006BB4] bg-white disabled:bg-[#F5F7FA] disabled:text-[#535966]"
          >
            {AI_PROVIDERS.map((p) => (
              <option key={p.id} value={p.id}>
                {p.label}
              </option>
            ))}
          </select>
        </div>

        <div>
          <div className="flex items-center justify-between mb-1">
            <label className="block text-[#1A1C21] font-medium">Model ID</label>
            {!readOnly && (
              <button
                type="button"
                onClick={onFetchModels}
                disabled={loadingModels}
                className="text-[11px] text-[#006BB4] hover:underline flex items-center gap-1 cursor-pointer disabled:opacity-50"
              >
                <WuiIcon type="refresh" size="xs" className={loadingModels ? 'animate-spin' : ''} />
                <span>{loadingModels ? 'Loading...' : 'Check models'}</span>
              </button>
            )}
          </div>
          <div className="flex gap-2">
            <input
              type="text"
              value={model}
              disabled={readOnly}
              onChange={(e) => onModelChange(e.target.value)}
              placeholder={meta.defaultModel}
              className="w-full px-3 py-1.5 border border-[#D3DAE6] rounded outline-none focus:border-[#006BB4] font-mono text-[12px] bg-white disabled:bg-[#F5F7FA] disabled:text-[#535966]"
            />
            {!readOnly && (
              <select
                onChange={(e) => {
                  if (e.target.value) onModelChange(e.target.value);
                }}
                aria-label={`Choose a preset model for ${title}`}
                className="px-2 py-1.5 border border-[#D3DAE6] rounded text-[11px] bg-white max-w-[165px]"
                value=""
              >
                <option value="" disabled>
                  {availableModels.length > 0 ? `Model (${availableModels.length})...` : 'Preset...'}
                </option>
                {availableModels.length > 0 && (
                  <optgroup label={`Available on this key (${availableModels.length})`}>
                    {availableModels.map((m) => (
                      <option key={`live-${m.id}`} value={m.id} disabled={m.chat_supported === false}>
                        {m.label || m.id}
                      </option>
                    ))}
                  </optgroup>
                )}
                <optgroup label="Built-in presets">
                  {meta.presets.map((preset) => (
                    <option key={preset.id} value={preset.id}>
                      {preset.label}
                    </option>
                  ))}
                </optgroup>
              </select>
            )}
          </div>
          {modelsStatus && (
            <div className="text-[11px] text-[#535966] mt-1 font-mono">{modelsStatus}</div>
          )}
        </div>

        <div>
          <div className="flex items-center justify-between mb-1">
            <label className="block text-[#1A1C21] font-medium">
              API Key ({meta.keyLabel})
            </label>
            {!readOnly && hasApiKey && (
              <button
                type="button"
                onClick={onClearApiKey}
                className="text-[11px] text-[#BD271E] hover:underline cursor-pointer"
              >
                Delete key
              </button>
            )}
          </div>
          <div className="relative">
            <input
              type={showKey ? 'text' : 'password'}
              value={apiKey || ''}
              disabled={readOnly}
              onChange={(e) => onApiKeyChange(e.target.value)}
              placeholder={
                hasApiKey ? 'Saved on the server (leave as is to keep it)' : `Enter ${meta.keyLabel}`
              }
              className="w-full pl-3 pr-8 py-1.5 border border-[#D3DAE6] rounded outline-none focus:border-[#006BB4] font-mono text-[12px] bg-white disabled:bg-[#F5F7FA] disabled:text-[#535966]"
            />
            <button
              type="button"
              onClick={onToggleShowKey}
              aria-label={showKey ? `Hide the API key for ${title}` : `Show the API key for ${title}`}
              className="absolute right-2.5 top-1/2 -translate-y-1/2 text-[#8A94A6] hover:text-[#1A1C21] cursor-pointer"
            >
              {showKey ? <WuiIcon type="eyeClosed" size="s" /> : <WuiIcon type="eye" size="s" />}
            </button>
          </div>
        </div>
      </div>

      {meta.supportsBaseUrl && (
        <div className="text-[12px]">
          <label className="block text-[#1A1C21] font-medium mb-1">
            Base URL Endpoint ({provider === 'custom' ? 'Required for custom HTTP' : 'Optional / proxy'})
          </label>
          <input
            type="text"
            value={baseUrl || ''}
            disabled={readOnly}
            onChange={(e) => onBaseUrlChange(e.target.value)}
            placeholder={meta.baseUrlPlaceholder}
            className="w-full px-3 py-1.5 border border-[#D3DAE6] rounded outline-none focus:border-[#006BB4] font-mono text-[12px] bg-white disabled:bg-[#F5F7FA] disabled:text-[#535966]"
          />
        </div>
      )}
    </div>
  );
}
