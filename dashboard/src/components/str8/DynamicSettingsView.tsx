'use client';

import React, { useState, useEffect } from 'react';
import { WuiIcon } from '../wui/WuiIcon';
import {
  AI_PROVIDERS,
  DEFAULT_AI_CONFIG,
  DEFAULT_NOTIFICATIONS_CONFIG,
  DEFAULT_TELEGRAM_CONFIG,
  DEFAULT_THREAT_INTEL_CONFIG,
  getProviderMeta,
  type AiConfig,
  type DiscoveredAiModel,
  type NotificationChannelsConfig,
  type SavedAiKey,
  type TelegramConfig,
  type ThreatIntelConfig,
} from '@/lib/aiConfig';
import { WuiCallOut, WuiModal, WuiPageHeader, WuiPanel } from '../wui/WuiPrimitives';
import { ProviderConfigFields } from './AiProviderFields';
import { NotificationChannelsTab } from './NotificationChannelsTab';
import { TelegramSettingsTab } from './TelegramSettingsTab';
import { ThreatIntelSettingsTab } from './ThreatIntelSettingsTab';

type DynamicSubTab = 'llm' | 'threat-intel' | 'telegram' | 'channels';
type SavedAiKeyPayload = SavedAiKey & { copy_from_slot?: 'primary' | 'fallback' };

interface DynamicSettingsViewProps {
  userRole?: string;
  onSaved?: () => void;
}

function cleanSecretInput(val?: string): string | undefined {
  return val && !val.includes('•') ? val : undefined;
}

function mergeThreatIntelConfig(raw?: Partial<ThreatIntelConfig> | null): ThreatIntelConfig {
  return {
    ...DEFAULT_THREAT_INTEL_CONFIG,
    ...(raw || {}),
    sources: {
      virustotal: {
        ...DEFAULT_THREAT_INTEL_CONFIG.sources.virustotal,
        ...(raw?.sources?.virustotal || {}),
      },
      malwarebazaar: {
        ...DEFAULT_THREAT_INTEL_CONFIG.sources.malwarebazaar,
        ...(raw?.sources?.malwarebazaar || {}),
      },
      alienvault_otx: {
        ...DEFAULT_THREAT_INTEL_CONFIG.sources.alienvault_otx,
        ...(raw?.sources?.alienvault_otx || {}),
      },
      misp: {
        ...DEFAULT_THREAT_INTEL_CONFIG.sources.misp,
        ...(raw?.sources?.misp || {}),
      },
    },
    cache_ttl: {
      ...DEFAULT_THREAT_INTEL_CONFIG.cache_ttl,
      ...(raw?.cache_ttl || {}),
    },
  };
}

function mergeNotificationsConfig(
  raw?: Partial<NotificationChannelsConfig> | null
): NotificationChannelsConfig {
  return {
    slack: { ...DEFAULT_NOTIFICATIONS_CONFIG.slack, ...(raw?.slack || {}) },
    discord: { ...DEFAULT_NOTIFICATIONS_CONFIG.discord, ...(raw?.discord || {}) },
    teams: { ...DEFAULT_NOTIFICATIONS_CONFIG.teams, ...(raw?.teams || {}) },
    pagerduty: { ...DEFAULT_NOTIFICATIONS_CONFIG.pagerduty, ...(raw?.pagerduty || {}) },
    webhook: { ...DEFAULT_NOTIFICATIONS_CONFIG.webhook, ...(raw?.webhook || {}) },
  };
}

function applySavedKeyToSlot(
  prev: AiConfig,
  slot: 'primary' | 'fallback',
  saved: SavedAiKey
): AiConfig {
  const meta = getProviderMeta(saved.provider);
  const nextModel = saved.model || meta.defaultModel;
  if (slot === 'primary') {
    return {
      ...prev,
      provider: saved.provider,
      model: nextModel,
      custom_base_url: saved.base_url || '',
      api_key: saved.api_key || '',
      has_api_key: Boolean(saved.has_api_key || (saved.api_key && saved.api_key.trim())),
      clear_api_key: false,
      primary_saved_key_id: saved.id,
    };
  }
  return {
    ...prev,
    fallback_enabled: true,
    fallback_provider: saved.provider,
    fallback_model: nextModel,
    fallback_base_url: saved.base_url || '',
    fallback_api_key: saved.api_key || '',
    has_fallback_api_key: Boolean(saved.has_api_key || (saved.api_key && saved.api_key.trim())),
    clear_fallback_api_key: false,
    fallback_saved_key_id: saved.id,
  };
}

export function DynamicSettingsView({ userRole = 'viewer', onSaved }: DynamicSettingsViewProps) {
  const readOnly = userRole !== 'admin';
  const [activeSubTab, setActiveSubTab] = useState<DynamicSubTab>('llm');
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [savingSavedKeys, setSavingSavedKeys] = useState(false);
  const [savedKeysFeedback, setSavedKeysFeedback] = useState<{ tone: 'success' | 'danger'; text: string } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  // Form states
  const [aiConfig, setAiConfig] = useState<AiConfig>(DEFAULT_AI_CONFIG);
  const [tiConfig, setTiConfig] = useState<ThreatIntelConfig>(DEFAULT_THREAT_INTEL_CONFIG);
  const [tgConfig, setTgConfig] = useState<TelegramConfig>(DEFAULT_TELEGRAM_CONFIG);
  const [notifConfig, setNotifConfig] = useState<NotificationChannelsConfig>(DEFAULT_NOTIFICATIONS_CONFIG);
  const [hasUnsavedChanges, setHasUnsavedChanges] = useState(false);
  const [maxTokensDraft, setMaxTokensDraft] = useState<string | null>(null);
  const [deleteTargetSavedKey, setDeleteTargetSavedKey] = useState<SavedAiKey | null>(null);

  // Password visibility toggles
  const [showAiKey, setShowAiKey] = useState(false);
  const [showFallbackKey, setShowFallbackKey] = useState(false);
  const [showNewSavedKey, setShowNewSavedKey] = useState(false);

  // Dynamic model discovery state per slot & saved profile
  const [slotModels, setSlotModels] = useState<{ primary: DiscoveredAiModel[]; fallback: DiscoveredAiModel[] }>({
    primary: [],
    fallback: [],
  });
  const [loadingModelsKey, setLoadingModelsKey] = useState<string | null>(null);
  const [slotModelsStatus, setSlotModelsStatus] = useState<{ primary: string | null; fallback: string | null }>({
    primary: null,
    fallback: null,
  });

  // Saved API Keys inline add/edit form
  const [showAddSavedKey, setShowAddSavedKey] = useState(false);
  const [editingSavedKeyId, setEditingSavedKeyId] = useState<string | null>(null);
  const [newSavedKey, setNewSavedKey] = useState<{
    name: string;
    provider: string;
    model: string;
    api_key: string;
    base_url: string;
    models: DiscoveredAiModel[];
  }>({
    name: '',
    provider: 'experiential',
    model: 'gpt-6-luna:free',
    api_key: '',
    base_url: '',
    models: [],
  });
  const [newSavedModelsStatus, setNewSavedModelsStatus] = useState<string | null>(null);

  // Live AI Test State
  const [testPrompt, setTestPrompt] = useState(
    'Analyze the suspicious file ransom_payload.exe, found with encrypted file extensions in a workstation folder.'
  );
  const [isTestingAi, setIsTestingAi] = useState(false);
  const [savedKeyTests, setSavedKeyTests] = useState<
    Record<
      string,
      {
        loading: boolean;
        success?: boolean;
        response?: string;
        latency_ms?: number;
        error?: string;
      }
    >
  >({});
  const [testResult, setTestResult] = useState<{
    success: boolean;
    model?: string;
    provider?: string;
    latency_ms?: number;
    response?: string;
    error?: string;
    used_fallback?: boolean;
    primary_error?: string;
  } | null>(null);

  useEffect(() => {
    let ignore = false;
    async function load() {
      try {
        const res = await fetch('/api/settings/threat-intel');
        if (ignore) return;
        if (res.status === 401) {
          setError('You are not signed in.');
          return;
        }
        if (res.status === 403) {
          setError('Access denied: only admins and analysts can view system settings.');
          return;
        }
        const data = await res.json();
        if (ignore) return;
        if (!res.ok) {
          setError(data.error || 'Could not load the settings.');
        } else {
          if (data.ai_config) setAiConfig({ ...DEFAULT_AI_CONFIG, ...data.ai_config });
          if (data.threat_intel_config) setTiConfig(mergeThreatIntelConfig(data.threat_intel_config));
          if (data.telegram_config) setTgConfig({ ...DEFAULT_TELEGRAM_CONFIG, ...data.telegram_config });
          if (data.notification_channels_config) {
            setNotifConfig(mergeNotificationsConfig(data.notification_channels_config));
          }
        }
      } catch (err) {
        if (!ignore) {
          setError(`Network error: ${err instanceof Error ? err.message : String(err)}`);
        }
      } finally {
        if (!ignore) {
          setLoading(false);
        }
      }
    }
    load();
    return () => {
      ignore = true;
    };
  }, []);

  const updateAi = (updater: (prev: AiConfig) => AiConfig) => {
    if (readOnly) return;
    setAiConfig((prev) => updater(prev));
    setHasUnsavedChanges(true);
  };

  const savedKeys = aiConfig.saved_api_keys || [];

  const resolveAvailableModels = (slot: 'primary' | 'fallback'): DiscoveredAiModel[] => {
    const live = slotModels[slot];
    if (live.length > 0) return live;
    const savedId = slot === 'primary' ? aiConfig.primary_saved_key_id : aiConfig.fallback_saved_key_id;
    const matched = savedKeys.find((k) => k.id === savedId);
    if (matched?.models && matched.models.length > 0) return matched.models;
    const prov = slot === 'primary' ? aiConfig.provider : aiConfig.fallback_provider;
    const sameProv = savedKeys.find((k) => k.provider === prov && k.models && k.models.length > 0);
    return sameProv?.models || [];
  };

  const fetchModelsFromServer = async (params: {
    keyTag: string;
    provider: string;
    api_key?: string;
    base_url?: string;
    saved_key_id?: string;
    slot?: 'primary' | 'fallback';
  }): Promise<{ ok: boolean; models: DiscoveredAiModel[]; statusText: string }> => {
    setLoadingModelsKey(params.keyTag);
    try {
      const res = await fetch('/api/settings/ai/models', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          provider: params.provider,
          api_key: cleanSecretInput(params.api_key),
          base_url: params.base_url,
          saved_key_id: params.saved_key_id,
          slot: params.slot,
        }),
      });
      const data = await res.json();
      if (!res.ok || !data.success) {
        return { ok: false, models: [], statusText: data.error || 'Could not load models' };
      }
      const list: DiscoveredAiModel[] = Array.isArray(data.models) ? data.models : [];
      const freeCount = typeof data.free_count === 'number' ? data.free_count : list.filter((m) => m.free).length;
      const summary =
        freeCount > 0
          ? `${list.length} models available (${freeCount} free)`
          : `${list.length} models available`;
      return { ok: true, models: list, statusText: summary };
    } catch (err) {
      return {
        ok: false,
        models: [],
        statusText: `Error: ${err instanceof Error ? err.message : String(err)}`,
      };
    } finally {
      setLoadingModelsKey(null);
    }
  };

  const handleFetchSlotModels = async (slot: 'primary' | 'fallback') => {
    const isPrimary = slot === 'primary';
    const provider = isPrimary ? aiConfig.provider : aiConfig.fallback_provider;
    const apiKey = isPrimary ? aiConfig.api_key : aiConfig.fallback_api_key;
    const baseUrl = isPrimary ? aiConfig.custom_base_url : aiConfig.fallback_base_url;
    const savedId = isPrimary ? aiConfig.primary_saved_key_id : aiConfig.fallback_saved_key_id;

    const result = await fetchModelsFromServer({
      keyTag: slot,
      provider,
      api_key: apiKey,
      base_url: baseUrl,
      saved_key_id: savedId,
      slot,
    });
    setSlotModelsStatus((prev) => ({ ...prev, [slot]: result.statusText }));
    if (result.ok) {
      setSlotModels((prev) => ({ ...prev, [slot]: result.models }));
      if (savedId) {
        const nowIso = new Date().toISOString();
        updateAi((prev) => ({
          ...prev,
          saved_api_keys: (prev.saved_api_keys || []).map((sk) =>
            sk.id === savedId ? { ...sk, models: result.models, models_updated_at: nowIso } : sk
          ),
        }));
      }
    }
  };

  const persistSavedKeys = async (
    nextSavedKeys: SavedAiKeyPayload[],
    options?: {
      extraAiFields?: Partial<AiConfig>;
      successText?: string;
    }
  ): Promise<boolean> => {
    if (readOnly) {
      const msg = 'Only admins can change saved LLM profiles.';
      setSavedKeysFeedback({ tone: 'danger', text: msg });
      setError(msg);
      return false;
    }
    setSavingSavedKeys(true);
    setSavedKeysFeedback(null);
    setError(null);
    try {
      const res = await fetch('/api/settings/threat-intel', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          ai_config: {
            saved_api_keys: nextSavedKeys,
            ...(options?.extraAiFields || {}),
          },
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.success) {
        const errText = data.error || `Could not save LLM profiles (HTTP ${res.status}).`;
        setSavedKeysFeedback({ tone: 'danger', text: errText });
        setError(errText);
        return false;
      }
      const serverAi = data.settings?.ai_config as AiConfig | undefined;
      setAiConfig((prev) => ({
        ...prev,
        ...(options?.extraAiFields || {}),
        ...(options?.extraAiFields?.primary_saved_key_id && serverAi
          ? { api_key: serverAi.api_key || prev.api_key, has_api_key: serverAi.has_api_key ?? prev.has_api_key }
          : {}),
        ...(options?.extraAiFields?.fallback_saved_key_id && serverAi
          ? {
              fallback_api_key: serverAi.fallback_api_key || prev.fallback_api_key,
              has_fallback_api_key: serverAi.has_fallback_api_key ?? prev.has_fallback_api_key,
            }
          : {}),
        saved_api_keys: Array.isArray(serverAi?.saved_api_keys) ? serverAi.saved_api_keys : nextSavedKeys,
      }));
      if (options?.successText) {
        setSavedKeysFeedback({ tone: 'success', text: options.successText });
      }
      onSaved?.();
      return true;
    } catch (err) {
      const errText = `Could not save LLM profiles: ${err instanceof Error ? err.message : String(err)}`;
      setSavedKeysFeedback({ tone: 'danger', text: errText });
      setError(errText);
      return false;
    } finally {
      setSavingSavedKeys(false);
    }
  };

  const handleFetchSavedKeyModels = async (saved: SavedAiKey) => {
    const result = await fetchModelsFromServer({
      keyTag: `saved:${saved.id}`,
      provider: saved.provider,
      api_key: saved.api_key,
      base_url: saved.base_url,
      saved_key_id: saved.id,
    });
    if (!result.ok) {
      setSavedKeysFeedback({ tone: 'danger', text: result.statusText });
      setError(result.statusText);
      return;
    }
    const nowIso = new Date().toISOString();
    const nextSavedKeys = savedKeys.map((sk) =>
      sk.id === saved.id ? { ...sk, models: result.models, models_updated_at: nowIso } : sk
    );
    await persistSavedKeys(nextSavedKeys, {
      successText: `Loaded and saved ${result.statusText} for '${saved.name}'.`,
    });
  };

  const handleTestSavedKey = async (saved: SavedAiKey) => {
    setSavedKeyTests((prev) => ({ ...prev, [saved.id]: { loading: true } }));
    try {
      const res = await fetch('/api/settings/ai/test', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          target: 'primary',
          provider: saved.provider,
          model: saved.model,
          prompt: 'Reply with one word only: OK',
          api_key: cleanSecretInput(saved.api_key),
          base_url: saved.base_url || '',
          saved_key_id: saved.id,
          temperature: 0,
          max_tokens: 512,
          system_instruction: 'You are a diagnostic endpoint. Reply with one word only: OK',
        }),
      });
      const data = (await res.json()) as {
        success?: boolean;
        response?: string;
        latency_ms?: number;
        error?: string;
      };
      setSavedKeyTests((prev) => ({
        ...prev,
        [saved.id]: {
          loading: false,
          success: Boolean(res.ok && data.success),
          response: data.response,
          latency_ms: data.latency_ms,
          error: data.error || (!res.ok ? `HTTP ${res.status}` : undefined),
        },
      }));
    } catch (err) {
      setSavedKeyTests((prev) => ({
        ...prev,
        [saved.id]: {
          loading: false,
          success: false,
          error: err instanceof Error ? err.message : 'Could not reach the server',
        },
      }));
    }
  };

  const handleSaveSlotToSavedKeys = async (slot: 'primary' | 'fallback') => {
    if (readOnly) return;
    const isPrimary = slot === 'primary';
    const provider = isPrimary ? aiConfig.provider : aiConfig.fallback_provider;
    const model = isPrimary ? aiConfig.model : aiConfig.fallback_model;
    const apiKey = isPrimary ? aiConfig.api_key : aiConfig.fallback_api_key;
    const hasKey = isPrimary ? aiConfig.has_api_key : aiConfig.has_fallback_api_key;
    const baseUrl = isPrimary ? aiConfig.custom_base_url : aiConfig.fallback_base_url;
    const meta = getProviderMeta(provider);
    const id = `key_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`;
    const models = resolveAvailableModels(slot);
    const isMaskedOrEmpty = !apiKey || !apiKey.trim() || apiKey.includes('•');
    const entry: SavedAiKeyPayload = {
      id,
      name: `${meta.shortLabel} (${model || meta.defaultModel})`,
      provider,
      model: model || meta.defaultModel,
      base_url: baseUrl || '',
      api_key: isMaskedOrEmpty ? '' : apiKey.trim(),
      ...(isMaskedOrEmpty ? { copy_from_slot: slot } : {}),
      has_api_key: Boolean(hasKey || !isMaskedOrEmpty),
      models,
      models_updated_at: models.length > 0 ? new Date().toISOString() : '',
    };
    const nextSavedKeys: SavedAiKeyPayload[] = [...savedKeys, entry];
    const extraAiFields: Partial<AiConfig> = isPrimary
      ? { primary_saved_key_id: id }
      : { fallback_saved_key_id: id };
    await persistSavedKeys(nextSavedKeys, {
      extraAiFields,
      successText: `Profile '${entry.name}' saved.`,
    });
  };

  const resetSavedKeyForm = () => {
    setEditingSavedKeyId(null);
    setNewSavedKey({
      name: '',
      provider: 'experiential',
      model: 'gpt-6-luna:free',
      api_key: '',
      base_url: '',
      models: [],
    });
    setNewSavedModelsStatus(null);
    setShowNewSavedKey(false);
  };

  const openEditSavedKey = (sk: SavedAiKey) => {
    if (readOnly) return;
    if (editingSavedKeyId === sk.id && showAddSavedKey) {
      resetSavedKeyForm();
      setShowAddSavedKey(false);
      return;
    }
    setEditingSavedKeyId(sk.id);
    setNewSavedKey({
      name: sk.name || '',
      provider: sk.provider || 'custom',
      model: sk.model || getProviderMeta(sk.provider).defaultModel,
      api_key: '',
      base_url: sk.base_url || '',
      models: sk.models || [],
    });
    setShowNewSavedKey(false);
    setNewSavedModelsStatus(
      sk.models && sk.models.length > 0 ? `${sk.models.length} saved models` : null
    );
    setSavedKeysFeedback(null);
    setShowAddSavedKey(true);
  };

  const buildUpdatedSavedEntry = (existing: SavedAiKey): { nextEntry: SavedAiKey; extraAiFields: Partial<AiConfig> } => {
    const meta = getProviderMeta(newSavedKey.provider);
    const trimmedKey = newSavedKey.api_key.trim();
    const trimmedBase = newSavedKey.base_url.trim();
    const resolvedModel = newSavedKey.model.trim() || meta.defaultModel;
    const resolvedName = newSavedKey.name.trim() || `${meta.shortLabel} (${resolvedModel})`;
    const nextEntry: SavedAiKey = {
      ...existing,
      name: resolvedName,
      provider: newSavedKey.provider,
      model: resolvedModel,
      base_url: trimmedBase,
      api_key: trimmedKey || existing.api_key || '',
      has_api_key: Boolean(trimmedKey || existing.has_api_key || (existing.api_key && existing.api_key.trim())),
      models: newSavedKey.models,
      models_updated_at: newSavedKey.models.length > 0 ? new Date().toISOString() : existing.models_updated_at || '',
    };
    const extraAiFields: Partial<AiConfig> = {
      ...(aiConfig.primary_saved_key_id === existing.id
        ? {
            provider: nextEntry.provider,
            model: nextEntry.model,
            custom_base_url: nextEntry.base_url || '',
            primary_saved_key_id: existing.id,
          }
        : {}),
      ...(aiConfig.fallback_saved_key_id === existing.id
        ? {
            fallback_provider: nextEntry.provider,
            fallback_model: nextEntry.model,
            fallback_base_url: nextEntry.base_url || '',
            fallback_saved_key_id: existing.id,
          }
        : {}),
    };
    return { nextEntry, extraAiFields };
  };

  const handleSaveSavedKeyForm = async () => {
    const meta = getProviderMeta(newSavedKey.provider);
    const trimmedKey = newSavedKey.api_key.trim();
    const trimmedBase = newSavedKey.base_url.trim();
    const resolvedModel = newSavedKey.model.trim() || meta.defaultModel;
    const resolvedName = newSavedKey.name.trim() || `${meta.shortLabel} (${resolvedModel})`;

    if (editingSavedKeyId) {
      const existing = savedKeys.find((item) => item.id === editingSavedKeyId);
      if (!existing) {
        setSavedKeysFeedback({ tone: 'danger', text: 'The API key profile you are editing was not found.' });
        return;
      }
      const { nextEntry, extraAiFields } = buildUpdatedSavedEntry(existing);
      const nextSavedKeys = savedKeys.map((item) => (item.id === editingSavedKeyId ? nextEntry : item));
      const ok = await persistSavedKeys(nextSavedKeys, {
        extraAiFields,
        successText: `Profile '${nextEntry.name}' updated.`,
      });
      if (!ok) return;
      resetSavedKeyForm();
      setShowAddSavedKey(false);
      return;
    }

    if (!trimmedKey && newSavedKey.provider !== 'custom') {
      const msg = 'Enter an API key before saving a new profile.';
      setSavedKeysFeedback({ tone: 'danger', text: msg });
      setError(msg);
      return;
    }
    const id = `key_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`;
    const entry: SavedAiKey = {
      id,
      name: resolvedName,
      provider: newSavedKey.provider,
      model: resolvedModel,
      base_url: trimmedBase,
      api_key: trimmedKey,
      has_api_key: Boolean(trimmedKey),
      models: newSavedKey.models,
      models_updated_at: newSavedKey.models.length > 0 ? new Date().toISOString() : '',
    };
    const ok = await persistSavedKeys([...savedKeys, entry], {
      successText: `API key '${entry.name}' saved on the server.`,
    });
    if (!ok) return;
    resetSavedKeyForm();
    setShowAddSavedKey(false);
  };

  const handleUpdateSavedKeyModel = async (sk: SavedAiKey, nextModel: string) => {
    if (readOnly) return;
    const nextSavedKeys = savedKeys.map((item) => (item.id === sk.id ? { ...item, model: nextModel } : item));
    const extraAiFields: Partial<AiConfig> = {
      ...(aiConfig.primary_saved_key_id === sk.id ? { model: nextModel, primary_saved_key_id: sk.id } : {}),
      ...(aiConfig.fallback_saved_key_id === sk.id ? { fallback_model: nextModel, fallback_saved_key_id: sk.id } : {}),
    };
    await persistSavedKeys(nextSavedKeys, {
      extraAiFields,
      successText: `Model for '${sk.name}' changed to '${nextModel}'.`,
    });
  };

  const executeDeleteSavedKey = async () => {
    if (readOnly || !deleteTargetSavedKey) return;
    const sk = deleteTargetSavedKey;
    const nextSavedKeys = savedKeys.filter((item) => item.id !== sk.id);
    const extraAiFields: Partial<AiConfig> = {
      ...(aiConfig.primary_saved_key_id === sk.id ? { primary_saved_key_id: '' } : {}),
      ...(aiConfig.fallback_saved_key_id === sk.id ? { fallback_saved_key_id: '' } : {}),
    };
    const ok = await persistSavedKeys(nextSavedKeys, {
      extraAiFields,
      successText: `LLM profile '${sk.name}' deleted.`,
    });
    if (ok) {
      if (editingSavedKeyId === sk.id) {
        resetSavedKeyForm();
        setShowAddSavedKey(false);
      }
      setDeleteTargetSavedKey(null);
    }
  };

  const handleSwitchToSavedKey = async (slot: 'primary' | 'fallback', savedId: string) => {
    if (readOnly) return;
    const found = savedKeys.find((k) => k.id === savedId);
    if (!found) return;
    const prevAi = aiConfig;
    const prevSlotModels = slotModels;
    const prevSlotModelsStatus = slotModelsStatus;

    const nextAi = applySavedKeyToSlot(aiConfig, slot, found);
    setAiConfig(nextAi);
    if (found.models && found.models.length > 0) {
      setSlotModels((prev) => ({ ...prev, [slot]: found.models || [] }));
      const freeCount = found.models.filter((m) => m.free).length;
      setSlotModelsStatus((prev) => ({
        ...prev,
        [slot]:
          freeCount > 0
            ? `${found.models?.length} models available (${freeCount} free)`
            : `${found.models?.length} models available`,
      }));
    } else {
      setSlotModels((prev) => ({ ...prev, [slot]: [] }));
      setSlotModelsStatus((prev) => ({ ...prev, [slot]: null }));
    }
    const extraAiFields: Partial<AiConfig> =
      slot === 'primary'
        ? {
            provider: nextAi.provider,
            model: nextAi.model,
            custom_base_url: nextAi.custom_base_url,
            primary_saved_key_id: nextAi.primary_saved_key_id,
          }
        : {
            fallback_enabled: nextAi.fallback_enabled,
            fallback_provider: nextAi.fallback_provider,
            fallback_model: nextAi.fallback_model,
            fallback_base_url: nextAi.fallback_base_url,
            fallback_saved_key_id: nextAi.fallback_saved_key_id,
          };
    const ok = await persistSavedKeys(savedKeys, {
      extraAiFields,
      successText: `Profile '${found.name}' is now the ${slot === 'primary' ? 'primary' : 'fallback'}.`,
    });
    if (!ok) {
      setAiConfig(prevAi);
      setSlotModels(prevSlotModels);
      setSlotModelsStatus(prevSlotModelsStatus);
    }
  };

  const handleSaveAll = async (e: React.FormEvent) => {
    e.preventDefault();
    if (readOnly) {
      setError('Only admins can change system settings.');
      return;
    }

    const vtHigh = tiConfig.sources.virustotal.min_engines_high ?? 2;
    const vtCritical = tiConfig.sources.virustotal.min_engines_critical ?? 10;
    if (vtCritical < vtHigh) {
      setError(`The VirusTotal CRITICAL threshold (${vtCritical}) must be at least the HIGH threshold (${vtHigh}).`);
      setActiveSubTab('threat-intel');
      return;
    }

    const parsedMaxTokens = maxTokensDraft !== null ? parseInt(maxTokensDraft, 10) : aiConfig.max_tokens;
    const normalizedMaxTokens = Number.isNaN(parsedMaxTokens)
      ? 1500
      : Math.min(4096, Math.max(200, parsedMaxTokens));
    const normalizedAiConfig: AiConfig = {
      ...aiConfig,
      max_tokens: normalizedMaxTokens,
    };
    setMaxTokensDraft(null);

    setSaving(true);
    setError(null);
    try {
      const res = await fetch('/api/settings/threat-intel', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          ai_config: normalizedAiConfig,
          threat_intel_config: tiConfig,
          telegram_config: tgConfig,
          notification_channels_config: notifConfig,
        }),
      });
      const data = await res.json();
      if (!res.ok || !data.success) {
        setError(data.error || 'Could not save the settings.');
        setSaving(false);
        return;
      }
      setSuccessMsg('AI, threat intel, Telegram, and alert channel settings saved.');
      setHasUnsavedChanges(false);
      setTimeout(() => setSuccessMsg(null), 5000);
      if (data.settings?.ai_config) setAiConfig({ ...DEFAULT_AI_CONFIG, ...data.settings.ai_config });
      if (data.settings?.threat_intel_config) setTiConfig(mergeThreatIntelConfig(data.settings.threat_intel_config));
      if (data.settings?.telegram_config) setTgConfig({ ...DEFAULT_TELEGRAM_CONFIG, ...data.settings.telegram_config });
      if (data.settings?.notification_channels_config) {
        setNotifConfig(mergeNotificationsConfig(data.settings.notification_channels_config));
      }
      onSaved?.();
    } catch (err) {
      setError(`Could not save: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setSaving(false);
    }
  };

  const handleRunAiTest = async (target: 'primary' | 'fallback' | 'auto' = 'primary') => {
    setIsTestingAi(true);
    setTestResult(null);
    try {
      const res = await fetch('/api/settings/ai/test', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          target,
          provider: aiConfig.provider,
          model: aiConfig.model,
          prompt: testPrompt,
          api_key: cleanSecretInput(aiConfig.api_key),
          base_url: aiConfig.custom_base_url,
          saved_key_id: aiConfig.primary_saved_key_id,
          temperature: aiConfig.temperature,
          max_tokens: aiConfig.max_tokens,
          system_instruction: aiConfig.system_instruction,
          fallback: {
            enabled: aiConfig.fallback_enabled,
            provider: aiConfig.fallback_provider,
            model: aiConfig.fallback_model,
            api_key: cleanSecretInput(aiConfig.fallback_api_key),
            base_url: aiConfig.fallback_base_url,
            saved_key_id: aiConfig.fallback_saved_key_id,
          },
        }),
      });
      const data = await res.json();
      setTestResult(data);
    } catch (err) {
      setTestResult({
        success: false,
        error: `Could not call the test endpoint: ${err instanceof Error ? err.message : String(err)}`,
      });
    } finally {
      setIsTestingAi(false);
    }
  };

  if (loading) {
    return (
      <WuiPanel>
        <div className="py-6 flex items-center justify-center gap-2 text-[#535966]">
          <WuiIcon type="refresh" size="m" className="animate-spin text-[#006BB4]" />
          <span>Loading settings...</span>
        </div>
      </WuiPanel>
    );
  }

  return (
    <form onSubmit={handleSaveAll} className="space-y-4">
      {readOnly && (
        <WuiCallOut tone="primary" title="Mode Read-Only">
          You can view the AI, threat intel and Telegram settings and run an AI test. Ask an administrator to change them.
        </WuiCallOut>
      )}
      {error && <WuiCallOut tone="danger">{error}</WuiCallOut>}
      {successMsg && <WuiCallOut tone="success">{successMsg}</WuiCallOut>}
      {hasUnsavedChanges && !readOnly && (
        <WuiCallOut tone="warning">
          You have unsaved changes. Click Save changes at the top right to apply them to the server and str8-flow.
        </WuiCallOut>
      )}

      <WuiPageHeader
        title="AI and threat intelligence settings"
        description="Set the primary and fallback LLM, API key profiles, threat intel rules and Telegram approvals. No server restart needed."
        actions={
          !readOnly && (
            <button
              type="submit"
              disabled={saving}
              className="h-8 px-3.5 bg-[#006BB4] hover:bg-[#00538C] text-white rounded-[4px] text-[12px] font-medium flex items-center gap-1.5 transition-colors cursor-pointer disabled:opacity-50"
            >
              {saving ? <WuiIcon type="refresh" size="s" className="animate-spin" /> : <WuiIcon type="save" size="s" />}
              <span>Save changes</span>
            </button>
          )
        }
      />

      {/* Sub-tabs konsolidasi */}
      <div className="flex flex-wrap items-center gap-2 border-b border-[#D3DAE6] pb-2">
        {(
          [
            { id: 'llm', label: 'LLM Engine', icon: 'machineLearningApp' },
            { id: 'threat-intel', label: 'Threat Intel Feeds', icon: 'globe' },
            { id: 'telegram', label: 'Telegram HITL', icon: 'bell' },
            { id: 'channels', label: 'Alert Channels', icon: 'securitySignalDetected' },
          ] as const
        ).map((tab) => {
          const active = activeSubTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => setActiveSubTab(tab.id)}
              className={`h-8 px-3 rounded-[4px] border text-[12px] font-medium inline-flex items-center gap-1.5 transition-colors cursor-pointer ${
                active
                  ? 'bg-[#006BB4] text-white border-[#006BB4]'
                  : 'bg-white text-[#535966] border-[#D3DAE6] hover:bg-[#FAFBFD] hover:text-[#1A1C21]'
              }`}
            >
              <WuiIcon type={tab.icon} size="s" className={active ? 'text-white' : 'text-[#535966]'} />
              <span>{tab.label}</span>
            </button>
          );
        })}
      </div>

      {activeSubTab === 'llm' && (
      <WuiPanel
        title="AI Reasoning Engine (Large Language Model)"
        subtitle="Incident summaries, recommended actions and automatic triage."
        right={
          <label className="flex items-center gap-2 cursor-pointer">
            <input
              type="checkbox"
              checked={aiConfig.enabled}
              disabled={readOnly}
              onChange={(e) => updateAi((prev) => ({ ...prev, enabled: e.target.checked }))}
              className="rounded-[2px] text-[#006BB4] focus:ring-0"
            />
            <span className="text-[12px] font-semibold text-[#1A1C21]">Enrichment on</span>
          </label>
        }
        bodyClassName="p-4 space-y-4"
      >

        <ProviderConfigFields
          title="Primary LLM"
          subtitle="Called first when an incident needs a written analysis and recommended actions."
          provider={aiConfig.provider}
          model={aiConfig.model}
          apiKey={aiConfig.api_key}
          hasApiKey={aiConfig.has_api_key}
          baseUrl={aiConfig.custom_base_url}
          showKey={showAiKey}
          readOnly={readOnly}
          savedKeys={savedKeys}
          selectedSavedKeyId={aiConfig.primary_saved_key_id}
          availableModels={resolveAvailableModels('primary')}
          loadingModels={loadingModelsKey === 'primary'}
          modelsStatus={slotModelsStatus.primary}
          onToggleShowKey={() => setShowAiKey(!showAiKey)}
          onProviderChange={(nextProvider, defaultModel) => {
            setSlotModels((prev) => ({ ...prev, primary: [] }));
            setSlotModelsStatus((prev) => ({ ...prev, primary: null }));
            updateAi((prev) => ({
              ...prev,
              provider: nextProvider,
              model: defaultModel,
              primary_saved_key_id: '',
              clear_api_key: false,
            }));
          }}
          onModelChange={(nextModel) => updateAi((prev) => ({ ...prev, model: nextModel }))}
          onApiKeyChange={(nextKey) =>
            updateAi((prev) => ({ ...prev, api_key: nextKey, primary_saved_key_id: '', clear_api_key: false }))
          }
          onClearApiKey={() =>
            updateAi((prev) => ({
              ...prev,
              api_key: '',
              has_api_key: false,
              primary_saved_key_id: '',
              clear_api_key: true,
            }))
          }
          onBaseUrlChange={(nextUrl) => updateAi((prev) => ({ ...prev, custom_base_url: nextUrl }))}
          onSelectSavedKey={(savedId) => handleSwitchToSavedKey('primary', savedId)}
          onFetchModels={() => handleFetchSlotModels('primary')}
          onSaveCurrentToSavedKeys={() => handleSaveSlotToSavedKeys('primary')}
        />

        {/* Fallback AI Engine */}
        <div className="space-y-2">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 text-[12px] font-semibold text-[#1A1C21]">
              <WuiIcon type="bolt" size="s" className="text-[#006BB4]" />
              <span>Automatic fallback (if the primary fails, times out or is rate-limited)</span>
            </div>
            <label className="flex items-center gap-2 cursor-pointer text-[12px]">
              <input
                type="checkbox"
                checked={aiConfig.fallback_enabled}
                disabled={readOnly}
                onChange={(e) => updateAi((prev) => ({ ...prev, fallback_enabled: e.target.checked }))}
                className="rounded text-[#006BB4] focus:ring-0"
              />
              <span className="font-medium text-[#1A1C21]">Use a fallback</span>
            </label>
          </div>

          {aiConfig.fallback_enabled && (
            <ProviderConfigFields
              title="Fallback LLM"
              subtitle="Takes over automatically when the primary provider has a problem."
              provider={aiConfig.fallback_provider}
              model={aiConfig.fallback_model}
              apiKey={aiConfig.fallback_api_key}
              hasApiKey={aiConfig.has_fallback_api_key}
              baseUrl={aiConfig.fallback_base_url}
              showKey={showFallbackKey}
              readOnly={readOnly}
              savedKeys={savedKeys}
              selectedSavedKeyId={aiConfig.fallback_saved_key_id}
              availableModels={resolveAvailableModels('fallback')}
              loadingModels={loadingModelsKey === 'fallback'}
              modelsStatus={slotModelsStatus.fallback}
              onToggleShowKey={() => setShowFallbackKey(!showFallbackKey)}
              onProviderChange={(nextProvider, defaultModel) => {
                setSlotModels((prev) => ({ ...prev, fallback: [] }));
                setSlotModelsStatus((prev) => ({ ...prev, fallback: null }));
                updateAi((prev) => ({
                  ...prev,
                  fallback_provider: nextProvider,
                  fallback_model: defaultModel,
                  fallback_saved_key_id: '',
                  clear_fallback_api_key: false,
                }));
              }}
              onModelChange={(nextModel) => updateAi((prev) => ({ ...prev, fallback_model: nextModel }))}
              onApiKeyChange={(nextKey) =>
                updateAi((prev) => ({
                  ...prev,
                  fallback_api_key: nextKey,
                  fallback_saved_key_id: '',
                  clear_fallback_api_key: false,
                }))
              }
              onClearApiKey={() =>
                updateAi((prev) => ({
                  ...prev,
                  fallback_api_key: '',
                  has_fallback_api_key: false,
                  fallback_saved_key_id: '',
                  clear_fallback_api_key: true,
                }))
              }
              onBaseUrlChange={(nextUrl) => updateAi((prev) => ({ ...prev, fallback_base_url: nextUrl }))}
              onSelectSavedKey={(savedId) => handleSwitchToSavedKey('fallback', savedId)}
              onFetchModels={() => handleFetchSlotModels('fallback')}
              onSaveCurrentToSavedKeys={() => handleSaveSlotToSavedKeys('fallback')}
            />
          )}
        </div>

        {/* Saved LLM Profiles & Available Models Manager */}
        <div className="p-4 bg-[#FAFBFD] border border-[#E1E6EB] rounded space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <div className="text-[13px] font-semibold text-[#1A1C21] flex items-center gap-1.5">
                <WuiIcon type="lock" size="s" className="text-[#006BB4]" />
                <span>Saved LLM Profiles ({savedKeys.length})</span>
              </div>
              <div className="text-[11px] text-[#5A626F]">
                Save several LLM provider profiles, with the models each key offers, to switch the primary or fallback quickly.
              </div>
            </div>
            {!readOnly && (
              <button
                type="button"
                onClick={() => {
                  if (showAddSavedKey) {
                    resetSavedKeyForm();
                    setShowAddSavedKey(false);
                  } else {
                    resetSavedKeyForm();
                    setShowAddSavedKey(true);
                  }
                }}
                className="h-7 px-2.5 bg-white hover:bg-[#F5F7FA] text-[#006BB4] border border-[#D3DAE6] rounded-[4px] text-[11px] font-medium flex items-center gap-1 cursor-pointer"
              >
                <WuiIcon type={showAddSavedKey ? 'cross' : 'plus'} size="xs" />
                <span>{showAddSavedKey ? 'Close form' : 'Add profile'}</span>
              </button>
            )}
          </div>

          {savedKeysFeedback && <WuiCallOut tone={savedKeysFeedback.tone}>{savedKeysFeedback.text}</WuiCallOut>}

          {!readOnly && showAddSavedKey && (
            <div className="p-3 bg-white border border-[#D3DAE6] rounded-[4px] space-y-3 text-[12px]">
              {editingSavedKeyId && (
                <div className="flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-[#E9EDF3]">
                  <div className="text-[12px] font-semibold text-[#006BB4] flex items-center gap-1.5">
                    <WuiIcon type="pencil" size="xs" />
                    <span>Edit LLM profile: {newSavedKey.name || editingSavedKeyId}</span>
                  </div>
                  <button
                    type="button"
                    onClick={() => {
                      resetSavedKeyForm();
                      setShowAddSavedKey(false);
                    }}
                    className="text-[11px] text-[#535966] hover:text-[#1A1C21] hover:underline cursor-pointer"
                  >
                    Cancel edit
                  </button>
                </div>
              )}
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3">
                <div>
                  <label className="block text-[#1A1C21] font-medium mb-1">Profile name</label>
                  <input
                    type="text"
                    value={newSavedKey.name}
                    onChange={(e) => setNewSavedKey({ ...newSavedKey, name: e.target.value })}
                    placeholder="Experiential Labs Free"
                    className="w-full px-2.5 py-1.5 border border-[#D3DAE6] rounded outline-none focus:border-[#006BB4]"
                  />
                </div>
                <div>
                  <label className="block text-[#1A1C21] font-medium mb-1">Provider Platform</label>
                  <select
                    value={newSavedKey.provider}
                    onChange={(e) => {
                      const nextProvider = e.target.value;
                      const nextMeta = getProviderMeta(nextProvider);
                      const providerChanged = nextProvider !== newSavedKey.provider;
                      setNewSavedKey({
                        ...newSavedKey,
                        provider: nextProvider,
                        model: providerChanged ? nextMeta.defaultModel : newSavedKey.model,
                        models: providerChanged ? [] : newSavedKey.models,
                      });
                      if (providerChanged) setNewSavedModelsStatus(null);
                    }}
                    className="w-full px-2.5 py-1.5 border border-[#D3DAE6] rounded outline-none focus:border-[#006BB4] bg-white"
                  >
                    {AI_PROVIDERS.map((p) => (
                      <option key={p.id} value={p.id}>
                        {p.label}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block text-[#1A1C21] font-medium mb-1">
                    {editingSavedKeyId ? 'New API key (optional)' : 'API Key'}
                  </label>
                  <div className="relative">
                    <input
                      type={showNewSavedKey ? 'text' : 'password'}
                      value={newSavedKey.api_key}
                      onChange={(e) => setNewSavedKey({ ...newSavedKey, api_key: e.target.value })}
                      placeholder={
                        editingSavedKeyId
                          ? 'Leave empty to use the saved key'
                          : getProviderMeta(newSavedKey.provider).keyLabel
                      }
                      className="w-full pl-2.5 pr-8 py-1.5 border border-[#D3DAE6] rounded outline-none focus:border-[#006BB4] font-mono text-[12px]"
                    />
                    <button
                      type="button"
                      onClick={() => setShowNewSavedKey(!showNewSavedKey)}
                      aria-label={showNewSavedKey ? 'Hide the profile API key' : 'Show the profile API key'}
                      className="absolute right-2 top-1/2 -translate-y-1/2 text-[#8A94A6] hover:text-[#1A1C21] cursor-pointer"
                    >
                      {showNewSavedKey ? <WuiIcon type="eyeClosed" size="s" /> : <WuiIcon type="eye" size="s" />}
                    </button>
                  </div>
                </div>
                <div>
                  <div className="flex items-center justify-between mb-1">
                    <label className="block text-[#1A1C21] font-medium">Model Default</label>
                    <button
                      type="button"
                      disabled={loadingModelsKey === 'new_saved'}
                      onClick={async () => {
                        if (editingSavedKeyId && !newSavedKey.api_key.trim()) {
                          const existing = savedKeys.find((item) => item.id === editingSavedKeyId);
                          if (existing && newSavedKey.base_url.trim() !== (existing.base_url || '').trim()) {
                            const { nextEntry, extraAiFields } = buildUpdatedSavedEntry(existing);
                            const nextSavedKeys = savedKeys.map((item) =>
                              item.id === editingSavedKeyId ? nextEntry : item
                            );
                            const saved = await persistSavedKeys(nextSavedKeys, { extraAiFields });
                            if (!saved) return;
                          }
                        }
                        const res = await fetchModelsFromServer({
                          keyTag: 'new_saved',
                          provider: newSavedKey.provider,
                          api_key: newSavedKey.api_key,
                          base_url: newSavedKey.base_url,
                          saved_key_id: editingSavedKeyId ?? undefined,
                        });
                        setNewSavedModelsStatus(res.statusText);
                        if (res.ok) {
                          const firstChat = res.models.find((m) => m.chat_supported !== false);
                          setNewSavedKey((prev) => ({
                            ...prev,
                            models: res.models,
                            model: prev.model || firstChat?.id || '',
                          }));
                        }
                      }}
                      className="text-[11px] text-[#006BB4] hover:underline flex items-center gap-1 cursor-pointer disabled:opacity-50"
                    >
                      <WuiIcon type="refresh" size="xs" className={loadingModelsKey === 'new_saved' ? 'animate-spin' : ''} />
                      <span>Check models</span>
                    </button>
                  </div>
                  <div className="flex gap-1.5">
                    <input
                      type="text"
                      value={newSavedKey.model}
                      onChange={(e) => setNewSavedKey({ ...newSavedKey, model: e.target.value })}
                      className="w-full px-2.5 py-1.5 border border-[#D3DAE6] rounded outline-none focus:border-[#006BB4] font-mono text-[12px]"
                    />
                    {newSavedKey.models.length > 0 && (
                      <select
                        value=""
                        onChange={(e) => {
                          if (e.target.value) setNewSavedKey({ ...newSavedKey, model: e.target.value });
                        }}
                        aria-label="Choose a model from this key"
                        className="px-2 py-1.5 border border-[#D3DAE6] rounded text-[11px] bg-white max-w-[140px]"
                      >
                        <option value="" disabled>
                          Choose ({newSavedKey.models.length})
                        </option>
                        {newSavedKey.models.map((m) => (
                          <option key={m.id} value={m.id} disabled={m.chat_supported === false}>
                            {m.label || m.id}
                          </option>
                        ))}
                      </select>
                    )}
                  </div>
                  {newSavedModelsStatus && (
                    <div className="text-[11px] text-[#535966] mt-1 font-mono">{newSavedModelsStatus}</div>
                  )}
                </div>
              </div>
              {getProviderMeta(newSavedKey.provider).supportsBaseUrl && (
                <div>
                  <label className="block text-[#1A1C21] font-medium mb-1">
                    Base API / URL Endpoint ({newSavedKey.provider === 'custom' ? 'Required for a custom endpoint' : 'Optional / proxy'})
                  </label>
                  <input
                    type="text"
                    value={newSavedKey.base_url}
                    onChange={(e) => setNewSavedKey({ ...newSavedKey, base_url: e.target.value })}
                    placeholder={getProviderMeta(newSavedKey.provider).baseUrlPlaceholder}
                    className="w-full px-2.5 py-1.5 border border-[#D3DAE6] rounded outline-none focus:border-[#006BB4] font-mono text-[12px]"
                  />
                </div>
              )}
              <div className="flex justify-end gap-2">
                {editingSavedKeyId && (
                  <button
                    type="button"
                    disabled={savingSavedKeys}
                    onClick={() => {
                      resetSavedKeyForm();
                      setShowAddSavedKey(false);
                    }}
                    className="h-7 px-3 bg-white hover:bg-[#F5F7FA] text-[#535966] border border-[#D3DAE6] rounded-[4px] text-[11px] font-medium cursor-pointer disabled:opacity-50"
                  >
                    Cancel
                  </button>
                )}
                <button
                  type="button"
                  disabled={savingSavedKeys}
                  onClick={handleSaveSavedKeyForm}
                  className="h-7 px-3 bg-[#006BB4] hover:bg-[#00538C] text-white rounded-[4px] text-[11px] font-medium cursor-pointer disabled:opacity-50"
                >
                  {savingSavedKeys ? 'Saving...' : editingSavedKeyId ? 'Save changes' : 'Save profile'}
                </button>
              </div>
            </div>
          )}

          {savedKeys.length === 0 ? (
            <div className="text-[12px] text-[#69707D] py-2">
              No saved LLM profiles yet.{!readOnly ? ' Click "Add profile", or "Save to profiles" in the primary or fallback panel above.' : ''}
            </div>
          ) : (
            <div className="overflow-x-auto border border-[#E1E6EB] rounded-[4px] bg-white">
              <table className="w-full text-left border-collapse text-[12px]">
                <thead>
                  <tr className="border-b border-[#E1E6EB] bg-[#FAFBFD] text-[#535966] text-[11px]">
                    <th className="py-2 px-3 font-semibold">Profile</th>
                    <th className="py-2 px-3 font-semibold">Provider</th>
                    <th className="py-2 px-3 font-semibold">API Key</th>
                    <th className="py-2 px-3 font-semibold">Active model and available models</th>
                    <th className="py-2 px-3 font-semibold text-right">{readOnly ? 'Test' : 'Switch / actions'}</th>
                  </tr>
                </thead>
                <tbody>
                  {savedKeys.map((sk) => {
                    const isPrimaryActive = aiConfig.primary_saved_key_id === sk.id;
                    const isFallbackActive = aiConfig.fallback_saved_key_id === sk.id;
                    const models = sk.models || [];
                    const freeCount = models.filter((m) => m.free).length;
                    const loadingThis = loadingModelsKey === `saved:${sk.id}`;
                    const testThis = savedKeyTests[sk.id];
                    const testingThis = Boolean(testThis?.loading);
                    const testResp = (testThis?.response || '').trim();
                    const isOkReply = /\bok\b/i.test(testResp);
                    const isEditing = !readOnly && editingSavedKeyId === sk.id && showAddSavedKey;
                    return (
                      <tr
                        key={sk.id}
                        onClick={readOnly ? undefined : () => openEditSavedKey(sk)}
                        title={readOnly ? undefined : 'Click the row to edit the profile or base URL'}
                        className={`border-b border-[#F0F2F5] last:border-b-0 transition-colors ${
                          readOnly
                            ? 'hover:bg-[#FAFBFD]'
                            : isEditing
                              ? 'bg-[#EBF5FB]/70 cursor-pointer'
                              : 'hover:bg-[#FAFBFD] cursor-pointer'
                        }`}
                      >
                        <td className="py-2 px-3 font-medium text-[#1A1C21]">
                          <div className="flex items-center gap-1.5">
                            <span>{sk.name}</span>
                            {isEditing && (
                              <span className="text-[10px] font-mono px-1.5 py-0 rounded bg-[#006BB4] text-white">
                                EDIT
                              </span>
                            )}
                          </div>
                          {(isPrimaryActive || isFallbackActive) && (
                            <div className="text-[10px] font-mono text-[#017D73] mt-0.5">
                              {isPrimaryActive && isFallbackActive
                                ? 'ACTIVE: PRIMARY + FALLBACK'
                                : isPrimaryActive
                                  ? 'ACTIVE: PRIMARY'
                                  : 'ACTIVE: FALLBACK'}
                            </div>
                          )}
                        </td>
                        <td className="py-2 px-3 text-[#535966]">
                          <div>{getProviderMeta(sk.provider).shortLabel}</div>
                          {getProviderMeta(sk.provider).supportsBaseUrl && (
                            <div
                              className={`text-[10px] font-mono truncate max-w-[210px] mt-0.5 ${
                                sk.base_url ? 'text-[#535966]' : 'text-[#B25E09]'
                              }`}
                              title={sk.base_url || 'No base URL set'}
                            >
                              {sk.base_url || 'No base URL set'}
                            </div>
                          )}
                        </td>
                        <td className="py-2 px-3 font-mono text-[11px] text-[#535966]">
                          {sk.api_key_masked || (sk.api_key && !sk.api_key.includes('•') ? `${sk.api_key.slice(0, 4)}••••••••${sk.api_key.slice(-4)}` : sk.api_key) || '-'}
                        </td>
                        <td className="py-2 px-3">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="font-mono text-[11px] text-[#1A1C21]">{sk.model || '-'}</span>
                            {!readOnly && models.length > 0 && (
                              <select
                                value={sk.model || ''}
                                disabled={savingSavedKeys}
                                onClick={(e) => e.stopPropagation()}
                                onChange={(e) => handleUpdateSavedKeyModel(sk, e.target.value)}
                                aria-label={`Choose a model for ${sk.name}`}
                                className="h-6 px-1.5 border border-[#D3DAE6] rounded-[4px] text-[11px] bg-white font-mono max-w-[230px]"
                              >
                                {!models.some((m) => m.id === sk.model) && sk.model && (
                                  <option value={sk.model}>{sk.model}</option>
                                )}
                                {models.map((m) => (
                                  <option key={m.id} value={m.id} disabled={m.chat_supported === false}>
                                    {m.label || m.id}
                                  </option>
                                ))}
                              </select>
                            )}
                          </div>
                          <div className="text-[10px] text-[#69707D] font-mono mt-0.5">
                            {models.length > 0
                              ? freeCount > 0
                                ? `${models.length} model (${freeCount} free)`
                                : `${models.length} model`
                              : 'Not loaded yet'}
                          </div>
                          {testThis && !testThis.loading && (
                            <div
                              className={`text-[10.5px] font-mono mt-1 whitespace-pre-wrap break-words max-w-[520px] ${
                                testThis.success ? 'text-[#017D73]' : 'text-[#BD271E]'
                              }`}
                            >
                              {testThis.success
                                ? `Test ${isOkReply ? 'OK' : 'succeeded'}${typeof testThis.latency_ms === 'number' ? ` (${testThis.latency_ms}ms)` : ''}: ${testResp}`
                                : `Test failed: ${testThis.error || 'Unknown error'}`}
                            </div>
                          )}
                        </td>
                        <td className="py-2 px-3 text-right" onClick={(e) => e.stopPropagation()}>
                          <div className="inline-flex items-center justify-end gap-1">
                            {!readOnly && (
                              <>
                                <button
                                  type="button"
                                  onClick={() => openEditSavedKey(sk)}
                                  title="Edit profile and base URL"
                                  aria-label={`Edit ${sk.name}`}
                                  className={`w-7 h-7 inline-flex items-center justify-center border rounded-[4px] transition-colors cursor-pointer ${
                                    isEditing
                                      ? 'border-[#006BB4] bg-[#EBF5FB] text-[#006BB4]'
                                      : 'border-[#D3DAE6] bg-white hover:bg-[#F5F7FA] text-[#535966]'
                                  }`}
                                >
                                  <WuiIcon type="pencil" size="s" />
                                </button>
                                <button
                                  type="button"
                                  onClick={() => handleSwitchToSavedKey('primary', sk.id)}
                                  title={isPrimaryActive ? 'Active as primary' : 'Use as primary'}
                                  aria-label={`Use ${sk.name} as primary`}
                                  className={`w-7 h-7 inline-flex items-center justify-center border rounded-[4px] transition-colors cursor-pointer ${
                                    isPrimaryActive
                                      ? 'border-[#006BB4] bg-[#EBF5FB] text-[#006BB4]'
                                      : 'border-[#D3DAE6] bg-white hover:bg-[#F5F7FA] text-[#006BB4]'
                                  }`}
                                >
                                  <WuiIcon type="bolt" size="s" />
                                </button>
                                <button
                                  type="button"
                                  onClick={() => handleSwitchToSavedKey('fallback', sk.id)}
                                  title={isFallbackActive ? 'Active as fallback' : 'Use as fallback'}
                                  aria-label={`Use ${sk.name} as fallback`}
                                  className={`w-7 h-7 inline-flex items-center justify-center border rounded-[4px] transition-colors cursor-pointer ${
                                    isFallbackActive
                                      ? 'border-[#017D73] bg-[#E6F4F3] text-[#017D73]'
                                      : 'border-[#D3DAE6] bg-white hover:bg-[#F5F7FA] text-[#535966]'
                                  }`}
                                >
                                  <WuiIcon type="pulse" size="s" />
                                </button>
                              </>
                            )}
                            <button
                              type="button"
                              disabled={testingThis}
                              onClick={() => handleTestSavedKey(sk)}
                              title="Test the model (checks that it replies OK)"
                              aria-label={`Test model ${sk.name}`}
                              className="w-7 h-7 inline-flex items-center justify-center border border-[#D3DAE6] rounded-[4px] bg-white hover:bg-[#F5F7FA] text-[#017D73] transition-colors cursor-pointer disabled:opacity-50"
                            >
                              <WuiIcon
                                type={testingThis ? 'refresh' : 'play'}
                                size="s"
                                className={testingThis ? 'animate-spin' : ''}
                              />
                            </button>
                            {!readOnly && (
                              <>
                                <button
                                  type="button"
                                  disabled={loadingThis}
                                  onClick={() => handleFetchSavedKeyModels(sk)}
                                  title="Load models"
                                  aria-label={`Load models for ${sk.name}`}
                                  className="w-7 h-7 inline-flex items-center justify-center border border-[#D3DAE6] rounded-[4px] bg-white hover:bg-[#F5F7FA] text-[#535966] transition-colors cursor-pointer disabled:opacity-50"
                                >
                                  <WuiIcon type="refresh" size="s" className={loadingThis ? 'animate-spin' : ''} />
                                </button>
                                <button
                                  type="button"
                                  disabled={savingSavedKeys}
                                  onClick={() => setDeleteTargetSavedKey(sk)}
                                  title="Delete saved LLM profile"
                                  aria-label={`Delete ${sk.name}`}
                                  className="w-7 h-7 inline-flex items-center justify-center border border-[#D3DAE6] rounded-[4px] bg-white hover:bg-[#FDECEB] text-[#BD271E] transition-colors cursor-pointer disabled:opacity-50"
                                >
                                  <WuiIcon type="trash" size="s" />
                                </button>
                              </>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-[13px] pt-1">
          <div>
            <div className="flex items-center justify-between mb-1">
              <label className="text-[#1A1C21] font-medium">Temperature: {aiConfig.temperature}</label>
              <span className="text-[11px] text-[#8A94A6]">Lower = more consistent and factual</span>
            </div>
            <input
              type="range"
              min="0"
              max="1"
              step="0.05"
              disabled={readOnly}
              value={aiConfig.temperature}
              onChange={(e) => updateAi((prev) => ({ ...prev, temperature: parseFloat(e.target.value) }))}
              className="w-full accent-[#006BB4] disabled:opacity-60"
            />
          </div>

          <div>
            <label className="block text-[#1A1C21] font-medium mb-1">Max Output Tokens</label>
            <input
              type="number"
              min="200"
              max="4096"
              step="100"
              disabled={readOnly}
              value={maxTokensDraft ?? String(aiConfig.max_tokens)}
              onChange={(e) => {
                const raw = e.target.value;
                setMaxTokensDraft(raw);
                if (raw.trim() === '') {
                  setHasUnsavedChanges(true);
                  return;
                }
                const parsed = parseInt(raw, 10);
                if (!Number.isNaN(parsed)) {
                  updateAi((prev) => ({ ...prev, max_tokens: parsed }));
                }
              }}
              onBlur={() => {
                if (maxTokensDraft === null) return;
                const parsed = parseInt(maxTokensDraft, 10);
                const clamped = Number.isNaN(parsed)
                  ? 1500
                  : Math.min(4096, Math.max(200, parsed));
                setMaxTokensDraft(null);
                updateAi((prev) => ({ ...prev, max_tokens: clamped }));
              }}
              className="w-full px-3 py-1.5 border border-[#D3DAE6] rounded outline-none focus:border-[#006BB4] text-[12px] disabled:bg-[#F5F7FA] disabled:text-[#535966]"
            />
          </div>
        </div>

        <div>
          <label className="block text-[#1A1C21] font-medium mb-1">System Instruction / Prompt Guidance</label>
          <textarea
            rows={2}
            disabled={readOnly}
            value={aiConfig.system_instruction}
            onChange={(e) => updateAi((prev) => ({ ...prev, system_instruction: e.target.value }))}
            className="w-full px-3 py-2 border border-[#D3DAE6] rounded outline-none focus:border-[#006BB4] text-[12px] font-sans disabled:bg-[#F5F7FA] disabled:text-[#535966]"
            placeholder="How the AI should write its triage notes..."
          />
        </div>

        {/* Live Test AI Inference Playground */}
        <div className="p-3.5 bg-[#FAFBFD] border border-[#D3DAE6] rounded-[4px] space-y-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-[12px] font-semibold text-[#1A1C21] flex items-center gap-1.5">
              <WuiIcon type="machineLearningApp" size="s" className="ouiIcon--mono text-[#006BB4]" />
              <span>Live AI test (primary, fallback and failover)</span>
            </span>
            <div className="flex flex-wrap items-center gap-1.5">
              <button
                type="button"
                onClick={() => handleRunAiTest('primary')}
                disabled={isTestingAi}
                className="px-2.5 py-1 bg-[#006BB4] hover:bg-[#00538C] text-white rounded-[4px] text-[11px] font-medium flex items-center gap-1.5 transition cursor-pointer disabled:opacity-50"
              >
                {isTestingAi ? <WuiIcon type="refresh" size="xs" className="animate-spin" /> : <WuiIcon type="play" size="xs" />}
                <span>Test primary</span>
              </button>
              {aiConfig.fallback_enabled && (
                <>
                  <button
                    type="button"
                    onClick={() => handleRunAiTest('fallback')}
                    disabled={isTestingAi}
                    className="px-2.5 py-1 bg-white hover:bg-[#F5F7FA] text-[#1A1C21] border border-[#D3DAE6] rounded-[4px] text-[11px] font-medium flex items-center gap-1.5 transition cursor-pointer disabled:opacity-50"
                  >
                    <WuiIcon type="play" size="xs" className="text-[#006BB4]" />
                    <span>Test fallback</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => handleRunAiTest('auto')}
                    disabled={isTestingAi}
                    className="px-2.5 py-1 bg-white hover:bg-[#F5F7FA] text-[#1A1C21] border border-[#D3DAE6] rounded-[4px] text-[11px] font-medium flex items-center gap-1.5 transition cursor-pointer disabled:opacity-50"
                  >
                    <WuiIcon type="bolt" size="xs" className="text-[#017D73]" />
                    <span>Test automatic fallback</span>
                  </button>
                </>
              )}
            </div>
          </div>
          <input
            type="text"
            value={testPrompt}
            onChange={(e) => setTestPrompt(e.target.value)}
            className="w-full h-8 px-3 bg-white border border-[#D3DAE6] rounded-[4px] text-[12px] outline-none focus:border-[#006BB4]"
            placeholder="Enter a test prompt..."
          />

          {testResult && (
            <WuiCallOut
              tone={testResult.success ? 'success' : 'danger'}
              title={
                testResult.success
                  ? `Success (${getProviderMeta(testResult.provider).shortLabel}: ${testResult.model || aiConfig.model}${testResult.used_fallback ? ' [via Fallback]' : ''})${testResult.latency_ms !== undefined ? ` - ${testResult.latency_ms} ms` : ''}`
                  : 'AI request failed'
              }
            >
              {testResult.primary_error && (
                <div className="text-[11px] text-[#8A5300] mb-1">
                  Primary failed: {testResult.primary_error}
                </div>
              )}
              <p className="whitespace-pre-wrap">{testResult.response || testResult.error}</p>
            </WuiCallOut>
          )}
        </div>
      </WuiPanel>
      )}

      {activeSubTab === 'threat-intel' && (
        <ThreatIntelSettingsTab
          tiConfig={tiConfig}
          readOnly={readOnly}
          onChange={(nextTi) => {
            if (readOnly) return;
            setTiConfig(nextTi);
            setHasUnsavedChanges(true);
          }}
        />
      )}

      {activeSubTab === 'telegram' && (
        <TelegramSettingsTab
          tgConfig={tgConfig}
          userRole={userRole}
          readOnly={readOnly}
          onChange={(nextTg) => {
            if (readOnly) return;
            setTgConfig(nextTg);
            setHasUnsavedChanges(true);
          }}
        />
      )}

      {activeSubTab === 'channels' && (
        <NotificationChannelsTab
          config={notifConfig}
          readOnly={readOnly}
          onChange={(nextNotif) => {
            if (readOnly) return;
            setNotifConfig(nextNotif);
            setHasUnsavedChanges(true);
          }}
        />
      )}

      {deleteTargetSavedKey && (
        <WuiModal
          title={
            <>
              <WuiIcon type="trash" size="m" className="text-[#BD271E]" />
              <span>Delete saved LLM profile</span>
            </>
          }
          onClose={() => {
            if (!savingSavedKeys) setDeleteTargetSavedKey(null);
          }}
          footer={
            <>
              <button
                type="button"
                disabled={savingSavedKeys}
                onClick={() => setDeleteTargetSavedKey(null)}
                className="px-3 py-1.5 border border-[#D3DAE6] rounded-[4px] text-[12px] font-medium text-[#535966] hover:bg-[#FAFBFD] transition cursor-pointer disabled:opacity-50"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={savingSavedKeys}
                onClick={executeDeleteSavedKey}
                className="px-3 py-1.5 rounded-[4px] text-[12px] font-semibold text-white bg-[#BD271E] hover:bg-[#9E1F18] transition inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
              >
                {savingSavedKeys ? <WuiIcon type="refresh" size="s" className="animate-spin" /> : null}
                <span>Delete profile</span>
              </button>
            </>
          }
        >
          <p className="text-[12px] text-[#535966] leading-relaxed">
            Delete the LLM profile{' '}
            <strong className="text-[#1A1C21]">{deleteTargetSavedKey.name}</strong> ({getProviderMeta(deleteTargetSavedKey.provider).shortLabel})? This cannot be undone.
          </p>
        </WuiModal>
      )}
    </form>
  );
}
