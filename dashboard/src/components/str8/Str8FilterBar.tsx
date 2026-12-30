'use client';

import React, { useEffect, useMemo, useRef, useState } from 'react';
import { WuiIcon } from '../wui/WuiIcon';

export interface Str8QuickFilter {
  label: string;
  group: string;
  active?: boolean;
  onToggle: () => void;
}

interface Str8FilterBarProps {
  onSearch?: (query: string, filters: string[]) => void;
  onRefresh?: () => void;
  /** Nilai query terkontrol (opsional) agar sinkron saat tab berpindah. */
  query?: string;
  filters?: string[];
  /** Filter agent dari navigation (terpisah dari token pencarian). */
  agentFilter?: string;
  onClearAgentFilter?: () => void;
  /** Preset filter cepat dari parent untuk popover + Add filter. */
  quickFilters?: Str8QuickFilter[];
  /** Slot kontrol periode (PeriodFilter) di baris kontrol. */
  periodSlot?: React.ReactNode;
}

const SUGGESTED_KEYWORDS = [
  'ransomware',
  'eicar',
  'phishing',
  'quarantine',
  'fim',
  'process_chain',
];

export function Str8FilterBar({
  onSearch,
  onRefresh,
  query: controlledQuery,
  filters = [],
  agentFilter,
  onClearAgentFilter,
  quickFilters,
  periodSlot,
}: Str8FilterBarProps) {
  const [query, setQuery] = useState(() => controlledQuery ?? '');
  const [prevControlledQuery, setPrevControlledQuery] = useState(controlledQuery);
  const [lastEmittedQuery, setLastEmittedQuery] = useState(() => controlledQuery ?? '');
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [popoverOpen, setPopoverOpen] = useState(false);
  const [draftKeyword, setDraftKeyword] = useState('');
  const [feedback, setFeedback] = useState<string | null>(null);

  const searchTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const filtersRef = useRef<string[]>(filters);
  const popoverContainerRef = useRef<HTMLDivElement | null>(null);
  const draftInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    filtersRef.current = filters;
  }, [filters]);

  if (controlledQuery !== undefined && controlledQuery !== prevControlledQuery) {
    setPrevControlledQuery(controlledQuery);
    if (controlledQuery !== lastEmittedQuery) {
      setQuery(controlledQuery);
      setLastEmittedQuery(controlledQuery);
    }
  }

  useEffect(
    () => () => {
      if (searchTimer.current) clearTimeout(searchTimer.current);
    },
    []
  );

  useEffect(() => {
    if (!popoverOpen) return;
    const focusTimer = setTimeout(() => {
      draftInputRef.current?.focus();
    }, 0);

    const onMouseDown = (e: MouseEvent) => {
      if (
        popoverContainerRef.current &&
        !popoverContainerRef.current.contains(e.target as Node)
      ) {
        setPopoverOpen(false);
        setFeedback(null);
      }
    };

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        e.stopPropagation();
        setPopoverOpen(false);
        setFeedback(null);
      }
    };

    document.addEventListener('mousedown', onMouseDown);
    window.addEventListener('keydown', onKeyDown);
    return () => {
      clearTimeout(focusTimer);
      document.removeEventListener('mousedown', onMouseDown);
      window.removeEventListener('keydown', onKeyDown);
    };
  }, [popoverOpen]);

  const groupedQuickFilters = useMemo(() => {
    if (!quickFilters?.length) return [];
    const map = new Map<string, Str8QuickFilter[]>();
    for (const item of quickFilters) {
      const list = map.get(item.group) ?? [];
      list.push(item);
      map.set(item.group, list);
    }
    return Array.from(map.entries());
  }, [quickFilters]);

  const handleRefresh = () => {
    setIsRefreshing(true);
    if (onRefresh) onRefresh();
    setTimeout(() => setIsRefreshing(false), 600);
  };

  /** Kirim query + chip aktif ke parent tiap berubah. */
  const emit = (q: string, f: string[]) => {
    setLastEmittedQuery(q);
    onSearch?.(q, f);
  };

  const cancelPending = () => {
    if (searchTimer.current) {
      clearTimeout(searchTimer.current);
      searchTimer.current = null;
    }
  };

  const updateQuery = (q: string) => {
    setQuery(q);
    cancelPending();
    // Debounce 300 ms: wildcard indexer tidak dijalankan tiap ketikan.
    searchTimer.current = setTimeout(() => {
      searchTimer.current = null;
      emit(q, filtersRef.current);
    }, 300);
  };

  const removeFilter = (index: number) => {
    cancelPending();
    emit(
      query,
      filtersRef.current.filter((_, i) => i !== index)
    );
  };

  /** Jadikan teks search saat ini sebagai chip filter (AND dengan search). */
  const commitSearchAsFilter = () => {
    const t = query.trim();
    if (!t || filtersRef.current.includes(t)) return;
    cancelPending();
    setQuery('');
    emit('', [...filtersRef.current, t]);
  };

  /** Tambahkan kata kunci dari input popover. */
  const applyDraftKeyword = () => {
    const t = draftKeyword.trim();
    if (!t) {
      setFeedback('Masukkan kata kunci filter terlebih dahulu.');
      return;
    }
    const exists = filtersRef.current.some(
      (f) => f.toLowerCase() === t.toLowerCase()
    );
    if (exists) {
      setFeedback(`Filter "${t}" is already active.`);
      return;
    }
    cancelPending();
    emit(query, [...filtersRef.current, t]);
    setDraftKeyword('');
    setFeedback(null);
  };

  const toggleSuggestedKeyword = (kw: string) => {
    cancelPending();
    const existingIdx = filtersRef.current.findIndex(
      (f) => f.toLowerCase() === kw.toLowerCase()
    );
    if (existingIdx >= 0) {
      emit(
        query,
        filtersRef.current.filter((_, i) => i !== existingIdx)
      );
    } else {
      emit(query, [...filtersRef.current, kw]);
    }
    setFeedback(null);
  };

  const clearAllFilters = () => {
    cancelPending();
    setQuery('');
    emit('', []);
    if (agentFilter) {
      onClearAgentFilter?.();
    }
    setFeedback(null);
  };

  const hasActiveFilters = filters.length > 0 || Boolean(agentFilter);

  return (
    <div className="space-y-2 mb-4">
      {/* Top Search & Controls Row */}
      <div className="flex flex-wrap items-center gap-2">
        {/* Search input group */}
        <div className="flex-1 min-w-[280px] flex items-center bg-white border border-[#D3DAE6] rounded-[4px] h-9 focus-within:border-[#006BB4] focus-within:ring-1 focus-within:ring-[#006BB4] transition-colors">
          <div className="relative flex-1 flex items-center">
            <input
              type="text"
              placeholder="Search path, hash, host, rule or MITRE ID (Enter adds a chip)..."
              value={query}
              onChange={(e) => updateQuery(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') {
                  e.preventDefault();
                  commitSearchAsFilter();
                }
              }}
              className="w-full pl-2.5 pr-14 text-[13px] bg-transparent text-[#1A1C21] outline-none placeholder-[#69707D]"
            />
            <span className="absolute right-2 text-[11px] font-semibold text-[#535966] bg-[#F5F7FA] px-1.5 py-0.5 rounded-[4px] border border-[#D3DAE6]">
              Filter
            </span>
          </div>
        </div>

        {/* Kontrol periode (disuntik view) */}
        {periodSlot}

        {/* Refresh button */}
        <button
          type="button"
          onClick={handleRefresh}
          className="h-9 px-4 bg-[#006BB4] hover:bg-[#005593] text-white rounded-[4px] font-medium text-[13px] flex items-center gap-2 transition-colors cursor-pointer"
        >
          <WuiIcon type="refresh" size="s" className={isRefreshing ? 'animate-spin' : ''} />
          <span>Refresh</span>
        </button>
      </div>

      {/* Filter chips row */}
      <div className="flex flex-wrap items-center gap-2 text-[12px]">
        {agentFilter && (
          <div className="flex items-center gap-1.5 bg-[#EBF5FB] border border-[#B2D7F0] px-2.5 py-1 rounded-[4px] text-[#006BB4]">
            <span className="text-[11px] font-semibold text-[#535966]">Agent:</span>
            <span className="font-mono">{agentFilter}</span>
            {onClearAgentFilter && (
              <button
                type="button"
                onClick={onClearAgentFilter}
                title="Clear agent filter"
                className="text-[#5A626F] hover:text-[#BD271E] font-bold ml-1 cursor-pointer"
              >
                ×
              </button>
            )}
          </div>
        )}
        {filters.map((filter, index) => (
          <div
            key={`${filter}-${index}`}
            className="flex items-center gap-1.5 bg-white border border-[#D3DAE6] px-2.5 py-1 rounded text-[#1A1C21]"
          >
            <span className="font-medium">{filter}</span>
            <button
              type="button"
              onClick={() => removeFilter(index)}
              aria-label={`Remove filter ${filter}`}
              className="text-[#8A94A6] hover:text-[#BD271E] font-bold ml-1 cursor-pointer"
            >
              ×
            </button>
          </div>
        ))}

        {/* Popover Filter Builder */}
        <div ref={popoverContainerRef} className="relative">
          <button
            type="button"
            aria-expanded={popoverOpen}
            aria-haspopup="dialog"
            onClick={() => {
              setPopoverOpen((v) => !v);
              setFeedback(null);
            }}
            className="flex items-center gap-1 text-[#006BB4] hover:underline font-medium px-2 py-1 cursor-pointer"
          >
            <WuiIcon type="plus" size="s" />
            <span>Add filter</span>
          </button>

          {popoverOpen && (
            <div className="absolute left-0 top-full mt-1.5 z-40 w-[340px] max-w-[90vw] bg-white border border-[#D3DAE6] rounded-[4px] shadow-[0_6px_20px_rgba(0,0,0,0.12)] p-3.5 space-y-3">
              <div className="flex items-center justify-between border-b border-[#E9EDF3] pb-2">
                <span className="text-[12px] font-semibold text-[#1A1C21]">
                  Tambah Filter Pencarian
                </span>
                <button
                  type="button"
                  onClick={() => {
                    setPopoverOpen(false);
                    setFeedback(null);
                  }}
                  aria-label="Close the filter popover"
                  className="text-[#69707D] hover:text-[#1A1C21] p-0.5 cursor-pointer"
                >
                  <WuiIcon type="cross" size="s" />
                </button>
              </div>

              {/* Input kata kunci bebas */}
              <div className="space-y-1.5">
                <label className="block text-[11px] font-medium text-[#535966]">
                  Tambah filter kata kunci
                </label>
                <div className="flex items-center gap-1.5">
                  <input
                    ref={draftInputRef}
                    type="text"
                    value={draftKeyword}
                    onChange={(e) => {
                      setDraftKeyword(e.target.value);
                      if (feedback) setFeedback(null);
                    }}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') {
                        e.preventDefault();
                        applyDraftKeyword();
                      }
                    }}
                    placeholder="Contoh: T1486, eicar, powershell..."
                    className="flex-1 h-8 px-2.5 text-[12px] bg-white border border-[#D3DAE6] rounded-[4px] text-[#1A1C21] outline-none focus:border-[#006BB4]"
                  />
                  <button
                    type="button"
                    onClick={applyDraftKeyword}
                    className="h-8 px-3 rounded-[4px] bg-[#006BB4] hover:bg-[#005593] text-white text-[12px] font-medium transition-colors cursor-pointer shrink-0"
                  >
                    Terapkan
                  </button>
                </div>
                {feedback && (
                  <p className="text-[11px] text-[#BD271E]">{feedback}</p>
                )}
              </div>

              {/* Preset filter dari parent (Severity, Triage, dll.) */}
              {groupedQuickFilters.map(([groupName, items]) => (
                <div key={groupName} className="space-y-1.5 pt-1 border-t border-[#E9EDF3]">
                  <div className="text-[11px] font-semibold text-[#535966]">
                    {groupName}
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {items.map((item) => (
                      <button
                        key={`${groupName}-${item.label}`}
                        type="button"
                        onClick={item.onToggle}
                        className={`px-2 py-1 rounded-[4px] border text-[11px] font-medium transition-colors cursor-pointer ${
                          item.active
                            ? 'bg-[#006BB4] text-white border-[#006BB4]'
                            : 'bg-[#FAFBFD] text-[#343741] border-[#D3DAE6] hover:border-[#006BB4] hover:text-[#006BB4]'
                        }`}
                      >
                        {item.label}
                      </button>
                    ))}
                  </div>
                </div>
              ))}

              {/* Saran kata kunci cepat */}
              <div className="space-y-1.5 pt-1 border-t border-[#E9EDF3]">
                <div className="text-[11px] font-semibold text-[#535966]">
                  Kata kunci cepat
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {SUGGESTED_KEYWORDS.map((kw) => {
                    const active = filters.some(
                      (f) => f.toLowerCase() === kw.toLowerCase()
                    );
                    return (
                      <button
                        key={kw}
                        type="button"
                        onClick={() => toggleSuggestedKeyword(kw)}
                        className={`px-2 py-1 rounded-[4px] border text-[11px] font-mono transition-colors cursor-pointer ${
                          active
                            ? 'bg-[#EBF5FB] text-[#006BB4] border-[#006BB4] font-semibold'
                            : 'bg-[#FAFBFD] text-[#343741] border-[#D3DAE6] hover:border-[#006BB4] hover:text-[#006BB4]'
                        }`}
                      >
                        {kw}
                      </button>
                    );
                  })}
                </div>
              </div>
            </div>
          )}
        </div>

        {hasActiveFilters && (
          <button
            type="button"
            onClick={clearAllFilters}
            className="text-[11.5px] text-[#BD271E] hover:underline font-medium px-2 py-1 cursor-pointer"
          >
            Clear all filters
          </button>
        )}
      </div>
    </div>
  );
}
