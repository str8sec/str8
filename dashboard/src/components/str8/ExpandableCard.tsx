'use client';

import React, { useEffect, useRef, useState } from 'react';
import { WuiIcon } from '../wui/WuiIcon';

interface ExpandableCardProps {
  /** Judul kartu (header + modal). */
  title: string;
  /** Elemen kanan header selain tombol expand (opsional). */
  actions?: React.ReactNode;
  children: React.ReactNode;
}

/** Kartu dengan tombol expand fungsional: isi kartu dipindahkan ke
 *  modal fullscreen saat dibuka agar children tidak double-mount. */
export const ExpandableCard = React.memo(function ExpandableCard({
  title,
  actions,
  children,
}: ExpandableCardProps) {
  const [open, setOpen] = useState(false);
  const modalRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== 'Escape' || e.defaultPrevented) return;
      const dialogs = Array.from(document.querySelectorAll('[role="dialog"]'));
      const topDialog = dialogs[dialogs.length - 1];
      if (modalRef.current && topDialog && topDialog !== modalRef.current) {
        return;
      }
      setOpen(false);
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open]);

  return (
    <>
      <div className="bg-white border border-[#D3DAE6] rounded p-4 relative">
        <div className="flex items-center justify-between mb-3">
          <div className="text-[13px] font-semibold text-[#1A1C21]">{title}</div>
          <div className="flex items-center gap-2">
            {actions}
            <button
              type="button"
              onClick={() => setOpen(true)}
              title={`Perbesar ${title}`}
              aria-label={`Perbesar ${title}`}
              className="text-[#69707D] hover:text-[#1A1C21] transition-colors cursor-pointer"
            >
              <WuiIcon type="fullScreen" size="s" />
            </button>
          </div>
        </div>
        {open ? (
          <div className="flex flex-col items-center justify-center gap-2 py-12 px-4 rounded-[4px] border border-dashed border-[#D3DAE6] bg-[#FAFBFD] text-center">
            <span className="text-[12px] text-[#535966]">
              Sedang ditampilkan dalam mode layar penuh
            </span>
            <button
              type="button"
              onClick={() => setOpen(false)}
              className="px-3 py-1 rounded-[4px] border border-[#D3DAE6] bg-white text-[12px] font-medium text-[#006BB4] hover:border-[#006BB4] transition-colors cursor-pointer"
            >
              Tutup layar penuh
            </button>
          </div>
        ) : (
          children
        )}
      </div>
      {open && (
        <div
          ref={modalRef}
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-3 sm:p-5 lg:p-8"
          onClick={() => setOpen(false)}
          role="dialog"
          aria-modal="true"
          aria-label={title}
        >
          <div
            className="bg-white border border-[#D3DAE6] rounded-[4px] shadow-xl w-[94vw] max-w-[1440px] max-h-[90vh] flex flex-col p-5 lg:p-7"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between mb-4 border-b border-[#D3DAE6] pb-3 shrink-0">
              <h2 className="text-[15px] font-semibold text-[#1A1C21]">{title}</h2>
              <div className="flex items-center gap-3">
                {actions}
                <button
                  type="button"
                  onClick={() => setOpen(false)}
                  title="Tutup"
                  aria-label="Tutup"
                  className="p-1.5 rounded-[4px] hover:bg-[#F5F7FA] text-[#69707D] hover:text-[#1A1C21] transition-colors cursor-pointer"
                >
                  <WuiIcon type="cross" size="m" />
                </button>
              </div>
            </div>
            <div className="flex-1 overflow-y-auto pr-1">{children}</div>
          </div>
        </div>
      )}
    </>
  );
});
