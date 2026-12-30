'use client';

import React, { useCallback, useEffect, useMemo, useState } from 'react';
import qrcode from 'qrcode-generator';
import { formatTimestamp } from '@/lib/fleet';
import { copyTextToClipboard } from '@/lib/clipboard';
import { useAuth } from '../AuthContext';
import { WuiIcon } from '../wui/WuiIcon';
import { WuiCallOut, WuiModal, WuiPanel } from '../wui/WuiPrimitives';

interface MfaStatus {
  exists: boolean;
  username?: string;
  email?: string;
  totp_enabled: boolean;
  totp_enabled_at?: string | null;
  recovery_remaining: number;
}

interface SetupStartData {
  secret: string;
  otpauth_uri: string;
  account: string;
  issuer: string;
}

function QrSvg({ value, size = 184 }: { value: string; size?: number }) {
  const matrix = useMemo(() => {
    try {
      const qr = qrcode(0, 'M');
      qr.addData(value);
      qr.make();
      const count = qr.getModuleCount();
      const modules: Array<{ r: number; c: number }> = [];
      for (let r = 0; r < count; r += 1) {
        for (let c = 0; c < count; c += 1) {
          if (qr.isDark(r, c)) modules.push({ r, c });
        }
      }
      return { ok: true as const, count, modules };
    } catch {
      return { ok: false as const, count: 0, modules: [] };
    }
  }, [value]);

  if (!matrix.ok) {
    return (
      <div
        style={{ width: size, height: size }}
        className="bg-[#FAFBFD] border border-[#D3DAE6] rounded-[4px] flex items-center justify-center p-3 text-center text-[11px] text-[#535966]"
      >
        The QR code could not be shown. Use the setup key next to it.
      </div>
    );
  }

  const margin = 4;
  const viewSize = matrix.count + margin * 2;

  return (
    <svg
      width={size}
      height={size}
      viewBox={`0 0 ${viewSize} ${viewSize}`}
      shapeRendering="crispEdges"
      role="img"
      aria-label="QR Code Setup Authenticator 2FA"
      className="bg-white border border-[#D3DAE6] rounded-[4px]"
    >
      <rect x={0} y={0} width={viewSize} height={viewSize} fill="#FFFFFF" />
      {matrix.modules.map((m) => (
        <rect
          key={`${m.r}-${m.c}`}
          x={m.c + margin}
          y={m.r + margin}
          width={1}
          height={1}
          fill="#1A1C21"
        />
      ))}
    </svg>
  );
}

export function MfaSettingsPanel() {
  const { refreshAuth } = useAuth();
  const [status, setStatus] = useState<MfaStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  // Setup flow state
  const [setupData, setSetupData] = useState<SetupStartData | null>(null);
  const [startingSetup, setStartingSetup] = useState(false);
  const [confirmCode, setConfirmCode] = useState('');
  const [confirming, setConfirming] = useState(false);
  const [copiedSecret, setCopiedSecret] = useState(false);
  const [isQrExpanded, setIsQrExpanded] = useState(false);

  // One-time revealed recovery codes
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);
  const [copiedRecovery, setCopiedRecovery] = useState(false);

  // Manage active MFA (disable / regenerate)
  const [manageCode, setManageCode] = useState('');
  const [managingAction, setManagingAction] = useState<'disable' | 'regenerate_recovery' | null>(null);
  const [confirmDisableOpen, setConfirmDisableOpen] = useState(false);
  const [disableModalError, setDisableModalError] = useState<string | null>(null);

  const loadStatus = useCallback(async () => {
    try {
      setError(null);
      const res = await fetch('/api/auth/mfa/setup', { cache: 'no-store' });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(data.error || `Could not load the MFA status (HTTP ${res.status})`);
        return;
      }
      setStatus(data as MfaStatus);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not reach the server');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    let cancelled = false;
    fetch('/api/auth/mfa/setup', { cache: 'no-store' })
      .then(async (res) => {
        const data = await res.json().catch(() => ({}));
        if (cancelled) return;
        if (!res.ok) {
          setError(data.error || `Could not load the MFA status (HTTP ${res.status})`);
          return;
        }
        setError(null);
        setStatus(data as MfaStatus);
      })
      .catch((err) => {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : 'Could not reach the server');
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const handleStartSetup = async () => {
    setStartingSetup(true);
    setError(null);
    setSuccessMsg(null);
    setRecoveryCodes(null);
    try {
      const res = await fetch('/api/auth/mfa/setup', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'start' }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(data.error || 'Could not start the authenticator setup');
        return;
      }
      setSetupData({
        secret: data.secret,
        otpauth_uri: data.otpauth_uri,
        account: data.account,
        issuer: data.issuer,
      });
      setConfirmCode('');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not start the MFA setup');
    } finally {
      setStartingSetup(false);
    }
  };

  const handleConfirmSetup = async (e: React.FormEvent) => {
    e.preventDefault();
    if (confirmCode.trim().length !== 6) return;
    setConfirming(true);
    setError(null);
    setSuccessMsg(null);
    try {
      const res = await fetch('/api/auth/mfa/setup', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'confirm', code: confirmCode.trim() }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(data.error || 'The confirmation code is not valid');
        return;
      }
      setSetupData(null);
      setIsQrExpanded(false);
      setConfirmCode('');
      setRecoveryCodes(Array.isArray(data.recovery_codes) ? data.recovery_codes : null);
      setSuccessMsg('Authenticator 2FA is now on for your account.');
      await loadStatus();
      await refreshAuth();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not turn on MFA');
    } finally {
      setConfirming(false);
    }
  };

  const handleManageAction = async (action: 'disable' | 'regenerate_recovery') => {
    if (!manageCode.trim()) return;
    setManagingAction(action);
    setError(null);
    setDisableModalError(null);
    setSuccessMsg(null);
    try {
      const res = await fetch('/api/auth/mfa/setup', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action, code: manageCode.trim() }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        const msg = data.error || 'Code verification failed';
        if (action === 'disable') {
          setDisableModalError(msg);
        } else {
          setError(msg);
        }
        return;
      }
      setManageCode('');
      if (action === 'regenerate_recovery') {
        setRecoveryCodes(Array.isArray(data.recovery_codes) ? data.recovery_codes : null);
        setSuccessMsg('New recovery codes created. The old codes no longer work.');
        await loadStatus();
      } else {
        setConfirmDisableOpen(false);
        setRecoveryCodes(null);
        setSuccessMsg('Authenticator 2FA is now off for your account.');
        await loadStatus();
        await refreshAuth();
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Could not process the MFA request';
      if (action === 'disable') {
        setDisableModalError(msg);
      } else {
        setError(msg);
      }
    } finally {
      setManagingAction(null);
    }
  };

  const handleCopyText = async (text: string, onDone: (v: boolean) => void) => {
    const ok = await copyTextToClipboard(text);
    if (ok) {
      onDone(true);
      setTimeout(() => onDone(false), 2000);
    }
  };

  const handleDownloadRecovery = () => {
    if (!recoveryCodes || recoveryCodes.length === 0) return;
    const content = [
      'str8 Security Console - MFA Recovery Codes',
      `Account: ${status?.email || status?.username || '-'}`,
      `Created: ${new Date().toISOString()}`,
      '',
      ...recoveryCodes,
      '',
      'Keep these somewhere safe. Each code works only once.',
    ].join('\n');
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `soar-recovery-codes-${status?.username || 'user'}.txt`;
    a.click();
    URL.revokeObjectURL(url);
  };

  if (loading) {
    return (
      <div className="p-8 text-center text-[#535966] text-[12px] bg-white border border-[#D3DAE6] rounded-[4px]">
        Loading account security settings...
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {error && <WuiCallOut tone="danger">{error}</WuiCallOut>}
      {successMsg && <WuiCallOut tone="success">{successMsg}</WuiCallOut>}

      <WuiPanel
        title="Multi-factor authentication (TOTP authenticator app)"
        subtitle="6-digit codes (RFC 6238) from Google Authenticator, Aegis, Bitwarden or 1Password, for local sign-in and Cloudflare Access sessions."
      >
        {!status?.exists ? (
          <WuiCallOut tone="warning" title="Account not in the local user list">
            <p className="text-[12px] text-[#535966] mt-1">
              Your SSO account has viewer access but is not in the local user list. Ask an administrator to add your email in User Management so you can turn on the authenticator.
            </p>
          </WuiCallOut>
        ) : !status.totp_enabled ? (
          <div className="space-y-4">
            {!setupData ? (
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                <div className="text-[12px] text-[#535966] leading-relaxed max-w-2xl">
                  When this is on, every password sign-in and every new Cloudflare Access session asks for a 6-digit code from your authenticator app. You also get 8 recovery codes.
                </div>
                <button
                  type="button"
                  onClick={handleStartSetup}
                  disabled={startingSetup}
                  className="inline-flex items-center gap-1.5 px-4 py-2 text-[12px] font-semibold text-white bg-[#006BB4] hover:bg-[#005591] rounded-[4px] transition-colors shrink-0 disabled:opacity-50 cursor-pointer"
                >
                  <WuiIcon type="lock" size="s" />
                  <span>{startingSetup ? 'Preparing the QR code...' : 'Set up authenticator app'}</span>
                </button>
              </div>
            ) : (
              <div className="grid grid-cols-1 md:grid-cols-[auto_1fr] gap-6 items-start">
                <div className="flex flex-col items-center gap-2 p-3 bg-[#FAFBFD] border border-[#D3DAE6] rounded-[4px]">
                  <button
                    type="button"
                    onClick={() => setIsQrExpanded(true)}
                    title="Click to enlarge the QR code"
                    className="group relative cursor-zoom-in rounded-[4px] focus:outline-none focus:ring-2 focus:ring-[#006BB4]"
                  >
                    <QrSvg value={setupData.otpauth_uri} size={200} />
                  </button>
                  <button
                    type="button"
                    onClick={() => setIsQrExpanded(true)}
                    className="inline-flex items-center gap-1.5 px-2.5 py-1 text-[11px] font-medium text-[#006BB4] bg-white border border-[#D3DAE6] hover:bg-[#F5F7FA] rounded-[4px] transition-colors cursor-pointer"
                  >
                    <WuiIcon type="fullScreen" size="s" />
                    <span>Enlarge QR</span>
                  </button>
                </div>

                <div className="space-y-4">
                  <div className="space-y-1.5">
                    <div className="text-[12px] font-semibold text-[#1A1C21]">
                      1. Scan the QR code or enter the setup key
                    </div>
                    <p className="text-[12px] text-[#535966]">
                      If you have no camera, choose &quot;Enter a setup key&quot; in your authenticator app and copy this secret (time-based / TOTP, 30 seconds):
                    </p>
                    <div className="flex flex-wrap items-center gap-2 pt-1">
                      <code className="px-3 py-1.5 text-[12px] font-mono font-semibold text-[#1A1C21] bg-[#FAFBFD] border border-[#D3DAE6] rounded-[4px] select-all">
                        {setupData.secret}
                      </code>
                      <button
                        type="button"
                        onClick={() => handleCopyText(setupData.secret, setCopiedSecret)}
                        className="inline-flex items-center gap-1 px-2.5 py-1.5 text-[11px] font-medium text-[#1A1C21] bg-white border border-[#D3DAE6] hover:bg-[#F5F7FA] rounded-[4px] cursor-pointer"
                      >
                        <WuiIcon type="copy" size="s" />
                        <span>{copiedSecret ? 'Copied' : 'Copy key'}</span>
                      </button>
                    </div>
                    <div className="text-[11px] text-[#69707D] font-mono pt-1">
                      Account: {setupData.account} · Issuer: {setupData.issuer}
                    </div>
                  </div>

                  <form onSubmit={handleConfirmSetup} className="space-y-2.5 pt-2 border-t border-[#E9EDF3]">
                    <label className="block text-[12px] font-semibold text-[#1A1C21]">
                      2. Enter the first 6-digit code from the authenticator to confirm
                    </label>
                    <div className="flex flex-wrap items-center gap-2">
                      <input
                        type="text"
                        inputMode="numeric"
                        maxLength={6}
                        placeholder="000000"
                        value={confirmCode}
                        onChange={(e) => setConfirmCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                        className="w-36 h-9 px-3 text-[14px] font-mono font-semibold tracking-[5px] text-center bg-white border border-[#D3DAE6] rounded-[4px] focus:outline-none focus:border-[#006BB4]"
                      />
                      <button
                        type="submit"
                        disabled={confirming || confirmCode.trim().length !== 6}
                        className="h-9 px-4 text-[12px] font-semibold text-white bg-[#017D73] hover:bg-[#005E58] rounded-[4px] transition-colors disabled:opacity-50 cursor-pointer"
                      >
                        {confirming ? 'Turning on...' : 'Verify and turn on'}
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          setSetupData(null);
                          setIsQrExpanded(false);
                          setConfirmCode('');
                        }}
                        className="h-9 px-3 text-[12px] font-medium text-[#535966] bg-white border border-[#D3DAE6] hover:bg-[#F5F7FA] rounded-[4px] cursor-pointer"
                      >
                        Cancel
                      </button>
                    </div>
                  </form>
                </div>
              </div>
            )}
          </div>
        ) : (
          <div className="space-y-4">
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <div className="p-3 bg-[#FAFBFD] border border-[#D3DAE6] rounded-[4px]">
                <div className="text-[11px] text-[#535966]">Protection</div>
                <div className="text-[13px] font-semibold text-[#017D73] mt-0.5 flex items-center gap-1.5">
                  <WuiIcon type="checkInCircleFilled" size="s" />
                  <span>Authenticator on</span>
                </div>
              </div>
              <div className="p-3 bg-[#FAFBFD] border border-[#D3DAE6] rounded-[4px]">
                <div className="text-[11px] text-[#535966]">Turned on</div>
                <div className="text-[12px] font-mono text-[#1A1C21] mt-1">
                  {status.totp_enabled_at ? formatTimestamp(status.totp_enabled_at) : '-'}
                </div>
              </div>
              <div className="p-3 bg-[#FAFBFD] border border-[#D3DAE6] rounded-[4px]">
                <div className="text-[11px] text-[#535966]">Recovery codes left</div>
                <div className="text-[13px] font-mono font-semibold text-[#1A1C21] mt-0.5">
                  {status.recovery_remaining} / 8 codes
                </div>
              </div>
            </div>

            <form
              onSubmit={(e) => {
                e.preventDefault();
                if (!managingAction && manageCode.trim().length >= 6) {
                  void handleManageAction('regenerate_recovery');
                }
              }}
              className="pt-3 border-t border-[#E9EDF3] space-y-2.5"
            >
              <div className="text-[12px] font-semibold text-[#1A1C21]">
                Manage MFA and recovery codes
              </div>
              <p className="text-[12px] text-[#535966]">
                Enter the 6-digit code from your authenticator app before changing MFA. To turn it off, a recovery code also works.
              </p>
              <div className="flex flex-wrap items-center gap-2">
                <input
                  type="text"
                  maxLength={16}
                  placeholder="6-digit or recovery code"
                  value={manageCode}
                  onChange={(e) => setManageCode(e.target.value.toUpperCase())}
                  className="w-48 h-9 px-3 text-[13px] font-mono font-semibold text-center bg-white border border-[#D3DAE6] rounded-[4px] focus:outline-none focus:border-[#006BB4]"
                />
                <button
                  type="submit"
                  disabled={Boolean(managingAction) || manageCode.trim().length < 6}
                  className="h-9 px-3.5 text-[12px] font-medium text-[#1A1C21] bg-white border border-[#D3DAE6] hover:bg-[#FAFBFD] rounded-[4px] transition-colors disabled:opacity-50 cursor-pointer"
                >
                  {managingAction === 'regenerate_recovery'
                    ? 'Creating...'
                    : 'Create new recovery codes'}
                </button>
                <button
                  type="button"
                  disabled={Boolean(managingAction) || manageCode.trim().length < 6}
                  onClick={() => {
                    setDisableModalError(null);
                    setConfirmDisableOpen(true);
                  }}
                  className="h-9 px-3.5 text-[12px] font-medium text-[#BD271E] bg-white border border-[#F5C2C0] hover:bg-[#FDF3F2] rounded-[4px] transition-colors disabled:opacity-50 cursor-pointer"
                >
                  {managingAction === 'disable' ? 'Turning off...' : 'Turn off MFA'}
                </button>
              </div>
            </form>
          </div>
        )}
      </WuiPanel>

      {recoveryCodes && recoveryCodes.length > 0 && (
        <WuiPanel
          title="Recovery codes (save them now)"
          subtitle="Shown only once. Use one of these if you lose access to your authenticator device."
          right={
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => handleCopyText(recoveryCodes.join('\n'), setCopiedRecovery)}
                className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium text-[#1A1C21] bg-white border border-[#D3DAE6] hover:bg-[#F5F7FA] rounded-[4px] cursor-pointer"
              >
                <WuiIcon type="copy" size="s" />
                <span>{copiedRecovery ? 'Copied' : 'Copy all'}</span>
              </button>
              <button
                type="button"
                onClick={handleDownloadRecovery}
                className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium text-[#1A1C21] bg-white border border-[#D3DAE6] hover:bg-[#F5F7FA] rounded-[4px] cursor-pointer"
              >
                <WuiIcon type="download" size="s" />
                <span>Download .txt</span>
              </button>
              <button
                type="button"
                onClick={() => {
                  setRecoveryCodes(null);
                  setCopiedRecovery(false);
                }}
                className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium text-white bg-[#006BB4] hover:bg-[#00538C] rounded-[4px] cursor-pointer"
              >
                <WuiIcon type="check" size="s" />
                <span>Close, I have saved them</span>
              </button>
            </div>
          }
        >
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
            {recoveryCodes.map((rc) => (
              <div
                key={rc}
                className="px-3 py-2 text-center font-mono text-[13px] font-semibold text-[#1A1C21] bg-[#FAFBFD] border border-[#D3DAE6] rounded-[4px] select-all"
              >
                {rc}
              </div>
            ))}
          </div>
        </WuiPanel>
      )}

      {isQrExpanded && setupData && (
        <WuiModal
          title={
            <>
              <WuiIcon type="fullScreen" size="m" className="text-[#006BB4]" />
              <span>QR Code Authenticator 2FA</span>
            </>
          }
          onClose={() => setIsQrExpanded(false)}
          maxWidth="max-w-lg"
          footer={
            <button
              type="button"
              onClick={() => setIsQrExpanded(false)}
              className="px-3.5 py-1.5 bg-[#006BB4] hover:bg-[#005591] text-white text-[12px] font-medium rounded-[4px] transition cursor-pointer"
            >
              Close
            </button>
          }
        >
          <div className="flex flex-col items-center gap-3 py-2">
            <QrSvg value={setupData.otpauth_uri} size={360} />
            <div className="text-center space-y-1">
              <div className="text-[12px] font-medium text-[#1A1C21]">
                Scan this with your authenticator app
              </div>
              <div className="text-[11px] font-mono text-[#535966]">
                {setupData.account} · {setupData.issuer}
              </div>
            </div>
          </div>
        </WuiModal>
      )}
      {confirmDisableOpen && (
        <WuiModal
          title={
            <>
              <WuiIcon type="alert" size="m" className="text-[#BD271E]" />
              <span>Turn off MFA?</span>
            </>
          }
          onClose={() => {
            if (managingAction !== 'disable') {
              setConfirmDisableOpen(false);
              setDisableModalError(null);
            }
          }}
          footer={
            <>
              <button
                type="button"
                disabled={managingAction === 'disable'}
                onClick={() => {
                  setConfirmDisableOpen(false);
                  setDisableModalError(null);
                }}
                className="px-3 py-1.5 border border-[#D3DAE6] rounded-[4px] text-[12px] font-medium text-[#535966] hover:bg-[#FAFBFD] transition cursor-pointer disabled:opacity-50"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={managingAction === 'disable'}
                onClick={() => void handleManageAction('disable')}
                className="px-3 py-1.5 rounded-[4px] text-[12px] font-semibold text-white bg-[#BD271E] hover:bg-[#9E1F18] transition inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
              >
                {managingAction === 'disable' ? <WuiIcon type="refresh" size="s" className="animate-spin" /> : null}
                <span>Turn off MFA</span>
              </button>
            </>
          }
        >
          <div className="space-y-3 text-[12px] text-[#535966]">
            {disableModalError && <WuiCallOut tone="danger">{disableModalError}</WuiCallOut>}
            <p className="leading-relaxed">
              Turn off multi-factor authentication (TOTP) for this account? All recovery codes are deleted too, and only the password or SSO protects the account until you turn MFA on again.
            </p>
          </div>
        </WuiModal>
      )}
    </div>
  );
}
