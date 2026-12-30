'use client';

import React, { useState, useEffect, useCallback } from 'react';
import { WuiIcon } from '../wui/WuiIcon';
import { formatTimestamp } from '@/lib/fleet';
import { useAuth } from '../AuthContext';
import { WuiBadge, WuiCallOut, WuiModal, WuiPageHeader, WuiPanel } from '../wui/WuiPrimitives';

export interface UserItem {
  id: string;
  username: string;
  role: 'admin' | 'analyst' | 'viewer';
  email: string;
  name: string;
  created_at: string;
  last_login_at: string | null;
  active: boolean;
  totp_enabled?: boolean;
  totp_enabled_at?: string | null;
}

export interface CloudflareSyncInfo {
  configured: boolean;
  synced?: boolean;
  status?: string;
  last_status?: string;
  detail?: string;
  last_detail?: string;
  policy_name?: string;
  policy_id?: string;
  active_emails_count?: number;
  emails_count?: number;
  last_synced_at?: string | null;
  synced_at?: string | null;
}

const PERMISSIONS = [
  { action: 'Monitoring Dashboard, Security Events, Network Map & FIM', admin: true, analyst: true, viewer: true },
  { action: 'View agent telemetry and threat intel results', admin: true, analyst: true, viewer: true },
  { action: 'Run Active Response (file quarantine and domain sinkhole)', admin: true, analyst: true, viewer: false },
  { action: 'Run an on-demand FIM scan on an endpoint', admin: true, analyst: true, viewer: false },
  { action: 'Manage machine API keys (create and revoke tokens)', admin: true, analyst: false, viewer: false },
  { action: 'Manage users (add users, edit roles, reset passwords)', admin: true, analyst: false, viewer: false },
];

export function UserManagementView() {
  const { user: currentUser, refreshAuth } = useAuth();
  const [users, setUsers] = useState<UserItem[]>([]);
  const [cfSync, setCfSync] = useState<CloudflareSyncInfo | null>(null);
  const [isSyncingCf, setIsSyncingCf] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [modalError, setModalError] = useState<string | null>(null);
  const [isAuthExpired, setIsAuthExpired] = useState(false);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);
  const [warningMsg, setWarningMsg] = useState<string | null>(null);
  const [searchTerm, setSearchTerm] = useState('');
  const [roleFilter, setRoleFilter] = useState<'all' | 'admin' | 'analyst' | 'viewer'>('all');
  const [showMatrix, setShowMatrix] = useState(false);

  // Modal State
  const [isCreateOpen, setIsCreateOpen] = useState(false);
  const [isEditOpen, setIsEditOpen] = useState(false);
  const [selectedUser, setSelectedUser] = useState<UserItem | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<UserItem | null>(null);
  const [isDeleting, setIsDeleting] = useState(false);
  const [resetMfaTarget, setResetMfaTarget] = useState<UserItem | null>(null);
  const [isResettingMfa, setIsResettingMfa] = useState(false);

  // Form State
  const [formUsername, setFormUsername] = useState('');
  const [formPassword, setFormPassword] = useState('');
  const [formRole, setFormRole] = useState<'admin' | 'analyst' | 'viewer'>('viewer');
  const [formEmail, setFormEmail] = useState('');
  const [formName, setFormName] = useState('');
  const [formActive, setFormActive] = useState(true);
  const [isSubmitting, setIsSubmitting] = useState(false);

  const isSelfUser = useCallback(
    (target: UserItem | null): boolean => {
      if (!target || !currentUser) return false;
      if (
        currentUser.username &&
        target.username &&
        target.username.toLowerCase() === currentUser.username.toLowerCase()
      ) {
        return true;
      }
      if (
        currentUser.email &&
        target.email &&
        target.email.toLowerCase() === currentUser.email.toLowerCase()
      ) {
        return true;
      }
      return false;
    },
    [currentUser]
  );

  const fetchUsers = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetch('/api/users', { cache: 'no-store' });
      if (res.status === 401) {
        setIsAuthExpired(true);
        return;
      }
      setIsAuthExpired(false);
      if (res.status === 403) {
        setError('Access denied: only admins can manage users.');
        return;
      }
      const data = await res.json();
      if (!res.ok) {
        setError(data.error || 'Could not load users.');
        return;
      }
      setUsers(data.users || []);
      if (data.cloudflare_sync) setCfSync(data.cloudflare_sync);
    } catch (err) {
      setError(`Network error: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    let ignore = false;
    async function loadInitial() {
      try {
        const res = await fetch('/api/users', { cache: 'no-store' });
        if (ignore) return;
        if (res.status === 401) {
          setIsAuthExpired(true);
          return;
        }
        setIsAuthExpired(false);
        if (res.status === 403) {
          setError('Access denied: only admins can manage users.');
          return;
        }
        const data = await res.json();
        if (ignore) return;
        if (!res.ok) {
          setError(data.error || 'Could not load users.');
        } else {
          setUsers(data.users || []);
          if (data.cloudflare_sync) setCfSync(data.cloudflare_sync);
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
    loadInitial();
    return () => {
      ignore = true;
    };
  }, []);

  const showSuccess = (msg: string) => {
    setSuccessMsg(msg);
    setTimeout(() => setSuccessMsg(null), 5000);
  };

  const applySyncFeedback = (baseMsg: string, syncInfo?: CloudflareSyncInfo | null) => {
    if (!syncInfo) {
      showSuccess(baseMsg);
      return;
    }
    setCfSync(syncInfo);
    if (syncInfo.synced) {
      setWarningMsg(null);
      showSuccess(`${baseMsg} Cloudflare Access synced (${syncInfo.emails_count ?? 0} active emails).`);
    } else if (syncInfo.configured && syncInfo.status === 'error') {
      showSuccess(baseMsg);
      setWarningMsg(syncInfo.detail || 'The change was saved in str8, but syncing to Cloudflare Access failed.');
    } else {
      showSuccess(baseMsg);
    }
  };

  const handleSyncCloudflare = async () => {
    setIsSyncingCf(true);
    setError(null);
    setWarningMsg(null);
    try {
      const res = await fetch('/api/users', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'sync_cloudflare' }),
      });
      const data = await res.json();
      if (data.cloudflare_sync) {
        setCfSync(data.cloudflare_sync);
      }
      if (!res.ok) {
        setWarningMsg(data.error || data.cloudflare_sync?.detail || 'Could not sync to Cloudflare Access.');
        return;
      }
      if (data.cloudflare_sync?.synced) {
        showSuccess(data.cloudflare_sync.detail || 'Cloudflare Access synced.');
      } else {
        setWarningMsg(data.cloudflare_sync?.detail || 'Cloudflare Access sync is not configured.');
      }
    } catch (err) {
      setError(`Cloudflare sync failed: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setIsSyncingCf(false);
    }
  };

  const resetForm = () => {
    setFormUsername('');
    setFormPassword('');
    setFormRole('viewer');
    setFormEmail('');
    setFormName('');
    setFormActive(true);
    setSelectedUser(null);
    setModalError(null);
  };

  const handleCreateSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmedUsername = formUsername.trim();
    const trimmedEmail = formEmail.trim();
    const trimmedName = formName.trim();
    if (!trimmedUsername || !formPassword || !trimmedEmail) {
      setModalError('Cloudflare Access email, username and password are required.');
      return;
    }
    if (!/^[a-zA-Z0-9_.-]{3,32}$/.test(trimmedUsername)) {
      setModalError('The username must be 3 to 32 characters (letters, numbers, dots, underscores or hyphens).');
      return;
    }
    if (formPassword.trim().length < 8) {
      setModalError('The password must be at least 8 characters and cannot be only spaces.');
      return;
    }
    setIsSubmitting(true);
    setModalError(null);
    try {
      const res = await fetch('/api/users', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          action: 'create',
          username: trimmedUsername,
          password: formPassword,
          role: formRole,
          email: trimmedEmail,
          name: trimmedName,
        }),
      });
      if (res.status === 401) {
        setIsAuthExpired(true);
        setIsCreateOpen(false);
        return;
      }
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.success) {
        setModalError(data.error || `Could not create the user (HTTP ${res.status})`);
        return;
      }
      applySyncFeedback(
        `User '${trimmedUsername}' added with role '${formRole}'.`,
        data.cloudflare_sync,
      );
      setIsCreateOpen(false);
      resetForm();
      fetchUsers();
    } catch (err) {
      setModalError(`Could not save: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleEditSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedUser) return;
    const trimmedEmail = formEmail.trim();
    const trimmedName = formName.trim();
    if (!trimmedEmail) {
      setModalError('The Cloudflare Access email is required.');
      return;
    }
    if (formPassword && formPassword.trim().length < 8) {
      setModalError('The new password must be at least 8 characters and cannot be only spaces.');
      return;
    }
    const editingSelf = isSelfUser(selectedUser);
    if (editingSelf && (formRole !== selectedUser.role || !formActive)) {
      setModalError('You cannot lower the role of, or disable, the account you are signed in with.');
      return;
    }

    setIsSubmitting(true);
    setModalError(null);
    try {
      const payload: Record<string, unknown> = {
        action: 'update',
        id: selectedUser.id,
        role: editingSelf ? selectedUser.role : formRole,
        name: trimmedName,
        email: trimmedEmail,
        active: editingSelf ? true : formActive,
      };
      if (formPassword) {
        payload.password = formPassword;
      }
      const res = await fetch('/api/users', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      if (res.status === 401) {
        setIsAuthExpired(true);
        setIsEditOpen(false);
        return;
      }
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.success) {
        setModalError(data.error || `Could not update the user (HTTP ${res.status})`);
        return;
      }
      applySyncFeedback(`User '${selectedUser.username}' updated.`, data.cloudflare_sync);
      setIsEditOpen(false);
      resetForm();
      fetchUsers();
    } catch (err) {
      setModalError(`Could not update: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleDelete = (user: UserItem) => {
    if (isSelfUser(user)) return;
    setModalError(null);
    setDeleteTarget(user);
  };

  const executeDelete = async () => {
    if (!deleteTarget) return;
    if (isSelfUser(deleteTarget)) {
      setModalError('You cannot delete the account you are signed in with.');
      return;
    }
    setIsDeleting(true);
    setModalError(null);
    try {
      const res = await fetch('/api/users', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'delete', id: deleteTarget.id }),
      });
      if (res.status === 401) {
        setIsAuthExpired(true);
        setDeleteTarget(null);
        return;
      }
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.success) {
        setModalError(data.error || `Could not delete the user (HTTP ${res.status})`);
        return;
      }
      applySyncFeedback(`User '${deleteTarget.username}' deleted.`, data.cloudflare_sync);
      setDeleteTarget(null);
      setModalError(null);
      fetchUsers();
    } catch (err) {
      setModalError(`Could not delete: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setIsDeleting(false);
    }
  };

  const executeResetMfa = async () => {
    if (!resetMfaTarget) return;
    setIsResettingMfa(true);
    setModalError(null);
    try {
      const res = await fetch('/api/users', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'reset_mfa', id: resetMfaTarget.id }),
      });
      if (res.status === 401) {
        setIsAuthExpired(true);
        setResetMfaTarget(null);
        return;
      }
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.success) {
        setModalError(data.error || `Could not reset the user's MFA (HTTP ${res.status})`);
        return;
      }
      showSuccess(`Authenticator MFA for '${resetMfaTarget.username}' was reset.`);
      setResetMfaTarget(null);
      setModalError(null);
      fetchUsers();
    } catch (err) {
      setModalError(`Could not reset MFA: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setIsResettingMfa(false);
    }
  };

  const openEditModal = (user: UserItem) => {
    setModalError(null);
    setSelectedUser(user);
    setFormUsername(user.username);
    setFormRole(user.role);
    setFormEmail(user.email);
    setFormName(user.name);
    setFormActive(user.active);
    setFormPassword('');
    setIsEditOpen(true);
  };

  const filteredUsers = users.filter((u) => {
    const matchesSearch =
      u.username.toLowerCase().includes(searchTerm.toLowerCase()) ||
      u.name.toLowerCase().includes(searchTerm.toLowerCase()) ||
      u.email.toLowerCase().includes(searchTerm.toLowerCase());
    const matchesRole = roleFilter === 'all' || u.role === roleFilter;
    return matchesSearch && matchesRole;
  });

  const adminCount = users.filter((u) => u.role === 'admin').length;
  const analystCount = users.filter((u) => u.role === 'analyst').length;
  const viewerCount = users.filter((u) => u.role === 'viewer').length;

  return (
    <div className="space-y-4">
      <WuiPageHeader
        title="User Management &amp; RBAC"
        description="Manage SOC accounts and roles (Admin, Analyst, Viewer). Cloudflare Access sessions are matched by email."
        actions={
          <>
            <button
              type="button"
              onClick={handleSyncCloudflare}
              disabled={isSyncingCf}
              className="h-8 px-3 border border-[#D3DAE6] bg-white hover:bg-[#FAFBFD] text-[#1A1C21] rounded-[4px] text-[12px] font-medium flex items-center gap-1.5 transition-colors cursor-pointer disabled:opacity-50"
              title="Sync active emails to the Cloudflare Zero Trust Access policy"
            >
              <WuiIcon type="bolt" size="s" className="text-[#006BB4]" />
              <span>{isSyncingCf ? 'Syncing...' : 'Sync Cloudflare'}</span>
            </button>
            <button
              type="button"
              onClick={() => fetchUsers()}
              className="h-8 px-3 border border-[#D3DAE6] bg-white hover:bg-[#FAFBFD] text-[#1A1C21] rounded-[4px] text-[12px] font-medium flex items-center gap-1.5 transition-colors cursor-pointer"
              title="Refresh Data"
            >
              <WuiIcon type="refresh" size="s" className={loading ? 'animate-spin' : ''} />
              <span>Refresh</span>
            </button>
            <button
              type="button"
              onClick={() => {
                resetForm();
                setIsCreateOpen(true);
              }}
              className="h-8 px-3.5 bg-[#006BB4] hover:bg-[#00538C] text-white rounded-[4px] text-[12px] font-medium flex items-center gap-1.5 transition-colors cursor-pointer"
            >
              <WuiIcon type="user" size="s" />
              <span>Add user</span>
            </button>
          </>
        }
      />

      {isAuthExpired && (
        <WuiCallOut tone="warning" title="Session expired">
          <div className="flex flex-wrap items-center justify-between gap-3 mt-1">
            <span>
              Your session has expired. Sign in again to manage users.
            </span>
            <button
              type="button"
              onClick={() => void refreshAuth()}
              className="h-8 px-3 text-[12px] font-medium text-white bg-[#006BB4] hover:bg-[#00538C] rounded-[4px] transition cursor-pointer shrink-0"
            >
              Sign in again
            </button>
          </div>
        </WuiCallOut>
      )}
      {error && !isAuthExpired && <WuiCallOut tone="danger">{error}</WuiCallOut>}
      {warningMsg && <WuiCallOut tone="warning">{warningMsg}</WuiCallOut>}
      {successMsg && <WuiCallOut tone="success">{successMsg}</WuiCallOut>}

      {cfSync && (
        <div className="bg-white border border-[#D3DAE6] rounded-[4px] px-4 py-2.5 flex flex-wrap items-center justify-between gap-2 text-[12px]">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-medium text-[#1A1C21]">
              Cloudflare Access Auto-Sync
            </span>
            <span className="text-[#535966]">
              {!cfSync.configured
                ? 'Not active: set CLOUDFLARE_API_TOKEN, CLOUDFLARE_ACCOUNT_ID and CLOUDFLARE_ACCESS_POLICY_ID in the server .env.'
                : cfSync.detail ||
                  cfSync.last_detail ||
                  `Ready to sync ${cfSync.active_emails_count ?? cfSync.emails_count ?? 0} active emails to policy ${cfSync.policy_id || ''}.`}
            </span>
          </div>
          {(cfSync.synced_at || cfSync.last_synced_at) && (
            <span className="text-[11px] font-mono text-[#69707D]">
              Last sync: {formatTimestamp(cfSync.synced_at || cfSync.last_synced_at || '')}
            </span>
          )}
        </div>
      )}

      {/* WUI Unified Summary Bar */}
      <div className="bg-white border border-[#D3DAE6] rounded-[4px] divide-y md:divide-y-0 md:divide-x divide-[#E9EDF3] grid grid-cols-2 md:grid-cols-4">
        <div className="px-4 py-3">
          <div className="text-[12px] font-medium text-[#535966]">
            Total users
          </div>
          <div className="text-[22px] font-semibold font-mono tabular-nums text-[#1A1C21] mt-0.5">{users.length}</div>
          <div className="text-[11px] text-[#69707D] mt-0.5">Registered accounts</div>
        </div>

        <div className="px-4 py-3">
          <div className="text-[12px] font-medium text-[#535966]">
            Administrators
          </div>
          <div className="text-[22px] font-semibold font-mono tabular-nums text-[#006BB4] mt-0.5">{adminCount}</div>
          <div className="text-[11px] text-[#69707D] mt-0.5">Full access and API keys</div>
        </div>

        <div className="px-4 py-3">
          <div className="text-[12px] font-medium text-[#535966]">
            Security Analysts
          </div>
          <div className="text-[22px] font-semibold font-mono tabular-nums text-[#007871] mt-0.5">{analystCount}</div>
          <div className="text-[11px] text-[#69707D] mt-0.5">Threat response</div>
        </div>

        <div className="px-4 py-3">
          <div className="text-[12px] font-medium text-[#535966]">
            Auditors &amp; Viewers
          </div>
          <div className="text-[22px] font-semibold font-mono tabular-nums text-[#535966] mt-0.5">{viewerCount}</div>
          <div className="text-[11px] text-[#69707D] mt-0.5">Monitoring read-only</div>
        </div>
      </div>

      {/* Role Permission Matrix (Collapsible) */}
      <div className="bg-white border border-[#D3DAE6] rounded-[4px] overflow-hidden">
        <button
          type="button"
          onClick={() => setShowMatrix(!showMatrix)}
          className="w-full bg-[#FAFBFD] px-4 py-2.5 flex items-center justify-between text-left hover:bg-[#F0F4F8] transition-colors border-b border-[#E9EDF3] cursor-pointer"
        >
          <div className="flex items-center gap-2">
            <span className="text-[13px] font-semibold text-[#1A1C21]">Role permissions (RBAC)</span>
            <span className="text-[11px] text-[#535966] font-normal">(6 permissions)</span>
          </div>
          <div className="flex items-center gap-1.5 text-[12px] text-[#006BB4] font-medium">
            <span>{showMatrix ? 'Hide' : 'View details'}</span>
            <WuiIcon type={showMatrix ? 'arrowUp' : 'arrowDown'} size="m" />
          </div>
        </button>

        {showMatrix && (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-[12px]">
              <thead>
                <tr className="border-b border-[#D3DAE6] text-[#535966] text-[12px]">
                  <th className="py-2.5 px-4 font-semibold">Permission</th>
                  <th className="py-2.5 px-4 font-semibold text-center w-28">Admin</th>
                  <th className="py-2.5 px-4 font-semibold text-center w-28">Analyst</th>
                  <th className="py-2.5 px-4 font-semibold text-center w-28">Viewer</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#E9EDF3]">
                {PERMISSIONS.map((p, idx) => (
                  <tr key={idx} className="hover:bg-[#FAFBFD] transition-colors">
                    <td className="py-2 px-4 text-[#1A1C21] font-medium">{p.action}</td>
                    <td className="py-2 px-4 text-center">
                      {p.admin ? (
                        <WuiIcon type="check" size="m" className="text-[#017D73] mx-auto" />
                      ) : (
                        <WuiIcon type="minus" size="s" className="text-[#69707D] mx-auto" />
                      )}
                    </td>
                    <td className="py-2 px-4 text-center">
                      {p.analyst ? (
                        <WuiIcon type="check" size="m" className="text-[#017D73] mx-auto" />
                      ) : (
                        <WuiIcon type="minus" size="s" className="text-[#69707D] mx-auto" />
                      )}
                    </td>
                    <td className="py-2 px-4 text-center">
                      {p.viewer ? (
                        <WuiIcon type="check" size="m" className="text-[#017D73] mx-auto" />
                      ) : (
                        <WuiIcon type="minus" size="s" className="text-[#69707D] mx-auto" />
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Users Table Card */}
      <WuiPanel
        title={
          <div className="flex items-center gap-2">
            <span className="text-[13px] font-semibold text-[#1A1C21]">Users</span>
            <WuiBadge>{filteredUsers.length}</WuiBadge>
          </div>
        }
        right={
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative w-56">
              <WuiIcon type="search" size="s" className="absolute left-2.5 top-1/2 -translate-y-1/2 text-[#69707D]" />
              <input
                type="text"
                placeholder="Search username, name, email..."
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
                className="w-full h-8 pl-8 pr-3 text-[12px] bg-white border border-[#D3DAE6] rounded-[4px] outline-none focus:border-[#006BB4]"
              />
            </div>

            <div className="inline-flex rounded-[4px] border border-[#D3DAE6] bg-[#F5F7FA] p-0.5 text-[11px]">
              {(['all', 'admin', 'analyst', 'viewer'] as const).map((r) => (
                <button
                  key={r}
                  type="button"
                  onClick={() => setRoleFilter(r)}
                  className={`px-2.5 py-1 rounded-[2px] capitalize font-medium transition-colors cursor-pointer ${
                    roleFilter === r
                      ? 'bg-white text-[#006BB4] font-semibold border border-[#D3DAE6]'
                      : 'text-[#535966] hover:text-[#1A1C21]'
                  }`}
                >
                  {r === 'all' ? 'All' : r}
                </button>
              ))}
            </div>
          </div>
        }
        bodyClassName="p-0"
      >
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-[12px]">
            <thead>
              <tr className="border-b border-[#D3DAE6] text-[#535966] font-semibold text-[12px]">
                <th className="py-2.5 px-4">Username</th>
                <th className="py-2.5 px-4">Full name</th>
                <th className="py-2.5 px-4">Email (Cloudflare Access)</th>
                <th className="py-2.5 px-4">Role</th>
                <th className="py-2.5 px-4">Status</th>
                <th className="py-2.5 px-4">MFA</th>
                <th className="py-2.5 px-4">Last sign-in</th>
                <th className="py-2.5 px-4">Created</th>
                <th className="py-2.5 px-4 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#E9EDF3]">
              {loading ? (
                <tr>
                  <td colSpan={9} className="py-8 text-center text-[#535966]">
                    <div className="flex items-center justify-center gap-2">
                      <WuiIcon type="refresh" size="m" className="animate-spin text-[#006BB4]" />
                      <span>Loading users...</span>
                    </div>
                  </td>
                </tr>
              ) : filteredUsers.length === 0 ? (
                <tr>
                  <td colSpan={9} className="py-8 text-center text-[#69707D]">
                    No users match your search.
                  </td>
                </tr>
              ) : (
                filteredUsers.map((u) => {
                  const isSelf = isSelfUser(u);
                  return (
                  <tr key={u.id} className="hover:bg-[#FAFBFD] transition-colors">
                    <td className="py-2.5 px-4 font-mono font-semibold text-[#1A1C21]">
                      <div className="inline-flex items-center gap-1.5">
                        <span>{u.username}</span>
                        {isSelf && (
                          <WuiBadge tone="primary" className="text-[10px]">
                            You
                          </WuiBadge>
                        )}
                      </div>
                    </td>
                    <td className="py-2.5 px-4 text-[#1A1C21] font-medium">{u.name || '-'}</td>
                    <td className="py-2.5 px-4 text-[#535966] font-mono text-[11px]">{u.email || '-'}</td>
                    <td className="py-2.5 px-4 font-mono text-[11px] font-semibold text-[#1A1C21] uppercase">
                      {u.role}
                    </td>
                    <td className="py-2.5 px-4 text-[12px] font-medium text-[#1A1C21]">
                      {u.active ? 'Active' : 'Disabled'}
                    </td>
                    <td className={`py-2.5 px-4 text-[12px] font-medium ${u.totp_enabled ? 'text-[#017D73]' : 'text-[#69707D]'}`}>
                      {u.totp_enabled ? 'TOTP on' : 'Off'}
                    </td>
                    <td className="py-2.5 px-4 text-[#535966] font-mono tabular-nums text-[11px]">
                      {u.last_login_at ? formatTimestamp(u.last_login_at) : 'Never'}
                    </td>
                    <td className="py-2.5 px-4 text-[#535966] font-mono tabular-nums text-[11px]">
                      {formatTimestamp(u.created_at)}
                    </td>
                    <td className="py-2.5 px-4 text-right">
                      <div className="flex items-center justify-end gap-1">
                        {u.totp_enabled && (
                          <button
                            type="button"
                            onClick={() => {
                              setModalError(null);
                              setResetMfaTarget(u);
                            }}
                            className="p-1.5 rounded-[4px] text-[#535966] hover:text-[#B25E09] hover:bg-[#FEF6E8] transition-colors cursor-pointer"
                            title="Reset MFA Authenticator"
                          >
                            <WuiIcon type="lock" size="s" />
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => openEditModal(u)}
                          className="p-1.5 rounded-[4px] text-[#535966] hover:text-[#006BB4] hover:bg-[#EBF5FB] transition-colors cursor-pointer"
                          title="Edit user"
                        >
                          <WuiIcon type="pencil" size="s" />
                        </button>
                        <button
                          type="button"
                          disabled={isSelf}
                          onClick={() => handleDelete(u)}
                          className="p-1.5 rounded-[4px] text-[#535966] hover:text-[#BD271E] hover:bg-[#FBECEB] transition-colors cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed disabled:hover:bg-transparent disabled:hover:text-[#535966]"
                          title={isSelf ? 'You cannot delete the account you are signed in with' : 'Delete user'}
                        >
                          <WuiIcon type="trash" size="s" />
                        </button>
                      </div>
                    </td>
                  </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </WuiPanel>

      {/* Modal Add user */}
      {isCreateOpen && (
        <WuiModal
          title={
            <>
              <WuiIcon type="user" size="m" className="text-[#006BB4]" />
              <span>Add a user</span>
            </>
          }
          onClose={() => {
            setIsCreateOpen(false);
            setModalError(null);
          }}
          footer={
            <>
              <button
                type="button"
                onClick={() => {
                  setIsCreateOpen(false);
                  setModalError(null);
                }}
                className="px-3 py-1.5 border border-[#D3DAE6] rounded-[4px] text-[12px] text-[#535966] hover:bg-[#FAFBFD] cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="submit"
                form="create-user-form"
                disabled={isSubmitting}
                className="px-4 py-1.5 bg-[#006BB4] hover:bg-[#00538C] text-white rounded-[4px] text-[12px] font-medium flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
              >
                {isSubmitting ? (
                  <WuiIcon type="refresh" size="s" className="animate-spin" />
                ) : (
                  <WuiIcon type="check" size="s" />
                )}
                <span>Save user</span>
              </button>
            </>
          }
        >
          <form id="create-user-form" onSubmit={handleCreateSubmit} className="space-y-3.5 text-[12.5px]">
            {modalError && <WuiCallOut tone="danger">{modalError}</WuiCallOut>}
            <div>
              <label className="block text-[#1A1C21] font-medium mb-1">
                Email Cloudflare Access <span className="text-[#BD271E]">*</span>
              </label>
              <input
                type="email"
                required
                placeholder="user@domain.com"
                value={formEmail}
                onChange={(e) => setFormEmail(e.target.value)}
                className="w-full h-8 px-3 border border-[#D3DAE6] rounded-[4px] outline-none focus:border-[#006BB4] text-[12px]"
              />
              <span className="text-[11px] text-[#69707D]">
                Must match the email used to sign in through Cloudflare Access SSO.
              </span>
            </div>

            <div>
              <label className="block text-[#1A1C21] font-medium mb-1">
                Username <span className="text-[#BD271E]">*</span>
              </label>
              <input
                type="text"
                required
                pattern="^[a-zA-Z0-9_.-]{3,32}$"
                placeholder="username"
                value={formUsername}
                onChange={(e) => setFormUsername(e.target.value)}
                className="w-full h-8 px-3 border border-[#D3DAE6] rounded-[4px] outline-none focus:border-[#006BB4] text-[12px]"
              />
              <span className="text-[11px] text-[#69707D]">3-32 letters or numbers.</span>
            </div>

            <div>
              <label className="block text-[#1A1C21] font-medium mb-1">Full name</label>
              <input
                type="text"
                placeholder="Full name"
                value={formName}
                onChange={(e) => setFormName(e.target.value)}
                className="w-full h-8 px-3 border border-[#D3DAE6] rounded-[4px] outline-none focus:border-[#006BB4] text-[12px]"
              />
            </div>

            <div>
              <label className="block text-[#1A1C21] font-medium mb-1">
                Password <span className="text-[#BD271E]">*</span>
              </label>
              <input
                type="password"
                required
                minLength={8}
                placeholder="At least 8 characters"
                value={formPassword}
                onChange={(e) => setFormPassword(e.target.value)}
                className="w-full h-8 px-3 border border-[#D3DAE6] rounded-[4px] outline-none focus:border-[#006BB4] text-[12px]"
              />
            </div>

            <div>
              <label className="block text-[#1A1C21] font-medium mb-1">
                Role <span className="text-[#BD271E]">*</span>
              </label>
              <select
                value={formRole}
                onChange={(e) => setFormRole(e.target.value as 'admin' | 'analyst' | 'viewer')}
                className="w-full h-8 px-3 border border-[#D3DAE6] rounded-[4px] outline-none focus:border-[#006BB4] bg-white text-[12px]"
              >
                <option value="viewer">Viewer (read-only monitoring and audit)</option>
                <option value="analyst">Analyst (incident triage and Active Response)</option>
                <option value="admin">Admin (full access, users and API keys)</option>
              </select>
            </div>
          </form>
        </WuiModal>
      )}

      {/* Modal Edit user */}
      {isEditOpen && selectedUser && (() => {
        const editingSelf = isSelfUser(selectedUser);
        return (
        <WuiModal
          title={
            <>
              <WuiIcon type="pencil" size="m" className="text-[#006BB4]" />
              <span>Edit user: {selectedUser.username}</span>
            </>
          }
          onClose={() => {
            setIsEditOpen(false);
            setModalError(null);
          }}
          footer={
            <>
              <button
                type="button"
                onClick={() => {
                  setIsEditOpen(false);
                  setModalError(null);
                }}
                className="px-3 py-1.5 border border-[#D3DAE6] rounded-[4px] text-[12px] text-[#535966] hover:bg-[#FAFBFD] cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="submit"
                form="edit-user-form"
                disabled={isSubmitting}
                className="px-4 py-1.5 bg-[#006BB4] hover:bg-[#00538C] text-white rounded-[4px] text-[12px] font-medium flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
              >
                {isSubmitting ? (
                  <WuiIcon type="refresh" size="s" className="animate-spin" />
                ) : (
                  <WuiIcon type="check" size="s" />
                )}
                <span>Save changes</span>
              </button>
            </>
          }
        >
          <form id="edit-user-form" onSubmit={handleEditSubmit} className="space-y-3.5 text-[12.5px]">
            {modalError && <WuiCallOut tone="danger">{modalError}</WuiCallOut>}
            <div>
              <label className="block text-[#1A1C21] font-medium mb-1">Full name</label>
              <input
                type="text"
                value={formName}
                onChange={(e) => setFormName(e.target.value)}
                className="w-full h-8 px-3 border border-[#D3DAE6] rounded-[4px] outline-none focus:border-[#006BB4] text-[12px]"
              />
            </div>

            <div>
              <label className="block text-[#1A1C21] font-medium mb-1">
                Email Cloudflare Access <span className="text-[#BD271E]">*</span>
              </label>
              <input
                type="email"
                required
                value={formEmail}
                onChange={(e) => setFormEmail(e.target.value)}
                className="w-full h-8 px-3 border border-[#D3DAE6] rounded-[4px] outline-none focus:border-[#006BB4] text-[12px]"
              />
              <span className="text-[11px] text-[#69707D]">
                The email used for Cloudflare Access SSO sign-in.
              </span>
            </div>

            <div>
              <label className="block text-[#1A1C21] font-medium mb-1">Role</label>
              <select
                value={formRole}
                disabled={editingSelf}
                title={editingSelf ? 'You cannot lower the role of the account you are signed in with' : undefined}
                onChange={(e) => setFormRole(e.target.value as 'admin' | 'analyst' | 'viewer')}
                className="w-full h-8 px-3 border border-[#D3DAE6] rounded-[4px] outline-none focus:border-[#006BB4] bg-white text-[12px] disabled:bg-[#F5F7FA] disabled:text-[#535966] disabled:cursor-not-allowed"
              >
                <option value="viewer">Viewer (Read-Only &amp; Audit)</option>
                <option value="analyst">Analyst (Triage &amp; Active Response)</option>
                <option value="admin">Admin (full access)</option>
              </select>
              {editingSelf && (
                <span className="text-[11px] text-[#69707D]">
                  You cannot change your own role, so that an admin is never locked out.
                </span>
              )}
            </div>

            <div>
              <label className="block text-[#1A1C21] font-medium mb-1">
                Change password (leave empty to keep it)
              </label>
              <input
                type="password"
                minLength={8}
                placeholder="New password (optional)"
                value={formPassword}
                onChange={(e) => setFormPassword(e.target.value)}
                className="w-full h-8 px-3 border border-[#D3DAE6] rounded-[4px] outline-none focus:border-[#006BB4] text-[12px]"
              />
            </div>

            <div className="space-y-1 pt-1">
              <div className="flex items-center gap-2">
                <input
                  type="checkbox"
                  id="activeCheck"
                  checked={formActive}
                  disabled={editingSelf}
                  title={editingSelf ? 'You cannot disable the account you are signed in with' : undefined}
                  onChange={(e) => setFormActive(e.target.checked)}
                  className="rounded-[2px] text-[#006BB4] focus:ring-0 disabled:opacity-50"
                />
                <label
                  htmlFor="activeCheck"
                  className={`font-medium ${editingSelf ? 'text-[#69707D] cursor-not-allowed' : 'text-[#1A1C21] cursor-pointer'}`}
                >
                  Account active (can sign in)
                </label>
              </div>
              {editingSelf && (
                <div className="text-[11px] text-[#69707D]">
                  You cannot disable your own account.
                </div>
              )}
            </div>
          </form>
        </WuiModal>
        );
      })()}

      {/* Delete User Confirmation Modal */}
      {deleteTarget && (
        <WuiModal
          title={
            <>
              <WuiIcon type="trash" size="m" className="text-[#BD271E]" />
              <span>Delete user</span>
            </>
          }
          onClose={() => {
            setDeleteTarget(null);
            setModalError(null);
          }}
          footer={
            <>
              <button
                type="button"
                onClick={() => {
                  setDeleteTarget(null);
                  setModalError(null);
                }}
                className="px-3 py-1.5 border border-[#D3DAE6] rounded-[4px] text-[12px] font-medium text-[#535966] hover:bg-[#FAFBFD] transition cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={executeDelete}
                disabled={isDeleting}
                className="px-3 py-1.5 rounded-[4px] text-[12px] font-semibold text-white bg-[#BD271E] hover:bg-[#9E1F18] transition flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
              >
                {isDeleting ? <WuiIcon type="refresh" size="s" className="animate-spin" /> : null}
                <span>Delete user</span>
              </button>
            </>
          }
        >
          <div className="space-y-3">
            {modalError && <WuiCallOut tone="danger">{modalError}</WuiCallOut>}
            <p className="text-[12px] text-[#535966] leading-relaxed">
              Delete the account{' '}
              <strong className="text-[#1A1C21]">{deleteTarget.username}</strong> ({deleteTarget.name})? This cannot be undone.
            </p>
            <div className="p-2.5 rounded-[4px] bg-[#FAFBFD] border border-[#D3DAE6] text-[11px] font-mono space-y-1">
              <div><span className="text-[#69707D]">Role:</span> {deleteTarget.role}</div>
              <div><span className="text-[#69707D]">Email:</span> {deleteTarget.email || '-'}</div>
              <div><span className="text-[#69707D]">User ID:</span> {deleteTarget.id}</div>
            </div>
          </div>
        </WuiModal>
      )}

      {/* Reset MFA Confirmation Modal */}
      {resetMfaTarget && (
        <WuiModal
          title={
            <>
              <WuiIcon type="lock" size="m" className="text-[#B25E09]" />
              <span>Reset MFA Authenticator</span>
            </>
          }
          onClose={() => {
            setResetMfaTarget(null);
            setModalError(null);
          }}
          footer={
            <>
              <button
                type="button"
                onClick={() => {
                  setResetMfaTarget(null);
                  setModalError(null);
                }}
                className="px-3 py-1.5 border border-[#D3DAE6] rounded-[4px] text-[12px] font-medium text-[#535966] hover:bg-[#FAFBFD] transition cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={executeResetMfa}
                disabled={isResettingMfa}
                className="px-3 py-1.5 rounded-[4px] text-[12px] font-semibold text-white bg-[#B25E09] hover:bg-[#914C07] transition flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
              >
                {isResettingMfa ? <WuiIcon type="refresh" size="s" className="animate-spin" /> : null}
                <span>Reset MFA</span>
              </button>
            </>
          }
        >
          <div className="space-y-3">
            {modalError && <WuiCallOut tone="danger">{modalError}</WuiCallOut>}
            <p className="text-[12px] text-[#535966] leading-relaxed">
              Turn off MFA and delete the authenticator secret for{' '}
              <strong className="text-[#1A1C21]">{resetMfaTarget.username}</strong>? Do this only if the user lost their authenticator device or needs to set it up again.
            </p>
          </div>
        </WuiModal>
      )}
    </div>
  );
}
