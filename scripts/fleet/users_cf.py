"""User management, TOTP MFA persistence, and Cloudflare Access policy sync helpers."""

from contextlib import closing
from datetime import datetime, timedelta, timezone
import json
import os
import re
import secrets
import urllib.error
import urllib.request
import uuid

from . import locks as _fleet_locks
from . import security as _fleet_sec
from . import totp as _fleet_totp

WITA = timezone(timedelta(hours=8))

CF_SYNC_STATE = {
    "last_synced_at": None,
    "last_status": "idle",
    "last_detail": "",
    "emails_count": 0,
    "policy_name": "",
}


def web_first_run_setup_allowed():
    """Return True when empty-user WUI onboarding is explicitly enabled."""
    return os.environ.get("FLEET_WEB_FIRST_RUN_SETUP", "").strip().lower() in (
        "1",
        "true",
        "yes",
        "on",
    )


def init_default_users(conn, events_db_path, hash_password_fn=_fleet_sec.hash_password):
    try:
        cur = conn.execute("SELECT count(*) FROM users")
        count = cur.fetchone()[0]
        if count > 0:
            return
        admin_email = (
            os.environ.get("FLEET_BOOTSTRAP_ADMIN_EMAIL")
            or os.environ.get("ADMIN_EMAIL")
            or "admin@soar.local"
        ).strip().lower()
        init_pw = (
            os.environ.get("FLEET_BOOTSTRAP_ADMIN_PASSWORD")
            or os.environ.get("ADMIN_INITIAL_PASSWORD")
            or ""
        ).strip()
        if not init_pw and web_first_run_setup_allowed():
            print(
                "FIRST-RUN SETUP MODE: no users configured; waiting for WUI admin account setup",
                flush=True,
            )
            return
        generated = False
        if not init_pw:
            init_pw = secrets.token_urlsafe(18)
            generated = True
        now_iso = datetime.now(WITA).isoformat()
        if generated:
            cred_path = os.path.join(
                os.path.dirname(os.path.abspath(events_db_path)),
                ".bootstrap-admin-credentials",
            )
            fd = os.open(cred_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as cf:
                cf.write(f"username=admin\nemail={admin_email}\npassword={init_pw}\n")
            os.chmod(cred_path, 0o600)
            conn.execute(
                """INSERT INTO users (id, username, password_hash, role, email, name, created_at, active)
                VALUES (?, ?, ?, ?, ?, ?, ?, 1)""",
                ("usr_admin", "admin", hash_password_fn(init_pw), "admin", admin_email, "SOAR Administrator", now_iso),
            )
            print(
                f"BOOTSTRAP ADMIN GENERATED: username=admin email={admin_email} credentials_file={cred_path}",
                flush=True,
            )
        else:
            conn.execute(
                """INSERT INTO users (id, username, password_hash, role, email, name, created_at, active)
                VALUES (?, ?, ?, ?, ?, ?, ?, 1)""",
                ("usr_admin", "admin", hash_password_fn(init_pw), "admin", admin_email, "SOAR Administrator", now_iso),
            )
            print(f"default admin initialized: username=admin email={admin_email}", flush=True)
    except Exception as e:
        print(f"init_default_users error: {e}", flush=True)


def user_public_dict(row):
    keys = row.keys() if hasattr(row, "keys") else ()
    return {
        "id": row["id"],
        "username": row["username"],
        "role": row["role"],
        "email": row["email"] or "",
        "name": row["name"] or "",
        "created_at": row["created_at"] if "created_at" in keys else None,
        "last_login_at": row["last_login_at"] if "last_login_at" in keys else None,
        "active": bool(row["active"]),
        "totp_enabled": bool(row["totp_enabled"]) if "totp_enabled" in keys else False,
        "totp_enabled_at": row["totp_enabled_at"] if "totp_enabled_at" in keys else None,
        "token_version": int(row["token_version"] or 1) if "token_version" in keys and row["token_version"] is not None else 1,
    }


def user_by_identity(db_fn, email="", username=""):
    clean_email = (email or "").strip().lower()
    clean_username = (username or "").strip().lower()
    if not clean_email and not clean_username:
        return None
    try:
        with closing(db_fn()) as conn:
            if clean_email:
                row = conn.execute(
                    """SELECT id, username, role, email, name, active, totp_enabled, totp_enabled_at, token_version
                    FROM users WHERE LOWER(email) = ? AND active = 1""",
                    (clean_email,),
                ).fetchone()
                if row:
                    return user_public_dict(row)
            if clean_username:
                row = conn.execute(
                    """SELECT id, username, role, email, name, active, totp_enabled, totp_enabled_at, token_version
                    FROM users WHERE LOWER(username) = ? AND active = 1""",
                    (clean_username,),
                ).fetchone()
                if row:
                    return user_public_dict(row)
        return None
    except Exception as e:
        print(f"user_by_identity error: {e}", flush=True)
        return None


def user_setup_status(db_fn):
    """Return whether browser first-run admin setup is currently required."""
    try:
        with closing(db_fn()) as conn:
            count = int(conn.execute("SELECT count(*) FROM users").fetchone()[0])
        return {
            "setup_required": bool(count == 0 and web_first_run_setup_allowed()),
            "user_count": count,
        }
    except Exception as e:
        print(f"user_setup_status error: {e}", flush=True)
        return {"setup_required": False, "user_count": -1}


def user_setup_create_first_admin(
    db_fn,
    username,
    password,
    email="",
    name="",
    hash_password_fn=_fleet_sec.hash_password,
):
    """Atomically create the initial admin user when the users table is empty."""
    if not web_first_run_setup_allowed():
        raise PermissionError("Setup admin melalui web tidak diaktifkan")
    clean_username = (username or "").strip().lower()
    if not re.fullmatch(r"^[a-zA-Z0-9_.-]{3,32}$", clean_username):
        raise ValueError("Username harus 3-32 karakter alfanumerik (._- diperbolehkan)")
    if not password or len(password) < 8:
        raise ValueError("Password minimal 8 karakter")
    clean_email = (email or "").strip().lower()[:120]
    if clean_email and not re.fullmatch(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", clean_email):
        raise ValueError("Format email tidak valid")
    clean_name = (name or clean_username).strip()[:100]
    now_iso = datetime.now(WITA).isoformat()
    pass_hash = hash_password_fn(password)

    with closing(db_fn()) as conn:
        conn.isolation_level = None
        conn.execute("BEGIN IMMEDIATE")
        try:
            count = int(conn.execute("SELECT count(*) FROM users").fetchone()[0])
            if count > 0:
                conn.execute("ROLLBACK")
                raise RuntimeError("Setup awal sudah selesai karena akun admin sudah tersedia")
            conn.execute(
                """INSERT INTO users (id, username, password_hash, role, email, name, created_at, last_login_at, active)
                VALUES (?, ?, ?, 'admin', ?, ?, ?, ?, 1)""",
                ("usr_admin", clean_username, pass_hash, clean_email, clean_name, now_iso, now_iso),
            )
            conn.execute("COMMIT")
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            raise

    return {
        "id": "usr_admin",
        "username": clean_username,
        "role": "admin",
        "email": clean_email,
        "name": clean_name,
        "created_at": now_iso,
        "last_login_at": now_iso,
        "active": True,
        "totp_enabled": False,
        "totp_enabled_at": None,
        "token_version": 1,
    }


def user_list(db_fn):
    try:
        with closing(db_fn()) as conn:
            rows = conn.execute(
                """SELECT id, username, role, email, name, created_at, last_login_at, active,
                totp_enabled, totp_enabled_at, token_version
                FROM users ORDER BY created_at ASC"""
            ).fetchall()
        return [user_public_dict(r) for r in rows]
    except Exception as e:
        print(f"user_list error: {e}", flush=True)
        return []


def user_create(db_fn, username, password, role="viewer", email="", name="", hash_password_fn=_fleet_sec.hash_password):
    clean_username = (username or "").strip().lower()
    if not re.fullmatch(r"^[a-zA-Z0-9_.-]{3,32}$", clean_username):
        raise ValueError("Username harus 3-32 karakter alfanumerik (._- diperbolehkan)")
    if role not in ("admin", "analyst", "viewer"):
        role = "viewer"
    if not password or len(password) < 8:
        raise ValueError("Password minimal 8 karakter")

    user_id = f"usr_{uuid.uuid4().hex[:12]}"
    created_at = datetime.now(WITA).isoformat()
    pass_hash = hash_password_fn(password)
    clean_email = (email or "").strip()[:120]
    clean_name = (name or clean_username).strip()[:100]

    with closing(db_fn()) as conn, conn:
        existing = conn.execute("SELECT id FROM users WHERE username = ?", (clean_username,)).fetchone()
        if existing:
            raise ValueError(f"Username '{clean_username}' sudah digunakan")
        if clean_email:
            existing_email = conn.execute(
                "SELECT id FROM users WHERE LOWER(email) = LOWER(?) AND email != ''",
                (clean_email,),
            ).fetchone()
            if existing_email:
                raise ValueError(f"Email '{clean_email}' sudah digunakan")
        conn.execute(
            """INSERT INTO users (id, username, password_hash, role, email, name, created_at, active)
            VALUES (?, ?, ?, ?, ?, ?, ?, 1)""",
            (user_id, clean_username, pass_hash, role, clean_email, clean_name, created_at),
        )

    return {
        "id": user_id,
        "username": clean_username,
        "role": role,
        "email": clean_email,
        "name": clean_name,
        "created_at": created_at,
        "last_login_at": None,
        "active": True,
        "totp_enabled": False,
        "totp_enabled_at": None,
        "token_version": 1,
    }


def user_update(db_fn, user_id, updates, hash_password_fn=_fleet_sec.hash_password):
    clean_id = str(user_id).strip()
    if not clean_id:
        raise ValueError("User ID diperlukan")

    with closing(db_fn()) as conn, conn:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (clean_id,)).fetchone()
        if not row:
            raise ValueError("User tidak ditemukan")

        new_role = updates.get("role", row["role"])
        new_active = int(updates.get("active", row["active"]))
        if row["role"] == "admin" and (new_role != "admin" or new_active == 0):
            admin_count = conn.execute(
                "SELECT count(*) FROM users WHERE role = 'admin' AND active = 1 AND id != ?",
                (clean_id,),
            ).fetchone()[0]
            if admin_count < 1:
                raise ValueError("Tidak dapat mengubah role atau menonaktifkan akun Admin aktif terakhir")

        set_clauses = []
        params = []
        revoke_sessions = False
        if "role" in updates and updates["role"] in ("admin", "analyst", "viewer"):
            set_clauses.append("role = ?")
            params.append(updates["role"])
            if updates["role"] != row["role"]:
                revoke_sessions = True
        if "active" in updates:
            active_val = 1 if updates["active"] else 0
            set_clauses.append("active = ?")
            params.append(active_val)
            if active_val != int(row["active"]):
                revoke_sessions = True
        if "email" in updates:
            clean_upd_email = str(updates["email"]).strip()[:120]
            if clean_upd_email:
                existing_email = conn.execute(
                    "SELECT id FROM users WHERE LOWER(email) = LOWER(?) AND email != '' AND id != ?",
                    (clean_upd_email, clean_id),
                ).fetchone()
                if existing_email:
                    raise ValueError(f"Email '{clean_upd_email}' sudah digunakan")
            set_clauses.append("email = ?")
            params.append(clean_upd_email)
        if "name" in updates:
            set_clauses.append("name = ?")
            params.append(str(updates["name"]).strip()[:100])
        if "password" in updates and updates["password"]:
            pwd = str(updates["password"])
            if len(pwd) < 8:
                raise ValueError("Password baru minimal 8 karakter")
            set_clauses.append("password_hash = ?")
            params.append(hash_password_fn(pwd))
            revoke_sessions = True

        if not set_clauses:
            return user_public_dict(row)

        if revoke_sessions:
            set_clauses.append("token_version = COALESCE(token_version, 1) + 1")

        params.append(clean_id)
        conn.execute(f"UPDATE users SET {', '.join(set_clauses)} WHERE id = ?", params)
        updated = conn.execute(
            """SELECT id, username, role, email, name, created_at, last_login_at, active,
            totp_enabled, totp_enabled_at, token_version FROM users WHERE id = ?""",
            (clean_id,),
        ).fetchone()
        return user_public_dict(updated)


def user_delete(db_fn, user_id):
    clean_id = str(user_id).strip()
    with closing(db_fn()) as conn, conn:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (clean_id,)).fetchone()
        if not row:
            return False
        if row["role"] == "admin":
            admin_count = conn.execute(
                "SELECT count(*) FROM users WHERE role = 'admin' AND active = 1 AND id != ?",
                (clean_id,),
            ).fetchone()[0]
            if admin_count < 1:
                raise ValueError("Tidak dapat menghapus akun Admin aktif terakhir")
        conn.execute("DELETE FROM users WHERE id = ?", (clean_id,))
        return True


def user_authenticate(db_fn, username, password, verify_password_fn=_fleet_sec.verify_password):
    clean_username = (username or "").strip().lower()
    if not clean_username or not password:
        return None
    try:
        with closing(db_fn()) as conn:
            row = conn.execute(
                "SELECT * FROM users WHERE username = ? AND active = 1",
                (clean_username,),
            ).fetchone()
        if not row:
            return None
        if not verify_password_fn(password, row["password_hash"]):
            return None

        totp_enabled = bool(row["totp_enabled"])
        if not totp_enabled:
            now_iso = datetime.now(WITA).isoformat()
            with closing(db_fn()) as conn, conn:
                conn.execute("UPDATE users SET last_login_at = ? WHERE id = ?", (now_iso, row["id"]))

        row_keys = row.keys()
        return {
            "id": row["id"],
            "username": row["username"],
            "role": row["role"],
            "email": row["email"] or "",
            "name": row["name"] or "",
            "totp_enabled": totp_enabled,
            "token_version": int(row["token_version"] or 1) if "token_version" in row_keys and row["token_version"] is not None else 1,
        }
    except Exception as e:
        print(f"user_authenticate error: {e}", flush=True)
        return None


def user_touch_login(db_fn, username="", email=""):
    clean_email = (email or "").strip().lower()
    clean_user = (username or "").strip().lower()
    if not clean_email and not clean_user:
        return False
    now_iso = datetime.now(WITA).isoformat()
    try:
        with closing(db_fn()) as conn, conn:
            if clean_email:
                cur = conn.execute(
                    "UPDATE users SET last_login_at = ? WHERE LOWER(email) = ? AND active = 1",
                    (now_iso, clean_email),
                )
                if cur.rowcount > 0:
                    return True
            if clean_user:
                cur = conn.execute(
                    "UPDATE users SET last_login_at = ? WHERE username = ? AND active = 1",
                    (now_iso, clean_user),
                )
                return cur.rowcount > 0
    except Exception as e:
        print(f"user_touch_login error: {e}", flush=True)
    return False


def user_find_by_identity(conn, username="", email="", user_id=""):
    clean_id = (user_id or "").strip()
    if clean_id:
        row = conn.execute("SELECT * FROM users WHERE id = ? AND active = 1", (clean_id,)).fetchone()
        if row:
            return row
    clean_email = (email or "").strip().lower()
    if clean_email:
        row = conn.execute(
            "SELECT * FROM users WHERE LOWER(email) = ? AND active = 1",
            (clean_email,),
        ).fetchone()
        if row:
            return row
    clean_user = (username or "").strip().lower()
    if clean_user:
        row = conn.execute(
            "SELECT * FROM users WHERE username = ? AND active = 1",
            (clean_user,),
        ).fetchone()
        if row:
            return row
    return None


def parse_recovery_hashes(raw):
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
        return [str(x) for x in parsed] if isinstance(parsed, list) else []
    except Exception:
        return []


def user_mfa_status(db_fn, username="", email=""):
    with closing(db_fn()) as conn:
        row = user_find_by_identity(conn, username=username, email=email)
    if not row:
        return {
            "exists": False,
            "totp_enabled": False,
            "totp_enabled_at": None,
            "recovery_remaining": 0,
        }
    hashes = parse_recovery_hashes(row["totp_recovery_hashes"])
    return {
        "exists": True,
        "id": row["id"],
        "username": row["username"],
        "email": row["email"] or "",
        "totp_enabled": bool(row["totp_enabled"]),
        "totp_enabled_at": row["totp_enabled_at"],
        "recovery_remaining": len(hashes),
    }


def user_mfa_setup_start(db_fn, username="", email="", issuer=_fleet_totp.DEFAULT_ISSUER):
    with closing(db_fn()) as conn, conn:
        row = user_find_by_identity(conn, username=username, email=email)
        if not row:
            raise ValueError("Akun pengguna tidak ditemukan di database lokal")
        secret = _fleet_totp.generate_totp_secret()
        secret_enc = _fleet_sec.encrypt_secret(secret)
        conn.execute(
            "UPDATE users SET totp_pending_secret_enc = ? WHERE id = ?",
            (secret_enc, row["id"]),
        )
        account = row["email"] or row["username"]
        return {
            "secret": secret,
            "otpauth_uri": _fleet_totp.build_otpauth_uri(secret, account, issuer=issuer),
            "account": account,
            "issuer": issuer,
            "username": row["username"],
        }


def user_mfa_setup_confirm(db_fn, username="", email="", code="", now=None):
    with _fleet_locks.MFA_LOCK, closing(db_fn()) as conn, conn:
        conn.execute("BEGIN IMMEDIATE")
        row = user_find_by_identity(conn, username=username, email=email)
        if not row:
            raise ValueError("Akun pengguna tidak ditemukan")
        pending_enc = row["totp_pending_secret_enc"] or ""
        if not pending_enc:
            raise ValueError("Sesi setup Authenticator belum dimulai atau sudah kedaluwarsa")
        secret = _fleet_sec.decrypt_secret(pending_enc)
        if not secret:
            raise ValueError("Gagal mendekripsi secret TOTP")
        ok, matched_step = _fleet_totp.verify_totp_code(secret, code, now=now)
        if not ok or matched_step is None:
            raise ValueError("Kode 6-digit Authenticator tidak valid")

        recovery_codes = _fleet_totp.generate_recovery_codes()
        recovery_hashes = _fleet_totp.hash_recovery_codes(recovery_codes)
        now_iso = datetime.now(WITA).isoformat()
        conn.execute(
            """UPDATE users SET
                totp_enabled = 1,
                totp_secret_enc = ?,
                totp_pending_secret_enc = NULL,
                totp_recovery_hashes = ?,
                totp_last_step = ?,
                totp_enabled_at = ?
            WHERE id = ?""",
            (
                _fleet_sec.encrypt_secret(secret),
                json.dumps(recovery_hashes),
                matched_step,
                now_iso,
                row["id"],
            ),
        )
        return {
            "enabled": True,
            "username": row["username"],
            "totp_enabled_at": now_iso,
            "recovery_codes": recovery_codes,
            "recovery_remaining": len(recovery_codes),
        }


def verify_user_mfa_row(conn, row, code, now=None):
    secret = _fleet_sec.decrypt_secret(row["totp_secret_enc"] or "")
    if not secret:
        return False, None, "Secret TOTP tidak tersedia"

    clean = re.sub(r"[\s-]+", "", str(code or ""))
    if re.fullmatch(r"\d{6}", clean):
        ok, matched_step = _fleet_totp.verify_totp_code(
            secret,
            clean,
            now=now,
            last_step=row["totp_last_step"],
        )
        if ok and matched_step is not None:
            conn.execute(
                "UPDATE users SET totp_last_step = ? WHERE id = ?",
                (matched_step, row["id"]),
            )
            hashes = parse_recovery_hashes(row["totp_recovery_hashes"])
            return True, {"method": "totp", "recovery_remaining": len(hashes)}, None
        return False, None, "Kode Authenticator tidak valid atau sudah dipakai"

    raw_hashes = row["totp_recovery_hashes"] or ""
    hashes = parse_recovery_hashes(raw_hashes)
    matched, remaining = _fleet_totp.verify_and_consume_recovery_code(hashes, code)
    if matched:
        cur = conn.execute(
            "UPDATE users SET totp_recovery_hashes = ? WHERE id = ? AND COALESCE(totp_recovery_hashes, '') = ?",
            (json.dumps(remaining), row["id"], raw_hashes),
        )
        if cur.rowcount == 1:
            return True, {"method": "recovery", "recovery_remaining": len(remaining)}, None
        return False, None, "Recovery code sudah dipakai"

    return False, None, "Kode Authenticator atau recovery code tidak valid"


def user_mfa_verify(db_fn, username="", email="", code="", complete_login=False, now=None):
    with _fleet_locks.MFA_LOCK, closing(db_fn()) as conn, conn:
        conn.execute("BEGIN IMMEDIATE")
        row = user_find_by_identity(conn, username=username, email=email)
        if not row:
            return False, None, "Akun pengguna tidak ditemukan"
        if not bool(row["totp_enabled"]):
            return False, None, "MFA Authenticator belum diaktifkan pada akun ini"
        ok, meta, err = verify_user_mfa_row(conn, row, code, now=now)
        if not ok:
            return False, None, err
        if complete_login:
            now_iso = datetime.now(WITA).isoformat()
            conn.execute("UPDATE users SET last_login_at = ? WHERE id = ?", (now_iso, row["id"]))
        row_keys = row.keys()
        user_payload = {
            "id": row["id"],
            "username": row["username"],
            "role": row["role"],
            "email": row["email"] or "",
            "name": row["name"] or "",
            "totp_enabled": True,
            "token_version": int(row["token_version"] or 1) if "token_version" in row_keys and row["token_version"] is not None else 1,
        }
        return True, {**(meta or {}), "user": user_payload}, None


def user_mfa_disable(db_fn, username="", email="", user_id="", code="", admin_override=False, now=None):
    with _fleet_locks.MFA_LOCK, closing(db_fn()) as conn, conn:
        conn.execute("BEGIN IMMEDIATE")
        row = user_find_by_identity(conn, username=username, email=email, user_id=user_id)
        if not row:
            raise ValueError("Akun pengguna tidak ditemukan")
        if not admin_override:
            if not bool(row["totp_enabled"]):
                raise ValueError("MFA Authenticator belum aktif")
            ok, _, err = verify_user_mfa_row(conn, row, code, now=now)
            if not ok:
                raise ValueError(err or "Kode verifikasi tidak valid")
        conn.execute(
            """UPDATE users SET
                totp_enabled = 0,
                totp_secret_enc = NULL,
                totp_pending_secret_enc = NULL,
                totp_recovery_hashes = NULL,
                totp_last_step = NULL,
                totp_enabled_at = NULL,
                token_version = COALESCE(token_version, 1) + 1
            WHERE id = ?""",
            (row["id"],),
        )
        return {"disabled": True, "id": row["id"], "username": row["username"]}


def user_mfa_regenerate_recovery(db_fn, username="", email="", code="", now=None):
    with _fleet_locks.MFA_LOCK, closing(db_fn()) as conn, conn:
        conn.execute("BEGIN IMMEDIATE")
        row = user_find_by_identity(conn, username=username, email=email)
        if not row:
            raise ValueError("Akun pengguna tidak ditemukan")
        if not bool(row["totp_enabled"]):
            raise ValueError("MFA Authenticator belum aktif")
        secret = _fleet_sec.decrypt_secret(row["totp_secret_enc"] or "")
        ok, matched_step = _fleet_totp.verify_totp_code(
            secret,
            code,
            now=now,
            last_step=row["totp_last_step"],
        )
        if not ok or matched_step is None:
            raise ValueError("Masukkan kode 6-digit Authenticator yang valid untuk membuat ulang recovery code")
        recovery_codes = _fleet_totp.generate_recovery_codes()
        recovery_hashes = _fleet_totp.hash_recovery_codes(recovery_codes)
        conn.execute(
            "UPDATE users SET totp_last_step = ?, totp_recovery_hashes = ? WHERE id = ?",
            (matched_step, json.dumps(recovery_hashes), row["id"]),
        )
        return {
            "recovery_codes": recovery_codes,
            "recovery_remaining": len(recovery_codes),
        }


def cf_access_config():
    return {
        "token": os.environ.get("CLOUDFLARE_API_TOKEN", "").strip(),
        "account_id": os.environ.get("CLOUDFLARE_ACCOUNT_ID", "").strip(),
        "app_id": os.environ.get("CLOUDFLARE_ACCESS_APP_ID", "").strip(),
        "policy_id": os.environ.get("CLOUDFLARE_ACCESS_POLICY_ID", "").strip(),
        "api_base": os.environ.get("CLOUDFLARE_API_BASE_URL", "https://api.cloudflare.com/client/v4").strip().rstrip("/"),
    }


def cf_active_user_emails(db_fn):
    emails = set()
    try:
        with closing(db_fn()) as conn:
            rows = conn.execute(
                "SELECT email FROM users WHERE active = 1 AND email IS NOT NULL AND TRIM(email) != ''"
            ).fetchall()
        for r in rows:
            em = str(r["email"] or "").strip().lower()
            if _fleet_sec.is_valid_external_email(em):
                emails.add(em)
    except Exception as e:
        print(f"cf_active_user_emails error: {e}", flush=True)
    return sorted(emails)


def cf_build_include_rules(existing_include, emails):
    preserved = []
    if isinstance(existing_include, list):
        for rule in existing_include:
            if isinstance(rule, dict) and "email" not in rule:
                preserved.append(rule)
    for em in emails:
        preserved.append({"email": {"email": em}})
    return preserved


def cf_api_request(url, token, method="GET", payload=None, timeout=12):
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def cf_sync_status_summary(db_fn):
    cfg = cf_access_config()
    configured = bool(cfg["token"] and cfg["account_id"] and cfg["policy_id"])
    emails = cf_active_user_emails(db_fn)
    return {
        "configured": configured,
        "account_id": cfg["account_id"],
        "app_id": cfg["app_id"],
        "policy_id": cfg["policy_id"],
        "active_emails_count": len(emails),
        "last_synced_at": CF_SYNC_STATE.get("last_synced_at"),
        "last_status": CF_SYNC_STATE.get("last_status", "idle"),
        "last_detail": CF_SYNC_STATE.get("last_detail", ""),
        "policy_name": CF_SYNC_STATE.get("policy_name", ""),
    }


def sync_cloudflare_access_policy(db_fn, cf_api_request_fn=None):
    with _fleet_locks.CF_SYNC_LOCK:
        return sync_cloudflare_access_policy_locked(db_fn, cf_api_request_fn=cf_api_request_fn)


def sync_cloudflare_access_policy_locked(db_fn, cf_api_request_fn=None):
    req_fn = cf_api_request_fn or cf_api_request
    cfg = cf_access_config()
    emails = cf_active_user_emails(db_fn)
    if not (cfg["token"] and cfg["account_id"] and cfg["policy_id"]):
        detail = "Belum dikonfigurasi: isi CLOUDFLARE_API_TOKEN, CLOUDFLARE_ACCOUNT_ID, dan CLOUDFLARE_ACCESS_POLICY_ID"
        CF_SYNC_STATE.update({
            "last_status": "unconfigured",
            "last_detail": detail,
            "emails_count": len(emails),
        })
        return {
            "configured": False,
            "synced": False,
            "status": "unconfigured",
            "detail": detail,
            "emails_count": len(emails),
            "emails": emails,
        }

    if not emails:
        detail = "Sinkronisasi dilewati: tidak ada email user aktif (proteksi anti-lockout)"
        CF_SYNC_STATE.update({
            "last_status": "skipped",
            "last_detail": detail,
            "emails_count": 0,
        })
        return {
            "configured": True,
            "synced": False,
            "status": "skipped",
            "detail": detail,
            "emails_count": 0,
            "emails": [],
        }

    candidates = []
    if cfg["app_id"]:
        candidates.append(
            f"{cfg['api_base']}/accounts/{cfg['account_id']}/access/apps/{cfg['app_id']}/policies/{cfg['policy_id']}"
        )
    candidates.append(
        f"{cfg['api_base']}/accounts/{cfg['account_id']}/access/policies/{cfg['policy_id']}"
    )

    last_err = ""
    for target_url in candidates:
        try:
            get_resp = req_fn(target_url, cfg["token"], method="GET")
            if not isinstance(get_resp, dict) or not get_resp.get("success"):
                errs = get_resp.get("errors", []) if isinstance(get_resp, dict) else []
                raise RuntimeError(f"Cloudflare GET policy gagal: {errs or get_resp}")

            policy_obj = get_resp.get("result") or {}
            put_body = {
                k: v
                for k, v in policy_obj.items()
                if k not in ("id", "uid", "created_at", "updated_at", "reusable")
                and v is not None
            }
            put_body["name"] = policy_obj.get("name") or "SOAR Authorized Users"
            put_body["decision"] = policy_obj.get("decision") or "allow"
            put_body["include"] = cf_build_include_rules(policy_obj.get("include"), emails)

            put_resp = req_fn(target_url, cfg["token"], method="PUT", payload=put_body)
            if not isinstance(put_resp, dict) or not put_resp.get("success"):
                errs = put_resp.get("errors", []) if isinstance(put_resp, dict) else []
                raise RuntimeError(f"Cloudflare PUT policy gagal: {errs or put_resp}")

            synced_at = datetime.now(WITA).isoformat()
            policy_name = str(put_resp.get("result", {}).get("name") or put_body["name"])
            detail = f"Tersinkron ke policy '{policy_name}' ({len(emails)} email aktif)"
            CF_SYNC_STATE.update({
                "last_synced_at": synced_at,
                "last_status": "synced",
                "last_detail": detail,
                "emails_count": len(emails),
                "policy_name": policy_name,
            })
            return {
                "configured": True,
                "synced": True,
                "status": "synced",
                "detail": detail,
                "policy_name": policy_name,
                "emails_count": len(emails),
                "emails": emails,
                "synced_at": synced_at,
            }
        except urllib.error.HTTPError as he:
            err_body = ""
            try:
                err_body = he.read().decode("utf-8", errors="replace")[:300]
            except Exception:
                pass
            last_err = f"HTTP {he.code}: {err_body or he.reason}"
            if he.code == 404 and target_url != candidates[-1]:
                continue
            break
        except Exception as e:
            last_err = str(e)
            break

    detail = f"Gagal sinkron Cloudflare Access: {last_err}"
    print(f"sync_cloudflare_access_policy error: {detail}", flush=True)
    CF_SYNC_STATE.update({
        "last_status": "error",
        "last_detail": detail,
        "emails_count": len(emails),
    })
    return {
        "configured": True,
        "synced": False,
        "status": "error",
        "detail": detail,
        "emails_count": len(emails),
        "emails": emails,
    }
