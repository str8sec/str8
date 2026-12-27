//! Login akun lewat API dashboard, dan sesi yang disimpan di laptop.
//!
//! Peran, MFA, pembatasan percobaan, dan audit log tetap ditangani server. Yang disimpan di sini
//! hanya cookie sesinya (berlaku 8 jam), tidak pernah password.

use crate::api::{self, REDIRECTED};
use crate::rows::clean;
use serde_json::{json, Value};
use std::io::{ErrorKind, IsTerminal, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use ureq::http::{header::SET_COOKIE, HeaderMap, Uri};

const COOKIES: [&str; 2] = ["soar_session", "soar_mfa"];

#[derive(Clone, Debug, PartialEq)]
pub struct Session {
    /// Asal dashboard, mis. `https://soar.contoh.id`. Cookie hanya boleh dikirim ke sini.
    pub url: String,
    pub cookie: String,
    /// Untuk ditampilkan: `budi (analyst)`.
    pub account: String,
}

/// Lokasi file sesi: `$XDG_CONFIG_HOME/str8/session.json`, atau `~/.config/str8/session.json`.
pub fn path() -> Result<PathBuf, String> {
    let absolute = |name| std::env::var_os(name).map(PathBuf::from);
    absolute("XDG_CONFIG_HOME")
        .filter(|path| path.is_absolute())
        .or_else(|| absolute("HOME").map(|home| home.join(".config")))
        .map(|config| config.join("str8/session.json"))
        .ok_or_else(|| "HOME tidak diset, jadi sesi tidak bisa disimpan".to_owned())
}

/// `None` kalau belum login, atau filenya rusak sehingga perlu login ulang.
pub fn load(path: &Path) -> Option<Session> {
    let saved: Value = serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()?;
    let field = |name| saved.get(name)?.as_str().map(str::to_owned);
    Some(Session {
        url: field("url")?,
        cookie: field("cookie")?,
        account: field("account")?,
    })
}

pub fn save(path: &Path, session: &Session) -> Result<(), String> {
    let write = || {
        if let Some(folder) = path.parent() {
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true).mode(0o700).create(folder)?;
        }
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true).mode(0o600);
        let mut file = options.open(path)?;
        // `mode` hanya berlaku untuk file baru.
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        let saved =
            json!({"url": session.url, "cookie": session.cookie, "account": session.account});
        file.write_all(saved.to_string().as_bytes())
    };
    write().map_err(|error| format!("sesi gagal disimpan di {}: {error}", path.display()))
}

/// Menghapus sesi. `false` berarti memang belum login.
pub fn forget(path: &Path) -> Result<bool, String> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(format!("gagal menghapus {}: {error}", path.display())),
    }
}

/// Mengambil asal (`skema://host:port`) dari alamat yang diketik. HTTP polos ditolak kecuali ke
/// mesin sendiri, karena password dan cookie akan terbaca di jaringan.
pub fn origin(url: &str, allow_http: bool) -> Result<String, String> {
    let url = url.trim();
    let invalid = || format!("alamat tidak valid: {url:?} (contoh: https://soar.contoh.id)");
    let parsed: Uri = url.parse().map_err(|_| invalid())?;
    let (Some(scheme), Some(authority)) = (parsed.scheme_str(), parsed.authority()) else {
        return Err(invalid());
    };
    if authority.as_str().contains('@') {
        return Err(invalid());
    }
    let host = authority.host().trim_matches(['[', ']']);
    let is_local = host == "localhost"
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    match scheme {
        "https" => {}
        "http" if is_local || allow_http => {}
        "http" => {
            return Err(format!(
                "{authority} memakai HTTP tanpa enkripsi, jadi password bisa disadap. Pakai \
                 https://, atau --allow-http kalau jaringannya memang tepercaya"
            ))
        }
        _ => return Err(invalid()),
    }
    Ok(format!("{scheme}://{authority}"))
}

/// Login ke dashboard di `url` (hasil [`origin`]). `code` dipanggil hanya kalau akun memakai MFA.
pub fn login(
    url: &str,
    username: &str,
    password: &str,
    code: impl FnOnce() -> Result<String, String>,
) -> Result<Session, String> {
    let credentials = json!({"username": username, "password": password});
    let (mut body, mut headers) = post(url, "/api/auth/login", &credentials)?;
    if body.get("mfa_required") == Some(&Value::Bool(true)) {
        let challenge = body.get("mfa_token").cloned().unwrap_or(Value::Null);
        let answer = json!({"code": code()?.trim(), "mfa_token": challenge});
        (body, headers) = post(url, "/api/auth/mfa/verify", &answer)?;
    }
    let cookie = cookies(&headers);
    if !cookie.contains("soar_session=") {
        return Err("server tidak memberi sesi; pastikan alamatnya dashboard str8".to_owned());
    }
    Ok(Session {
        url: url.to_owned(),
        cookie,
        account: account(&body),
    })
}

/// Sesi dengan nama dan peran terbaru dari server, atau `None` kalau sudah tidak berlaku.
pub fn check(session: &Session) -> Result<Option<Session>, String> {
    let request = api::agent(true).get(format!("{}/api/auth/me", session.url));
    let mut response = request
        .header("Cookie", &session.cookie)
        .call()
        .map_err(|error| format!("{} tidak bisa dihubungi: {error}", session.url))?;
    if response.status().is_redirection() {
        return Err(REDIRECTED.to_owned());
    }
    let body: Value = response
        .body_mut()
        .read_json()
        .map_err(|error| format!("respons dashboard tidak valid: {error}"))?;
    let is_active = body.get("authenticated") == Some(&Value::Bool(true));
    Ok(is_active.then(|| Session {
        account: account(&body),
        ..session.clone()
    }))
}

/// Menanyakan akun di terminal, login, lalu menyimpan sesinya.
pub fn login_in_terminal(url: Option<&str>, allow_http: bool) -> Result<Session, String> {
    if !std::io::stdin().is_terminal() {
        return Err("belum login; jalankan `login` dari terminal".to_owned());
    }
    let url = match url {
        Some(url) => url.to_owned(),
        None => ask("Alamat dashboard: ")?,
    };
    let url = origin(&url, allow_http)?;
    // Alamat yang salah atau dijaga SSO ketahuan di sini, sebelum password diketik.
    check(&Session {
        url: url.clone(),
        cookie: String::new(),
        account: String::new(),
    })?;
    println!("Login ke {url}");
    let username = ask("Username: ")?;
    let password = rpassword::prompt_password("Password: ").map_err(|error| error.to_string())?;
    let code = || ask("Kode authenticator atau recovery code: ");
    let session = login(&url, &username, &password, code)?;
    save(&path()?, &session)?;
    println!("Masuk sebagai {}.", session.account);
    Ok(session)
}

fn ask(question: &str) -> Result<String, String> {
    print!("{question}");
    let mut answer = String::new();
    let read = std::io::stdout()
        .flush()
        .and_then(|()| std::io::stdin().read_line(&mut answer));
    match (read, answer.trim()) {
        (Err(error), _) => Err(error.to_string()),
        (Ok(_), "") => Err("dibatalkan, isian kosong".to_owned()),
        (Ok(_), answer) => Ok(answer.to_owned()),
    }
}

fn post(url: &str, path: &str, body: &Value) -> Result<(Value, HeaderMap), String> {
    let mut response = api::agent(false)
        .post(format!("{url}{path}"))
        // Server menolak login tanpa Origin yang terdaftar di DASHBOARD_ALLOWED_ORIGINS.
        .header("Origin", url)
        .send_json(body)
        .map_err(|error| format!("{url} tidak bisa dihubungi: {error}"))?;
    let status = response.status();
    if status.is_redirection() {
        return Err(REDIRECTED.to_owned());
    }
    let headers = response.headers().clone();
    let body = response.body_mut().read_json::<Value>();
    if status.is_success() {
        let body = body.map_err(|_| format!("{url} bukan dashboard str8"))?;
        return Ok((body, headers));
    }
    let reason = body.ok().and_then(|body| {
        let reason = body.get("error")?.as_str()?;
        Some(clean(reason))
    });
    Err(reason.unwrap_or_else(|| format!("login gagal (HTTP {})", status.as_u16())))
}

/// Cookie sesi dari `Set-Cookie`, siap dikirim balik sebagai header `Cookie`.
fn cookies(headers: &HeaderMap) -> String {
    let pairs = headers.get_all(SET_COOKIE).iter().filter_map(|header| {
        let pair = header.to_str().ok()?.split(';').next()?.trim();
        let (name, value) = pair.split_once('=')?;
        (COOKIES.contains(&name) && !value.is_empty()).then_some(pair)
    });
    pairs.collect::<Vec<_>>().join("; ")
}

fn account(body: &Value) -> String {
    let field = |name| body.pointer(name).and_then(Value::as_str).unwrap_or("?");
    clean(&format!(
        "{} ({})",
        field("/user/username"),
        field("/user/role")
    ))
}

#[cfg(test)]
#[path = "session_tests.rs"]
mod tests;
