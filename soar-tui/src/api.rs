//! Klien baca-saja: API fleet-monitor dengan token, atau API dashboard dengan sesi login.

use crate::session::Session;
use serde_json::Value;
use std::time::Duration;

/// Batas atas server. Antrean diurutkan dari yang terlama, jadi di atas batas ini yang terbaru
/// tidak terlihat; UI menandainya dengan `+`.
pub const HITL_LIMIT: i64 = 500;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(6);
pub const REDIRECTED: &str = "server mengalihkan ke halaman lain; kemungkinan alamat ini dijaga \
    SSO seperti Cloudflare Access, yang hanya bisa dilewati browser";

/// Hasil satu sumber data: JSON, atau pesan error siap tampil.
pub type Fetched = Result<Value, String>;

/// Satu putaran pengambilan data. Tiap sumber gagal sendiri-sendiri, karena API key
/// bisa hanya punya sebagian scope (`read:fleet` tanpa `read:intel`, dan sebaliknya).
pub struct Snapshot {
    pub fleet: Fetched,
    pub events: Fetched,
    pub hitl: Fetched,
    pub quarantine: Fetched,
    pub investigations: Fetched,
}

/// Agent HTTP bersama. Pengalihan tidak diikuti, supaya token dan cookie tidak terkirim ke host lain.
pub fn agent(status_is_error: bool) -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_global(Some(REQUEST_TIMEOUT))
        // Bawaan ureq memakai HTTP_PROXY bahkan untuk loopback, jadi token bisa bocor ke proxy.
        .proxy(None)
        .max_redirects(0)
        .http_status_as_error(status_is_error)
        .build()
        .into()
}

pub struct Client {
    agent: ureq::Agent,
    base: String,
    /// Header autentikasi, kalau ada.
    credential: Option<(&'static str, String)>,
    hitl_path: String,
}

impl Client {
    pub fn new(base: &str, token: &str) -> Result<Self, String> {
        let base = base.trim().trim_end_matches('/');
        if !base.starts_with("http://") && !base.starts_with("https://") {
            return Err(format!(
                "URL harus diawali http:// atau https:// (dapat: {base:?})"
            ));
        }
        let token = token.trim();
        Ok(Self {
            agent: agent(true),
            base: base.to_owned(),
            credential: (!token.is_empty()).then(|| ("Authorization", format!("Bearer {token}"))),
            hitl_path: format!("/api/hitl/decisions?limit={HITL_LIMIT}"),
        })
    }

    /// Lewat dashboard: endpointnya sama, kecuali antrean HITL.
    pub fn with_session(session: &Session) -> Self {
        Self {
            agent: agent(true),
            base: session.url.clone(),
            credential: Some(("Cookie", session.cookie.clone())),
            hitl_path: format!("/api/hitl?limit={HITL_LIMIT}"),
        }
    }

    fn get(&self, path: &str) -> Fetched {
        let mut request = self.agent.get(format!("{}{path}", self.base));
        if let Some((name, value)) = &self.credential {
            request = request.header(*name, value);
        }
        let mut response = request
            .call()
            .map_err(|error| match (error, &self.credential) {
                (ureq::Error::StatusCode(401), Some(("Cookie", _))) => {
                    "sesi berakhir; keluar (q) lalu jalankan lagi untuk login".to_owned()
                }
                (error, _) => describe(error),
            })?;
        if response.status().is_redirection() {
            return Err(REDIRECTED.to_owned());
        }
        response
            .body_mut()
            .read_json::<Value>()
            .map_err(|error| format!("respons bukan JSON valid: {error}"))
    }

    /// Mengambil semua sumber secara paralel, jadi satu putaran paling lama [`REQUEST_TIMEOUT`].
    pub fn snapshot(&self) -> Snapshot {
        std::thread::scope(|scope| {
            let spawn = |path: &'static str| scope.spawn(move || self.get(path));
            let fleet = spawn("/api/fleet");
            let events = spawn("/api/events");
            let hitl = scope.spawn(move || self.get(&self.hitl_path));
            let quarantine = spawn("/api/quarantine");
            let investigations = spawn("/api/investigations?limit=100");
            let join = |handle: std::thread::ScopedJoinHandle<'_, Fetched>| {
                handle
                    .join()
                    .unwrap_or_else(|_| Err("thread pengambil data panik".to_owned()))
            };
            Snapshot {
                fleet: join(fleet),
                events: join(events),
                hitl: join(hitl).and_then(reject_soft_error),
                quarantine: join(quarantine),
                investigations: join(investigations),
            }
        })
    }
}

/// `/api/hitl/decisions` membalas 200 dengan `ok: false` saat alert-log mati. Tanpa cek ini,
/// antrean akan terlihat kosong padahal datanya tidak terbaca.
fn reject_soft_error(body: Value) -> Fetched {
    if body.get("ok") == Some(&Value::Bool(false)) {
        let reason = body.get("error").and_then(Value::as_str);
        return Err(reason.unwrap_or("sumber data gagal").to_owned());
    }
    Ok(body)
}

fn describe(error: ureq::Error) -> String {
    match error {
        ureq::Error::StatusCode(401 | 403) => {
            "akses ditolak (cek token / scope API key)".to_owned()
        }
        ureq::Error::StatusCode(code) => format!("HTTP {code}"),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    /// Server HTTP mini: 403 untuk `/api/events`, `ok: false` untuk HITL, JSON untuk sisanya.
    fn serve(requests: usize) -> (String, std::thread::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let answer = move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buffer = [0; 4096];
            let size = stream.read(&mut buffer).unwrap();
            let head = String::from_utf8_lossy(&buffer[..size]).into_owned();
            let (status, body) = if head.starts_with("GET /api/events ") {
                ("403 Forbidden", "{}")
            } else if head.contains("cookie: basi") {
                ("401 Unauthorized", "{}")
            } else if head.starts_with("GET /api/hitl/") {
                ("200 OK", r#"{"ok":false,"error":"alert-log mati"}"#)
            } else {
                ("200 OK", r#"{"stats":{"total":1}}"#)
            };
            let length = body.len();
            write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n{body}"
            )
            .unwrap();
            head
        };
        let handle = std::thread::spawn(move || (0..requests).map(|_| answer()).collect());
        (base, handle)
    }

    #[test]
    fn snapshot_sends_the_token_and_keeps_failures_separate() {
        let (base, server) = serve(5);
        let snapshot = Client::new(&format!("{base}/"), " rahasia ")
            .unwrap()
            .snapshot();
        assert_eq!(snapshot.fleet.unwrap()["stats"]["total"], 1);
        assert!(snapshot.events.unwrap_err().contains("akses ditolak"));
        assert_eq!(snapshot.hitl.unwrap_err(), "alert-log mati");
        assert!(snapshot.quarantine.is_ok() && snapshot.investigations.is_ok());
        for head in server.join().unwrap() {
            let head = head.to_lowercase();
            assert!(head.contains("authorization: bearer rahasia\r\n"), "{head}");
        }
    }

    #[test]
    fn a_session_uses_the_dashboard_and_reports_expiry() {
        let (base, server) = serve(5);
        let snapshot = Client::with_session(&Session {
            url: base,
            cookie: "basi".to_owned(),
            account: String::new(),
        })
        .snapshot();
        assert!(snapshot.fleet.unwrap_err().contains("sesi berakhir"));
        let heads = server.join().unwrap();
        assert!(heads
            .iter()
            .any(|head| head.starts_with("GET /api/hitl?limit=500 ")));
    }

    #[test]
    fn rejects_urls_without_a_scheme() {
        assert!(Client::new("127.0.0.1:8080", "").is_err());
    }

    #[test]
    fn soft_errors_only_trigger_on_ok_false() {
        assert!(reject_soft_error(json!({"ok": true, "decisions": []})).is_ok());
        assert!(reject_soft_error(json!({"ok": false})).is_err());
    }
}
