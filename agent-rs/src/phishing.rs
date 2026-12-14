use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tracing::info;

use crate::comms::post_payload_with_retry;
use crate::Args;

/// Sensor URL phishing: ekstrak http(s) dari file pointer/attachment.
/// Phishing TA sering masuk sebagai lampiran (.url shortcut, .html invoice
/// palsu). Tanpa regex crate: pindai substring, hentikan di delimiter.
/// Baca dibatasi 256KB, maks 5 URL unik per file (hemat kuota GSB/URLScan).
pub(crate) fn extract_urls(path: &Path) -> Vec<String> {
    const MAX_READ: u64 = 256 * 1024;
    const MAX_URLS: usize = 5;
    let file = match File::open(path) {
        Ok(f) => f,
        Err(_) => return vec![],
    };
    let mut buf = Vec::new();
    if file.take(MAX_READ).read_to_end(&mut buf).is_err() {
        return vec![];
    }
    let text = String::from_utf8_lossy(&buf);
    let mut out: Vec<String> = vec![];
    let mut i = 0;
    while i < text.len() && out.len() < MAX_URLS {
        let rest = &text[i..];
        // Ambil kemunculan paling awal dari kedua skema (jangan prioritaskan
        // https: http://a lalu https://b harus kena dua-duanya).
        let start = rest
            .find("https://")
            .into_iter()
            .chain(rest.find("http://"))
            .min()
            .map(|s| i + s);
        let start = match start {
            Some(s) => s,
            None => break,
        };
        let mut end = start;
        for (j, c) in text[start..].char_indices() {
            if c.is_whitespace() || "\"'<>(),;\\".contains(c) {
                break;
            }
            end = start + j + c.len_utf8();
        }
        let url = text[start..end]
            .trim_end_matches(|c| c == '.' || c == ')' || c == ',')
            .to_string();
        if url.len() > 10 && !out.contains(&url) {
            out.push(url);
        }
        i = end.max(start + 1);
    }
    out
}

/// Ekstensi yang memicu sensor phishing (selain tetap/divert jalur malware).
/// Bentuk sama dengan payload uji E3 (rule 100002) yang dipakai benchmark.
pub(crate) fn build_phishing_payload(args: &Args, path: &Path, url: &str) -> serde_json::Value {
    build_phishing_payload_with_src(args, path, url, "0.0.0.0", "file_sensor")
}

pub(crate) fn build_phishing_payload_with_src(
    args: &Args,
    path: &Path,
    url: &str,
    srcip: &str,
    source: &str,
) -> serde_json::Value {
    serde_json::json!({
        "rule": {"id": "100002", "level": 10, "description": "Phishing URL detected."},
        "agent": {"id": args.agent_id, "name": args.agent_name},
        "timestamp": chrono::Utc::now().to_rfc3339(),
        "data": {
            "url": url,
            "srcip": srcip,
            "source": source,
            "event_type": "phishing_url",
            "source_file": path.to_string_lossy()
        }
    })
}

/// Parse 1 baris log phishing eksternal (JSON `/var/log/phishing-events.log` atau Squid access.log).
/// Mengembalikan `(url, srcip, source)` bila baris memuat indikator URL `http(s)://`.
pub(crate) fn parse_phishing_log_line(line: &str) -> Option<(String, String, String)> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with('{') {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(trimmed) {
            if let Some(ev_type) = v.get("event_type").and_then(|x| x.as_str()) {
                if ev_type != "phishing_url" {
                    return None;
                }
            }
            let url = v
                .pointer("/data/url")
                .or_else(|| v.get("url"))
                .and_then(|x| x.as_str())
                .map(|s| s.trim())
                .filter(|s| s.starts_with("https://") || s.starts_with("http://"))?;
            let srcip = v
                .pointer("/data/srcip")
                .or_else(|| v.get("srcip"))
                .or_else(|| v.get("client_ip"))
                .and_then(|x| x.as_str())
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .unwrap_or("0.0.0.0");
            let source = v
                .pointer("/data/source")
                .or_else(|| v.get("source"))
                .and_then(|x| x.as_str())
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .unwrap_or("phishing_log");
            return Some((url.to_string(), srcip.to_string(), source.to_string()));
        }
    }
    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    let url = tokens
        .iter()
        .copied()
        .find(|t| t.starts_with("https://") || t.starts_with("http://"))?
        .trim_end_matches(|c| matches!(c, '"' | '\'' | ',' | ';'));
    if url.len() <= 10 {
        return None;
    }
    let srcip = tokens
        .get(2)
        .copied()
        .filter(|t| t.parse::<std::net::IpAddr>().is_ok())
        .unwrap_or("0.0.0.0");
    Some((url.to_string(), srcip.to_string(), "proxy_squid".to_string()))
}

pub(crate) fn spawn_phishing_log_tailer(
    log_paths: Vec<PathBuf>,
    http: reqwest::Client,
    args: Args,
    poll_token: String,
) {
    info!(?log_paths, "sensor tail log phishing aktif");
    tokio::spawn(async move {
        let mut offsets: HashMap<PathBuf, u64> = HashMap::new();
        for p in &log_paths {
            let init_len = std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
            offsets.insert(p.clone(), init_len);
        }
        let mut seen: HashMap<String, std::time::Instant> = HashMap::new();
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let now = std::time::Instant::now();
            seen.retain(|_, ts| now.duration_since(*ts) < Duration::from_secs(60));
            for p in &log_paths {
                let Ok(meta) = std::fs::metadata(p) else {
                    continue;
                };
                let cur_len = meta.len();
                let prev_off = offsets.get(p).copied().unwrap_or(0);
                let start_off = if cur_len < prev_off { 0 } else { prev_off };
                if cur_len == start_off {
                    continue;
                }
                let Ok(mut f) = File::open(p) else {
                    continue;
                };
                if f.seek(SeekFrom::Start(start_off)).is_err() {
                    continue;
                }
                let mut reader = BufReader::new(f);
                let mut buf = String::new();
                while let Ok(n) = reader.read_line(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    if let Some((url, srcip, source)) = parse_phishing_log_line(&buf) {
                        let key = url.to_lowercase();
                        if !seen.contains_key(&key) {
                            seen.insert(key, now);
                            let payload =
                                build_phishing_payload_with_src(&args, p, &url, &srcip, &source);
                            post_payload_with_retry(
                                &http,
                                &args.phishing_webhook,
                                &args.webhook_secret,
                                &poll_token,
                                &payload,
                                &url,
                            )
                            .await;
                        }
                    }
                    buf.clear();
                }
                if let Ok(pos) = reader.stream_position() {
                    offsets.insert(p.clone(), pos);
                }
            }
        }
    });
}

pub(crate) fn resolve_phishing_webhook(webhook: &str, explicit: &str) -> String {
    let exp = explicit.trim();
    if !exp.is_empty() {
        return exp.to_string();
    }
    let wh = webhook.trim().trim_end_matches('/');
    if let Some(prefix) = wh.strip_suffix("/webhook/wazuh-alert") {
        return format!("{prefix}/webhook/wazuh-phishing");
    }
    if let Some(prefix) = wh.strip_suffix("/api/agent/webhook/alert") {
        return format!("{prefix}/api/agent/webhook/phishing");
    }
    "http://127.0.0.1:5678/webhook/wazuh-phishing".to_string()
}
