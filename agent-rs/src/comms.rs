use anyhow::Result;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tracing::{error, info, warn};

use crate::fim::command_target_allowed;
use crate::quarantine::{do_restore, execute_quarantine_idempotent, get_quarantine_dir};
use crate::scanner::do_scan;
use crate::firewall::{do_block_ip, do_unblock_ip};
use crate::sinkhole::{do_sinkhole, do_unsinkhole};

/// Retry 3x backoff dipakai jalur malware, phishing, maupun sensor process-chain.
/// ponytail: client dipakai ulang (satu connection pool). Dulu tiap POST
/// bikin Client baru (rebuild TLS config + pool) = CPU + alokasi sia-sia,
/// apalagi saat event storm.
pub(crate) const MAX_SPOOL_ITEMS: usize = 200;

/// Server menolak ISI event (bukan gangguan sementara): dikirim ulang pun pasti ditolak lagi.
/// 401/404 sengaja tidak termasuk: itu masalah token/workflow yang bisa pulih.
#[derive(Debug)]
struct PayloadRejected(String);

impl std::fmt::Display for PayloadRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PayloadRejected {}

fn is_payload_rejection(status: reqwest::StatusCode) -> bool {
    matches!(status.as_u16(), 400 | 413 | 415 | 422)
}

/// Event keamanan yang dibuang harus tetap terlihat di log lokal.
fn log_rejected_event(error: &anyhow::Error, payload: &serde_json::Value) {
    let preview: String = payload.to_string().chars().take(2000).collect();
    error!(error = %error, payload = %preview, "event DIBUANG: ditolak permanen oleh server");
}

fn spool_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

pub(crate) fn event_spool_path() -> PathBuf {
    get_quarantine_dir().join("event-spool.jsonl")
}

pub(crate) fn spool_event_to_path(spool_path: &Path, webhook: &str, payload: &serde_json::Value) {
    let _guard = spool_lock().lock().unwrap();
    if let Some(parent) = spool_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let mut lines: Vec<String> = if let Ok(content) = std::fs::read_to_string(spool_path) {
        content
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| l.to_string())
            .collect()
    } else {
        Vec::new()
    };
    let entry = serde_json::json!({ "webhook": webhook, "payload": payload });
    if let Ok(line) = serde_json::to_string(&entry) {
        lines.push(line);
        if lines.len() > MAX_SPOOL_ITEMS {
            let drain = lines.len() - MAX_SPOOL_ITEMS;
            lines.drain(..drain);
        }
        let body = if lines.is_empty() {
            String::new()
        } else {
            format!("{}\n", lines.join("\n"))
        };
        let _ = std::fs::write(spool_path, body);
    }
}

pub(crate) async fn replay_spool_from_path(
    spool_path: &Path,
    client: &reqwest::Client,
    webhook_secret: &str,
    poll_token: &str,
    max_batch: usize,
) -> usize {
    let lines: Vec<String> = {
        let _guard = spool_lock().lock().unwrap_or_else(|e| e.into_inner());
        let Ok(content) = std::fs::read_to_string(spool_path) else {
            return 0;
        };
        let collected: Vec<String> = content
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| l.to_string())
            .collect();
        let _ = std::fs::remove_file(spool_path);
        collected
    };
    if lines.is_empty() {
        return 0;
    }

    let mut replayed = 0usize;
    let mut remaining: Vec<String> = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        if replayed >= max_batch {
            remaining.extend(lines[idx..].iter().cloned());
            break;
        }
        let Ok(item) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        let Some(wh) = item
            .get("webhook")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let Some(payload) = item.get("payload") else {
            continue;
        };
        match post_to_n8n(client, wh, webhook_secret, poll_token, payload).await {
            Ok(_) => replayed += 1,
            // Lewati, jangan berhenti: satu event rusak tidak boleh menahan event di belakangnya.
            Err(e) if e.is::<PayloadRejected>() => log_rejected_event(&e, payload),
            Err(_) => {
                remaining.extend(lines[idx..].iter().cloned());
                break;
            }
        }
    }

    if !remaining.is_empty() {
        let _guard = spool_lock().lock().unwrap_or_else(|e| e.into_inner());
        let mut combined = remaining;
        if let Ok(newer) = std::fs::read_to_string(spool_path) {
            combined.extend(
                newer
                    .lines()
                    .filter(|l| !l.trim().is_empty())
                    .map(|l| l.to_string()),
            );
        }
        let _ = std::fs::write(spool_path, format!("{}\n", combined.join("\n")));
    }
    replayed
}

pub(crate) async fn post_payload_with_retry(
    client: &reqwest::Client,
    webhook: &str,
    webhook_secret: &str,
    poll_token: &str,
    payload: &serde_json::Value,
    target_label: &str,
) -> bool {
    for attempt in 1..=3 {
        match post_to_n8n(client, webhook, webhook_secret, poll_token, payload).await {
            Ok(_) => return true,
            Err(e) if e.is::<PayloadRejected>() => {
                log_rejected_event(&e, payload);
                return false;
            }
            Err(e) => {
                warn!(attempt, target = %target_label, error = %e, "POST gagal, retry");
                tokio::time::sleep(Duration::from_secs(attempt)).await;
            }
        }
    }
    error!(target = %target_label, "POST gagal 3x, spool event ke disk");
    if !cfg!(test) {
        spool_event_to_path(&event_spool_path(), webhook, payload);
    }
    false
}

pub(crate) async fn post_with_retry(
    client: &reqwest::Client,
    webhook: &str,
    webhook_secret: &str,
    poll_token: &str,
    payload: &serde_json::Value,
    path: &Path,
) -> bool {
    let label = path.display().to_string();
    post_payload_with_retry(client, webhook, webhook_secret, poll_token, payload, &label).await
}

pub(crate) async fn post_to_n8n(
    client: &reqwest::Client,
    webhook: &str,
    webhook_secret: &str,
    poll_token: &str,
    payload: &serde_json::Value,
) -> Result<()> {
    let mut req = client.post(webhook).json(payload);
    if !webhook_secret.is_empty() {
        req = req.header("X-SOAR-Webhook-Secret", webhook_secret);
    }
    if !poll_token.is_empty() {
        req = req.bearer_auth(poll_token);
    }
    let resp = req.send().await?;
    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        let preview: String = body.chars().take(200).collect();
        let message = format!("n8n webhook {} -> {} body: {}", webhook, status, preview);
        if is_payload_rejection(status) {
            return Err(PayloadRejected(message).into());
        }
        anyhow::bail!(message);
    }
    info!(status = %status, "POST ok ke n8n");
    Ok(())
}

pub(crate) fn build_command_ack_payload(
    cmd_id: &str,
    agent_id: &str,
    ok: bool,
    output: &str,
) -> serde_json::Value {
    serde_json::json!({
        "id": cmd_id,
        "agent_id": agent_id,
        "status": if ok { "succeeded" } else { "failed" },
        "ok": ok,
        "output": output,
    })
}

pub(crate) fn should_retry_ack_status(status: reqwest::StatusCode) -> bool {
    status == reqwest::StatusCode::TOO_MANY_REQUESTS || status.is_server_error()
}

pub(crate) async fn send_command_ack_with_retry(
    client: &reqwest::Client,
    base: &str,
    poll_token: &str,
    cmd_id: &str,
    agent_id: &str,
    ok: bool,
    output: &str,
    backoff_base: Duration,
) -> bool {
    let url = format!("{}/api/commands/ack", base.trim_end_matches('/'));
    let payload = build_command_ack_payload(cmd_id, agent_id, ok, output);
    const MAX_ATTEMPTS: usize = 3;
    for attempt in 1..=MAX_ATTEMPTS {
        match client
            .post(&url)
            .bearer_auth(poll_token)
            .json(&payload)
            .send()
            .await
        {
            Ok(resp) => {
                let status = resp.status();
                if status.is_success() {
                    info!(cmd_id = %cmd_id, ok = ok, "ACK command terkirim");
                    return true;
                }
                let body = resp.text().await.unwrap_or_default();
                let body_preview: String = body.chars().take(200).collect();
                if should_retry_ack_status(status) && attempt < MAX_ATTEMPTS {
                    warn!(status = %status, cmd_id = %cmd_id, attempt, "ACK command sementara gagal, retry");
                } else {
                    warn!(status = %status, body = %body_preview, cmd_id = %cmd_id, "server menolak ACK command");
                    return false;
                }
            }
            Err(e) => {
                if attempt < MAX_ATTEMPTS {
                    warn!(error = %e, cmd_id = %cmd_id, attempt, "kirim ACK command gagal, retry");
                } else {
                    warn!(error = %e, cmd_id = %cmd_id, "kirim ACK command gagal");
                    return false;
                }
            }
        }
        tokio::time::sleep(backoff_base * attempt as u32).await;
    }
    false
}

pub(crate) async fn send_command_ack(
    client: &reqwest::Client,
    base: &str,
    poll_token: &str,
    cmd_id: &str,
    agent_id: &str,
    ok: bool,
    output: &str,
) {
    let _ = send_command_ack_with_retry(
        client,
        base,
        poll_token,
        cmd_id,
        agent_id,
        ok,
        output,
        Duration::from_secs(1),
    )
    .await;
}

pub(crate) fn init_pqc_tls_provider() {
    // Gunakan aws-lc-rs sebagai crypto provider rustls (mendukung hybrid PQC X25519MLKEM768).
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

pub(crate) async fn poll_and_execute_commands(
    client: &reqwest::Client,
    scan_client: &reqwest::Client,
    base: &str,
    agent_id: &str,
    agent_name: &str,
    poll_token: &str,
    command_roots: &[PathBuf],
    command_mounts: &Arc<Mutex<Vec<PathBuf>>>,
) {
    let commands_url = format!("{}/api/commands?agent_id={}", base, agent_id);
    match client
        .get(&commands_url)
        .bearer_auth(poll_token)
        .send()
        .await
    {
        Ok(resp) if resp.status() == reqwest::StatusCode::UNAUTHORIZED => {
            warn!("poll commands ditolak: token agent tidak valid")
        }
        Ok(resp) if resp.status().is_success() => match resp.json::<serde_json::Value>().await {
            Ok(v) => {
                if let Some(cmds) = v.get("commands").and_then(|c| c.as_array()) {
                    for cmd in cmds {
                        let cmd_id = cmd
                            .get("id")
                            .and_then(|i| i.as_str())
                            .unwrap_or("")
                            .to_string();
                        let action = cmd.get("action").and_then(|a| a.as_str()).unwrap_or("");
                        let target = cmd.get("target").and_then(|t| t.as_str()).unwrap_or("");
                        if target.is_empty() {
                            send_command_ack(
                                client,
                                base,
                                poll_token,
                                &cmd_id,
                                agent_id,
                                false,
                                "target command kosong",
                            )
                            .await;
                            continue;
                        }
                        if action == "quarantine" {
                            let mut roots = command_roots.to_vec();
                            roots.extend(command_mounts.lock().unwrap().iter().cloned());
                            match execute_quarantine_idempotent(target, &roots) {
                                Ok(d) => {
                                    info!(action = "quarantine", target = %target, detail = %d, "perintah dashboard OK");
                                    send_command_ack(
                                        client,
                                        base,
                                        poll_token,
                                        &cmd_id,
                                        agent_id,
                                        true,
                                        &d,
                                    )
                                    .await;
                                }
                                Err(msg) => {
                                    warn!(action = "quarantine", target = %target, error = %msg, "perintah dashboard gagal");
                                    send_command_ack(
                                        client,
                                        base,
                                        poll_token,
                                        &cmd_id,
                                        agent_id,
                                        false,
                                        &msg,
                                    )
                                    .await;
                                }
                            }
                            continue;
                        }
                        if action == "scan" || action == "restore" || action == "unquarantine" {
                            let mut roots = command_roots.to_vec();
                            roots.extend(command_mounts.lock().unwrap().iter().cloned());
                            if !command_target_allowed(Path::new(target), &roots, action) {
                                let msg = "target command ditolak (bukan absolut / traversal / di luar watch root)";
                                warn!(action = %action, target = %target, "{msg}");
                                send_command_ack(
                                    client,
                                    base,
                                    poll_token,
                                    &cmd_id,
                                    agent_id,
                                    false,
                                    msg,
                                )
                                .await;
                                continue;
                            }
                        }
                        match action {
                            "restore" | "unquarantine" => match do_restore(target) {
                                Ok(d) => {
                                    info!(action = %action, target = %target, detail = %d, "perintah restore OK");
                                    send_command_ack(
                                        client,
                                        base,
                                        poll_token,
                                        &cmd_id,
                                        agent_id,
                                        true,
                                        &d,
                                    )
                                    .await;
                                }
                                Err(e) => {
                                    let msg = e.to_string();
                                    warn!(action = %action, target = %target, error = %msg, "perintah restore gagal");
                                    send_command_ack(
                                        client,
                                        base,
                                        poll_token,
                                        &cmd_id,
                                        agent_id,
                                        false,
                                        &msg,
                                    )
                                    .await;
                                }
                            },
                            "sinkhole" => match do_sinkhole(target) {
                                Ok(d) => {
                                    info!(action = %action, target = %target, dest = %d, "perintah dashboard OK");
                                    send_command_ack(
                                        client,
                                        base,
                                        poll_token,
                                        &cmd_id,
                                        agent_id,
                                        true,
                                        &d,
                                    )
                                    .await;
                                }
                                Err(e) => {
                                    let msg = e.to_string();
                                    warn!(action = %action, target = %target, error = %msg, "perintah dashboard gagal");
                                    send_command_ack(
                                        client,
                                        base,
                                        poll_token,
                                        &cmd_id,
                                        agent_id,
                                        false,
                                        &msg,
                                    )
                                    .await;
                                }
                            },
                            "unsinkhole" => match do_unsinkhole(target) {
                                Ok(d) => {
                                    info!(action = %action, target = %target, dest = %d, "perintah unsinkhole OK");
                                    send_command_ack(
                                        client,
                                        base,
                                        poll_token,
                                        &cmd_id,
                                        agent_id,
                                        true,
                                        &d,
                                    )
                                    .await;
                                }
                                Err(e) => {
                                    let msg = e.to_string();
                                    warn!(action = %action, target = %target, error = %msg, "perintah unsinkhole gagal");
                                    send_command_ack(
                                        client,
                                        base,
                                        poll_token,
                                        &cmd_id,
                                        agent_id,
                                        false,
                                        &msg,
                                    )
                                    .await;
                                }
                            },
                            "block_ip" => match do_block_ip(target) {
                                Ok(d) => {
                                    info!(action = %action, target = %target, detail = %d, "perintah block_ip OK");
                                    send_command_ack(
                                        client,
                                        base,
                                        poll_token,
                                        &cmd_id,
                                        agent_id,
                                        true,
                                        &d,
                                    )
                                    .await;
                                }
                                Err(e) => {
                                    let msg = e.to_string();
                                    warn!(action = %action, target = %target, error = %msg, "perintah block_ip gagal");
                                    send_command_ack(
                                        client,
                                        base,
                                        poll_token,
                                        &cmd_id,
                                        agent_id,
                                        false,
                                        &msg,
                                    )
                                    .await;
                                }
                            },
                            "unblock_ip" => match do_unblock_ip(target) {
                                Ok(d) => {
                                    info!(action = %action, target = %target, detail = %d, "perintah unblock_ip OK");
                                    send_command_ack(
                                        client,
                                        base,
                                        poll_token,
                                        &cmd_id,
                                        agent_id,
                                        true,
                                        &d,
                                    )
                                    .await;
                                }
                                Err(e) => {
                                    let msg = e.to_string();
                                    warn!(action = %action, target = %target, error = %msg, "perintah unblock_ip gagal");
                                    send_command_ack(
                                        client,
                                        base,
                                        poll_token,
                                        &cmd_id,
                                        agent_id,
                                        false,
                                        &msg,
                                    )
                                    .await;
                                }
                            },
                            "scan" => {
                                let c = scan_client.clone();
                                let b = base.to_string();
                                let id = agent_id.to_string();
                                let nm = agent_name.to_string();
                                let tgt = target.to_string();
                                let tok = poll_token.to_string();
                                let cid = cmd_id.clone();
                                tokio::spawn(async move {
                                    match do_scan(&c, &b, &tok, &id, &nm, &tgt, "on-demand").await
                                    {
                                        Ok(d) => {
                                            info!(action = "scan", target = %tgt, detail = %d, "perintah dashboard OK");
                                            send_command_ack(&c, &b, &tok, &cid, &id, true, &d)
                                                .await;
                                        }
                                        Err(e) => {
                                            let msg = e.to_string();
                                            warn!(action = "scan", target = %tgt, error = %msg, "perintah dashboard gagal");
                                            send_command_ack(&c, &b, &tok, &cid, &id, false, &msg)
                                                .await;
                                        }
                                    }
                                });
                            }
                            _ => {
                                warn!(action = %action, "aksi queue tak dikenal, lewati");
                                send_command_ack(
                                    client,
                                    base,
                                    poll_token,
                                    &cmd_id,
                                    agent_id,
                                    false,
                                    "aksi queue tak dikenal",
                                )
                                .await;
                            }
                        }
                    }
                }
            }
            Err(e) => warn!(error = %e, "parse commands gagal"),
        },
        Ok(resp) => warn!(status = %resp.status(), "poll commands ditolak"),
        Err(e) => warn!(error = %e, "poll commands gagal"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Server HTTP palsu: balas tiap koneksi dengan status berikutnya, lalu kembalikan jumlah request.
    async fn serve_statuses(statuses: Vec<&'static str>) -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/api/agent/webhook/alert", listener.local_addr().unwrap());
        let handle = tokio::spawn(async move {
            for status in statuses {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 4096];
                let _ = sock.read(&mut buf).await.unwrap();
                let resp = format!("HTTP/1.1 {status}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}");
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
        });
        (url, handle)
    }

    fn spool_with(name: &str, url: &str, count: usize) -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!("soar-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let spool = dir.join("event-spool.jsonl");
        for seq in 0..count {
            spool_event_to_path(&spool, url, &serde_json::json!({ "seq": seq }));
        }
        (dir, spool)
    }

    #[tokio::test]
    async fn replay_continues_past_event_the_server_rejects() {
        init_pqc_tls_provider();
        let (url, server) = serve_statuses(vec!["400 Bad Request", "200 OK", "200 OK"]).await;
        let (dir, spool) = spool_with("spool-poison", &url, 3);

        let replayed = replay_spool_from_path(&spool, &reqwest::Client::new(), "", "tok", 20).await;

        assert_eq!(replayed, 2, "event sehat di belakang event rusak harus tetap terkirim");
        assert!(!spool.exists(), "event yang ditolak permanen tidak boleh diantre ulang");
        server.await.unwrap();
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn replay_keeps_all_events_when_server_is_unavailable_or_unauthorized() {
        init_pqc_tls_provider();
        for status in ["502 Bad Gateway", "401 Unauthorized", "404 Not Found", "429 Too Many Requests"] {
            let (url, server) = serve_statuses(vec![status]).await;
            let (dir, spool) = spool_with("spool-transient", &url, 3);

            let replayed = replay_spool_from_path(&spool, &reqwest::Client::new(), "", "tok", 20).await;

            assert_eq!(replayed, 0);
            let kept = std::fs::read_to_string(&spool).unwrap().lines().count();
            assert_eq!(kept, 3, "{status}: gangguan sementara tidak boleh membuang event");
            server.await.unwrap();
            std::fs::remove_dir_all(&dir).ok();
        }
    }
}
