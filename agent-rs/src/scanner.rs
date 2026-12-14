use anyhow::Result;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use tracing::{info, warn};

use crate::fim::{sha256_file, should_ignore};

/// Batas file per scan on-demand. Folder pilihan (bukan full disk): cukup besar
/// untuk Downloads/USB, tetap kecil biar waktu hash + payload tidak meledak.
pub(crate) const MAX_SCAN_FILES: usize = 2000;

/// Satu scan pada satu waktu (on-demand vs terjadwal). Serialisasi ini
/// mencegah dua walk hashing bareng yang bikin CPU/laptop panas.
static SCAN_BUSY: AtomicBool = AtomicBool::new(false);

struct ScanGuard;
impl Drop for ScanGuard {
    fn drop(&mut self) {
        SCAN_BUSY.store(false, Ordering::SeqCst);
    }
}

/// Root scan terjadwal: pakai `--scan-roots` kalau diisi, kalau tidak ikut
/// `--watch`. Dipisah jadi fungsi murni supaya bisa diuji tanpa spawn task.
pub(crate) fn resolve_scan_roots(scan_roots: &Option<Vec<String>>, watch: &[PathBuf]) -> Vec<String> {
    scan_roots
        .clone()
        .unwrap_or_else(|| watch.iter().map(|p| p.display().to_string()).collect())
}

/// Kumpulkan file target scan di bawah `root` (rekursif, TANPA follow symlink).
/// Melewati file yang di-ignore sensor, file 0-byte, dan non-file. Bounded:
/// berhenti setelah `max` file -> (paths, truncated).
pub(crate) fn collect_scan_targets(root: &Path, max: usize) -> (Vec<PathBuf>, bool) {
    let mut out: Vec<PathBuf> = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    let mut truncated = false;
    while let Some(dir) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let p = entry.path();
            // symlink_metadata: symlink tidak di-follow (gotcha Wine dosdevices/z:).
            let meta = match std::fs::symlink_metadata(&p) {
                Ok(m) => m,
                Err(_) => continue,
            };
            let ft = meta.file_type();
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                stack.push(p);
                continue;
            }
            if !ft.is_file() || meta.len() == 0 || should_ignore(&p) {
                continue;
            }
            if out.len() >= max {
                truncated = true;
                break;
            }
            out.push(p);
        }
        if truncated {
            break;
        }
    }
    (out, truncated)
}

/// Scan on-demand: hash semua file di folder pilihan lalu kirim SATU laporan
/// ringkasan ke fleet (`POST /api/scan-result`) — bukan alert per-file, biar
/// Telegram & dedup tidak kebanjiran. Cache-first: fleet yang menandai hash
/// baru vs sudah dikenal.
pub(crate) async fn do_scan(
    client: &reqwest::Client,
    base: &str,
    poll_token: &str,
    agent_id: &str,
    agent_name: &str,
    path: &str,
    trigger: &str,
) -> Result<String> {
    let root = Path::new(path);
    if !root.is_dir() {
        anyhow::bail!("folder tidak ada atau bukan direktori: {}", path);
    }
    if SCAN_BUSY.swap(true, Ordering::SeqCst) {
        anyhow::bail!("scan lain sedang berjalan, lewati");
    }
    let _guard = ScanGuard;
    let started = std::time::Instant::now();
    let scan_path = path.to_string();
    let (files, total_bytes, truncated) = tokio::task::spawn_blocking(move || {
        let (targets, truncated) = collect_scan_targets(Path::new(&scan_path), MAX_SCAN_FILES);
        let mut files = Vec::with_capacity(targets.len());
        let mut total_bytes: u64 = 0;
        for p in &targets {
            let size = std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
            match sha256_file(p) {
                Ok(h) => {
                    total_bytes += size;
                    files.push(serde_json::json!({
                        "path": p.to_string_lossy(),
                        "size": size,
                        "sha256": h,
                    }));
                }
                Err(e) => warn!(path = %p.display(), error = %e, "scan: gagal hash, skip"),
            }
        }
        (files, total_bytes, truncated)
    })
    .await
    .map_err(|e| anyhow::anyhow!("scan task panic: {}", e))?;
    let n = files.len();
    let report = serde_json::json!({
        "agent_id": agent_id,
        "agent_name": agent_name,
        "path": path,
        "trigger": trigger,
        "started": chrono::Utc::now().to_rfc3339(),
        "elapsed_ms": started.elapsed().as_millis() as u64,
        "scanned": n,
        "truncated": truncated,
        "total_bytes": total_bytes,
        "files": files,
    });
    let url = format!("{}/api/scan-result", base);
    let resp = client
        .post(&url)
        .bearer_auth(poll_token)
        .json(&report)
        .send()
        .await?;
    if !resp.status().is_success() {
        anyhow::bail!("fleet {} -> {}", url, resp.status());
    }
    info!(path = %path, files = n, truncated, trigger = %trigger, "scan terkirim");
    Ok(format!(
        "{} file, {} byte{}",
        n,
        total_bytes,
        if truncated { ", dipotong di batas" } else { "" }
    ))
}
