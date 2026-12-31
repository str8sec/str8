use anyhow::Result;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(unix)]
use std::sync::Mutex;
use tracing::{info, warn};

use crate::fim::{sha256_file, should_ignore};
use crate::quarantine::get_quarantine_dir;

/// Batas file per scan on-demand. Folder pilihan (bukan full disk): cukup besar
/// untuk Downloads/USB, tetap kecil biar waktu hash + payload tidak meledak.
/// Folder yang lebih besar dicakup bertahap: scan berikutnya melanjutkan posisi terakhir.
pub(crate) const MAX_SCAN_FILES: usize = 2000;

/// Batas entri cache hash (beberapa MB RAM); penuh = dikosongkan, bukan tumbuh terus.
#[cfg(unix)]
const MAX_HASH_CACHE: usize = 20_000;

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

/// Kumpulkan maksimal `max` file di bawah `root` (rekursif, TANPA follow symlink),
/// urut path, mulai SETELAH `after`. Melewati file yang di-ignore sensor, file
/// 0-byte, dan non-file. Return (paths, masih ada file setelah jendela ini).
/// Seluruh pohon di-walk (metadata saja), tapi memori tetap dibatasi `max` path.
pub(crate) fn collect_scan_targets(
    root: &Path,
    after: Option<&Path>,
    max: usize,
) -> (Vec<PathBuf>, bool) {
    let mut window: BTreeSet<PathBuf> = BTreeSet::new();
    let mut stack = vec![root.to_path_buf()];
    let mut has_more = false;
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
            if after.is_some_and(|cursor| p.as_path() <= cursor) {
                continue;
            }
            window.insert(p);
            if window.len() > max {
                window.pop_last();
                has_more = true;
            }
        }
    }
    (window.into_iter().collect(), has_more)
}

/// Posisi scan terakhir per root, disimpan di disk supaya restart agent (laptop
/// dimatikan tiap hari) tidak mengulang jendela pertama terus-menerus.
fn scan_cursor_path() -> PathBuf {
    get_quarantine_dir().join("scan-cursor.json")
}

fn load_cursors(file: &Path) -> BTreeMap<String, String> {
    std::fs::read_to_string(file)
        .ok()
        .and_then(|content| serde_json::from_str(&content).ok())
        .unwrap_or_default()
}

fn save_cursor(file: &Path, root: &str, cursor: Option<&str>) -> Result<()> {
    let mut cursors = load_cursors(file);
    match cursor {
        Some(path) => cursors.insert(root.to_string(), path.to_string()),
        None => cursors.remove(root),
    };
    std::fs::write(file, serde_json::to_string(&cursors)?)?;
    Ok(())
}

/// Jendela scan berikutnya untuk satu root.
struct ScanWindow {
    targets: Vec<PathBuf>,
    /// Laporan ini tidak mencakup seluruh folder.
    partial: bool,
    /// Posisi untuk scan berikutnya; None = kembali ke awal folder.
    next_cursor: Option<String>,
}

fn next_scan_window(root: &Path, cursor: Option<&str>, max: usize) -> ScanWindow {
    let (mut targets, mut has_more) = collect_scan_targets(root, cursor.map(Path::new), max);
    let mut resumed = cursor.is_some();
    if targets.is_empty() && resumed {
        // Semua file setelah posisi terakhir sudah dihapus: mulai lagi dari awal.
        (targets, has_more) = collect_scan_targets(root, None, max);
        resumed = false;
    }
    let next_cursor = if has_more {
        // Path non-UTF-8 tidak bisa disimpan di JSON: mundur ke path valid sebelumnya.
        targets.iter().rev().find_map(|p| p.to_str()).map(str::to_string)
    } else {
        None
    };
    ScanWindow { targets, partial: has_more || resumed, next_cursor }
}

/// SHA-256 dengan cache: file yang tidak berubah tidak dibaca ulang tiap scan.
/// Kuncinya menyertakan ctime karena mtime bisa dipalsukan pemilik file.
#[cfg(unix)]
fn sha256_cached(path: &Path) -> Result<String> {
    use std::os::unix::fs::MetadataExt;
    type Signature = (u64, u64, u64, i64, i64);
    static CACHE: Mutex<BTreeMap<PathBuf, (Signature, String)>> = Mutex::new(BTreeMap::new());

    // Signature diambil SEBELUM hashing: file yang berubah di tengah jalan akan di-hash ulang.
    let meta = std::fs::metadata(path)?;
    let signature = (meta.dev(), meta.ino(), meta.len(), meta.ctime(), meta.ctime_nsec());
    let cached = CACHE.lock().unwrap_or_else(|e| e.into_inner()).get(path).cloned();
    if let Some((known, hash)) = cached {
        if known == signature {
            return Ok(hash);
        }
    }
    let hash = sha256_file(path)?;
    let mut cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if cache.len() >= MAX_HASH_CACHE {
        cache.clear();
    }
    cache.insert(path.to_path_buf(), (signature, hash.clone()));
    Ok(hash)
}

/// ponytail: tanpa ctime di std Windows, cache bisa dikelabui mtime palsu, jadi selalu
/// hash ulang. Upgrade: baca ChangeTime via GetFileInformationByHandleEx kalau I/O terasa.
#[cfg(not(unix))]
fn sha256_cached(path: &Path) -> Result<String> {
    sha256_file(path)
}

/// Scan on-demand/terjadwal: hash satu jendela file di folder pilihan lalu kirim SATU laporan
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
    let cursor_file = scan_cursor_path();
    let cursor = load_cursors(&cursor_file).remove(path);
    let (files, total_bytes, static_hits, truncated, next_cursor) = tokio::task::spawn_blocking(move || {
        let window = next_scan_window(Path::new(&scan_path), cursor.as_deref(), MAX_SCAN_FILES);
        let targets = window.targets;
        let mut files = Vec::with_capacity(targets.len());
        let mut total_bytes: u64 = 0;
        let mut static_hits: usize = 0;
        for p in &targets {
            let size = std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
            match sha256_cached(p) {
                Ok(h) => {
                    total_bytes += size;
                    let analysis = crate::static_detect::inspect_file_with_global_rules(p);
                    let mut entry = serde_json::json!({
                        "path": p.to_string_lossy(),
                        "size": size,
                        "sha256": h,
                    });
                    if !analysis.is_clean() {
                        static_hits += 1;
                        entry["static_verdict"] = serde_json::json!(analysis.verdict);
                        entry["static_score"] = serde_json::json!(analysis.score);
                        entry["static_findings"] = serde_json::json!(analysis.findings);
                    }
                    files.push(entry);
                }
                Err(e) => warn!(path = %p.display(), error = %e, "scan: gagal hash, skip"),
            }
        }
        (files, total_bytes, static_hits, window.partial, window.next_cursor)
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
        "static_hits": static_hits,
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
    // Maju hanya setelah laporan diterima, supaya jendela yang gagal terkirim diulang.
    if let Err(e) = save_cursor(&cursor_file, path, next_cursor.as_deref()) {
        warn!(file = %cursor_file.display(), error = %e, "gagal simpan posisi scan");
    }
    info!(path = %path, files = n, truncated, trigger = %trigger, "scan terkirim");
    Ok(format!(
        "{} file, {} byte{}",
        n,
        total_bytes,
        if truncated { ", sebagian folder" } else { "" }
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Di target/ (BUKAN /tmp): should_ignore memfilter prefix /tmp/.
    fn fresh_dir(name: &str) -> PathBuf {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("target").join(name);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("root/sub")).unwrap();
        dir
    }

    /// Satu siklus scan seperti do_scan: baca posisi dari disk, ambil jendela, simpan posisi.
    fn scan_once(cursor_file: &Path, root: &Path, max: usize) -> (Vec<String>, bool) {
        let key = root.to_str().unwrap();
        let cursor = load_cursors(cursor_file).remove(key);
        let window = next_scan_window(root, cursor.as_deref(), max);
        save_cursor(cursor_file, key, window.next_cursor.as_deref()).unwrap();
        let names = window
            .targets
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().to_string())
            .collect();
        (names, window.partial)
    }

    #[test]
    fn repeated_scans_cover_every_file_then_start_over() {
        let dir = fresh_dir("soar-test-scan-cursor");
        let root = dir.join("root");
        for name in ["a.exe", "b.exe", "c.exe", "sub/d.exe", "z.exe"] {
            std::fs::write(root.join(name), b"x").unwrap();
        }
        let cursor_file = dir.join("scan-cursor.json");

        assert_eq!(scan_once(&cursor_file, &root, 2), (vec!["a.exe".into(), "b.exe".into()], true));
        assert_eq!(scan_once(&cursor_file, &root, 2), (vec!["c.exe".into(), "d.exe".into()], true));
        assert_eq!(scan_once(&cursor_file, &root, 2), (vec!["z.exe".into()], true));
        assert_eq!(scan_once(&cursor_file, &root, 2), (vec!["a.exe".into(), "b.exe".into()], true));

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn scan_restarts_when_files_after_cursor_are_gone_or_cursor_is_corrupt() {
        let dir = fresh_dir("soar-test-scan-restart");
        let root = dir.join("root");
        std::fs::write(root.join("a.exe"), b"x").unwrap();
        let cursor_file = dir.join("scan-cursor.json");
        save_cursor(&cursor_file, root.to_str().unwrap(), root.join("y.exe").to_str()).unwrap();

        assert_eq!(scan_once(&cursor_file, &root, 2), (vec!["a.exe".into()], false));

        std::fs::write(&cursor_file, b"{rusak").unwrap();
        assert_eq!(scan_once(&cursor_file, &root, 2), (vec!["a.exe".into()], false));

        std::fs::remove_dir_all(&dir).ok();
    }

    #[cfg(unix)]
    #[test]
    fn cached_hash_detects_same_size_change_with_forged_mtime() {
        let dir = fresh_dir("soar-test-hash-cache");
        let path = dir.join("root/a.exe");
        std::fs::write(&path, b"aman").unwrap();
        let original_mtime = std::fs::metadata(&path).unwrap().modified().unwrap();
        let before = sha256_cached(&path).unwrap();
        assert_eq!(sha256_cached(&path).unwrap(), before);

        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::write(&path, b"evil").unwrap();
        std::fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(original_mtime)
            .unwrap();

        assert_eq!(sha256_cached(&path).unwrap(), sha256_file(&path).unwrap());
        assert_ne!(sha256_cached(&path).unwrap(), before);
        std::fs::remove_dir_all(&dir).ok();
    }
}
