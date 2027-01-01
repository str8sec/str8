use anyhow::Result;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tracing::info;

use crate::fim::{command_target_allowed, has_symlink_ancestor, is_protected_restore_path};

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub(crate) struct QuarantineRecord {
    pub(crate) quarantined: String,
    pub(crate) original: String,
    pub(crate) timestamp: i64,
}

pub(crate) fn is_writable_dir(p: &Path) -> bool {
    if std::fs::create_dir_all(p).is_err() {
        return false;
    }
    let probe = p.join(format!(".write-probe-{}", std::process::id()));
    if std::fs::write(&probe, b"").is_ok() {
        let _ = std::fs::remove_file(probe);
        true
    } else {
        false
    }
}

pub(crate) fn get_quarantine_dir() -> PathBuf {
    #[cfg(unix)]
    let candidates = {
        let home = std::env::var("HOME").unwrap_or_else(|_| "/var/lib".to_string());
        let fallback = format!("{}/.soar-quarantine", home);
        vec![
            PathBuf::from("/var/ossec/quarantine"),
            PathBuf::from("/var/lib/soar-agent/quarantine"),
            PathBuf::from(&fallback),
        ]
    };
    #[cfg(windows)]
    let candidates = {
        let home = std::env::var("USERPROFILE").unwrap_or_else(|_| "C:\\ProgramData".to_string());
        let fallback = format!("{}\\AppData\\Local\\soar-quarantine", home);
        vec![
            PathBuf::from("C:\\ProgramData\\soar-quarantine"),
            PathBuf::from(&fallback),
        ]
    };
    let chosen = candidates
        .into_iter()
        .find(|p| is_writable_dir(p))
        .unwrap_or_else(|| {
            #[cfg(unix)]
            {
                let home = std::env::var("HOME").unwrap_or_else(|_| "/var/lib".to_string());
                PathBuf::from(format!("{}/.soar-quarantine", home))
            }
            #[cfg(windows)]
            {
                PathBuf::from("C:\\ProgramData\\soar-quarantine")
            }
        });
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&chosen, std::fs::Permissions::from_mode(0o700));
    }
    chosen
}

pub(crate) fn is_cross_device_error(e: &std::io::Error) -> bool {
    // Unix EXDEV = 18; Windows ERROR_NOT_SAME_DEVICE = 17
    matches!(e.raw_os_error(), Some(18) | Some(17))
}

pub(crate) fn move_file_cross_device(src: &Path, dst: &Path) -> std::io::Result<()> {
    std::fs::rename(src, dst).or_else(|e| {
        if !is_cross_device_error(&e) {
            return Err(e);
        }
        std::fs::copy(src, dst)?;
        if let Err(rm_err) = std::fs::remove_file(src) {
            let _ = std::fs::remove_file(dst);
            return Err(rm_err);
        }
        Ok(())
    })
}

pub(crate) fn read_quarantine_manifest(qdir: &Path) -> Vec<QuarantineRecord> {
    let mpath = qdir.join("manifest.json");
    if let Ok(content) = std::fs::read_to_string(&mpath) {
        serde_json::from_str(&content).unwrap_or_default()
    } else {
        vec![]
    }
}

/// Ambil daftar berkas karantina aktif (tercatat di manifest dan filenya masih ada di disk), max 100 terbaru.
pub(crate) fn collect_active_quarantine_records(qdir: &Path) -> Vec<QuarantineRecord> {
    let records = read_quarantine_manifest(qdir);
    let mut active: Vec<QuarantineRecord> = records
        .into_iter()
        .filter(|r| !r.original.trim().is_empty() && Path::new(&r.quarantined).is_file())
        .collect();
    if active.len() > 100 {
        let start = active.len() - 100;
        active = active.split_off(start);
    }
    active
}

pub(crate) fn write_quarantine_manifest(qdir: &Path, records: &[QuarantineRecord]) -> Result<()> {
    let mpath = qdir.join("manifest.json");
    let tmp = qdir.join(format!(".manifest.{}.tmp", std::process::id()));
    let content = serde_json::to_string_pretty(records)?;
    std::fs::write(&tmp, content)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, &mpath)?;
    Ok(())
}

pub(crate) fn quarantine_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

pub(crate) fn is_safe_absolute_path(target: &Path) -> bool {
    target.is_absolute()
        && !target
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
}

pub(crate) fn is_already_quarantined_inner(target: &str) -> Option<String> {
    let quarantine_dir = get_quarantine_dir();
    let canon_qdir = std::fs::canonicalize(&quarantine_dir).ok()?;
    let records = read_quarantine_manifest(&quarantine_dir);
    for r in records.iter().rev() {
        if r.original == target {
            let qpath = Path::new(&r.quarantined);
            if let Ok(qmeta) = std::fs::symlink_metadata(qpath) {
                if !qmeta.file_type().is_symlink() && qmeta.is_file() {
                    if let Ok(canon_qpath) = std::fs::canonicalize(qpath) {
                        if canon_qpath.starts_with(&canon_qdir) {
                            return Some(r.quarantined.clone());
                        }
                    }
                }
            }
        }
    }
    None
}

pub(crate) fn execute_quarantine_idempotent(
    target: &str,
    roots: &[PathBuf],
) -> std::result::Result<String, String> {
    let target_path = Path::new(target);
    if !is_safe_absolute_path(target_path) {
        return Err(
            "target command ditolak (bukan absolut / traversal / di luar watch root)".to_string(),
        );
    }
    let _guard = quarantine_lock().lock().unwrap();
    if let Some(dest) = is_already_quarantined_inner(target) {
        return Ok(format!("already quarantined at {}", dest));
    }
    if !command_target_allowed(target_path, roots, "quarantine") {
        return Err(
            "target command ditolak (bukan absolut / traversal / di luar watch root)".to_string(),
        );
    }
    do_quarantine_inner(target).map_err(|e| e.to_string())
}

pub(crate) fn do_quarantine(path: &str) -> Result<String> {
    let _guard = quarantine_lock().lock().unwrap();
    do_quarantine_inner(path)
}

fn lock_quarantined_file(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o000));
    }
    #[cfg(windows)]
    {
        // Kunci ACL file karantina pada Windows agar tidak dapat dieksekusi oleh user standar
        let _ = std::process::Command::new("icacls")
            .arg(path)
            .args([
                "/inheritance:r",
                "/grant:r",
                "SYSTEM:(R,W)",
                "/deny",
                "*S-1-1-0:(X)",
            ])
            .output();
    }
}

fn unlock_quarantined_file(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644));
    }
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("icacls")
            .arg(path)
            .args(["/reset"])
            .output();
    }
}

pub(crate) fn do_quarantine_inner(path: &str) -> Result<String> {
    let src = Path::new(path);
    let meta = std::fs::symlink_metadata(src)
        .map_err(|_| anyhow::anyhow!("file tidak ada: {}", path))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        anyhow::bail!("target bukan file reguler atau berupa symlink: {}", path);
    }
    let quarantine_dir = get_quarantine_dir();
    std::fs::create_dir_all(&quarantine_dir)?;
    let filename = src.file_name().unwrap_or_default().to_string_lossy();
    let ts = chrono::Utc::now().timestamp();
    let nanos = chrono::Utc::now().timestamp_subsec_nanos();
    let dest = quarantine_dir.join(format!("{}.{}.{}.quarantined", filename, ts, nanos));
    move_file_cross_device(src, &dest)?;
    lock_quarantined_file(&dest);

    // Catat ke manifest untuk mendukung pemulihan (unquarantine / restore)
    let mut records = read_quarantine_manifest(&quarantine_dir);
    records.retain(|r| r.original != path);
    records.push(QuarantineRecord {
        quarantined: dest.to_string_lossy().to_string(),
        original: path.to_string(),
        timestamp: ts,
    });
    let _ = write_quarantine_manifest(&quarantine_dir, &records);

    info!(src = %path, dest = %dest.display(), "quarantined");
    Ok(dest.to_string_lossy().to_string())
}

/// Memulihkan berkas dari karantina kembali ke lokasi aslinya.
/// HANYA mengizinkan berkas yang tercatat resmi di manifest.json dan berada
/// di dalam quarantine_dir (mencegah rename file arbitrer di luar karantina).
pub(crate) fn do_restore(target: &str) -> Result<String> {
    let _guard = quarantine_lock().lock().unwrap();
    do_restore_inner(target)
}

pub(crate) fn do_restore_inner(target: &str) -> Result<String> {
    let quarantine_dir = get_quarantine_dir();
    do_restore_from_dir(target, &quarantine_dir)
}

pub(crate) fn do_restore_from_dir(target: &str, quarantine_dir: &Path) -> Result<String> {
    let canon_qdir =
        std::fs::canonicalize(quarantine_dir).unwrap_or_else(|_| quarantine_dir.to_path_buf());
    let mut records = read_quarantine_manifest(quarantine_dir);

    let record_idx = records
        .iter()
        .position(|r| r.original == target || r.quarantined == target)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "tidak ditemukan catatan karantina di manifest untuk target: {}",
                target
            )
        })?;

    let record = records.remove(record_idx);
    let qpath = Path::new(&record.quarantined);
    let orig_path = Path::new(&record.original);

    let qmeta = std::fs::symlink_metadata(qpath)
        .map_err(|_| anyhow::anyhow!("berkas karantina tidak ditemukan: {}", record.quarantined))?;
    if qmeta.file_type().is_symlink() || !qmeta.is_file() {
        anyhow::bail!(
            "berkas karantina tidak valid / symlink: {}",
            record.quarantined
        );
    }
    let canon_qpath = std::fs::canonicalize(qpath)?;
    if !canon_qpath.starts_with(&canon_qdir) {
        anyhow::bail!(
            "berkas karantina berada di luar direktori karantina: {}",
            record.quarantined
        );
    }

    if !is_safe_absolute_path(orig_path)
        || orig_path
            .components()
            .any(|c| matches!(c, std::path::Component::CurDir))
        || is_protected_restore_path(orig_path)
    {
        anyhow::bail!(
            "jalur tujuan restore tidak aman atau dilindungi: {}",
            record.original
        );
    }

    // Validasi tujuan & direktori induk (termasuk symlink/dangling symlink) SEBELUM membuka izin file karantina.
    if orig_path.exists() || std::fs::symlink_metadata(orig_path).is_ok() {
        anyhow::bail!(
            "berkas tujuan sudah ada atau berupa symlink, restore dibatalkan agar tidak menimpa: {}",
            record.original
        );
    }

    if let Some(parent) = orig_path.parent() {
        if has_symlink_ancestor(parent) {
            anyhow::bail!(
                "direktori tujuan mengandung symlink, restore dibatalkan: {}",
                parent.display()
            );
        }
        std::fs::create_dir_all(parent)?;
        let parent_meta = std::fs::symlink_metadata(parent)?;
        if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
            anyhow::bail!(
                "direktori tujuan tidak valid atau berupa symlink: {}",
                parent.display()
            );
        }
        let canon_parent = std::fs::canonicalize(parent)?;
        if is_protected_restore_path(&canon_parent) {
            anyhow::bail!(
                "direktori tujuan mengarah ke path sistem dilindungi: {}",
                canon_parent.display()
            );
        }
    }

    if orig_path.exists() || std::fs::symlink_metadata(orig_path).is_ok() {
        anyhow::bail!(
            "berkas tujuan sudah ada atau berupa symlink, restore dibatalkan agar tidak menimpa: {}",
            record.original
        );
    }

    unlock_quarantined_file(qpath);

    if let Err(e) = move_file_cross_device(qpath, orig_path) {
        lock_quarantined_file(qpath);
        return Err(e.into());
    }
    let _ = write_quarantine_manifest(quarantine_dir, &records);
    info!(quarantined = %record.quarantined, original = %record.original, "restored");
    Ok(format!(
        "restored {} to {}",
        record.quarantined, record.original
    ))
}

pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub(crate) fn request_has_bearer(request: &str, token: &str) -> bool {
    let expected = format!("Bearer {token}");
    let head = request.split("\r\n\r\n").next().unwrap_or(request);
    head.lines().any(|line| {
        let Some((name, value)) = line.split_once(':') else {
            return false;
        };
        name.eq_ignore_ascii_case("authorization")
            && constant_time_eq(value.trim().as_bytes(), expected.as_bytes())
    })
}

pub(crate) fn extract_action_and_path(req: &str) -> (Option<String>, Option<String>) {
    let body_start = match req.find("\r\n\r\n").map(|i| i + 4) {
        Some(s) => s,
        None => return (None, None),
    };
    let body = &req[body_start..];
    let v: serde_json::Value = match serde_json::from_str(body.trim()) {
        Ok(val) => val,
        Err(_) => return (None, None),
    };
    let action = v
        .get("action")
        .and_then(|a| a.as_str())
        .map(ToString::to_string);
    let path = v
        .get("path")
        .and_then(|p| p.as_str())
        .map(ToString::to_string);
    (action, path)
}

#[allow(dead_code)]
pub(crate) fn extract_path(req: &str) -> Option<String> {
    extract_action_and_path(req).1
}

pub(crate) async fn quarantine_server(
    port: u16,
    token: String,
    allowed_roots: Vec<PathBuf>,
    watched_mounts: Arc<Mutex<Vec<PathBuf>>>,
) -> Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let addr = format!("127.0.0.1:{}", port);
    let listener = TcpListener::bind(&addr).await?;
    info!(addr = %addr, "quarantine HTTP listen");

    loop {
        let (mut socket, _) = listener.accept().await?;
        let request_token = token.clone();
        let request_roots = allowed_roots.clone();
        let request_mounts = watched_mounts.clone();
        tokio::spawn(async move {
            let mut buf = Vec::with_capacity(1024);
            let mut tmp = [0u8; 2048];
            let read_ok = tokio::time::timeout(Duration::from_secs(5), async {
                let mut expected_total: Option<usize> = None;
                while buf.len() < 16_384 {
                    let n = match socket.read(&mut tmp).await {
                        Ok(0) => break,
                        Ok(n) => n,
                        Err(_) => return false,
                    };
                    buf.extend_from_slice(&tmp[..n]);
                    if expected_total.is_none() {
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let header_str = String::from_utf8_lossy(&buf[..pos]);
                            let cl = header_str
                                .lines()
                                .find_map(|l| {
                                    let (k, v) = l.split_once(':')?;
                                    if k.eq_ignore_ascii_case("content-length") {
                                        v.trim().parse::<usize>().ok()
                                    } else {
                                        None
                                    }
                                })
                                .unwrap_or(0)
                                .min(16_384);
                            expected_total = Some(pos + 4 + cl);
                        }
                    }
                    if let Some(total) = expected_total {
                        if buf.len() >= total {
                            break;
                        }
                    }
                }
                !buf.is_empty()
            })
            .await
            .unwrap_or(false);
            if !read_ok {
                return;
            }
            let req = String::from_utf8_lossy(&buf);
            let (status, body) = if !request_has_bearer(&req, &request_token) {
                (
                    "401 Unauthorized",
                    serde_json::json!({"error": "unauthorized"}).to_string(),
                )
            } else {
                let (action_opt, path_opt) = extract_action_and_path(&req);
                let action = action_opt.unwrap_or_else(|| "quarantine".to_string());
                match path_opt {
                    Some(p) => {
                        let mut roots = request_roots.clone();
                        roots.extend(request_mounts.lock().unwrap().iter().cloned());
                        if action == "restore" || action == "unquarantine" {
                            if !command_target_allowed(Path::new(&p), &roots, &action) {
                                (
                                    "400 Bad Request",
                                    serde_json::json!({"error": "target di luar watch root"})
                                        .to_string(),
                                )
                            } else {
                                match do_restore(&p) {
                                    Ok(detail) => (
                                        "200 OK",
                                        serde_json::json!({"status": "restored", "detail": detail})
                                            .to_string(),
                                    ),
                                    Err(e) => (
                                        "500 Internal Server Error",
                                        serde_json::json!({"error": e.to_string()}).to_string(),
                                    ),
                                }
                            }
                        } else if action == "quarantine" {
                            match execute_quarantine_idempotent(&p, &roots) {
                                Ok(dest) => (
                                    "200 OK",
                                    serde_json::json!({"status": "quarantined", "dest": dest})
                                        .to_string(),
                                ),
                                Err(msg) if msg.starts_with("target command ditolak") => (
                                    "400 Bad Request",
                                    serde_json::json!({"error": "target di luar watch root"})
                                        .to_string(),
                                ),
                                Err(msg) => (
                                    "500 Internal Server Error",
                                    serde_json::json!({"error": msg}).to_string(),
                                ),
                            }
                        } else {
                            (
                                "400 Bad Request",
                                serde_json::json!({"error": "aksi tidak dikenal"}).to_string(),
                            )
                        }
                    }
                    None => (
                        "400 Bad Request",
                        serde_json::json!({"error": "need {\"path\": \"...\"}"}).to_string(),
                    ),
                }
            };
            let resp = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                status,
                body.len(),
                body
            );
            let _ = socket.write_all(resp.as_bytes()).await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restore_refuses_existing_destination_and_keeps_quarantined_locked() {
        let dir = std::env::temp_dir().join(format!(
            "soar-quar-locked-existing-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let qdir = dir.join("quarantine");
        let work = dir.join("work");
        std::fs::create_dir_all(&qdir).unwrap();
        std::fs::create_dir_all(&work).unwrap();

        let orig = work.join("payload.bin");
        let qfile = qdir.join("payload.bin.1700000000.1.quarantined");
        std::fs::write(&orig, b"existing-data").unwrap();
        std::fs::write(&qfile, b"malware-data").unwrap();
        lock_quarantined_file(&qfile);

        let rec = QuarantineRecord {
            quarantined: qfile.to_string_lossy().to_string(),
            original: orig.to_string_lossy().to_string(),
            timestamp: 1700000000,
        };
        write_quarantine_manifest(&qdir, &[rec]).unwrap();

        let res = do_restore_from_dir(&orig.to_string_lossy(), &qdir);
        assert!(res.is_err(), "restore must fail when destination exists");
        assert!(qfile.exists(), "quarantined file must remain in vault");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&qfile).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                mode, 0o000,
                "quarantined file must stay chmod 000 when restore is rejected"
            );
        }

        unlock_quarantined_file(&qfile);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn restore_refuses_dangling_symlink_and_symlink_parent_keeping_locked() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let dir = std::env::temp_dir().join(format!(
            "soar-quar-symlink-reject-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let qdir = dir.join("quarantine");
        let work = dir.join("work");
        let real_sub = dir.join("real_sub");
        std::fs::create_dir_all(&qdir).unwrap();
        std::fs::create_dir_all(&work).unwrap();
        std::fs::create_dir_all(&real_sub).unwrap();

        // Case 1: Dangling symlink at exact destination path
        let dangling_orig = work.join("dangling.bin");
        symlink("/nonexistent/target/overwrite", &dangling_orig).unwrap();
        let qfile1 = qdir.join("dangling.bin.1700000001.1.quarantined");
        std::fs::write(&qfile1, b"malware-1").unwrap();
        lock_quarantined_file(&qfile1);

        // Case 2: Symlink parent directory in destination path
        let sym_parent = work.join("linked_dir");
        symlink(&real_sub, &sym_parent).unwrap();
        let sym_parent_orig = sym_parent.join("restored.bin");
        let qfile2 = qdir.join("restored.bin.1700000002.1.quarantined");
        std::fs::write(&qfile2, b"malware-2").unwrap();
        lock_quarantined_file(&qfile2);

        write_quarantine_manifest(
            &qdir,
            &[
                QuarantineRecord {
                    quarantined: qfile1.to_string_lossy().to_string(),
                    original: dangling_orig.to_string_lossy().to_string(),
                    timestamp: 1700000001,
                },
                QuarantineRecord {
                    quarantined: qfile2.to_string_lossy().to_string(),
                    original: sym_parent_orig.to_string_lossy().to_string(),
                    timestamp: 1700000002,
                },
            ],
        )
        .unwrap();

        assert!(
            do_restore_from_dir(&dangling_orig.to_string_lossy(), &qdir).is_err(),
            "restore must reject dangling symlink destination"
        );
        let mode1 = std::fs::metadata(&qfile1).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode1, 0o000, "qfile1 must stay locked 0o000");

        assert!(
            do_restore_from_dir(&sym_parent_orig.to_string_lossy(), &qdir).is_err(),
            "restore must reject symlink parent directory"
        );
        let mode2 = std::fs::metadata(&qfile2).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode2, 0o000, "qfile2 must stay locked 0o000");
        assert!(!real_sub.join("restored.bin").exists());

        unlock_quarantined_file(&qfile1);
        unlock_quarantined_file(&qfile2);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
