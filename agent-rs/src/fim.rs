use anyhow::Result;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::Args;

/// File dianggap selesai ditulis kalau ukurannya stabil 2x poll berurutan.
/// Tunggu maksimal ~8 detik; lewat itu skip (event modify berikutnya retrigger).
///
/// ponytail: FP 18 Sep — browser/Telegram tulis file bertahap (chunk per
/// detik); sleep 300ms bikin tiap chunk di-hash + POST (duplikat, hash
/// parsial, bahkan hash file kosong e3b0c44...). Tunggu stabil dulu.
/// Upgrade path: coalescing event per-path kalau volume tinggi.
pub(crate) const SETTLE_POLL_MS: u64 = 500;
pub(crate) const SETTLE_STABLE_NEEDED: u32 = 2;
pub(crate) const SETTLE_MAX_POLLS: u32 = 16;

/// Debounce per path: chunk duplikat dalam 60 detik = satu file yang sama.
/// Rename (.part -> final) beda path jadi tetap lolos.
pub(crate) const DEBOUNCE_SECS: u64 = 60;

/// Batas direktori per watch root. Flashdisk asli isinya ratusan direktori;
/// disk game/Wine (GamesRavi) ratusan ribu -> tolak dengan warn, bukan hang.
pub(crate) const MAX_WATCH_DIRS: usize = 5000;

pub(crate) fn sha256_file(path: &Path) -> Result<String> {
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

pub(crate) fn extract_file_metadata(
    path: &Path,
) -> (String, String, String, String, String, String, String, String) {
    let mut size = "0".to_string();
    #[allow(unused_mut)]
    let mut perm = "0644".to_string();
    #[allow(unused_mut)]
    let mut uid = "1000".to_string();
    #[allow(unused_mut)]
    let mut gid = "1000".to_string();
    #[allow(unused_mut)]
    let mut inode = "0".to_string();
    let mut mtime = chrono::Utc::now().to_rfc3339();
    let mut uname = "root".to_string();
    let mut gname = "root".to_string();

    let p_str = path.to_string_lossy();
    if let Some(rest) = p_str.strip_prefix("/home/") {
        if let Some((user_part, _)) = rest.split_once('/') {
            if !user_part.is_empty() {
                uname = user_part.to_string();
                gname = user_part.to_string();
            }
        }
    }

    if let Ok(meta) = std::fs::metadata(path) {
        size = meta.len().to_string();
        if let Ok(mod_time) = meta.modified() {
            mtime = chrono::DateTime::<chrono::Utc>::from(mod_time).to_rfc3339();
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            perm = format!("{:04o}", meta.permissions().mode() & 0o7777);
            let u = meta.uid();
            let g = meta.gid();
            uid = u.to_string();
            gid = g.to_string();
            inode = meta.ino().to_string();
            if u == 0 {
                uname = "root".to_string();
                gname = "root".to_string();
            }
        }
    }

    (size, perm, uid, gid, inode, mtime, uname, gname)
}

/// Deteksi penyamaran ekstensi ganda (MITRE ATT&CK T1036.007 Masquerading: Double Extension).
/// Penyerang sering menyamarkan file eksekutabel berbahaya sebagai dokumen atau media,
/// misalnya: `invoice.pdf.exe`, `pembayaran.docx.vbs`, `foto.jpg.bat`, `order.xlsx.scr`.
pub(crate) fn has_deceptive_double_extension(path: &Path) -> bool {
    let lower_raw = path.to_string_lossy().to_lowercase();
    let lower = lower_raw.replace('\\', "/");
    let fname = match lower.split('/').last() {
        Some(f) => f,
        None => return false,
    };

    const DANGEROUS_EXT: &[&str] = &[
        ".exe", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse",
        ".wsf", ".wsh", ".ps1", ".scr", ".pif", ".hta", ".cpl", ".msi",
    ];
    const DECEPTIVE_DOC_EXT: &[&str] = &[
        ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
        ".jpg", ".jpeg", ".png", ".gif", ".mp3", ".mp4", ".txt", ".zip", ".rar",
    ];

    if let Some(&ext) = DANGEROUS_EXT.iter().find(|&&e| fname.ends_with(e)) {
        let stem = &fname[..fname.len() - ext.len()];
        if DECEPTIVE_DOC_EXT.iter().any(|&doc| stem.ends_with(doc)) {
            return true;
        }
    }
    false
}

pub(crate) fn build_payload(args: &Args, path: &Path, hash: &str) -> serde_json::Value {
    let analysis = crate::static_detect::inspect_file_with_global_rules(path);
    build_payload_with_analysis(args, path, hash, &analysis)
}

pub(crate) fn build_payload_with_analysis(
    args: &Args,
    path: &Path,
    hash: &str,
    analysis: &crate::static_detect::StaticAnalysis,
) -> serde_json::Value {
    let (size, perm, uid, gid, inode, mtime, uname, gname) = extract_file_metadata(path);
    let is_double_ext = has_deceptive_double_extension(path);

    let mut rule_id = if is_double_ext {
        "100005".to_string()
    } else {
        "554".to_string()
    };
    let mut rule_level: u32 = if is_double_ext { 8 } else { 5 };
    let mut rule_desc = if is_double_ext {
        "Deceptive double extension detected (T1036.007).".to_string()
    } else {
        "File added to the system.".to_string()
    };
    let mut mitre_ids: Vec<String> = if is_double_ext {
        vec!["T1036.007".to_string()]
    } else {
        Vec::new()
    };

    if !analysis.is_clean() {
        let static_level = analysis.top_rule_level.unwrap_or(6);
        if static_level > rule_level || !is_double_ext {
            if let Some(ref sid) = analysis.top_rule_id {
                rule_id = sid.clone();
            }
            rule_level = static_level.max(rule_level);
            if let Some(ref sdesc) = analysis.top_description {
                rule_desc = sdesc.clone();
            }
        }
        for mid in &analysis.mitre_ids {
            if !mitre_ids.contains(mid) {
                mitre_ids.push(mid.clone());
            }
        }
    }

    let mut rule_obj = serde_json::json!({
        "id": rule_id,
        "level": rule_level,
        "description": rule_desc
    });
    if !mitre_ids.is_empty() {
        rule_obj["mitre"] = serde_json::json!({ "id": mitre_ids });
    }

    let mut data_obj = serde_json::json!({
        "sha256_after": hash,
        "path": path.to_string_lossy(),
        "srcip": "0.0.0.0",
        "is_double_extension": is_double_ext,
        "size": size,
        "perm": perm,
        "uid": uid,
        "gid": gid,
        "uname": uname,
        "gname": gname,
        "inode": inode,
        "mtime": mtime
    });
    if !analysis.is_clean() {
        data_obj["static_analysis"] = serde_json::json!({
            "verdict": analysis.verdict,
            "score": analysis.score,
            "file_magic": analysis.file_magic,
            "entropy": analysis.entropy,
            "mitre_ids": analysis.mitre_ids,
            "findings": analysis.findings,
        });
    }

    serde_json::json!({
        "rule": rule_obj,
        "agent": {"id": args.agent_id, "name": args.agent_name},
        "timestamp": chrono::Utc::now().to_rfc3339(),
        "data": data_obj,
        "syscheck": {
            "path": path.to_string_lossy(),
            "sha256_after": hash,
            "event": "added",
            "size_after": size,
            "perm_after": perm,
            "uid_after": uid,
            "gid_after": gid,
            "uname_after": uname,
            "gname_after": gname,
            "inode_after": inode,
            "mtime_after": mtime,
            "mode": "realtime"
        }
    })
}

pub(crate) fn is_benign_export_media(path: &Path) -> bool {
    let lower_raw = path.to_string_lossy().to_lowercase();
    let lower = lower_raw.replace('\\', "/");

    // Hanya berlaku untuk struktur folder ekspor Telegram / media chat
    let in_export_media_dir = lower.contains("/chatexport_")
        && (lower.contains("/photos/")
            || lower.contains("/video_files/")
            || lower.contains("/stickers/")
            || lower.contains("/images/")
            || lower.contains("/css/"));

    if !in_export_media_dir {
        return false;
    }

    // JANGAN abaikan jika penyamaran ekstensi ganda (mis. foto.jpg.exe)
    if has_deceptive_double_extension(path) {
        return false;
    }

    // JANGAN abaikan jika memiliki ekstensi eksekutabel, skrip, arsip, atau makro
    const DANGEROUS_OR_CONTAINER_EXT: &[&str] = &[
        ".exe", ".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse",
        ".wsf", ".wsh", ".scr", ".pif", ".hta", ".cpl", ".msi", ".msp", ".dll",
        ".jar", ".apk", ".bin", ".elf", ".run", ".sh", ".bash", ".deb", ".rpm",
        ".app", ".zip", ".rar", ".7z", ".tar", ".gz", ".iso", ".img", ".dmg",
        ".docm", ".xlsm", ".pptm",
    ];
    if DANGEROUS_OR_CONTAINER_EXT.iter().any(|&e| lower.ends_with(e)) {
        return false;
    }

    // JANGAN abaikan jika file memiliki izin eksekusi (Unix exec bit)
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::symlink_metadata(path) {
            if meta.permissions().mode() & 0o111 != 0 {
                return false;
            }
        }
    }

    // Verifikasi bahwa ekstensi memang berupa media pasif / aset statis murni
    // (.svg dikecualikan karena dapat memuat JavaScript / HTML smuggling)
    const BENIGN_MEDIA_EXT: &[&str] = &[
        ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".ico",
        ".mp4", ".mkv", ".avi", ".mov", ".webm", ".mp3", ".wav", ".ogg",
        ".m4a", ".opus", ".css", ".ttf", ".woff", ".woff2",
    ];
    BENIGN_MEDIA_EXT.iter().any(|&e| lower.ends_with(e))
}

pub(crate) fn should_ignore(path: &Path) -> bool {
    // Triage media ekspor Telegram: abaikan foto/video pasif di subfolder media,
    // tapi TETAP loloskan .exe, skrip, arsip zip, double-extension, dan file di files/.
    if is_benign_export_media(path) {
        return true;
    }

    // Filter noise FIM; .iso/.dmg dan /var/tmp/ SENGAJA tidak diabaikan karena
    // merupakan vektor Mark-of-the-Web bypass (T1553.005) & staging malware Linux.
    let lower_raw = path.to_string_lossy().to_lowercase();
    let lower = lower_raw.replace('\\', "/");

    // File name spesifik Windows / macOS yang sering jadi noise FIM
    let fname = lower.split('/').last().unwrap_or("");
    if fname == "desktop.ini" || fname == "thumbs.db" || fname == ".ds_store" {
        return true;
    }
    // File staging sementara Chromium di Linux (mis. .org.chromium.Chromium.2fzoj6)
    let orig_fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    if let Some(suffix) = orig_fname.strip_prefix(".org.chromium.Chromium.") {
        if suffix.len() == 6 && suffix.chars().all(|c| c.is_ascii_alphanumeric()) {
            return true;
        }
    }
    const NOISY_EXT: &[&str] = &[
        ".ds_store",
        ".thumbs.db",
        // sqlite WAL/SHM (browser, IDE, dsb) churn tiap detik
        ".db-wal",
        ".db-shm",
        ".db-journal",
        ".tmp",
        ".log",
        ".swp",
        // download parsial browser
        ".part",
        ".crdownload",
        ".download",
        ".opdownload",
        ".filepart",
        ".partial",
    ];
    if NOISY_EXT.iter().any(|e| lower.ends_with(e)) {
        return true;
    }
    if lower.ends_with('~') {
        return true;
    }
    const NOISY_PREFIXES: &[&str] = &[
        "/tmp/",
        "/var/cache/",
        "/var/log/",
        "/tmp/runc-process",
        "/tmp/claude-",
        "/tmp/.vscode-",
        "/tmp/node-compile-cache",
        "/tmp/v8-compile-cache",
        "/tmp/.bun/",
        "/tmp/org.chromium",
        "/tmp/com.brave",
        "/tmp/mozilla-",
    ];
    NOISY_PREFIXES.iter().any(|p| lower.starts_with(p))
        || {
            // Hindari mirror Wine, repo git, node_modules, hidden .cache, dan Recycle Bin.
            // Substring generik "/cache/" tidak diblokir agar folder user bernama cache tidak menjadi blindspot.
            const NOISY_CONTAINS: &[&str] = &[
                "/dosdevices/",
                "/.git/",
                "/node_modules/",
                "/__pycache__/",
                "/.cache/",
                "/$recycle.bin/",
                "/system volume information/",
            ];
            NOISY_CONTAINS.iter().any(|p| lower.contains(p))
        }
}

pub(crate) async fn wait_settled(path: &Path) -> bool {
    let mut last_len: Option<u64> = None;
    let mut stable = 0u32;
    for _ in 0..SETTLE_MAX_POLLS {
        let len = match std::fs::metadata(path) {
            Ok(m) => m.len(),
            Err(_) => return false, // hilang di tengah tulis (rename/unlink)
        };
        if Some(len) == last_len {
            stable += 1;
            if stable >= SETTLE_STABLE_NEEDED {
                return true;
            }
        } else {
            stable = 0;
            last_len = Some(len);
        }
        tokio::time::sleep(Duration::from_millis(SETTLE_POLL_MS)).await;
    }
    false
}

/// Hitung jumlah direktori di bawah root TANPA mengikuti symlink, berhenti
/// setelah `limit` (hemat: cuma butuh tahu "kegedean atau tidak").
///
/// ponytail: gotcha 16 Sep 2026 — notify RecursiveMode::Recursive masuk ke
/// symlink Wine (dosdevices/z: -> /) di disk /run/media, bikin 515 ribu
/// inotify watch + RSS 490MB + CPU 95%. Walk ini pakai symlink_metadata
/// (tidak follow) supaya symlink tidak dihitung dan tidak dimasuki.
/// Upgrade path: allowlist mount removable kalau batas kasar ini kepentok.
pub(crate) fn count_dirs_bounded(root: &Path, limit: usize) -> usize {
    let mut count = 0;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let p = entry.path();
            // symlink_metadata: symlink tidak di-follow, jadi dosdevices/z:
            // terhitung sebagai 1 file dan TIDAK dimasuki.
            let meta = match std::fs::symlink_metadata(&p) {
                Ok(m) => m,
                Err(_) => continue,
            };
            if meta.file_type().is_dir() {
                count += 1;
                if count >= limit {
                    return count;
                }
                stack.push(p);
            }
        }
    }
    count
}

/// Kandidat mount yang dipantau real-time (di luar watch path tetap).
/// Parity drive/watcher: Linux punya `/run/media/<user>` (flashdisk), Windows
/// tidak punya padanan sampai 15 Okt (Ramnit di G:\ lolos). Windows enumerasi
/// disk non-system (removable + HDD eksternal) via `sysinfo::Disks` (dependensi
/// yang sudah ada, tanpa crate baru).
#[cfg(unix)]
pub(crate) fn candidate_mounts() -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    if let Ok(user) = std::env::var("USER") {
        let u = user.trim();
        if !u.is_empty() && u != "root" {
            roots.push(PathBuf::from(format!("/run/media/{}", u)));
            roots.push(PathBuf::from(format!("/media/{}", u)));
        }
    }
    // Saat agent jalan sebagai root (systemd service), enumerasi semua user di /run/media/* dan /media/*
    for base in ["/run/media", "/media"] {
        if let Ok(entries) = std::fs::read_dir(base) {
            for entry in entries.flatten() {
                let p = entry.path();
                if std::fs::symlink_metadata(&p).map(|m| m.file_type().is_dir()).unwrap_or(false)
                    && !roots.contains(&p)
                {
                    roots.push(p);
                }
            }
        }
    }
    let mut out = Vec::new();
    for usb_root in roots {
        if let Ok(entries) = std::fs::read_dir(&usb_root) {
            for entry in entries.flatten() {
                let p = entry.path();
                let is_real_dir = std::fs::symlink_metadata(&p)
                    .map(|m| m.file_type().is_dir())
                    .unwrap_or(false);
                if is_real_dir && !out.contains(&p) {
                    out.push(p);
                }
            }
        }
    }
    out
}

#[cfg(windows)]
pub(crate) fn candidate_mounts() -> Vec<PathBuf> {
    use sysinfo::Disks;
    let system = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
    let system = system.to_ascii_uppercase();
    Disks::new_with_refreshed_list()
        .list()
        .iter()
        .filter(|d| {
            let mp = d.mount_point().to_string_lossy().to_ascii_uppercase();
            !mp.starts_with(&system) && d.is_removable()
        })
        .map(|d| d.mount_point().to_path_buf())
        .collect()
}

pub(crate) fn is_protected_restore_path(p: &Path) -> bool {
    let s = p.to_string_lossy();
    #[cfg(unix)]
    {
        if s == "/" {
            return true;
        }
        const PROTECTED: &[&str] = &[
            "/etc", "/usr", "/bin", "/sbin", "/boot", "/lib", "/lib64", "/proc", "/sys", "/dev",
        ];
        PROTECTED
            .iter()
            .any(|dir| s == *dir || s.starts_with(&format!("{dir}/")))
    }
    #[cfg(windows)]
    {
        let low = s.to_ascii_lowercase().replace('/', "\\");
        low == "c:\\windows" || low.starts_with("c:\\windows\\")
    }
}

pub(crate) fn has_symlink_ancestor(path: &Path) -> bool {
    let mut cur = PathBuf::new();
    for comp in path.components() {
        cur.push(comp);
        if matches!(
            comp,
            std::path::Component::RootDir | std::path::Component::Prefix(_)
        ) {
            continue;
        }
        if let Ok(meta) = std::fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() {
                #[cfg(target_os = "macos")]
                if cur == Path::new("/tmp") || cur == Path::new("/var") {
                    continue;
                }
                return true;
            }
        }
    }
    false
}

pub(crate) fn command_target_allowed(target: &Path, roots: &[PathBuf], action: &str) -> bool {
    if action == "restore" || action == "unquarantine" {
        if !target.is_absolute()
            || target.components().any(|c| {
                matches!(
                    c,
                    std::path::Component::ParentDir | std::path::Component::CurDir
                )
            })
            || is_protected_restore_path(target)
        {
            return false;
        }
        if let Ok(meta) = std::fs::symlink_metadata(target) {
            if meta.file_type().is_symlink() {
                return false;
            }
        }
        if let Some(parent) = target.parent() {
            if has_symlink_ancestor(parent) {
                return false;
            }
            let mut probe = Some(parent);
            while let Some(anc) = probe {
                if anc.exists() {
                    if let Ok(canon) = std::fs::canonicalize(anc) {
                        if is_protected_restore_path(&canon) {
                            return false;
                        }
                    }
                    break;
                }
                probe = anc.parent();
            }
        }
        return true;
    }
    let Ok(metadata) = std::fs::symlink_metadata(target) else {
        return false;
    };
    if metadata.file_type().is_symlink() {
        return false;
    }
    if action == "quarantine" && !metadata.is_file() {
        return false;
    }
    if action == "scan" && !metadata.is_dir() {
        return false;
    }
    let Ok(resolved_target) = std::fs::canonicalize(target) else {
        return false;
    };
    // ponytail: scan boleh ke path absolut mana pun (termasuk drive root dan
    // folder spesifik di drive eksternal — bukti Ramnit 15 Okt: walk root G:\
    // berhenti di cap 2000 sebelum mencapai folder yang terinfeksi, jadi
    // analis butuh memindai subfolder langsung). Aman karena scan cuma
    // hash read-only + laporan ringkasan (tanpa karantina per-file), dibatasi
    // MAX_SCAN_FILES, dan server memvalidasi ulang absolut + tanpa `..`.
    // Quarantine TETAP harus di watch root (aksi destruktif).
    // Upgrade path: allowlist per-drive kalau batas ini kepentok.
    if action == "scan" {
        return target.is_absolute()
            && !target.components().any(|c| {
                matches!(c, std::path::Component::ParentDir)
            });
    }
    roots.iter().any(|root| {
        std::fs::canonicalize(root)
            .map(|resolved_root| resolved_target.starts_with(resolved_root))
            .unwrap_or(false)
    })
}

pub(crate) fn discover_default_watch_paths(home: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut push_unique = |p: PathBuf| {
        let s = p.to_string_lossy().to_string();
        if !out.contains(&s) {
            out.push(s);
        }
    };

    push_unique(PathBuf::from(home).join("Downloads"));
    push_unique(PathBuf::from(home).join("Desktop"));

    #[cfg(unix)]
    let user_roots = ["/home", "/Users"];
    #[cfg(windows)]
    let user_roots = ["C:\\Users"];

    for root in user_roots {
        if let Ok(entries) = std::fs::read_dir(root) {
            for entry in entries.flatten() {
                let p = entry.path();
                let is_dir = std::fs::symlink_metadata(&p)
                    .map(|m| m.file_type().is_dir())
                    .unwrap_or(false);
                if !is_dir {
                    continue;
                }
                let name = p
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if matches!(name.as_str(), "default" | "default user" | "all users" | "shared") {
                    continue;
                }
                push_unique(p.join("Downloads"));
                push_unique(p.join("Desktop"));
            }
        }
    }
    out
}
