use std::collections::HashMap;
use std::path::{Path, PathBuf};
use tracing::info;

use crate::fim::{extract_file_metadata, sha256_file};
use crate::Args;

pub(crate) const CANARY_NAME: &str = ".soar-canary.docx";
pub(crate) const CANARY_BYTES: &[u8] = b"PK\x03\x04\x14\x00\x06\x00SOAR-CANARY-DECOY-EARLY-WARNING\x00";

/// Payload darurat ransomware: terpicu saat berkas umpan (canary decoy) termodifikasi/terenkripsi.
/// Rule 100004 Level 12 (CRITICAL) langsung mengaktifkan isolasi darurat sebelum berkas lain terenkripsi.
pub(crate) fn build_canary_ransomware_payload(
    args: &Args,
    path: &Path,
    hash: &str,
) -> serde_json::Value {
    let (size, perm, uid, gid, inode, mtime, uname, gname) = extract_file_metadata(path);
    serde_json::json!({
        "rule": {
            "id": "100004",
            "level": 12,
            "description": "Ransomware canary file tampered (T1486 Data Encrypted for Impact)."
        },
        "agent": {"id": args.agent_id, "name": args.agent_name},
        "timestamp": chrono::Utc::now().to_rfc3339(),
        "data": {
            "sha256_after": hash,
            "path": path.to_string_lossy(),
            "srcip": "0.0.0.0",
            "is_canary_tampered": true,
            "attack_technique": "T1486",
            "size": size,
            "perm": perm,
            "uid": uid,
            "gid": gid,
            "uname": uname,
            "gname": gname,
            "inode": inode,
            "mtime": mtime
        },
        "syscheck": {
            "path": path.to_string_lossy(),
            "sha256_after": hash,
            "event": "modified",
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

/// Inisialisasi berkas umpan (decoy canary file) di seluruh direktori pantau.
/// Mengembalikan mapping path canary ke hash sha256 resminya.
pub(crate) fn init_canaries(watch_paths: &[PathBuf]) -> HashMap<PathBuf, String> {
    let mut map = HashMap::new();

    for root in watch_paths {
        if !root.is_dir() {
            continue;
        }
        let canary_path = root.join(CANARY_NAME);
        if !canary_path.exists() {
            let _ = std::fs::write(&canary_path, CANARY_BYTES);
        }
        if let Ok(hash) = sha256_file(&canary_path) {
            info!(path = %canary_path.display(), hash = %hash, "canary ransomware aktif");
            map.insert(canary_path, hash);
        }
    }
    map
}
