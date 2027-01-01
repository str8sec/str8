use anyhow::Result;
use std::path::Path;
use tracing::info;

pub(crate) fn is_protected_domain(domain: &str) -> bool {
    let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    const PROTECTED: &[&str] = &[
        "localhost",
        "localdomain",
        "local",
        "internal",
        "lan",
        "wazuh.com",
        "tailscale.com",
        "cloudflare.com",
        "github.com",
        "googleapis.com",
        "google.com",
        "virustotal.com",
        "abuse.ch",
        "telegram.org",
        "ubuntu.com",
        "debian.org",
        "nixos.org",
        "microsoft.com",
        "windowsupdate.com",
        "apple.com",
    ];
    PROTECTED
        .iter()
        .any(|p| d == *p || d.ends_with(&format!(".{p}")))
}

pub(crate) fn validate_sinkhole_domain(domain: &str) -> Result<String> {
    let dom = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if dom.is_empty()
        || dom.len() > 253
        || dom.starts_with('.')
        || dom.starts_with('-')
        || dom.contains("..")
        || dom
            .chars()
            .any(|c| !(c.is_ascii_alphanumeric() || c == '.' || c == '-'))
        || dom.parse::<std::net::IpAddr>().is_ok()
        || !dom.contains('.')
    {
        anyhow::bail!("domain tidak valid: {}", domain);
    }
    if is_protected_domain(&dom) {
        anyhow::bail!("domain kritis dilindungi: {}", dom);
    }
    Ok(dom)
}

fn write_hosts_atomic(hosts_path: &Path, content: &str) -> Result<()> {
    use std::io::Write;

    let existing_perms = std::fs::metadata(hosts_path).ok().map(|m| m.permissions());
    let file_name = hosts_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("hosts");
    let tmp_path = hosts_path.with_file_name(format!(
        ".{}.soar.{}.{}.tmp",
        file_name,
        std::process::id(),
        chrono::Utc::now().timestamp_subsec_nanos()
    ));

    let mut tmp = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&tmp_path)?;
    tmp.write_all(content.as_bytes())?;
    tmp.sync_all()?;
    drop(tmp);

    if let Some(ref perms) = existing_perms {
        let _ = std::fs::set_permissions(&tmp_path, perms.clone());
    }

    match std::fs::rename(&tmp_path, hosts_path) {
        Ok(()) => Ok(()),
        Err(e) => {
            let _ = std::fs::remove_file(&tmp_path);
            if crate::quarantine::is_cross_device_error(&e) {
                std::fs::write(hosts_path, content)?;
                if let Some(perms) = existing_perms {
                    let _ = std::fs::set_permissions(hosts_path, perms);
                }
                Ok(())
            } else {
                Err(e.into())
            }
        }
    }
}

pub(crate) fn sinkhole_hosts_file(hosts_path: &Path, domain: &str) -> Result<String> {
    let dom = validate_sinkhole_domain(domain)?;
    let entry_v4 = format!("0.0.0.0 {} # soar-sinkhole", dom);
    let entry_v6 = format!(":: {} # soar-sinkhole", dom);
    let mut desired = vec![entry_v4.clone(), entry_v6];
    if !dom.starts_with("www.") {
        desired.push(format!("0.0.0.0 www.{} # soar-sinkhole", dom));
        desired.push(format!(":: www.{} # soar-sinkhole", dom));
    }

    let content = std::fs::read_to_string(hosts_path).unwrap_or_default();
    let missing: Vec<&String> = desired
        .iter()
        .filter(|entry| !content.lines().any(|l| l.trim() == entry.as_str()))
        .collect();
    if missing.is_empty() {
        info!(domain = %dom, "sinkhole sudah ada, lewati");
        return Ok(entry_v4);
    }

    let backup = format!("{}.soar-bak", hosts_path.display());
    if hosts_path.exists() && !Path::new(&backup).exists() {
        let _ = std::fs::copy(hosts_path, &backup);
    }

    let mut updated = content;
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    for entry in missing {
        updated.push_str(entry);
        updated.push('\n');
    }
    write_hosts_atomic(hosts_path, &updated)?;
    info!(domain = %dom, "sinkholed via hosts (IPv4 + IPv6)");
    Ok(entry_v4)
}

/// Sinkhole domain ke 0.0.0.0 dan :: di hosts file (perintah dashboard via queue).
/// Idempoten: entry ganda tidak ditulis ulang. Butuh privilege tulis hosts.
pub(crate) fn do_sinkhole(domain: &str) -> Result<String> {
    #[cfg(unix)]
    let hosts_path = Path::new("/etc/hosts");
    #[cfg(windows)]
    let hosts_path = Path::new("C:\\Windows\\System32\\drivers\\etc\\hosts");
    sinkhole_hosts_file(hosts_path, domain)
}

pub(crate) fn unsinkhole_hosts_file(hosts_path: &Path, domain: &str) -> Result<String> {
    let dom = validate_sinkhole_domain(domain)?;
    let content = std::fs::read_to_string(hosts_path)?;
    let www_dom = format!("www.{}", dom);
    let mut removed = 0usize;
    let mut kept: Vec<&str> = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        let is_soar_mark =
            trimmed.contains("# soar-sinkhole") || trimmed.contains("# WAZUH-SOAR-SINKHOLE");
        let mut parts = trimmed.split_whitespace();
        let ip = parts.next().unwrap_or("");
        let host = parts.next().unwrap_or("");
        if is_soar_mark
            && (ip == "0.0.0.0" || ip == "::")
            && (host.eq_ignore_ascii_case(&dom) || host.eq_ignore_ascii_case(&www_dom))
        {
            removed += 1;
            continue;
        }
        kept.push(line);
    }
    let mut out = kept.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    write_hosts_atomic(hosts_path, &out)?;
    info!(domain = %dom, removed, "unsinkholed via hosts");
    Ok(format!("unsinkholed {} ({} entries removed)", dom, removed))
}

/// Hapus entri sinkhole milik SOAR untuk domain tertentu dari hosts file.
pub(crate) fn do_unsinkhole(domain: &str) -> Result<String> {
    #[cfg(unix)]
    let hosts_path = Path::new("/etc/hosts");
    #[cfg(windows)]
    let hosts_path = Path::new("C:\\Windows\\System32\\drivers\\etc\\hosts");
    unsinkhole_hosts_file(hosts_path, domain)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sinkhole_writes_ipv4_and_ipv6_atomically_and_unsinkhole_removes_both() {
        let dir = std::env::temp_dir().join(format!(
            "soar-sinkhole-v6-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let hosts = dir.join("hosts");
        std::fs::write(&hosts, "127.0.0.1 localhost\n::1 localhost\n").unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&hosts, std::fs::Permissions::from_mode(0o644)).unwrap();
        }

        sinkhole_hosts_file(&hosts, "evil-c2.example.test").unwrap();
        // Second call must be idempotent
        sinkhole_hosts_file(&hosts, "evil-c2.example.test").unwrap();

        let after_add = std::fs::read_to_string(&hosts).unwrap();
        assert_eq!(
            after_add
                .matches("0.0.0.0 evil-c2.example.test # soar-sinkhole")
                .count(),
            1
        );
        assert_eq!(
            after_add
                .matches(":: evil-c2.example.test # soar-sinkhole")
                .count(),
            1
        );
        assert_eq!(
            after_add
                .matches("0.0.0.0 www.evil-c2.example.test # soar-sinkhole")
                .count(),
            1
        );
        assert_eq!(
            after_add
                .matches(":: www.evil-c2.example.test # soar-sinkhole")
                .count(),
            1
        );

        // No leftover .tmp files in directory
        let has_tmp = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .any(|e| e.file_name().to_string_lossy().ends_with(".tmp"));
        assert!(!has_tmp, "atomic rewrite must not leave temp files");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&hosts).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o644, "hosts file permissions must be preserved");
        }

        let res = unsinkhole_hosts_file(&hosts, "evil-c2.example.test").unwrap();
        assert!(res.contains("4 entries removed"), "unexpected: {res}");
        let after_del = std::fs::read_to_string(&hosts).unwrap();
        assert_eq!(after_del, "127.0.0.1 localhost\n::1 localhost\n");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
