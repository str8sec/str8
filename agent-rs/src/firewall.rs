//! Reversible host firewall IP blocking Active Response (`block_ip` / `unblock_ip`).
//!
//! Closes the DoH / direct-IP C2 evasion gap of `/etc/hosts` sinkholing using native
//! OS firewall tools (`nft`/`iptables` on Linux, `netsh advfirewall` on Windows, `pfctl`
//! on macOS) with strict `IpAddr` validation, protected infrastructure allowlists, and
//! a local manifest (`~/.soar-quarantine/blocked-ips.json`) for reversible recovery.

use crate::quarantine::get_quarantine_dir;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use tracing::info;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct BlockedIpRecord {
    pub ip: String,
    pub backend: String,
    pub blocked_at: String,
}

fn allow_private_ip_block() -> bool {
    matches!(
        std::env::var("SOAR_ALLOW_PRIVATE_IP_BLOCK")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "1" | "true" | "yes"
    )
}

pub(crate) fn is_protected_ip(ip: IpAddr, allow_private: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => is_protected_v4(v4, allow_private),
        IpAddr::V6(v6) => is_protected_v6(v6, allow_private),
    }
}

fn is_protected_v4(v4: Ipv4Addr, allow_private: bool) -> bool {
    let o = v4.octets();
    // Loopback, unspecified, broadcast, multicast, link-local, 0.0.0.0/8
    if v4.is_loopback()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || v4.is_link_local()
        || o[0] == 0
    {
        return true;
    }
    // Tailscale / Carrier-Grade NAT (100.64.0.0/10)
    if o[0] == 100 && (64..=127).contains(&o[1]) {
        return true;
    }
    // Well-known public DNS resolvers (avoid breaking host resolution)
    if matches!(
        o,
        [1, 1, 1, 1]
            | [1, 0, 0, 1]
            | [8, 8, 8, 8]
            | [8, 8, 4, 4]
            | [9, 9, 9, 9]
            | [149, 112, 112, 112]
    ) {
        return true;
    }
    // Private RFC1918 networks protected by default unless explicitly opted in
    if !allow_private && v4.is_private() {
        return true;
    }
    false
}

fn is_protected_v6(v6: Ipv6Addr, allow_private: bool) -> bool {
    if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
        return true;
    }
    let segs = v6.segments();
    // Link-local fe80::/10
    if (segs[0] & 0xffc0) == 0xfe80 {
        return true;
    }
    // Unique local fc00::/7
    if !allow_private && (segs[0] & 0xfe00) == 0xfc00 {
        return true;
    }
    // IPv4-mapped ::ffff:a.b.c.d
    if let Some(v4) = v6.to_ipv4_mapped() {
        return is_protected_v4(v4, allow_private);
    }
    false
}

/// Validate a target IP string strictly via `std::net::IpAddr` and enforce protected allowlists.
pub(crate) fn validate_block_ip(raw: &str) -> Result<IpAddr> {
    validate_block_ip_with_opts(raw, allow_private_ip_block())
}

pub(crate) fn validate_block_ip_with_opts(raw: &str, allow_private: bool) -> Result<IpAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        anyhow::bail!("IP target tidak valid: {}", raw);
    }
    let ip: IpAddr = trimmed
        .parse()
        .map_err(|_| anyhow::anyhow!("IP target tidak valid: {}", raw))?;
    if is_protected_ip(ip, allow_private) {
        anyhow::bail!("IP kritis/infrastruktur dilindungi: {}", ip);
    }
    Ok(ip)
}

fn manifest_path_in(dir: &Path) -> PathBuf {
    dir.join("blocked-ips.json")
}

pub(crate) fn read_blocked_ip_manifest(dir: &Path) -> Vec<BlockedIpRecord> {
    let p = manifest_path_in(dir);
    std::fs::read_to_string(p)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub(crate) fn record_blocked_ip_in(dir: &Path, ip: &str, backend: &str) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    let mut recs = read_blocked_ip_manifest(dir);
    if !recs.iter().any(|r| r.ip == ip) {
        recs.push(BlockedIpRecord {
            ip: ip.to_string(),
            backend: backend.to_string(),
            blocked_at: chrono::Utc::now().to_rfc3339(),
        });
    }
    let body = serde_json::to_string_pretty(&recs)?;
    std::fs::write(manifest_path_in(dir), body)?;
    Ok(())
}

pub(crate) fn remove_blocked_ip_in(dir: &Path, ip: &str) -> Result<usize> {
    let recs = read_blocked_ip_manifest(dir);
    let before = recs.len();
    let kept: Vec<BlockedIpRecord> = recs.into_iter().filter(|r| r.ip != ip).collect();
    let removed = before.saturating_sub(kept.len());
    if dir.exists() {
        let body = serde_json::to_string_pretty(&kept)?;
        std::fs::write(manifest_path_in(dir), body)?;
    }
    Ok(removed)
}

#[cfg(target_os = "linux")]
fn apply_linux_block(ip: IpAddr) -> Result<String> {
    use std::process::Command;
    let ip_s = ip.to_string();
    let tool = match ip {
        IpAddr::V4(_) => "iptables",
        IpAddr::V6(_) => "ip6tables",
    };

    // Ensure dedicated STR8_BLOCK chain exists and is hooked into OUTPUT & INPUT
    let _ = Command::new(tool).args(["-N", "STR8_BLOCK"]).output();
    for hook in ["OUTPUT", "INPUT"] {
        let exists = Command::new(tool)
            .args(["-C", hook, "-j", "STR8_BLOCK"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !exists {
            let st = Command::new(tool)
                .args(["-I", hook, "1", "-j", "STR8_BLOCK"])
                .output()?;
            if !st.status.success() {
                anyhow::bail!(
                    "{} hook {} gagal: {}",
                    tool,
                    hook,
                    String::from_utf8_lossy(&st.stderr).trim()
                );
            }
        }
    }

    // Drop both egress (-d) and ingress (-s) idempotently
    for flag in ["-d", "-s"] {
        let already = Command::new(tool)
            .args(["-C", "STR8_BLOCK", flag, &ip_s, "-j", "DROP"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !already {
            let out = Command::new(tool)
                .args(["-I", "STR8_BLOCK", "1", flag, &ip_s, "-j", "DROP"])
                .output()?;
            if !out.status.success() {
                anyhow::bail!(
                    "{} block {} gagal: {}",
                    tool,
                    ip_s,
                    String::from_utf8_lossy(&out.stderr).trim()
                );
            }
        }
    }
    Ok(tool.to_string())
}

#[cfg(target_os = "linux")]
fn apply_linux_unblock(ip: IpAddr) -> Result<String> {
    use std::process::Command;
    let ip_s = ip.to_string();
    let tool = match ip {
        IpAddr::V4(_) => "iptables",
        IpAddr::V6(_) => "ip6tables",
    };
    let mut removed = 0usize;
    for flag in ["-d", "-s"] {
        while Command::new(tool)
            .args(["-D", "STR8_BLOCK", flag, &ip_s, "-j", "DROP"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
        {
            removed += 1;
            if removed >= 16 {
                break;
            }
        }
    }
    Ok(format!("{}:{} rules removed", tool, removed))
}

#[cfg(windows)]
fn apply_windows_block(ip: IpAddr) -> Result<String> {
    use std::process::Command;
    let ip_s = ip.to_string();
    for dir in ["out", "in"] {
        let name = format!("str8-block-{}-{}", dir, ip_s);
        let _ = Command::new("netsh")
            .args([
                "advfirewall",
                "firewall",
                "delete",
                "rule",
                &format!("name={}", name),
            ])
            .output();
        let out = Command::new("netsh")
            .args([
                "advfirewall",
                "firewall",
                "add",
                "rule",
                &format!("name={}", name),
                &format!("dir={}", dir),
                "action=block",
                &format!("remoteip={}", ip_s),
            ])
            .output()?;
        if !out.status.success() {
            anyhow::bail!(
                "netsh block {} gagal: {}",
                ip_s,
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
    }
    Ok("netsh-advfirewall".to_string())
}

#[cfg(windows)]
fn apply_windows_unblock(ip: IpAddr) -> Result<String> {
    use std::process::Command;
    let ip_s = ip.to_string();
    for dir in ["out", "in"] {
        let name = format!("str8-block-{}-{}", dir, ip_s);
        let _ = Command::new("netsh")
            .args([
                "advfirewall",
                "firewall",
                "delete",
                "rule",
                &format!("name={}", name),
            ])
            .output();
    }
    Ok("netsh-advfirewall:removed".to_string())
}

#[cfg(target_os = "macos")]
fn apply_macos_block(ip: IpAddr) -> Result<String> {
    use std::process::Command;
    let ip_s = ip.to_string();
    let out = Command::new("pfctl")
        .args(["-t", "str8_blocked", "-T", "add", &ip_s])
        .output()?;
    if !out.status.success() {
        anyhow::bail!(
            "pfctl block {} gagal: {}",
            ip_s,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok("pfctl".to_string())
}

#[cfg(target_os = "macos")]
fn apply_macos_unblock(ip: IpAddr) -> Result<String> {
    use std::process::Command;
    let ip_s = ip.to_string();
    let out = Command::new("pfctl")
        .args(["-t", "str8_blocked", "-T", "delete", &ip_s])
        .output()?;
    if !out.status.success() {
        anyhow::bail!(
            "pfctl unblock {} gagal: {}",
            ip_s,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok("pfctl:removed".to_string())
}

/// Block a remote IP at the host firewall and record it in `blocked-ips.json`.
pub(crate) fn do_block_ip(raw_ip: &str) -> Result<String> {
    let ip = validate_block_ip(raw_ip)?;
    let ip_s = ip.to_string();

    #[cfg(target_os = "linux")]
    let backend = apply_linux_block(ip)?;
    #[cfg(windows)]
    let backend = apply_windows_block(ip)?;
    #[cfg(target_os = "macos")]
    let backend = apply_macos_block(ip)?;
    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    anyhow::bail!("block_ip belum didukung di OS ini");

    let _ = record_blocked_ip_in(&get_quarantine_dir(), &ip_s, &backend);
    info!(ip = %ip_s, backend = %backend, "IP diblokir via firewall host");
    Ok(format!("blocked {} via {}", ip_s, backend))
}

/// Remove a previously blocked IP from the host firewall and local manifest.
pub(crate) fn do_unblock_ip(raw_ip: &str) -> Result<String> {
    let ip = validate_block_ip(raw_ip)?;
    let ip_s = ip.to_string();

    #[cfg(target_os = "linux")]
    let detail = apply_linux_unblock(ip)?;
    #[cfg(windows)]
    let detail = apply_windows_unblock(ip)?;
    #[cfg(target_os = "macos")]
    let detail = apply_macos_unblock(ip)?;
    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    anyhow::bail!("unblock_ip belum didukung di OS ini");

    let _ = remove_blocked_ip_in(&get_quarantine_dir(), &ip_s);
    info!(ip = %ip_s, detail = %detail, "blokir IP dicabut dari firewall host");
    Ok(format!("unblocked {} ({})", ip_s, detail))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_and_protected_ips() {
        for bad in [
            "",
            "not-an-ip",
            "198.51.100.10; rm -rf /",
            "198.51.100.0/24",
            "127.0.0.1",
            "::1",
            "0.0.0.0",
            "169.254.169.254",
            "100.64.10.20",
            "100.124.254.89",
            "1.1.1.1",
            "8.8.8.8",
            "192.168.1.1",
            "10.0.0.1",
            "172.16.0.5",
            "fe80::1",
            "fd00::1",
        ] {
            assert!(
                validate_block_ip_with_opts(bad, false).is_err(),
                "must reject protected/invalid IP: {bad}"
            );
        }

        // Valid public IPv4 & IPv6 C2 targets must pass
        assert_eq!(
            validate_block_ip_with_opts("198.51.100.42", false)
                .unwrap()
                .to_string(),
            "198.51.100.42"
        );
        assert_eq!(
            validate_block_ip_with_opts("2001:db8::99", false)
                .unwrap()
                .to_string(),
            "2001:db8::99"
        );

        // Private IP opt-in works only when explicitly enabled
        assert!(validate_block_ip_with_opts("192.168.1.50", true).is_ok());
        // Even with private opt-in, loopback and Tailscale remain protected
        assert!(validate_block_ip_with_opts("127.0.0.1", true).is_err());
        assert!(validate_block_ip_with_opts("100.100.100.100", true).is_err());
    }

    #[test]
    fn blocked_ip_manifest_roundtrip_is_idempotent() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/soar-test-blocked-ips");
        let _ = std::fs::remove_dir_all(&dir);
        record_blocked_ip_in(&dir, "198.51.100.42", "iptables").unwrap();
        record_blocked_ip_in(&dir, "198.51.100.42", "iptables").unwrap();
        let recs = read_blocked_ip_manifest(&dir);
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].ip, "198.51.100.42");

        let removed = remove_blocked_ip_in(&dir, "198.51.100.42").unwrap();
        assert_eq!(removed, 1);
        assert!(read_blocked_ip_manifest(&dir).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
