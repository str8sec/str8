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

pub(crate) fn sinkhole_hosts_file(hosts_path: &Path, domain: &str) -> Result<String> {
    let dom = validate_sinkhole_domain(domain)?;
    let entry = format!("0.0.0.0 {} # soar-sinkhole", dom);
    let www_entry =
        (!dom.starts_with("www.")).then(|| format!("0.0.0.0 www.{} # soar-sinkhole", dom));
    let content = std::fs::read_to_string(hosts_path).unwrap_or_default();
    let has_dom = content.lines().any(|l| l.trim() == entry);
    let has_www = www_entry
        .as_ref()
        .map(|w| content.lines().any(|l| l.trim() == w))
        .unwrap_or(true);
    if has_dom && has_www {
        info!(domain = %dom, "sinkhole sudah ada, lewati");
        return Ok(entry);
    }
    let backup = format!("{}.soar-bak", hosts_path.display());
    if hosts_path.exists() && !Path::new(&backup).exists() {
        let _ = std::fs::copy(hosts_path, &backup);
    }
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(hosts_path)?;
    if !content.is_empty() && !content.ends_with('\n') {
        writeln!(f)?;
    }
    if !has_dom {
        writeln!(f, "{}", entry)?;
    }
    if let Some(ref w) = www_entry {
        if !has_www {
            writeln!(f, "{}", w)?;
        }
    }
    info!(domain = %dom, "sinkholed via hosts");
    Ok(entry)
}

/// Sinkhole domain ke 0.0.0.0 di hosts file (perintah dashboard via queue).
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
            && ip == "0.0.0.0"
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
    std::fs::write(hosts_path, out)?;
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
