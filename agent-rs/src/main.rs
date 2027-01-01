use anyhow::Result;
use clap::Parser;
use notify::{Event, EventKind, RecursiveMode, Watcher};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use sysinfo::System;
use tokio::sync::Notify;
use tracing::{error, info, warn};

mod canary;
mod comms;
mod ebpf_sensor;
mod fim;
mod firewall;
mod phishing;
mod process_chain;
mod quarantine;
mod scanner;
mod sigma_rules;
mod sinkhole;
mod static_detect;

#[allow(unused_imports)]
use canary::{build_canary_ransomware_payload, init_canaries, CANARY_BYTES, CANARY_NAME};
#[allow(unused_imports)]
pub(crate) use comms::post_payload_with_retry;
#[allow(unused_imports)]
use comms::{
    build_command_ack_payload, event_spool_path, init_pqc_tls_provider,
    poll_and_execute_commands, post_with_retry, replay_spool_from_path,
    send_command_ack_with_retry, should_retry_ack_status, spool_event_to_path, MAX_SPOOL_ITEMS,
};
#[allow(unused_imports)]
use fim::{
    build_payload, candidate_mounts, command_target_allowed, count_dirs_bounded,
    discover_default_watch_paths, has_deceptive_double_extension, sha256_file, should_ignore,
    wait_settled, DEBOUNCE_SECS, MAX_WATCH_DIRS,
};
#[allow(unused_imports)]
use phishing::{
    build_phishing_payload, extract_urls, parse_phishing_log_line, resolve_phishing_webhook,
    spawn_phishing_log_tailer,
};
#[allow(unused_imports)]
use quarantine::{
    collect_active_quarantine_records, do_quarantine, do_restore, do_restore_from_dir,
    execute_quarantine_idempotent, get_quarantine_dir, is_cross_device_error, quarantine_server,
    read_quarantine_manifest, request_has_bearer, write_quarantine_manifest, QuarantineRecord,
};
#[allow(unused_imports)]
use scanner::{collect_scan_targets, do_scan, resolve_scan_roots};
#[allow(unused_imports)]
use sinkhole::{
    is_protected_domain, sinkhole_hosts_file, unsinkhole_hosts_file, validate_sinkhole_domain,
};

#[derive(Parser, Debug, Clone)]
#[command(
    name = "soar-agent",
    about = "Lightweight cross-platform Rust SOAR endpoint agent (FIM, YARA/Sigma, process chains, optional eBPF, active response)"
)]
pub(crate) struct Args {
    /// Primary alert webhook URL (str8-flow or legacy n8n endpoint).
    #[arg(long, default_value = "http://127.0.0.1:5678/webhook/wazuh-alert")]
    webhook: String,

    /// Phishing detection webhook URL (empty = auto-derived from --webhook).
    #[arg(long, default_value = "")]
    phishing_webhook: String,

    /// Optional shared secret for X-SOAR-Webhook-Secret header (fallback env N8N_WEBHOOK_SECRET).
    #[arg(long, default_value = "")]
    webhook_secret: String,

    /// Unique endpoint agent ID.
    #[arg(long, default_value = "003")]
    agent_id: String,

    /// Human-readable endpoint agent name.
    #[arg(long, default_value = "soar-agent")]
    agent_name: String,

    /// Comma-separated directories to monitor with real-time FIM.
    #[arg(long, value_delimiter = ',')]
    watch: Option<Vec<String>>,

    /// Local HTTP listener port for direct agent endpoints.
    #[arg(long, default_value = "8787")]
    listen_port: u16,

    /// Control plane heartbeat endpoint URL.
    #[arg(long, default_value = "http://127.0.0.1:8080/api/heartbeat")]
    fleet_url: String,

    /// Path to file storing the per-agent Bearer poll token.
    #[arg(long, default_value = "")]
    fleet_poll_token_file: String,

    /// Heartbeat interval in seconds.
    #[arg(long, default_value = "60")]
    heartbeat_secs: u64,

    /// Active Response command-queue poll interval in seconds (decoupled from heartbeat for low-latency containment).
    #[arg(long, default_value = "5")]
    command_poll_secs: u64,

    /// Scheduled full-scan interval in seconds (0 = disabled). Scans --scan-roots for pre-existing files missed while offline.
    #[arg(long, default_value = "0")]
    scan_interval_secs: u64,

    /// Comma-separated roots for scheduled scans (defaults to --watch paths).
    #[arg(long, value_delimiter = ',')]
    scan_roots: Option<Vec<String>>,

    /// Process-chain sensor poll interval in seconds (Windows Sysmon Event ID 1 / Linux /proc; 0 = disabled).
    #[arg(long, default_value = "5")]
    process_chain_poll_secs: u64,

    /// Comma-separated external phishing/proxy log files to tail in real time (JSON event_type=phishing_url or Squid access.log).
    #[arg(long, value_delimiter = ',')]
    phishing_log: Option<Vec<String>>,

    /// Path to JSON/YARA (.json/.yar/.yara) file or directory of local static detection rules (fallback env SOAR_STATIC_RULES).
    #[arg(long, default_value = "")]
    static_rules: String,

    /// Path to Sigma YAML (.yml/.yaml) file or directory for process_creation rules (fallback env SOAR_SIGMA_RULES).
    #[arg(long, default_value = "")]
    sigma_rules: String,

    /// Enable optional Linux aya eBPF sensor for short-lived shells, memfd_create, and DNS tunneling (fallback env SOAR_EBPF_ENABLED=1).
    #[arg(long, default_value_t = false)]
    ebpf: bool,

    /// Path to compiled eBPF ELF object (fallback env SOAR_EBPF_OBJECT).
    #[arg(long, default_value = "")]
    ebpf_object: String,
}

#[tokio::main]
async fn main() -> Result<()> {
    init_pqc_tls_provider();

    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let mut args = Args::parse();
    if args.static_rules.trim().is_empty() {
        if let Ok(env_rules) = std::env::var("SOAR_STATIC_RULES") {
            if !env_rules.trim().is_empty() {
                args.static_rules = env_rules.trim().to_string();
            }
        }
    }
    if !args.static_rules.trim().is_empty() {
        match static_detect::init_global_rules(&args.static_rules) {
            Ok(n) => info!(path = %args.static_rules, rules = n, "aturan deteksi statis lokal dimuat"),
            Err(e) => warn!(path = %args.static_rules, error = %e, "gagal memuat aturan deteksi statis lokal; lanjut dengan aturan bawaan"),
        }
    }
    if args.sigma_rules.trim().is_empty() {
        if let Ok(env_sigma) = std::env::var("SOAR_SIGMA_RULES") {
            if !env_sigma.trim().is_empty() {
                args.sigma_rules = env_sigma.trim().to_string();
            }
        }
    }
    if !args.sigma_rules.trim().is_empty() {
        match sigma_rules::init_global_sigma_rules(&args.sigma_rules) {
            Ok(n) => info!(path = %args.sigma_rules, rules = n, "aturan Sigma process_creation dimuat"),
            Err(e) => warn!(path = %args.sigma_rules, error = %e, "gagal memuat aturan Sigma; lanjut dengan aturan bawaan"),
        }
    }
    if !args.ebpf {
        if let Ok(raw) = std::env::var("SOAR_EBPF_ENABLED") {
            let v = raw.trim().to_ascii_lowercase();
            if matches!(v.as_str(), "1" | "true" | "yes") {
                args.ebpf = true;
            }
        }
    }
    if args.ebpf_object.trim().is_empty() {
        args.ebpf_object = std::env::var("SOAR_EBPF_OBJECT")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| ebpf_sensor::DEFAULT_EBPF_OBJECT_PATH.to_string());
    }
    if args.webhook_secret.is_empty() {
        args.webhook_secret = std::env::var("N8N_WEBHOOK_SECRET").unwrap_or_default();
    }
    args.phishing_webhook = resolve_phishing_webhook(&args.webhook, &args.phishing_webhook);

    // Watch paths default lintas-OS: USERPROFILE pada Windows, HOME pada Unix,
    // plus enumerasi user directories (/home/*, /Users/*, C:\Users\*) saat jalan sebagai service root/SYSTEM.
    #[cfg(windows)]
    let home = std::env::var("USERPROFILE").unwrap_or_else(|_| "C:\\Users\\Public".to_string());
    #[cfg(unix)]
    let home = std::env::var("HOME").unwrap_or_else(|_| "/root".to_string());
    let default_watch = discover_default_watch_paths(&home);
    // USB path /run/media/<user> ditangani khusus non-recursive biar tidak hang autofs, lihat bawah
    let watch_paths: Vec<PathBuf> = args
        .watch
        .clone()
        .unwrap_or(default_watch)
        .into_iter()
        .map(PathBuf::from)
        .collect();

    // Filter hanya yang ada, tapi log yang tidak ada (USB belum colok itu normal)
    #[allow(unused_mut)]
    let (mut existing, missing): (Vec<PathBuf>, Vec<PathBuf>) =
        watch_paths.into_iter().partition(|p| p.exists());
    if !missing.is_empty() {
        warn!(?missing, "watch path tidak ada, skip (USB belum colok?)");
    }
    #[cfg(unix)]
    if existing.is_empty() && args.watch.is_none() && Path::new("/var/tmp").is_dir() {
        warn!("tidak ada folder Downloads/Desktop user ditemukan, fallback ke /var/tmp");
        existing.push(PathBuf::from("/var/tmp"));
    }
    let watch_paths = existing;
    if watch_paths.is_empty() {
        anyhow::bail!("tidak ada watch path yang ada: {:?}", args.watch);
    }

    info!(?watch_paths, webhook = %args.webhook, phishing_webhook = %args.phishing_webhook, agent = %args.agent_name, "soar-agent Rust start");

    // Debounce: jangan kirim dua kali untuk file yang sama dalam 60 detik
    let last_sent: Arc<Mutex<HashMap<PathBuf, std::time::Instant>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let in_flight: Arc<Mutex<HashSet<PathBuf>>> = Arc::new(Mutex::new(HashSet::new()));

    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let watcher = Arc::new(Mutex::new(notify::recommended_watcher(move |res: Result<Event, notify::Error>| {
        if let Ok(event) = res {
            let _ = tx.send(event);
        }
    })?));

    for p in &watch_paths {
        match watcher.lock().unwrap().watch(p, RecursiveMode::Recursive) {
            Ok(_) => info!(path = %p.display(), "watching"),
            Err(e) => warn!(path = %p.display(), error = %e, "gagal watch, skip"),
        }
    }

    let canaries = init_canaries(&watch_paths);

    // Drive/mount watcher (saran dospem: deteksi file malware dipindah dari
    // flashdisk). Parity lintas OS via `candidate_mounts()`: Linux `/run/media/
    // <user>`, Windows disk non-system. Mount baru otomatis di-watch RECURSIVE.
    // Ini nutup dua kelemahan lama: (1) flashdisk/drive colok belakangan tidak
    // ke-detect, (2) file di subfolder mount tidak ke-detect.
    // Upgrade path: udev/WM_DEVICECHANGE kalau polling 2s dirasa lambat.
    let watched_mounts: Arc<Mutex<Vec<PathBuf>>> = Arc::new(Mutex::new(Vec::new()));
    // Mount yang ditolak karena kegedean: ingat supaya tidak di-scan ulang
    // (dan tidak spam log) tiap poll 2 detik. Dibersihkan saat dicabut.
    let rejected_mounts: Arc<Mutex<Vec<PathBuf>>> = Arc::new(Mutex::new(Vec::new()));
    {
        let watcher = watcher.clone();
        let watched_mounts = watched_mounts.clone();
        let rejected_mounts = rejected_mounts.clone();
        tokio::spawn(async move {
            loop {
                for p in candidate_mounts() {
                    if watched_mounts.lock().unwrap().contains(&p)
                        || rejected_mounts.lock().unwrap().contains(&p)
                    {
                        continue;
                    }
                    // Tolak mount raksasa SEBELUM watch: disk game/Wine
                    // isinya ratusan ribu direktori (notify men-follow
                    // symlink dosdevices/z: -> /). Cek murah (<1 detik
                    // untuk flashdisk normal, berhenti di limit).
                    let n_dirs = count_dirs_bounded(&p, MAX_WATCH_DIRS + 1);
                    if n_dirs > MAX_WATCH_DIRS {
                        warn!(path = %p.display(), n_dirs, "mount terlalu besar, skip watch (bukan flashdisk?)");
                        rejected_mounts.lock().unwrap().push(p.clone());
                        continue;
                    }
                    match watcher.lock().unwrap().watch(&p, RecursiveMode::Recursive) {
                        Ok(_) => {
                            watched_mounts.lock().unwrap().push(p.clone());
                            info!(path = %p.display(), n_dirs, "drive mounted, watching (recursive)");
                        }
                        Err(e) => warn!(path = %p.display(), error = %e, "gagal watch mount"),
                    }
                }
                // Bersihkan mount yang sudah dicabut (unwatch beneran:
                // retain saja tidak melepas kernel watch = leak).
                let mounted = candidate_mounts();
                {
                    let mut wm = watched_mounts.lock().unwrap();
                    wm.retain(|p| {
                        if mounted.contains(p) {
                            true
                        } else {
                            info!(path = %p.display(), "drive dicabut, unwatch");
                            let _ = watcher.lock().unwrap().unwatch(p);
                            false
                        }
                    });
                }
                // Bersihkan juga daftar tolak untuk mount yang sudah pergi
                // (nama mount dipakai ulang oleh media lain).
                rejected_mounts.lock().unwrap().retain(|p| mounted.contains(p));
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        });
    }

    // Quarantine HTTP endpoint (alternatif Wazuh Active Response)
    // ponytail: minimal, tidak pakai axum dulu, pakai tokio mpsc sederhana
    // Untuk POC minggu ini cukup, nanti bisa ganti axum jika butuh.
    let fleet_poll_token_file = if args.fleet_poll_token_file.is_empty() {
        std::env::var("SOAR_FLEET_POLL_TOKEN_FILE")
            .map_err(|_| anyhow::anyhow!("SOAR_FLEET_POLL_TOKEN_FILE wajib diisi"))?
    } else {
        args.fleet_poll_token_file.clone()
    };
    let fleet_poll_token = std::fs::read_to_string(&fleet_poll_token_file)
        .map_err(|e| anyhow::anyhow!("gagal baca {}: {}", fleet_poll_token_file, e))?
        .trim()
        .to_string();
    if fleet_poll_token.len() < 32 {
        anyhow::bail!("SOAR_FLEET_POLL_TOKEN_FILE kosong atau terlalu pendek");
    }
    let quarantine_port = args.listen_port;
    let command_roots = watch_paths.clone();
    let command_mounts = watched_mounts.clone();
    let local_roots = command_roots.clone();
    let local_mounts = command_mounts.clone();
    let local_quarantine_token = fleet_poll_token.clone();
    tokio::spawn(async move {
        if let Err(e) = quarantine_server(
            quarantine_port,
            local_quarantine_token,
            local_roots,
            local_mounts,
        )
        .await
        {
            warn!(error = %e, "quarantine server gagal bind (port sudah dipakai?), agent tetap jalan tanpa quarantine HTTP");
        }
    });

    // Client khusus scan: hashing + POST laporan besar bisa lama, jadi timeout
    // jauh lebih panjang dari client heartbeat (5s).
    let scan_client = reqwest::Client::builder()
        .timeout(Duration::from_secs(120))
        .build()?;

    // Heartbeat metrik ke fleet-monitor (interval 60s, best-effort)
    let fleet_url = args.fleet_url.clone();
    let hb_id = args.agent_id.clone();
    let hb_name = args.agent_name.clone();
    let hb_interval = args.heartbeat_secs.max(5);
    let hb_poll_token = fleet_poll_token.clone();
    let args_hb_secret = args.webhook_secret.clone();
    let hb_watch_paths: Vec<String> = watch_paths
        .iter()
        .map(|p| p.display().to_string())
        .collect();
    let hb_os_detail = detect_os_detail();
    let hb_arch = std::env::consts::ARCH.to_string();
    let ebpf_active = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let hb_ebpf_active = ebpf_active.clone();
    tokio::spawn(async move {
        let poll_token = hb_poll_token;
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build();
        let client = match client {
            Ok(c) => c,
            Err(_) => return,
        };
        let spool_client = reqwest::Client::builder()
            .timeout(Duration::from_secs(20))
            .build()
            .unwrap_or_else(|_| client.clone());
        let mut sys = System::new_all();
        loop {
            let os = if cfg!(target_os = "windows") {
                "windows"
            } else if cfg!(target_os = "macos") {
                "macos"
            } else {
                "linux"
            };

            sys.refresh_cpu();
            sys.refresh_memory();

            let cpu_pct = sys.global_cpu_info().cpu_usage();
            let ram_total_gb = sys.total_memory() as f64 / 1_073_741_824.0;
            let ram_used_gb = sys.used_memory() as f64 / 1_073_741_824.0;

            let qdir = get_quarantine_dir();
            let quarantined_files = collect_active_quarantine_records(&qdir);
            let payload = serde_json::json!({
                "id": hb_id,
                "name": hb_name,
                "version": env!("CARGO_PKG_VERSION"),
                "os": os,
                "os_detail": hb_os_detail,
                "arch": hb_arch,
                "ip": "",
                "watch_paths": hb_watch_paths,
                "ebpf_active": hb_ebpf_active.load(std::sync::atomic::Ordering::Relaxed),
                "quarantined_files": quarantined_files,
                "cpu_pct": (cpu_pct * 100.0).round() / 100.0,
                "ram_gb": {
                    "total": (ram_total_gb * 100.0).round() / 100.0,
                    "used": (ram_used_gb * 100.0).round() / 100.0,
                },
            });
            match client
                .post(&fleet_url)
                .bearer_auth(poll_token.as_str())
                .json(&payload)
                .send()
                .await
            {
                Ok(resp) if resp.status().is_success() => {
                    info!(fleet_url = %fleet_url, "heartbeat fleet ok");
                    let _ = replay_spool_from_path(
                        &event_spool_path(),
                        &spool_client,
                        &args_hb_secret,
                        poll_token.as_str(),
                        20,
                    )
                    .await;
                }
                Ok(resp) => warn!(status = %resp.status(), fleet_url = %fleet_url, "heartbeat fleet ditolak"),
                Err(e) => warn!(error = %e, fleet_url = %fleet_url, "heartbeat fleet gagal"),
            }
            tokio::time::sleep(Duration::from_secs(hb_interval)).await;
        }
    });

    // Polling command queue dipisah dari heartbeat (default 5s + wake-up instan
    // pasca-alert) agar perintah karantina dari n8n/dashboard cepat dieksekusi.
    let cmd_notify = Arc::new(Notify::new());
    {
        let cmd_client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap_or_else(|_| scan_client.clone());
        let cmd_scan_client = scan_client.clone();
        let cmd_base = args
            .fleet_url
            .trim_end_matches("/api/heartbeat")
            .trim_end_matches('/')
            .to_string();
        let cmd_agent_id = args.agent_id.clone();
        let cmd_agent_name = args.agent_name.clone();
        let cmd_token = fleet_poll_token.clone();
        let cmd_roots = command_roots.clone();
        let cmd_mounts = command_mounts.clone();
        let poll_secs = args.command_poll_secs.max(1);
        let notify_rx = cmd_notify.clone();
        tokio::spawn(async move {
            loop {
                poll_and_execute_commands(
                    &cmd_client,
                    &cmd_scan_client,
                    &cmd_base,
                    &cmd_agent_id,
                    &cmd_agent_name,
                    &cmd_token,
                    &cmd_roots,
                    &cmd_mounts,
                )
                .await;
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(poll_secs)) => {}
                    _ = notify_rx.notified() => {}
                }
            }
        });
    }

    // Scan terjadwal: menutup celah yang TIDAK bisa ditutup FIM, yaitu file
    // yang sudah ada di disk sebelum agent jalan, atau file yang masuk saat
    // agent mati (FIM hanya melihat event baru). Root default = watch path.
    // 0 = mati (default), supaya tidak mengagetkan agent existing.
    if args.scan_interval_secs > 0 {
        let roots = resolve_scan_roots(&args.scan_roots, &watch_paths);
        let base = args
            .fleet_url
            .trim_end_matches("/api/heartbeat")
            .trim_end_matches('/')
            .to_string();
        let id = args.agent_id.clone();
        let nm = args.agent_name.clone();
        let interval = args.scan_interval_secs;
        let client = scan_client.clone();
        let tok = fleet_poll_token.clone();
        info!(?roots, interval, "scan terjadwal aktif");
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(interval)).await;
                for root in &roots {
                    if !Path::new(root).is_dir() {
                        continue;
                    }
                    match do_scan(&client, &base, &tok, &id, &nm, root, "scheduled").await {
                        Ok(d) => info!(root = %root, detail = %d, "scan terjadwal OK"),
                        Err(e) => warn!(root = %root, error = %e, "scan terjadwal gagal"),
                    }
                    // Jeda antar-root: hindari spike CPU/panas saat hashing.
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
            }
        });
    }

    // Satu HTTP client untuk semua POST jalur file (timeout > 15s upstream relay fleet-monitor).
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .build()?;

    // Sensor Process-Chain lokal (Sysmon Event ID 1 pada Windows, rule 110001..110044).
    process_chain::spawn_sysmon_monitor(
        http.clone(),
        args.webhook.clone(),
        args.webhook_secret.clone(),
        fleet_poll_token.clone(),
        args.agent_id.clone(),
        args.agent_name.clone(),
        args.process_chain_poll_secs,
    );

    // Sensor Linux eBPF opsional (aya, rule 110060..110062) dengan graceful fallback ke user-space.
    ebpf_sensor::spawn_ebpf_sensor(
        args.ebpf,
        args.ebpf_object.clone(),
        http.clone(),
        args.webhook.clone(),
        args.webhook_secret.clone(),
        fleet_poll_token.clone(),
        args.agent_id.clone(),
        args.agent_name.clone(),
        ebpf_active.clone(),
    );

    if let Some(ref raw_logs) = args.phishing_log {
        let log_paths: Vec<PathBuf> = raw_logs
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .collect();
        if !log_paths.is_empty() {
            spawn_phishing_log_tailer(
                log_paths,
                http.clone(),
                args.clone(),
                fleet_poll_token.clone(),
            );
        }
    }
    let canaries = Arc::new(Mutex::new(canaries));
    let event_sem = Arc::new(tokio::sync::Semaphore::new(4));

    loop {
        let event = match rx.recv().await {
            Some(e) => e,
            None => break,
        };

        let is_remove = matches!(event.kind, EventKind::Remove(_));
        let is_create_or_modify = matches!(event.kind, EventKind::Create(_) | EventKind::Modify(_));
        if !is_remove && !is_create_or_modify {
            continue;
        }

        for path in event.paths {
            // Prioritas tinggi: Deteksi dini Ransomware (Canary Decoy File Tampering - MITRE T1486),
            // termasuk jika ransomware menghapus/me-rename canary (EventKind::Remove).
            let canary_expected = canaries.lock().unwrap().get(&path).cloned();
            if let Some(expected_hash) = canary_expected {
                let tampered = if is_remove || !path.exists() {
                    true
                } else {
                    sha256_file(&path).map(|h| h != expected_hash).unwrap_or(true)
                };
                if tampered {
                    let current_hash = sha256_file(&path).unwrap_or_else(|_| "canary-removed".to_string());
                    error!(path = %path.display(), is_remove, "CANARY FILE TAMPERED! Indikasi serangan ransomware (MITRE T1486)");
                    let payload = build_canary_ransomware_payload(&args, &path, &current_hash);
                    let http_c = http.clone();
                    let wh = args.webhook.clone();
                    let sec = args.webhook_secret.clone();
                    let tok_c = fleet_poll_token.clone();
                    let p_clone = path.clone();
                    let notify_c = cmd_notify.clone();
                    tokio::spawn(async move {
                        if post_with_retry(&http_c, &wh, &sec, &tok_c, &payload, &p_clone).await {
                            tokio::time::sleep(Duration::from_secs(2)).await;
                            notify_c.notify_one();
                        }
                    });
                    // Pulihkan canary agar siap mendeteksi serangan lanjutan
                    let _ = std::fs::write(&path, CANARY_BYTES);
                    if let Ok(new_h) = sha256_file(&path) {
                        canaries.lock().unwrap().insert(path.clone(), new_h);
                    }
                }
                continue;
            }

            if is_remove || path.is_dir() || should_ignore(&path) {
                continue;
            }

            // Cek debounce & in-flight tanpa memblokir loop event (agar canary tidak pernah tertahan burst)
            let now = std::time::Instant::now();
            {
                let mut sent_map = last_sent.lock().unwrap();
                if let Some(last) = sent_map.get(&path) {
                    if now.duration_since(*last) < Duration::from_secs(DEBOUNCE_SECS) {
                        continue;
                    }
                }
                if sent_map.len() > 10_000 {
                    sent_map.retain(|_, ts| now.duration_since(*ts) < Duration::from_secs(DEBOUNCE_SECS));
                    if sent_map.len() > 10_000 {
                        sent_map.clear();
                    }
                }
            }
            {
                let mut active = in_flight.lock().unwrap();
                if active.len() > 10_000 || !active.insert(path.clone()) {
                    continue;
                }
            }

            let sem_c = event_sem.clone();
            let http_c = http.clone();
            let args_c = args.clone();
            let tok_c = fleet_poll_token.clone();
            let notify_c = cmd_notify.clone();
            let last_sent_c = last_sent.clone();
            let in_flight_c = in_flight.clone();
            tokio::spawn(async move {
                struct InFlightGuard {
                    path: PathBuf,
                    set: Arc<Mutex<HashSet<PathBuf>>>,
                }
                impl Drop for InFlightGuard {
                    fn drop(&mut self) {
                        self.set.lock().unwrap().remove(&self.path);
                    }
                }
                let _guard = InFlightGuard {
                    path: path.clone(),
                    set: in_flight_c,
                };

                let Ok(_permit) = sem_c.acquire_owned().await else {
                    return;
                };
                if !wait_settled(&path).await {
                    return;
                }
                if !path.exists() {
                    return;
                }
                if std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0) == 0 {
                    info!(path = %path.display(), "file kosong, skip (tunggu isi)");
                    return;
                }

                let lower = path.to_string_lossy().to_lowercase();
                let is_pure_url_file = lower.ends_with(".url") || lower.ends_with(".webloc");
                let is_desktop_file = lower.ends_with(".desktop");
                let is_phish_doc = lower.ends_with(".html")
                    || lower.ends_with(".htm")
                    || lower.ends_with(".eml")
                    || lower.ends_with(".svg");

                let mut phish_sent = false;
                if is_pure_url_file || is_desktop_file || is_phish_doc {
                    let urls = extract_urls(&path);
                    for url in &urls {
                        info!(url = %url, path = %path.display(), "URL -> webhook phishing");
                        let payload = build_phishing_payload(&args_c, &path, url);
                        if post_with_retry(&http_c, &args_c.phishing_webhook, &args_c.webhook_secret, &tok_c, &payload, &path).await {
                            phish_sent = true;
                        }
                    }
                    if is_pure_url_file && !urls.is_empty() {
                        if phish_sent {
                            last_sent_c.lock().unwrap().insert(path.clone(), std::time::Instant::now());
                        }
                        return;
                    }
                }

                let is_double_ext = has_deceptive_double_extension(&path);
                if is_double_ext {
                    warn!(path = %path.display(), "terdeteksi penyamaran ekstensi ganda (T1036.007)");
                }

                let hash = match sha256_file(&path) {
                    Ok(h) => h,
                    Err(e) => {
                        warn!(path = %path.display(), error = %e, "gagal hash, skip");
                        return;
                    }
                };

                let mut payload = build_payload(&args_c, &path, &hash);
                let mut pre_quarantined = false;

                // Local pre-containment untuk penyamaran ekstensi ganda (T1036.007):
                // amankan file di endpoint sebelum user sempat klik, tetap lapor ke n8n
                // agar Threat Intel + Telegram + opsi Restore tetap berjalan.
                if is_double_ext {
                    let path_str = path.to_string_lossy().to_string();
                    match do_quarantine(&path_str) {
                        Ok(dest) => {
                            pre_quarantined = true;
                            warn!(path = %path.display(), dest = %dest, "pre-containment karantina lokal ekstensi ganda");
                            if let Some(data_obj) = payload.get_mut("data").and_then(|v| v.as_object_mut()) {
                                data_obj.insert("pre_quarantined".to_string(), serde_json::json!(true));
                                data_obj.insert("quarantined_path".to_string(), serde_json::json!(dest));
                            }
                        }
                        Err(e) => {
                            warn!(path = %path.display(), error = %e, "pre-containment lokal gagal, lanjut alur normal");
                        }
                    }
                }

                info!(hash = %hash, path = %path.display(), pre_quarantined, "POST ke n8n");
                if post_with_retry(&http_c, &args_c.webhook, &args_c.webhook_secret, &tok_c, &payload, &path).await {
                    last_sent_c.lock().unwrap().insert(path.clone(), std::time::Instant::now());
                    if !pre_quarantined {
                        // Bangunkan command poller setelah n8n selesai TI lookup (~3s)
                        // agar auto-quarantine dieksekusi cepat tanpa menunggu siklus penuh.
                        tokio::time::sleep(Duration::from_secs(3)).await;
                        notify_c.notify_one();
                    }
                }
            });
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn ignore_fp_noise_14sep() {
        // FP nyata: mirror Wine + git objects + sqlite WAL + hidden .cache
        for p in [
            "/run/media/user/Games/anime-game-launcher/prefix/dosdevices/z:/home/user/.local/share/opencode/opencode-stable.db-wal",
            "/run/media/user/X/prefix/dosdevices/c:/Cols distribution/setup.exe",
            "/home/user/Projects/soar-project/.git/objects/39/5b802d685e32b69fbfca5202df78c907366d53",
            "/home/user/x/node_modules/.bin/jest",
            "/home/user/x/__pycache__/a.pyc",
            "/home/user/.cache/mozilla/firefox/1.cache",
            "/tmp/.vscode-server/x",
            "/home/user/doc.txt~",
            "/home/user/a.db-shm",
            r"I:\$RECYCLE.BIN\S-1-5-21-2998944698-2190097625-1310765221-1001\desktop.ini",
            r"C:\$Recycle.Bin\desktop.ini",
            r"C:\Users\Bapak\Downloads\desktop.ini",
            r"C:\Users\Bapak\Downloads\thumbs.db",
            r"D:\System Volume Information\WPSettings.dat",
        ] {
            assert!(should_ignore(Path::new(p)), "harus diabaikan: {p}");
        }
        // Vektor asli tetap lolos: exe/zip/script/iso/dmg/svg dan folder user bernama cache
        for p in [
            "/home/user/Downloads/invoice.exe",
            "/home/user/Downloads/invoice.iso",
            "/home/user/Downloads/dropper.dmg",
            "/home/user/Downloads/cache/payload.exe",
            "/var/tmp/stage2.sh",
            "/home/user/Desktop/update.zip",
            "/run/media/user/FLASHDISK/crack.bat",
            "C:\\Users\\Bapak\\Downloads\\doc.pdf.exe",
        ] {
            assert!(!should_ignore(Path::new(p)), "jangan diabaikan: {p}");
        }
    }

    #[test]
    fn ignore_benign_export_media_preserve_threats() {
        // Media pasif di subfolder media Telegram ekspor harus diabaikan (cegah banjir event)
        for p in [
            "/home/ravi/Downloads/Telegram Desktop/ChatExport_2026-11-09/photos/photo_1.jpg",
            "/home/ravi/Downloads/Telegram Desktop/ChatExport_2026-11-09/photos/photo_1_thumb.jpg",
            "/home/ravi/Downloads/Telegram Desktop/ChatExport_2026-11-09/video_files/video_30.mp4",
            "/home/ravi/Downloads/Telegram Desktop/ChatExport_2026-11-09/stickers/sticker (1).webp",
            r"C:\Users\User\Downloads\Telegram Desktop\ChatExport_2026-11-09\photos\photo_2.png",
        ] {
            assert!(should_ignore(Path::new(p)), "media pasif harus diabaikan: {p}");
        }

        // TAPI file berbahaya / executable / arsip / di folder files/ di ChatExport TETAP WAJIB LOLOS
        for p in [
            "/home/ravi/Downloads/Telegram Desktop/ChatExport_2026-11-09/files/malware.exe",
            "/home/ravi/Downloads/Telegram Desktop/ChatExport_2026-11-09/files/payload.zip",
            "/home/ravi/Downloads/Telegram Desktop/ChatExport_2026-11-09/files/script.bat",
            "/home/ravi/Downloads/Telegram Desktop/ChatExport_2026-11-09/photos/foto.jpg.exe",
            "/home/ravi/Downloads/Telegram Desktop/ChatExport_2026-11-09/video_files/video.mp4.scr",
            "/home/ravi/Downloads/Telegram Desktop/ChatExport_2026-11-09/photos/trojan.exe",
            "/home/ravi/Downloads/Telegram Desktop/ChatExport_2026-11-09/messages.html",
        ] {
            assert!(!should_ignore(Path::new(p)), "ancaman di ChatExport jangan diabaikan: {p}");
        }
    }

    #[test]
    fn ignore_partial_download_18sep() {
        // FP 18 Sep: download belum lengkap (hash parsial/duplikat di Events).
        for p in [
            "C:\\Users\\Toshiba L735\\Downloads\\qHzgjWFa.zip.part",
            "/home/ravi/Downloads/file.crdownload",
            "/home/ravi/Downloads/video.download",
            "/home/ravi/Downloads/a.opdownload",
            "/home/ravi/Downloads/b.filepart",
            "/home/ravi/Downloads/.org.chromium.Chromium.2fzoj6",
        ] {
            assert!(should_ignore(Path::new(p)), "harus diabaikan: {p}");
        }
        // File final (hasil rename) maupun nama mirip dengan ekstensi tetap lolos.
        for p in [
            "C:\\Users\\Toshiba L735\\Downloads\\qHzgjWFa.zip",
            "/home/ravi/Downloads/garuda.jpg",
            "/home/ravi/Downloads/laporan.xlsx",
            "/home/ravi/Downloads/.org.chromium.Chromium.sh",
            "/home/ravi/Downloads/.org.chromium.Chromium.payload.exe",
        ] {
            assert!(!should_ignore(Path::new(p)), "jangan diabaikan: {p}");
        }
    }

    #[tokio::test]
    async fn wait_settled_stabil_dan_hilang() {
        let dir = std::env::temp_dir().join("soar-test-settled");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("lengkap.bin");
        std::fs::write(&f, vec![7u8; 1024]).unwrap();
        assert!(wait_settled(&f).await); // stabil -> true (~1 detik)
        assert!(!wait_settled(&dir.join("tidak-ada.bin")).await); // hilang -> false
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn count_dirs_tidak_follow_symlink_dan_berhenti_di_limit() {
        let dir = std::env::temp_dir().join("soar-test-countdirs");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("a/b")).unwrap();
        std::fs::create_dir_all(dir.join("c")).unwrap();
        // Symlink ke / (tiruan dosdevices/z:): tidak boleh dimasuki.
        #[cfg(unix)]
        std::os::unix::fs::symlink("/", dir.join("z")).ok();
        assert_eq!(count_dirs_bounded(&dir, 100), 3); // a, a/b, c (z bukan dir)
        assert_eq!(count_dirs_bounded(&dir, 2), 2); // berhenti di limit
        // Root tidak ada = 0, bukan panic.
        assert_eq!(count_dirs_bounded(Path::new("/tidak-ada-xyz"), 100), 0);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn extract_urls_dari_shortcut_dan_html() {
        let dir = std::env::temp_dir();
        let url_path = dir.join("soar-test-invoice.url");
        std::fs::write(
            &url_path,
            "[InternetShortcut]\nURL=https://phish.example.com/login?u=1\nIconFile=x\n",
        )
        .unwrap();
        assert_eq!(
            extract_urls(&url_path),
            vec!["https://phish.example.com/login?u=1".to_string()]
        );

        let html_path = dir.join("soar-test-faktur.html");
        std::fs::write(
            &html_path,
            "<html><a href=\"http://a.example/x\">klik</a> dan http://a.example/x lagi, lalu https://b.example/y.</html>",
        )
        .unwrap();
        // Duplikat dibuang, trailing titik dibuang
        assert_eq!(
            extract_urls(&html_path),
            vec!["http://a.example/x".to_string(), "https://b.example/y".to_string()]
        );

        let kosong = dir.join("soar-test-kosong.html");
        std::fs::write(&kosong, "<html>tidak ada link</html>").unwrap();
        assert!(extract_urls(&kosong).is_empty());

        std::fs::remove_file(&url_path).ok();
        std::fs::remove_file(&html_path).ok();
        std::fs::remove_file(&kosong).ok();
    }

    #[test]
    fn collect_scan_targets_skip_noise_dan_batas() {
        // Simpan di target/ (BUKAN /tmp): should_ignore memfilter prefix /tmp/.
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/soar-test-scanwalk");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("a.bin"), b"x").unwrap();
        std::fs::write(dir.join("sub/b.exe"), b"y").unwrap();
        std::fs::write(dir.join("noise.log"), b"z").unwrap(); // NOISY_EXT
        std::fs::write(dir.join("empty.txt"), b"").unwrap(); // 0-byte
        #[cfg(unix)]
        std::os::unix::fs::symlink(dir.join("a.bin"), dir.join("link.bin")).ok();

        let (files, truncated) = collect_scan_targets(&dir, None, 100);
        let names: Vec<String> = files
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().to_string())
            .collect();
        assert!(names.contains(&"a.bin".to_string()), "file normal harus ikut");
        assert!(names.contains(&"b.exe".to_string()), "file di subfolder harus ikut");
        assert!(!names.contains(&"noise.log".to_string()), "ekstensi noise harus diabaikan");
        assert!(!names.contains(&"empty.txt".to_string()), "file 0-byte harus diabaikan");
        assert!(!names.contains(&"link.bin".to_string()), "symlink tidak di-follow");
        assert!(!truncated, "di bawah batas -> tidak terpotong");

        // Batas: minta 1 file -> tepat 1 + truncated.
        let (one, trunc1) = collect_scan_targets(&dir, None, 1);
        assert_eq!(one.len(), 1);
        assert!(trunc1, "melewati batas -> truncated true");

        // Root tidak ada = kosong, bukan panic.
        let (none, _) = collect_scan_targets(Path::new("/tidak-ada-xyz-scan"), None, 100);
        assert!(none.is_empty());

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn local_quarantine_request_memerlukan_bearer() {
        let request = "POST /quarantine HTTP/1.1\r\nAuthorization: Bearer token-123\r\n\r\n{}";
        assert!(request_has_bearer(request, "token-123"));
        assert!(!request_has_bearer(request, "token-456"));
        assert!(!request_has_bearer("POST /quarantine HTTP/1.1\r\n\r\n{}", "token-123"));
    }

    #[test]
    fn command_target_hanya_boleh_di_watch_root() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/soar-test-command-root");
        let outside = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/soar-test-command-outside");
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_file(&outside);
        let _ = std::fs::remove_dir_all(&outside);
        std::fs::create_dir_all(&root).unwrap();
        let file = root.join("sample.bin");
        std::fs::write(&file, b"x").unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("x.bin"), b"x").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&file, root.join("link.bin")).ok();

        let roots = vec![root.clone()];
        assert!(command_target_allowed(&file, &roots, "quarantine"));
        assert!(command_target_allowed(&root, &roots, "scan"));
        assert!(!command_target_allowed(&outside, &roots, "quarantine"));
        assert!(!command_target_allowed(&root, &roots, "quarantine"));
        // Scan boleh ke path absolut mana pun (bukti Ramnit 15 Okt: subfolder
        // drive eksternal), quarantine tetap tidak boleh.
        // Traversal `..` selalu ditolak (server memvalidasi ulang juga).
        #[cfg(unix)]
        {
            assert!(command_target_allowed(Path::new("/"), &roots, "scan"));
            assert!(!command_target_allowed(Path::new("/"), &roots, "quarantine"));
            assert!(command_target_allowed(&outside, &roots, "scan"));
            assert!(!command_target_allowed(
                Path::new("/tmp/../etc"),
                &roots,
                "scan"
            ));
        }
        #[cfg(unix)]
        assert!(!command_target_allowed(&root.join("link.bin"), &roots, "quarantine"));

        std::fs::remove_dir_all(&root).ok();
        std::fs::remove_dir_all(&outside).ok();
    }

    #[test]
    fn resolve_scan_roots_default_ikut_watch_dan_override() {
        let watch = vec![PathBuf::from("/home/ravi/Downloads")];
        // Tanpa --scan-roots: ikut watch path.
        assert_eq!(
            resolve_scan_roots(&None, &watch),
            vec!["/home/ravi/Downloads".to_string()]
        );
        // Dengan --scan-roots: pakai itu, watch diabaikan.
        let explicit = Some(vec!["C:\\".to_string(), "D:\\data".to_string()]);
        assert_eq!(
            resolve_scan_roots(&explicit, &watch),
            vec!["C:\\".to_string(), "D:\\data".to_string()]
        );
    }

    #[test]
    fn extract_urls_dari_desktop_dan_webloc() {
        let dir = std::env::temp_dir();

        // 1. Linux .desktop shortcut
        let desktop_path = dir.join("soar-test-login.desktop");
        std::fs::write(
            &desktop_path,
            "[Desktop Entry]\nEncoding=UTF-8\nType=Link\nName=HRD Portal\nURL=https://phish-portal.example.com/hrd\n",
        )
        .unwrap();
        assert_eq!(
            extract_urls(&desktop_path),
            vec!["https://phish-portal.example.com/hrd".to_string()]
        );

        // 2. macOS .webloc XML plist
        let webloc_path = dir.join("soar-test-doc.webloc");
        std::fs::write(
            &webloc_path,
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict><key>URL</key><string>https://verify.appleid-phish.net/login</string></dict></plist>",
        )
        .unwrap();
        assert_eq!(
            extract_urls(&webloc_path),
            vec!["https://verify.appleid-phish.net/login".to_string()]
        );

        std::fs::remove_file(&desktop_path).ok();
        std::fs::remove_file(&webloc_path).ok();
    }

    #[test]
    fn deceptive_double_extension_detection() {
        // Positif terdeteksi (T1036.007 Masquerading)
        for p in [
            "invoice.pdf.exe",
            "pembayaran.docx.vbs",
            "foto_karyawan.jpg.bat",
            "daftar_gaji.xlsx.scr",
            "tagihan.pdf.cmd",
            "faktur.png.pif",
            "C:\\Users\\User\\Downloads\\surat.doc.exe",
            "/home/user/Downloads/slip.pdf.js",
        ] {
            assert!(
                has_deceptive_double_extension(Path::new(p)),
                "harus terdeteksi ekstensi ganda: {p}"
            );
        }

        // Negatif / bersih (bukan penyamaran berbahaya)
        for p in [
            "dokumen.pdf",
            "laporan.docx",
            "program.exe",
            "arsip.tar.gz",
            "catatan.doc.txt",
            "style.min.js",
            "/usr/bin/python3",
            "C:\\Windows\\notepad.exe",
        ] {
            assert!(
                !has_deceptive_double_extension(Path::new(p)),
                "jangan terdeteksi sebagai ekstensi ganda berbahaya: {p}"
            );
        }

        // Verifikasi integrasi build_payload
        let args = Args {
            agent_id: "009".to_string(),
            agent_name: "test-agent".to_string(),
            webhook: "http://127.0.0.1:5678/webhook/test".to_string(),
            phishing_webhook: "http://127.0.0.1:5678/webhook/phish".to_string(),
            webhook_secret: "".to_string(),
            fleet_url: "http://127.0.0.1:8080/api/heartbeat".to_string(),
            watch: None,
            listen_port: 8787,
            fleet_poll_token_file: "".to_string(),
            heartbeat_secs: 60,
            command_poll_secs: 5,
            scan_interval_secs: 0,
            scan_roots: None,
            process_chain_poll_secs: 5,
            phishing_log: None,
            static_rules: "".to_string(),
            sigma_rules: "".to_string(),
            ebpf: false,
            ebpf_object: "".to_string(),
        };

        let normal_payload = build_payload(&args, Path::new("/tmp/test.exe"), "abc123hash");
        assert_eq!(normal_payload["rule"]["id"], "554");
        assert_eq!(normal_payload["rule"]["level"], 5);
        assert_eq!(normal_payload["data"]["is_double_extension"], false);

        let deceptive_payload = build_payload(&args, Path::new("/tmp/invoice.pdf.exe"), "bad123hash");
        assert_eq!(deceptive_payload["rule"]["id"], "100005");
        assert_eq!(deceptive_payload["rule"]["level"], 8);
        assert_eq!(deceptive_payload["data"]["is_double_extension"], true);
    }

    #[test]
    fn quarantine_manifest_and_restore_cycle() {
        let dir = std::env::temp_dir().join("soar-test-quar-restore");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let sample_file = dir.join("malicious_test.exe");
        std::fs::write(&sample_file, b"DUMMY_MALWARE_PAYLOAD").unwrap();
        assert!(sample_file.exists());

        // Jalankan karantina
        let q_dest = do_quarantine(&sample_file.to_string_lossy()).unwrap();
        assert!(!sample_file.exists(), "file sumber harus dipindahkan");
        assert!(Path::new(&q_dest).exists(), "file tujuan karantina harus ada");

        // Periksa manifest karantina
        let qdir = get_quarantine_dir();
        let records = read_quarantine_manifest(&qdir);
        let found = records.iter().any(|r| r.original == sample_file.to_string_lossy());
        assert!(found, "manifest harus mencatat path asal");

        // Jalankan pemulihan (restore) via original path
        let restore_res = do_restore(&sample_file.to_string_lossy()).unwrap();
        assert!(restore_res.contains("restored"));
        assert!(sample_file.exists(), "file harus kembali ke lokasi asal");
        assert!(!Path::new(&q_dest).exists(), "file karantina harus sudah dipindahkan");

        // Entri harus terhapus dari manifest setelah restore
        let records_after = read_quarantine_manifest(&qdir);
        assert!(!records_after.iter().any(|r| r.original == sample_file.to_string_lossy()));

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn canary_ransomware_tampering() {
        let dir = std::env::temp_dir().join("soar-test-canary");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let canaries = init_canaries(&[dir.clone()]);
        let canary_path = dir.join(".soar-canary.docx");
        assert!(canary_path.exists());
        assert!(canaries.contains_key(&canary_path));

        let initial_hash = canaries.get(&canary_path).unwrap();
        assert_eq!(sha256_file(&canary_path).unwrap(), *initial_hash);

        // Simulasi ransomware: modifikasi/enkripsi file canary
        std::fs::write(&canary_path, b"ENCRYPTED_BY_RANSOMWARE_LOCKED").unwrap();
        let tampered_hash = sha256_file(&canary_path).unwrap();
        assert_ne!(tampered_hash, *initial_hash);

        let args = Args {
            agent_id: "009".to_string(),
            agent_name: "test-agent".to_string(),
            webhook: "http://127.0.0.1:5678/webhook/test".to_string(),
            phishing_webhook: "http://127.0.0.1:5678/webhook/phish".to_string(),
            webhook_secret: "".to_string(),
            fleet_url: "http://127.0.0.1:8080/api/heartbeat".to_string(),
            watch: None,
            listen_port: 8787,
            fleet_poll_token_file: "".to_string(),
            heartbeat_secs: 60,
            command_poll_secs: 5,
            scan_interval_secs: 0,
            scan_roots: None,
            process_chain_poll_secs: 5,
            phishing_log: None,
            static_rules: "".to_string(),
            sigma_rules: "".to_string(),
            ebpf: false,
            ebpf_object: "".to_string(),
        };

        let canary_payload = build_canary_ransomware_payload(&args, &canary_path, &tampered_hash);
        assert_eq!(canary_payload["rule"]["id"], "100004");
        assert_eq!(canary_payload["rule"]["level"], 12);
        assert_eq!(canary_payload["data"]["is_canary_tampered"], true);
        assert_eq!(canary_payload["data"]["attack_technique"], "T1486");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn sinkhole_rejects_protected_and_invalid_domains() {
        for bad in [
            "github.com",
            "api.virustotal.com",
            "sub.cloudflare.com",
            "localhost",
            "127.0.0.1",
            "evil domain.com",
            "",
        ] {
            assert!(validate_sinkhole_domain(bad).is_err(), "harus tolak: {bad}");
        }
        assert_eq!(
            validate_sinkhole_domain("Phish-Login.Example.TEST.").unwrap(),
            "phish-login.example.test"
        );
    }

    #[test]
    fn sinkhole_and_unsinkhole_hosts_roundtrip_handles_www_and_idempotency() {
        let dir = std::env::temp_dir().join("soar-test-hosts-roundtrip");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let hosts = dir.join("hosts");
        std::fs::write(&hosts, "127.0.0.1 localhost\n").unwrap();

        sinkhole_hosts_file(&hosts, "phish-login.example.test").unwrap();
        sinkhole_hosts_file(&hosts, "phish-login.example.test").unwrap();
        let after_add = std::fs::read_to_string(&hosts).unwrap();
        assert_eq!(after_add.matches("0.0.0.0 phish-login.example.test # soar-sinkhole").count(), 1);
        assert_eq!(after_add.matches("0.0.0.0 www.phish-login.example.test # soar-sinkhole").count(), 1);

        unsinkhole_hosts_file(&hosts, "phish-login.example.test").unwrap();
        let after_del = std::fs::read_to_string(&hosts).unwrap();
        assert_eq!(after_del, "127.0.0.1 localhost\n");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn restore_rejects_unmanifested_quarantined_file() {
        let dir = std::env::temp_dir().join("soar-test-restore-unmanifested");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let fake = dir.join("arbitrary.txt.12345.quarantined");
        std::fs::write(&fake, b"data").unwrap();
        assert!(do_restore(&fake.to_string_lossy()).is_err());
        assert!(fake.exists(), "file tak terdaftar di manifest tidak boleh dipindah");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn cross_device_error_handles_linux_and_windows_codes() {
        assert!(is_cross_device_error(&std::io::Error::from_raw_os_error(18)));
        assert!(is_cross_device_error(&std::io::Error::from_raw_os_error(17)));
        assert!(!is_cross_device_error(&std::io::Error::from_raw_os_error(2)));
    }

    #[test]
    fn command_ack_payload_includes_status_and_output() {
        let p = build_command_ack_payload("cmd_abc123", "009", true, "quarantined ok");
        assert_eq!(p["id"], "cmd_abc123");
        assert_eq!(p["agent_id"], "009");
        assert_eq!(p["status"], "succeeded");
        assert_eq!(p["ok"], true);
        assert_eq!(p["output"], "quarantined ok");

        let p_fail = build_command_ack_payload("cmd_abc124", "009", false, "permission denied");
        assert_eq!(p_fail["status"], "failed");
        assert_eq!(p_fail["ok"], false);
    }

    #[test]
    fn discover_default_watch_paths_includes_home_and_deduplicates() {
        let paths = discover_default_watch_paths("/root");
        assert!(paths.iter().any(|p| p.ends_with("Downloads")));
        assert!(paths.iter().any(|p| p.ends_with("Desktop")));
    }

    #[tokio::test]
    async fn send_command_ack_retries_transient_error_and_checks_status() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        init_pqc_tls_provider();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut captured = Vec::new();
            for idx in 0..2 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap();
                captured.push(String::from_utf8_lossy(&buf[..n]).to_string());
                let resp = if idx == 0 {
                    "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy"
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}"
                };
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
            captured
        });

        let client = reqwest::Client::new();
        let ok = send_command_ack_with_retry(
            &client,
            &format!("http://{addr}"),
            "poll-tok-009",
            "cmd_retry123",
            "009",
            true,
            "quarantined",
            Duration::from_millis(10),
        )
        .await;
        assert!(ok, "ACK harus berhasil setelah retry 503 -> 200");
        let reqs = server.await.unwrap();
        assert_eq!(reqs.len(), 2);
        assert!(reqs[1].contains("POST /api/commands/ack HTTP/1.1"));
        assert!(reqs[1].contains("authorization: Bearer poll-tok-009") || reqs[1].contains("Authorization: Bearer poll-tok-009"));
        assert!(reqs[1].contains("\"cmd_retry123\""));
    }

    #[test]
    fn idempotent_quarantine_returns_existing_when_already_quarantined() {
        let dir = std::env::temp_dir().join("soar-test-idempotent-quar");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let sample = dir.join("invoice.png.exe");
        std::fs::write(&sample, b"DOUBLE_EXT_PAYLOAD").unwrap();
        let roots = vec![dir.clone()];

        // 1. Pre-containment lokal memindahkan file ke karantina
        let dest = do_quarantine(&sample.to_string_lossy()).unwrap();
        assert!(!sample.exists());

        // 2. Perintah quarantine kedua (dari Fleet/n8n) harus tetap sukses idempoten
        let second = execute_quarantine_idempotent(&sample.to_string_lossy(), &roots).unwrap();
        assert!(second.starts_with("already quarantined at "));
        assert!(second.contains(&dest));

        // 3. Path traversal tetap ditolak
        assert!(execute_quarantine_idempotent("/tmp/../etc/passwd", &roots).is_err());
        assert!(execute_quarantine_idempotent("relative/file.exe", &roots).is_err());

        // Bersihkan file karantina test via restore lalu hapus dir
        let _ = do_restore(&sample.to_string_lossy());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn active_quarantine_records_filters_missing_files_and_caps() {
        let dir = std::env::temp_dir().join("soar-test-active-qmanifest");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let existing_q = dir.join("malware.bin.1700000000.1.quarantined");
        std::fs::write(&existing_q, b"MALWARE").unwrap();

        let records = vec![
            QuarantineRecord {
                quarantined: existing_q.to_string_lossy().to_string(),
                original: "/home/ravi/Downloads/malware.bin".to_string(),
                timestamp: 1700000000,
            },
            QuarantineRecord {
                quarantined: dir.join("already-deleted.quarantined").to_string_lossy().to_string(),
                original: "/home/ravi/Downloads/gone.bin".to_string(),
                timestamp: 1700000001,
            },
        ];
        write_quarantine_manifest(&dir, &records).unwrap();

        let active = collect_active_quarantine_records(&dir);
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].original, "/home/ravi/Downloads/malware.bin");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn pqc_tls_provider_prefers_x25519_mlkem768() {
        init_pqc_tls_provider();
        let provider = rustls::crypto::CryptoProvider::get_default()
            .expect("default crypto provider harus terpasang oleh init_pqc_tls_provider");
        assert!(
            !provider.kx_groups.is_empty(),
            "kx_groups tidak boleh kosong"
        );
        assert_eq!(
            provider.kx_groups[0].name(),
            rustls::NamedGroup::X25519MLKEM768,
            "hybrid PQC X25519MLKEM768 harus menjadi key exchange prioritas pertama"
        );
        assert!(
            provider
                .kx_groups
                .iter()
                .any(|g| g.name() == rustls::NamedGroup::X25519),
            "fallback klasik X25519 harus tetap tersedia"
        );
        assert!(reqwest::Client::builder().build().is_ok());
    }

    #[test]
    fn parse_phishing_log_line_handles_json_and_squid_and_ignores_non_url() {
        let json_line = r#"{"event_type":"phishing_url","url":"https://fake-bca.example.test/login","srcip":"192.168.1.50","source":"dns_pihole"}"#;
        assert_eq!(
            parse_phishing_log_line(json_line),
            Some((
                "https://fake-bca.example.test/login".to_string(),
                "192.168.1.50".to_string(),
                "dns_pihole".to_string()
            ))
        );

        let squid_line = "1733400000.123 142 10.10.0.25 TCP_MISS/200 1842 GET https://phish-sso.example.test/auth - HIER_DIRECT/1.2.3.4 text/html";
        assert_eq!(
            parse_phishing_log_line(squid_line),
            Some((
                "https://phish-sso.example.test/auth".to_string(),
                "10.10.0.25".to_string(),
                "proxy_squid".to_string()
            ))
        );

        assert_eq!(
            parse_phishing_log_line(r#"{"event_type":"other","url":"https://ok.example.test"}"#),
            None
        );
        assert_eq!(parse_phishing_log_line("plain log line without url"), None);
    }

    #[test]
    fn resolve_phishing_webhook_derives_from_webhook_or_uses_explicit() {
        assert_eq!(
            resolve_phishing_webhook("http://100.73.91.17:5678/webhook/wazuh-alert", ""),
            "http://100.73.91.17:5678/webhook/wazuh-phishing"
        );
        assert_eq!(
            resolve_phishing_webhook("https://soar.example.com/api/agent/webhook/alert", ""),
            "https://soar.example.com/api/agent/webhook/phishing"
        );
        assert_eq!(
            resolve_phishing_webhook(
                "http://100.73.91.17:5678/webhook/wazuh-alert",
                "http://custom:5678/webhook/phishing"
            ),
            "http://custom:5678/webhook/phishing"
        );
    }

    #[test]
    fn spool_event_to_path_caps_at_max_spool_items() {
        let dir = std::env::temp_dir().join(format!("soar-spool-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let spool = dir.join("event-spool.jsonl");
        for i in 0..(MAX_SPOOL_ITEMS + 15) {
            spool_event_to_path(&spool, "http://127.0.0.1:8080/api/agent/webhook/alert", &serde_json::json!({ "seq": i }));
        }
        let content = std::fs::read_to_string(&spool).unwrap();
        let lines: Vec<&str> = content.lines().filter(|l| !l.is_empty()).collect();
        assert_eq!(lines.len(), MAX_SPOOL_ITEMS);
        let first: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(first["payload"]["seq"], 15);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn do_restore_from_dir_refuses_to_overwrite_existing_destination() {
        let dir = std::env::temp_dir().join(format!("soar-restore-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let qdir = dir.join("quarantine");
        std::fs::create_dir_all(&qdir).unwrap();
        let orig = dir.join("target.bin");
        let qfile = qdir.join("target.bin.quar");
        std::fs::write(&orig, b"newer-file").unwrap();
        std::fs::write(&qfile, b"old-quarantined").unwrap();

        let rec = QuarantineRecord {
            original: orig.to_string_lossy().to_string(),
            quarantined: qfile.to_string_lossy().to_string(),
            timestamp: 1760000000,
        };
        write_quarantine_manifest(&qdir, &[rec]).unwrap();

        let res = do_restore_from_dir(&orig.to_string_lossy(), &qdir);
        assert!(res.is_err());
        assert_eq!(std::fs::read(&orig).unwrap(), b"newer-file");
        assert!(qfile.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn detect_os_detail_returns_non_empty_label() {
        let detail = detect_os_detail();
        assert!(!detail.trim().is_empty());
    }
}

/// Mengambil nama distro Linux / edisi Windows / versi macOS untuk tampilan detail SOC.
fn detect_os_detail() -> String {
    if let Some(long) = System::long_os_version() {
        let trimmed = long.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    let name = System::name().unwrap_or_default();
    let ver = System::os_version().unwrap_or_default();
    let combined = format!("{} {}", name.trim(), ver.trim()).trim().to_string();
    if !combined.is_empty() {
        return combined;
    }
    std::env::consts::OS.to_string()
}
