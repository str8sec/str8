//! Dashboard terminal str8 SOAR. Hanya membaca API fleet-monitor: keputusan respons tetap lewat
//! Telegram atau dashboard web.

mod api;
mod attention;
mod data;
mod paint;
mod rows;
mod session;
mod ui;

use clap::{Parser, Subcommand};
use opentui::app::ProxyError;
use opentui::prelude::*;
use std::process::ExitCode;
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError};
use std::time::Duration;

const DEFAULT_FLEET_URL: &str = "http://127.0.0.1:8080";

/// Dashboard terminal str8 SOAR (read-only).
#[derive(Parser)]
#[command(version)]
struct Args {
    #[command(subcommand)]
    command: Option<Command>,
    /// Alamat dashboard untuk login akun, atau fleet-monitor kalau memakai token / API key
    #[arg(long, env = "FLEET_URL", global = true)]
    url: Option<String>,
    /// Izinkan login lewat HTTP tanpa enkripsi ke mesin lain
    #[arg(long, global = true)]
    allow_http: bool,
    /// Detik antar penyegaran
    #[arg(long, env = "TUI_INTERVAL", default_value_t = 5, value_parser = clap::value_parser!(u64).range(1..=3600))]
    interval: u64,
    /// Bearer token. Lebih aman lewat env, karena argumen terlihat di daftar proses
    #[arg(long, env = "FLEET_COMMAND_TOKEN", hide_env_values = true)]
    token: Option<String>,
    /// API key (scope read:fleet + read:intel), dipakai kalau token kosong
    #[arg(long, env = "SOAR_API_KEY", hide_env_values = true)]
    api_key: Option<String>,
}

#[derive(Subcommand)]
enum Command {
    /// Masuk dengan akun dashboard; sesi berlaku 8 jam
    Login,
    /// Hapus sesi dari komputer ini
    Logout,
}

fn main() -> ExitCode {
    match run(Args::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("soar-tui: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Klien dan label servernya. Token atau API key didahulukan (untuk otomasi); selain itu memakai
/// sesi tersimpan, dan meminta login kalau sesinya tidak ada atau sudah berakhir.
fn connect(args: Args) -> Result<(api::Client, String), String> {
    let secrets = [args.token, args.api_key].into_iter().flatten();
    let token = secrets
        .map(|secret| secret.trim().to_owned())
        .find(|secret| !secret.is_empty());
    if let Some(token) = token {
        let url = args.url.as_deref().unwrap_or(DEFAULT_FLEET_URL);
        return Ok((api::Client::new(url, &token)?, url.to_owned()));
    }
    let url = args.url.as_deref();
    let wanted = url
        .map(|url| session::origin(url, args.allow_http))
        .transpose()?;
    // Cookie milik satu server tidak boleh terkirim ke server lain.
    let saved = session::load(&session::path()?)
        .filter(|saved| wanted.as_ref().is_none_or(|wanted| *wanted == saved.url));
    let known = saved.as_ref().map(|saved| saved.url.clone());
    let active = saved.as_ref().map(session::check).transpose()?.flatten();
    let session = match active {
        Some(session) => session,
        None => session::login_in_terminal(url.or(known.as_deref()), args.allow_http)?,
    };
    let label = format!("{} @ {}", session.account, session.url);
    Ok((api::Client::with_session(&session), label))
}

fn run(args: Args) -> Result<(), Box<dyn std::error::Error>> {
    match args.command {
        Some(Command::Login) => {
            session::login_in_terminal(args.url.as_deref(), args.allow_http)?;
            return Ok(());
        }
        Some(Command::Logout) => {
            let was_logged_in = session::forget(&session::path()?)?;
            println!(
                "{}",
                if was_logged_in {
                    "Sudah keluar."
                } else {
                    "Memang belum login."
                }
            );
            return Ok(());
        }
        None => {}
    }
    let interval = Duration::from_secs(args.interval);
    let (client, label) = connect(args)?;

    let app = App::new(AppOptions::default().with_title("str8 SOAR"))?;
    let (refresh, requests) = channel();
    ui::build(&app, &label, refresh);
    let proxy = app.proxy();
    std::thread::spawn(move || poll(&client, &proxy, &requests, interval));
    Ok(app.run()?)
}

/// Mengambil data setiap `interval`, atau segera saat diminta, sampai aplikasi berakhir.
fn poll(client: &api::Client, proxy: &AppProxy, requests: &Receiver<()>, interval: Duration) {
    loop {
        let message = ui::SnapshotMessage::new(client.snapshot());
        if proxy.send(message) == Err(ProxyError::Closed) {
            return;
        }
        if requests.recv_timeout(interval) == Err(RecvTimeoutError::Disconnected) {
            return;
        }
        // Tombol `r` yang ditekan berkali-kali cukup memicu satu pengambilan.
        while requests.try_recv().is_ok() {}
    }
}
