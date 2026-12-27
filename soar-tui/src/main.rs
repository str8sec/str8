//! Dashboard terminal str8 SOAR. Hanya membaca API fleet-monitor: keputusan respons tetap lewat
//! Telegram atau dashboard web.

mod api;
mod attention;
mod data;
mod paint;
mod rows;
mod ui;

use clap::Parser;
use opentui::app::ProxyError;
use opentui::prelude::*;
use std::process::ExitCode;
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError};
use std::time::Duration;

/// Dashboard terminal str8 SOAR (read-only).
#[derive(Parser)]
#[command(version)]
struct Args {
    /// URL dasar fleet-monitor
    #[arg(long, env = "FLEET_URL", default_value = "http://127.0.0.1:8080")]
    url: String,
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

fn main() -> ExitCode {
    match run(Args::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("soar-tui: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: Args) -> Result<(), Box<dyn std::error::Error>> {
    let secrets = [args.token, args.api_key].into_iter().flatten();
    let token = secrets
        .map(|secret| secret.trim().to_owned())
        .find(|secret| !secret.is_empty())
        .unwrap_or_default();
    let client = api::Client::new(&args.url, &token)?;

    let app = App::new(AppOptions::default().with_title("str8 SOAR"))?;
    let (refresh, requests) = channel();
    ui::build(&app, &args.url, refresh);
    let proxy = app.proxy();
    let interval = Duration::from_secs(args.interval);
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
