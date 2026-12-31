mod audit;
mod auth;
mod metrics;
mod models;
mod routes;
mod store;

use crate::auth::{parse_agent_tokens_json, AuthConfig};
use crate::metrics::RuntimeCounters;
use crate::models::DEFAULT_DECISION_TTL_SECS;
use crate::routes::{build_router, AppState};
use crate::store::Store;
use anyhow::{bail, Context, Result};
use clap::Parser;
use std::sync::Arc;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(
    name = "str8-control-plane",
    about = "Unified Rust SOAR control plane consolidating alert-log and fleet-monitor with pluggable SQLite/PostgreSQL storage"
)]
struct Args {
    /// Listen address (host:port)
    #[arg(long, env = "STR8_CP_BIND", default_value = "127.0.0.1:8085")]
    bind: String,

    /// Storage URL (`sqlite:///path/to/db` or `postgres://user:pass@host/db` with `--features postgres`)
    #[arg(
        long,
        env = "STR8_CP_DATABASE_URL",
        default_value = "sqlite://state/control-plane.db"
    )]
    database_url: String,

    /// Primary Bearer token for control-plane & HITL endpoints
    #[arg(long, env = "STR8_CP_TOKEN", default_value = "")]
    token: String,

    /// Optional compatibility Bearer token from fleet-monitor (`FLEET_COMMAND_TOKEN`)
    #[arg(long, env = "FLEET_COMMAND_TOKEN", default_value = "")]
    fleet_command_token: String,

    /// Optional compatibility Bearer token from alert-log (`ALERT_LOG_TOKEN`)
    #[arg(long, env = "ALERT_LOG_TOKEN", default_value = "")]
    alert_log_token: String,

    /// Optional JSON map of per-agent tokens (`{"agent-id": "token"}`)
    #[arg(long, env = "FLEET_AGENT_POLL_TOKENS_JSON", default_value = "")]
    agent_poll_tokens_json: String,

    /// Optional legacy fleet-monitor upstream URL for strangler-fig route fallback
    #[arg(long, env = "STR8_CP_LEGACY_UPSTREAM", default_value = "")]
    legacy_upstream: String,

    /// Pending HITL decision TTL in seconds before expiration
    #[arg(
        long,
        env = "ALERT_DECISION_TTL_SECS",
        default_value_t = DEFAULT_DECISION_TTL_SECS
    )]
    decision_ttl_secs: i64,

    /// Explicitly allow unauthenticated local dev/test mode when no tokens are set
    #[arg(long, env = "STR8_CP_DEV_INSECURE", default_value_t = false)]
    dev_insecure: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let args = Args::parse();

    let mut admin_tokens = Vec::new();
    for candidate in [&args.token, &args.fleet_command_token, &args.alert_log_token] {
        let trimmed = candidate.trim();
        if !trimmed.is_empty() && !admin_tokens.iter().any(|t| t == trimmed) {
            admin_tokens.push(trimmed.to_string());
        }
    }

    let auth = AuthConfig {
        admin_tokens,
        agent_tokens: parse_agent_tokens_json(&args.agent_poll_tokens_json),
        dev_insecure: args.dev_insecure,
    };
    if !auth.is_configured() {
        bail!(
            "FATAL: STR8_CP_TOKEN (or FLEET_COMMAND_TOKEN / ALERT_LOG_TOKEN) is required. Set --dev-insecure only for local development."
        );
    }

    let store = Store::open(&args.database_url, args.decision_ttl_secs).await?;
    let legacy_upstream = {
        let u = args.legacy_upstream.trim();
        if u.is_empty() {
            None
        } else {
            Some(u.to_string())
        }
    };

    let state = AppState {
        store: store.clone(),
        auth,
        counters: Arc::new(RuntimeCounters::new()),
        legacy_upstream: legacy_upstream.clone(),
        http_client: reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(15))
            .build()?,
    };

    let app = build_router(state);
    let listener = TcpListener::bind(&args.bind)
        .await
        .with_context(|| format!("failed to bind {}", args.bind))?;

    tracing::info!(
        bind = %args.bind,
        backend = store.backend_name(),
        legacy_proxy = legacy_upstream.as_deref().unwrap_or("disabled"),
        "str8-control-plane listening"
    );

    axum::serve(listener, app).await?;
    Ok(())
}
