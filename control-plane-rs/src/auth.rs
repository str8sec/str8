//! Constant-time Bearer and per-agent token authentication for str8-control-plane.

use axum::http::{header, HeaderMap};
use std::collections::HashMap;
use subtle::ConstantTimeEq;

#[derive(Clone, Debug)]
pub struct AuthConfig {
    /// Accepted administrative/control-plane Bearer tokens (e.g., STR8_CP_TOKEN, FLEET_COMMAND_TOKEN, ALERT_LOG_TOKEN).
    pub admin_tokens: Vec<String>,
    /// Per-agent tokens mapped as agent_id -> token for agent heartbeat / command polling / ACK endpoints.
    pub agent_tokens: HashMap<String, String>,
    /// Explicit local dev/test bypass when no tokens are configured. Fail-closed when false.
    pub dev_insecure: bool,
}

impl AuthConfig {
    pub fn is_configured(&self) -> bool {
        !self.admin_tokens.is_empty() || self.dev_insecure
    }

    pub fn verify_admin(&self, headers: &HeaderMap) -> bool {
        if self.admin_tokens.is_empty() {
            return self.dev_insecure;
        }
        let Some(token) = extract_bearer(headers) else {
            return false;
        };
        self.admin_tokens.iter().any(|expected| ct_eq(token, expected))
    }

    pub fn verify_agent_or_admin(&self, headers: &HeaderMap, agent_id: &str) -> bool {
        if self.verify_admin(headers) {
            return true;
        }
        let Some(token) = extract_bearer(headers) else {
            return false;
        };
        if let Some(expected) = self.agent_tokens.get(agent_id) {
            if !expected.is_empty() && ct_eq(token, expected) {
                return true;
            }
        }
        false
    }
}

pub fn extract_bearer(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, rest) = raw.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = rest.trim();
    if token.is_empty() {
        None
    } else {
        Some(token)
    }
}

pub fn ct_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

pub fn parse_agent_tokens_json(raw: &str) -> HashMap<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return HashMap::new();
    }
    serde_json::from_str::<HashMap<String, String>>(trimmed).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn fail_closed_when_no_tokens_and_not_insecure() {
        let auth = AuthConfig {
            admin_tokens: vec![],
            agent_tokens: HashMap::new(),
            dev_insecure: false,
        };
        assert!(!auth.is_configured());
        assert!(!auth.verify_admin(&HeaderMap::new()));
    }

    #[test]
    fn verifies_admin_and_scoped_agent_tokens() {
        let mut agent_tokens = HashMap::new();
        agent_tokens.insert("agent-001".to_string(), "poll-secret-1".to_string());
        let auth = AuthConfig {
            admin_tokens: vec!["admin-secret".to_string()],
            agent_tokens,
            dev_insecure: false,
        };

        let mut h = HeaderMap::new();
        h.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer poll-secret-1"),
        );
        assert!(!auth.verify_admin(&h));
        assert!(auth.verify_agent_or_admin(&h, "agent-001"));
        assert!(!auth.verify_agent_or_admin(&h, "agent-002"));

        h.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer admin-secret"),
        );
        assert!(auth.verify_admin(&h));
        assert!(auth.verify_agent_or_admin(&h, "agent-999"));
    }
}
