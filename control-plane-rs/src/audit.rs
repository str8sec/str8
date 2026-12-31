//! SHA-256 hash-chained audit trail verification and computation.

use crate::models::{AuditEntry, AuditVerifyResult};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub const GENESIS_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

pub fn compute_entry_hash(
    ts: &str,
    actor: &str,
    action: &str,
    target: &str,
    detail_canonical: &str,
    prev_hash: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(prev_hash.as_bytes());
    hasher.update(b"|");
    hasher.update(ts.as_bytes());
    hasher.update(b"|");
    hasher.update(actor.as_bytes());
    hasher.update(b"|");
    hasher.update(action.as_bytes());
    hasher.update(b"|");
    hasher.update(target.as_bytes());
    hasher.update(b"|");
    hasher.update(detail_canonical.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn canonical_detail_string(detail: &Value) -> String {
    serde_json::to_string(detail).unwrap_or_else(|_| "{}".to_string())
}

pub fn verify_chain(entries: &[AuditEntry]) -> AuditVerifyResult {
    let mut expected_prev = GENESIS_HASH.to_string();
    for entry in entries {
        if entry.prev_hash != expected_prev {
            return AuditVerifyResult {
                ok: false,
                total: entries.len(),
                broken_at_seq: Some(entry.seq),
                reason: Some("prev_hash mismatch".to_string()),
            };
        }
        let detail_str = canonical_detail_string(&entry.detail);
        let recomputed = compute_entry_hash(
            &entry.ts,
            &entry.actor,
            &entry.action,
            &entry.target,
            &detail_str,
            &entry.prev_hash,
        );
        if entry.entry_hash != recomputed {
            return AuditVerifyResult {
                ok: false,
                total: entries.len(),
                broken_at_seq: Some(entry.seq),
                reason: Some("entry_hash mismatch".to_string()),
            };
        }
        expected_prev = entry.entry_hash.clone();
    }
    AuditVerifyResult {
        ok: true,
        total: entries.len(),
        broken_at_seq: None,
        reason: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn hash_chain_validates_and_detects_tampering() {
        let d1 = json!({"action": "quarantine"});
        let h1 = compute_entry_hash(
            "2027-01-01T00:00:00Z",
            "analyst",
            "hitl.resolve",
            "/tmp/eicar.com",
            &canonical_detail_string(&d1),
            GENESIS_HASH,
        );
        let d2 = json!({"status": "ok"});
        let h2 = compute_entry_hash(
            "2027-01-01T00:01:00Z",
            "agent-001",
            "command.ack",
            "cmd-1",
            &canonical_detail_string(&d2),
            &h1,
        );
        let mut entries = vec![
            AuditEntry {
                seq: 1,
                ts: "2027-01-01T00:00:00Z".into(),
                actor: "analyst".into(),
                action: "hitl.resolve".into(),
                target: "/tmp/eicar.com".into(),
                detail: d1,
                prev_hash: GENESIS_HASH.into(),
                entry_hash: h1,
            },
            AuditEntry {
                seq: 2,
                ts: "2027-01-01T00:01:00Z".into(),
                actor: "agent-001".into(),
                action: "command.ack".into(),
                target: "cmd-1".into(),
                detail: d2,
                prev_hash: entries_prev(&vec![]),
                entry_hash: h2,
            },
        ];
        entries[1].prev_hash = entries[0].entry_hash.clone();
        assert!(verify_chain(&entries).ok);

        // Tamper with entry 1 target
        entries[0].target = "/tmp/other.txt".into();
        let res = verify_chain(&entries);
        assert!(!res.ok);
        assert_eq!(res.broken_at_seq, Some(1));
    }

    fn entries_prev(_: &[AuditEntry]) -> String {
        String::new()
    }
}
