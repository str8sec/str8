//! Data terakhir yang berhasil diambil, dan definisi tiap view.

use crate::api::{Fetched, Snapshot, HITL_LIMIT};
use crate::rows::{self, Row};
use serde_json::Value;

/// Satu sumber data. Saat pengambilan gagal, isi lama dipertahankan bersama pesan error-nya.
#[derive(Default)]
pub struct Source {
    pub body: Option<Value>,
    pub error: Option<String>,
}

impl Source {
    fn updated(self, fetched: Fetched) -> Self {
        match fetched {
            Ok(body) => Self {
                body: Some(body),
                error: None,
            },
            Err(error) => Self {
                error: Some(rows::clean(&error)),
                ..self
            },
        }
    }

    pub fn json(&self) -> &Value {
        self.body.as_ref().unwrap_or(&Value::Null)
    }
}

#[derive(Default)]
pub struct Data {
    pub fleet: Source,
    pub events: Source,
    pub hitl: Source,
    pub quarantine: Source,
    pub investigations: Source,
}

impl Data {
    pub fn updated(self, snapshot: Snapshot) -> Self {
        Self {
            fleet: self.fleet.updated(snapshot.fleet),
            events: self.events.updated(snapshot.events),
            hitl: self.hitl.updated(snapshot.hitl),
            quarantine: self.quarantine.updated(snapshot.quarantine),
            investigations: self.investigations.updated(snapshot.investigations),
        }
    }

    /// Jumlah keputusan yang menunggu analis, atau `None` kalau antreannya belum pernah terbaca.
    pub fn pending(&self) -> Option<i64> {
        let body = self.hitl.body.as_ref()?;
        Some(rows::number(body, "pending_count"))
    }

    /// Jumlah antrean untuk ditampilkan; `500+` berarti server memotong daftarnya.
    pub fn pending_label(&self) -> Option<String> {
        self.pending().map(|count| match count {
            count if count >= HITL_LIMIT => format!("{HITL_LIMIT}+"),
            count => count.to_string(),
        })
    }

    /// Semua error aktif, digabung per pesan: server mati cukup tampil sekali, bukan lima kali.
    pub fn problems(&self) -> String {
        let sources = [
            ("fleet", &self.fleet),
            ("event", &self.events),
            ("HITL", &self.hitl),
            ("karantina", &self.quarantine),
            ("kasus", &self.investigations),
        ];
        let mut grouped: Vec<(&str, Vec<&str>)> = Vec::new();
        for (name, source) in sources {
            let Some(error) = source.error.as_deref() else {
                continue;
            };
            match grouped.iter_mut().find(|(message, _)| *message == error) {
                Some((_, names)) => names.push(name),
                None => grouped.push((error, vec![name])),
            }
        }
        let lines = grouped
            .iter()
            .map(|(error, names)| format!("{}: {error}", names.join(", ")));
        lines.collect::<Vec<_>>().join(" | ")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum View {
    Overview,
    Agents,
    Events,
    Hitl,
    Quarantine,
    Investigations,
    Health,
}

impl View {
    pub const ALL: [Self; 7] = [
        Self::Overview,
        Self::Agents,
        Self::Events,
        Self::Hitl,
        Self::Quarantine,
        Self::Investigations,
        Self::Health,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Overview => "Ringkas",
            Self::Agents => "Agent",
            Self::Events => "Event",
            Self::Hitl => "HITL",
            Self::Quarantine => "Karantina",
            Self::Investigations => "Kasus",
            Self::Health => "Sehat",
        }
    }

    /// Judul kolom dan lebarnya; lebar 0 berarti mengisi sisa ruang.
    pub fn columns(self) -> &'static [(&'static str, u32)] {
        match self {
            Self::Overview => &[],
            Self::Agents => &[
                ("Status", 8),
                ("ID", 5),
                ("Nama", 0),
                ("IP", 15),
                ("Risiko", 8),
                ("CPU", 5),
            ],
            Self::Events => &[
                ("Severity", 10),
                ("Waktu", 11),
                ("Agent", 14),
                ("File / target", 0),
                ("Triage", 10),
            ],
            Self::Hitl => &[
                ("Severity", 10),
                ("SLA", 20),
                ("Status", 9),
                ("Agent", 14),
                ("File", 0),
            ],
            Self::Quarantine => &[("Waktu", 11), ("Agent", 14), ("File", 0), ("Oleh", 14)],
            Self::Investigations => &[
                ("Severity", 10),
                ("Waktu", 11),
                ("Verdict", 12),
                ("Judul", 0),
            ],
            Self::Health => &[("Status", 8), ("Komponen", 0), ("Mesin", 18)],
        }
    }

    pub fn has_severity(self) -> bool {
        matches!(self, Self::Events | Self::Hitl | Self::Investigations)
    }

    pub fn source(self, data: &Data) -> &Source {
        match self {
            Self::Overview | Self::Agents | Self::Health => &data.fleet,
            Self::Events => &data.events,
            Self::Hitl => &data.hitl,
            Self::Quarantine => &data.quarantine,
            Self::Investigations => &data.investigations,
        }
    }

    pub fn rows(self, data: &Data) -> Vec<Row> {
        let body = self.source(data).json();
        match self {
            Self::Overview => Vec::new(),
            Self::Agents => rows::agents(body),
            Self::Events => rows::events(body),
            Self::Hitl => rows::hitl(body),
            Self::Quarantine => rows::quarantine(body),
            Self::Investigations => rows::investigations(body),
            Self::Health => rows::health(body),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn snapshot(hitl: Fetched, other: Fetched) -> Snapshot {
        Snapshot {
            fleet: other.clone(),
            events: other.clone(),
            hitl,
            quarantine: other.clone(),
            investigations: other,
        }
    }

    #[test]
    fn a_failed_refresh_keeps_old_data_and_reports_the_error() {
        let good = snapshot(Ok(json!({"pending_count": 2})), Ok(json!({})));
        let data = Data::default().updated(good);
        assert_eq!((data.pending(), data.problems()), (Some(2), String::new()));

        let down = || Err("koneksi ditolak".to_owned());
        let data = data.updated(snapshot(down(), down()));
        assert_eq!(data.pending(), Some(2));
        assert_eq!(
            data.problems(),
            "fleet, event, HITL, karantina, kasus: koneksi ditolak"
        );
    }

    #[test]
    fn an_unread_queue_is_unknown_not_empty() {
        let data = Data::default().updated(snapshot(Err("HTTP 502".to_owned()), Ok(json!({}))));
        assert_eq!(data.pending(), None);
    }

    #[test]
    fn every_view_builds_as_many_cells_as_columns() {
        let body = json!({"agents": [{}], "events": [{}], "decisions": [{}], "files": [{}],
            "investigations": [{}], "health": {}});
        let data = Data::default().updated(snapshot(Ok(body.clone()), Ok(body)));
        for view in View::ALL.into_iter().skip(1) {
            let rows = view.rows(&data);
            assert!(!rows.is_empty(), "{view:?}");
            assert_eq!(rows[0].cells.len(), view.columns().len(), "{view:?}");
        }
    }
}
