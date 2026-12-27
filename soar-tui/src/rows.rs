//! Mengubah JSON fleet-monitor menjadi baris tabel dan panel detail. Murni, tanpa I/O dan tanpa UI.

use chrono::{DateTime, Local};
use serde_json::Value;

type Detail = Vec<(&'static str, String)>;

/// Satu baris tabel beserta isi panel detailnya.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Row {
    /// Identitas stabil, supaya pilihan tidak loncat saat data disegarkan.
    pub key: String,
    /// Kosong untuk baris yang tidak punya severity (agent, karantina, kesehatan).
    pub severity: String,
    pub cells: Vec<String>,
    pub detail: Detail,
}

impl Row {
    pub fn matches(&self, needle: &str) -> bool {
        let needle = needle.trim().to_lowercase();
        let values = self.detail.iter().map(|(_, value)| value);
        needle.is_empty()
            || self
                .cells
                .iter()
                .chain(values)
                .any(|value| value.to_lowercase().contains(&needle))
    }
}

/// Karakter yang bisa merusak atau memalsukan tampilan terminal: kontrol (termasuk ESC),
/// pengubah arah teks (`invoice\u{202e}fdp.exe`), dan karakter tak terlihat.
fn is_unsafe(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}' | '\u{1160}' | '\u{180e}'
            | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
            | '\u{3164}' | '\u{feff}' | '\u{ffa0}' | '\u{fff9}'..='\u{fffb}'
            | '\u{e0000}'..='\u{e007f}')
}

/// Nama file, path, dan command line berasal dari endpoint, jadi bisa dikendalikan penyerang.
/// Karakter berbahaya diganti `�`, bukan dibuang, supaya analis tahu ada yang janggal.
/// Deretan spasi panjang ditampilkan sebagai `␣`, supaya nilai tidak bisa dibuat terlipat menjadi
/// baris detail palsu.
pub fn clean(text: &str) -> String {
    let mut cleaned = String::with_capacity(text.len());
    let mut spaces = 0;
    for c in text.trim().chars() {
        if is_unsafe(c) {
            cleaned.push('\u{fffd}');
        } else if c.is_whitespace() {
            spaces += 1;
            cleaned.push(if spaces > 2 { '␣' } else { ' ' });
            continue;
        } else {
            cleaned.push(c);
        }
        spaces = 0;
    }
    cleaned
}

/// Seperti [`clean`], tapi baris baru dipertahankan untuk teks panjang.
fn clean_lines(text: &str) -> String {
    text.lines().map(clean).collect::<Vec<_>>().join("\n")
}

fn raw(value: &Value, field: &str) -> String {
    let plain = |item: &Value| {
        item.as_str()
            .map_or_else(|| item.to_string(), str::to_owned)
    };
    match value.get(field) {
        None | Some(Value::Null) => String::new(),
        Some(Value::Array(items)) => items.iter().map(plain).collect::<Vec<_>>().join(", "),
        Some(other) => plain(other),
    }
}

pub fn text(value: &Value, field: &str) -> String {
    clean(&raw(value, field))
}

fn first_of(value: &Value, fields: &[&str]) -> String {
    let mut found = fields.iter().map(|field| text(value, field));
    found.find(|text| !text.is_empty()).unwrap_or_default()
}

pub fn number(value: &Value, field: &str) -> i64 {
    let field = value.get(field);
    let whole = field.and_then(Value::as_i64);
    whole
        .or_else(|| field.and_then(Value::as_f64).map(|float| float as i64))
        .unwrap_or(0)
}

fn flag(value: &Value, field: &str) -> bool {
    value.get(field).and_then(Value::as_bool).unwrap_or(false)
}

fn list<'a>(body: &'a Value, field: &str) -> &'a [Value] {
    body.get(field)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

/// Server mencampur WITA (`+08:00`) dan UTC (`Z`), jadi semua waktu disamakan ke zona lokal.
fn local_time(value: &Value, field: &str, format: &str) -> String {
    let stamp = text(value, field);
    match DateTime::parse_from_rfc3339(&stamp) {
        Ok(time) => time.with_timezone(&Local).format(format).to_string(),
        Err(_) => stamp,
    }
}

fn short_time(value: &Value, field: &str) -> String {
    local_time(value, field, "%d/%m %H:%M")
}

fn full_time(value: &Value, field: &str) -> String {
    local_time(value, field, "%Y-%m-%d %H:%M:%S %:z")
}

pub fn clock(value: &Value, field: &str) -> String {
    local_time(value, field, "%H:%M:%S")
}

fn basename(path: &str) -> String {
    let mut parts = path.rsplit(['/', '\\']);
    parts
        .find(|part| !part.is_empty())
        .unwrap_or(path)
        .to_owned()
}

/// Menggabungkan nama dan ID menjadi `nama (id)`, atau salah satunya kalau yang lain kosong.
fn name_and_id(name: String, id: String) -> String {
    match (name.is_empty(), id.is_empty() || id == name) {
        (true, _) => id,
        (false, true) => name,
        (false, false) => format!("{name} ({id})"),
    }
}

fn duration(seconds: i64) -> String {
    match seconds {
        s if s < 60 => format!("{s} dtk"),
        s if s < 3600 => format!("{} mnt", s / 60),
        s if s < 86_400 => format!("{} jam {} mnt", s / 3600, s % 3600 / 60),
        s => format!("{} hari", s / 86_400),
    }
}

fn severity(value: &Value) -> String {
    let found = text(value, "severity").to_uppercase();
    if found.is_empty() {
        "INFO".to_owned()
    } else {
        found
    }
}

/// Membuang baris detail yang kosong.
fn filled(fields: Detail) -> Detail {
    fields
        .into_iter()
        .filter(|(_, value)| !value.is_empty() && value != "-")
        .collect()
}

pub fn agents(fleet: &Value) -> Vec<Row> {
    list(fleet, "agents").iter().map(agent).collect()
}

fn agent(agent: &Value) -> Row {
    let status = match text(agent, "status").as_str() {
        "active" => "AKTIF".to_owned(),
        "disconnected" => "PUTUS".to_owned(),
        other => other.to_uppercase(),
    };
    let float = |value: &Value, field: &str| value.get(field).and_then(Value::as_f64);
    let ram = agent.get("ram_gb").unwrap_or(&Value::Null);
    let ram = match (float(ram, "used"), float(ram, "total")) {
        (Some(used), Some(total)) if total > 0.0 => format!("{used:.1} / {total:.1} GB"),
        _ => String::new(),
    };
    let cpu = float(agent, "cpu_pct").map_or(String::new(), |cpu| format!("{cpu:.0}%"));
    let risk = agent.get("risk").unwrap_or(&Value::Null);
    let score = number(risk, "score");
    Row {
        key: text(agent, "id"),
        severity: String::new(),
        cells: vec![
            status.clone(),
            text(agent, "id"),
            text(agent, "name"),
            text(agent, "ip"),
            text(risk, "label"),
            cpu.clone(),
        ],
        detail: filled(vec![
            ("Nama", text(agent, "name")),
            ("ID", text(agent, "id")),
            ("Status", status),
            ("IP", text(agent, "ip")),
            ("OS", first_of(agent, &["os_detail", "os"])),
            ("Arsitektur", text(agent, "arch")),
            ("Jenis", text(agent, "type")),
            ("Versi", text(agent, "version")),
            ("CPU", cpu),
            ("RAM", ram),
            ("Risiko", format!("{} (skor {score})", text(risk, "label"))),
            ("Alert aktif", number(risk, "active_alerts").to_string()),
            ("Kontak akhir", full_time(agent, "lastKeepAlive")),
            ("Terdaftar", full_time(agent, "regDate")),
            ("Dipantau", text(agent, "watch_paths")),
        ]),
    }
}

pub fn events(body: &Value) -> Vec<Row> {
    list(body, "events").iter().map(event).collect()
}

fn event(event: &Value) -> Row {
    // fleet-monitor mengisi "-" kalau event tidak punya path, misalnya phishing.
    let path = text(event, "path");
    let path = if path == "-" { String::new() } else { path };
    let what = if path.is_empty() {
        first_of(event, &["url", "command_line", "rule_desc"])
    } else {
        basename(&path)
    };
    let rule = format!("{} {}", text(event, "rule_id"), text(event, "rule_desc"));
    Row {
        key: first_of(event, &["id", "ts"]),
        severity: severity(event),
        cells: vec![
            severity(event),
            short_time(event, "ts"),
            text(event, "agent"),
            what,
            text(event, "triage_status"),
        ],
        detail: filled(vec![
            ("Severity", severity(event)),
            ("Waktu", full_time(event, "ts")),
            (
                "Agent",
                name_and_id(text(event, "agent"), text(event, "agent_id")),
            ),
            ("Path", path),
            ("URL", text(event, "url")),
            ("Hash", text(event, "hash")),
            ("Status", text(event, "status")),
            ("Triage", text(event, "triage_status")),
            ("Catatan", text(event, "triage_note")),
            ("Verdict", text(event, "verdict")),
            ("Rule", rule.trim().to_owned()),
            ("Perintah", text(event, "command_line")),
            (
                "Induk",
                first_of(event, &["parent_command_line", "parent_image"]),
            ),
            ("Analisis AI", clean_lines(&raw(event, "ai"))),
        ]),
    }
}

/// CRITICAL atau HIGH yang triase-nya belum selesai.
pub fn is_open_threat(event: &Row) -> bool {
    let triage = event.cells.last().map_or("", String::as_str);
    matches!(event.severity.as_str(), "CRITICAL" | "HIGH")
        && !matches!(triage, "contained" | "false_positive" | "resolved")
}

/// Sisa SLA dihitung dari umur versi server, jadi jam laptop yang meleset tidak berpengaruh.
fn sla(decision: &Value) -> String {
    let deadline = number(decision, "deadline_secs");
    if deadline <= 0 {
        return "-".to_owned();
    }
    match deadline - number(decision, "age_secs") {
        left if left < 0 => format!("lewat {}", duration(-left)),
        left => format!("sisa {}", duration(left)),
    }
}

pub fn hitl(body: &Value) -> Vec<Row> {
    list(body, "decisions").iter().map(decision).collect()
}

fn decision(decision: &Value) -> Row {
    let path = text(decision, "filepath");
    let status = match text(decision, "status").as_str() {
        "pending" => "menunggu".to_owned(),
        "escalated" => "eskalasi".to_owned(),
        other => other.to_owned(),
    };
    Row {
        key: first_of(decision, &["key", "did", "hash"]),
        severity: severity(decision),
        cells: vec![
            severity(decision),
            sla(decision),
            status.clone(),
            first_of(decision, &["agent_name", "agent_id"]),
            basename(&path),
        ],
        detail: filled(vec![
            ("Severity", severity(decision)),
            ("Judul", text(decision, "title")),
            ("Status", status),
            ("SLA", sla(decision)),
            ("Menunggu", duration(number(decision, "age_secs"))),
            (
                "Agent",
                name_and_id(text(decision, "agent_name"), text(decision, "agent_id")),
            ),
            ("Path", path),
            ("Hash", text(decision, "hash")),
            ("Tier", text(decision, "tier")),
            ("Usulan aksi", text(decision, "action_kind")),
            ("Workflow", text(decision, "workflow")),
            ("Dibuat", full_time(decision, "created_at")),
            ("Dieskalasi", full_time(decision, "escalated_at")),
            ("ID keputusan", text(decision, "did")),
        ]),
    }
}

pub fn quarantine(body: &Value) -> Vec<Row> {
    list(body, "files").iter().map(quarantined).collect()
}

fn quarantined(file: &Value) -> Row {
    let target = text(file, "target");
    let id = text(file, "agent_id");
    Row {
        key: format!("{id}:{target}"),
        severity: String::new(),
        cells: vec![
            short_time(file, "quarantined_at"),
            first_of(file, &["agent_name", "agent_id"]),
            basename(&target),
            text(file, "requested_by"),
        ],
        detail: filled(vec![
            ("File", basename(&target)),
            ("Path asal", target),
            ("Agent", name_and_id(text(file, "agent_name"), id)),
            ("Dikarantina", full_time(file, "quarantined_at")),
            ("Diminta oleh", text(file, "requested_by")),
            ("Keluaran", clean_lines(&raw(file, "output"))),
            ("ID perintah", text(file, "command_id")),
        ]),
    }
}

pub fn investigations(body: &Value) -> Vec<Row> {
    list(body, "investigations")
        .iter()
        .map(investigation)
        .collect()
}

fn investigation(case: &Value) -> Row {
    let source = format!("{} {}", text(case, "agent_source"), text(case, "model"));
    Row {
        key: text(case, "id"),
        severity: severity(case),
        cells: vec![
            severity(case),
            short_time(case, "ts"),
            text(case, "verdict"),
            text(case, "title"),
        ],
        detail: filled(vec![
            ("Judul", text(case, "title")),
            ("Severity", severity(case)),
            ("Verdict", text(case, "verdict")),
            ("Waktu", full_time(case, "ts")),
            ("Sumber", source.trim().to_owned()),
            ("MITRE", text(case, "mitre_techniques")),
            ("Agent", text(case, "target_agent_ids")),
            ("Path", text(case, "target_paths")),
            ("Hash", text(case, "target_hashes")),
            ("Ringkasan", clean_lines(&raw(case, "summary"))),
            ("Analisis", clean_lines(&raw(case, "analysis"))),
            ("Rekomendasi", clean_lines(&raw(case, "recommendations"))),
        ]),
    }
}

pub fn health(fleet: &Value) -> Vec<Row> {
    let Some(health) = fleet.get("health") else {
        return Vec::new();
    };
    let part = |name: &'static str, engine: String, field: &str, purpose: &str| {
        let status = if flag(health, field) { "OK" } else { "DOWN" };
        Row {
            key: name.to_owned(),
            severity: String::new(),
            cells: vec![status.to_owned(), name.to_owned(), engine.clone()],
            detail: filled(vec![
                ("Komponen", name.to_owned()),
                ("Status", status.to_owned()),
                ("Mesin", engine),
                ("Fungsi", purpose.to_owned()),
            ]),
        }
    };
    let mut parts = vec![
        part(
            "Orkestrator",
            text(health, "orchestrator_engine"),
            "n8n",
            "Menjalankan playbook deteksi dan respons.",
        ),
        part(
            "Indexer",
            text(health, "indexer_engine"),
            "indexer",
            "Menyimpan dan mencari log serta alert.",
        ),
        part(
            "MISP OSINT",
            "indeks IOC lokal".to_owned(),
            "misp",
            "Mencocokkan indikator dengan feed intel.",
        ),
        part(
            "Alert-log SLA",
            "registry HITL".to_owned(),
            "alert_log",
            "Menyimpan antrean keputusan HITL dan tenggatnya.",
        ),
        part(
            "AI provider",
            "API key".to_owned(),
            "gemini",
            "Hanya memeriksa apakah key terpasang, tidak memanggil model.",
        ),
    ];
    if flag(health, "wazuh_enabled") {
        parts.push(part(
            "Wazuh API",
            "legacy".to_owned(),
            "wazuh_api",
            "Sumber agent Wazuh lama.",
        ));
    }
    parts
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn hostile_file_names_cannot_reach_the_terminal() {
        let body = json!({"events": [{
            "id": "1", "severity": "critical", "agent": "pc\n1",
            "path": "/tmp/\u{1b}]52;c;ZXZpbA==\u{7}invoice\u{202e}fdp.exe",
            "ai": "baris 1\nbaris\u{1b}[2J 2"
        }]});
        let row = &events(&body)[0];
        let details = row.detail.iter().map(|(_, value)| value);
        let shown: String = row.cells.iter().chain(details).cloned().collect();
        assert!(
            !shown.chars().any(|c| is_unsafe(c) && c != '\n'),
            "{shown:?}"
        );
        assert!(row.cells[3].contains("invoice\u{fffd}fdp.exe"));
        assert_eq!(row.severity, "CRITICAL");
        // Teks panjang tetap berbaris-baris.
        assert_eq!(row.detail.last().unwrap().1.lines().count(), 2);
    }

    #[test]
    fn events_without_a_path_show_their_url() {
        let body = json!({"events": [{"path": "-", "url": "http://palsu.example/login"}]});
        assert_eq!(events(&body)[0].cells[3], "http://palsu.example/login");
    }

    #[test]
    fn padding_and_invisible_characters_are_made_visible() {
        assert_eq!(clean("a  b"), "a  b");
        assert_eq!(clean("a\u{a0}\u{3000}   b"), "a  ␣␣␣b");
        assert_eq!(clean("in\u{ad}voice\u{3164}"), "in\u{fffd}voice\u{fffd}");
    }

    #[test]
    fn sla_uses_server_age_and_flags_overdue() {
        let sla = |deadline, age| sla(&json!({"deadline_secs": deadline, "age_secs": age}));
        assert_eq!(sla(900, 300), "sisa 10 mnt");
        assert_eq!(sla(900, 4500), "lewat 1 jam 0 mnt");
        assert_eq!(sla(0, 5), "-");
    }

    #[test]
    fn missing_and_null_fields_do_not_panic() {
        let empty = json!({"agents": [{}], "events": [{"path": null}], "decisions": [{}],
            "files": [{}], "investigations": [{}]});
        for build in [agents, events, hitl, quarantine, investigations] {
            assert_eq!(build(&empty).len(), 1);
            assert!(build(&Value::Null).is_empty());
        }
        assert!(health(&Value::Null).is_empty());
    }

    #[test]
    fn basename_handles_unix_windows_and_trailing_separators() {
        assert_eq!(basename("/home/budi/eicar.com"), "eicar.com");
        assert_eq!(basename("C:\\Users\\budi\\a.exe"), "a.exe");
        assert_eq!(basename("/tmp/dir/"), "dir");
        assert_eq!(basename(""), "");
    }

    #[test]
    fn search_covers_details_not_only_cells() {
        let row = &hitl(&json!({"decisions": [{"filepath": "/srv/x.bin", "hash": "ABC123"}]}))[0];
        assert!(row.matches("abc1") && row.matches("/SRV") && row.matches("  "));
        assert!(!row.matches("zzz"));
    }

    #[test]
    fn wazuh_row_only_appears_when_enabled() {
        let has_wazuh = |body: Value| health(&body).iter().any(|row| row.key == "Wazuh API");
        assert!(!has_wazuh(json!({"health": {"n8n": true}})));
        assert!(has_wazuh(json!({"health": {"wazuh_enabled": true}})));
    }
}
