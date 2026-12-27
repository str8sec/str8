use super::*;
use opentui::testing::TestApp;
use serde_json::{json, Value};
use std::sync::mpsc::{channel, Receiver};

fn decision(key: &str, severity: &str, path: &str) -> Value {
    json!({"key": key, "severity": severity, "filepath": path, "agent_name": "pc-budi",
        "agent_id": "004", "status": "pending", "deadline_secs": 900, "age_secs": 60})
}

fn snapshot(decisions: Vec<Value>) -> Snapshot {
    Snapshot {
        fleet: Ok(json!({
            "stats": {"total": 2, "active": 1, "disconnected": 1, "severity": {"CRITICAL": 1}},
            "health": {"n8n": true},
            "agents": [
                {"id": "004", "name": "pc-budi", "ip": "10.0.0.4", "status": "active"},
                {"id": "005", "name": "pc-sari", "ip": "10.0.0.5", "status": "disconnected"},
            ],
        })),
        events: Ok(json!({"events": []})),
        hitl: Ok(json!({"ok": true, "pending_count": decisions.len(), "decisions": decisions})),
        quarantine: Ok(json!({"files": []})),
        investigations: Ok(json!({"investigations": []})),
    }
}

fn start(width: u16, height: u16) -> (TestApp, Receiver<()>) {
    let app = TestApp::new(width, height);
    let (sender, receiver) = channel();
    build(&app, "http://uji", sender);
    (app, receiver)
}

fn deliver(app: &TestApp, snapshot: Snapshot) {
    app.proxy().send(SnapshotMessage::new(snapshot)).unwrap();
    app.advance(std::time::Duration::from_millis(20));
}

/// Dua keputusan: `a` CRITICAL lalu `b` HIGH.
fn queue() -> Vec<Value> {
    vec![
        decision("a", "CRITICAL", "/tmp/alpha.exe"),
        decision("b", "HIGH", "/tmp/beta.exe"),
    ]
}

#[test]
fn overview_shows_the_fleet_and_the_pending_queue() {
    let (app, _requests) = start(130, 36);
    assert!(app.text().contains("Memuat..."));
    deliver(&app, snapshot(queue()));
    let screen = app.text();
    for expected in [
        "2 HITL menunggu",
        "4 HITL 2",
        "Total agent",
        "alpha.exe",
        "sisa 14 mnt",
    ] {
        assert!(
            screen.contains(expected),
            "{expected} tidak ada di:\n{screen}"
        );
    }
}

#[test]
fn number_keys_and_tab_switch_views() {
    let (app, _requests) = start(130, 36);
    deliver(&app, snapshot(queue()));
    app.press("2");
    assert!(app.text().contains("Agent 2/2"));
    app.press("tab");
    assert!(app.text().contains("Event 0/0") && app.text().contains("Tidak ada data."));
    app.press("shift+tab");
    app.press("shift+tab");
    assert!(app.text().contains("Total agent"));
}

#[test]
fn severity_words_are_colored() {
    let (app, _requests) = start(130, 36);
    deliver(&app, snapshot(queue()));
    app.press("4");
    let capture = app.render();
    // Baris tabel, bukan "Severity CRITICAL" di panel detail.
    let y = (0..36)
        .find(|y| capture.row(*y).starts_with("│CRITICAL"))
        .unwrap();
    let x = 1;
    assert_eq!(capture.cell(x, y).unwrap().symbol, "C");
    assert_eq!(capture.cell(x, y).unwrap().fg, app.theme().error);
}

#[test]
fn search_filters_live_and_escape_clears_it() {
    let (app, _requests) = start(130, 36);
    deliver(&app, snapshot(queue()));
    app.press("2");
    app.press("/");
    app.type_text("q1");
    assert!(app.text().contains("Agent 0/2"));
    assert!(!app.is_quitting(), "q harus masuk ke kotak cari");
    app.press("escape");
    app.press("/");
    app.type_text("sari");
    app.press("enter");
    let screen = app.text();
    assert!(screen.contains("Agent 1/2") && screen.contains("[cari: sari]"));
    app.press("escape");
    assert!(app.text().contains("Agent 2/2"));
}

#[test]
fn severity_key_cycles_the_filter() {
    let (app, _requests) = start(130, 36);
    deliver(&app, snapshot(queue()));
    app.press("4");
    app.press("e");
    app.press("e");
    let screen = app.text();
    assert!(screen.contains("HITL 1/2 [severity: HIGH]") && screen.contains("beta.exe"));
    assert!(!screen.contains("alpha.exe"));
}

#[test]
fn the_selection_follows_its_row_across_refreshes() {
    let (app, _requests) = start(130, 36);
    deliver(&app, snapshot(queue()));
    app.press("4");
    app.press("down");
    assert!(app.text().contains("/tmp/beta.exe"));
    // Baris baru masuk di atas: detail tetap menampilkan beta.
    let mut decisions = queue();
    decisions.insert(0, decision("c", "HIGH", "/tmp/gamma.exe"));
    deliver(&app, snapshot(decisions));
    let screen = app.text();
    assert!(screen.contains("/tmp/beta.exe") && !screen.contains("/tmp/gamma.exe"));
}

#[test]
fn a_dead_server_keeps_old_rows_and_says_so() {
    let (app, _requests) = start(130, 36);
    deliver(&app, snapshot(queue()));
    app.press("4");
    let down = || Err("koneksi ditolak".to_owned());
    deliver(
        &app,
        Snapshot {
            fleet: down(),
            events: down(),
            hitl: down(),
            quarantine: down(),
            investigations: down(),
        },
    );
    let screen = app.text();
    assert!(screen.contains("Gagal menyegarkan") && screen.contains("koneksi ditolak"));
    assert!(screen.contains("alpha.exe"));
}

#[test]
fn enter_moves_to_the_detail_and_escape_returns() {
    let (app, _requests) = start(130, 36);
    deliver(&app, snapshot(queue()));
    app.press("4");
    app.press("enter");
    app.press("down");
    assert!(
        app.text().contains("/tmp/alpha.exe"),
        "panah menggulir detail"
    );
    app.press("escape");
    app.press("down");
    assert!(app.text().contains("/tmp/beta.exe"));
}

#[test]
fn r_requests_a_refresh_and_q_quits() {
    let (app, requests) = start(80, 24);
    app.press("r");
    assert!(requests.try_recv().is_ok());
    app.press("q");
    assert!(app.is_quitting());
}

#[test]
fn a_small_terminal_still_shows_table_and_detail() {
    let (app, _requests) = start(80, 24);
    deliver(&app, snapshot(queue()));
    app.press("4");
    let screen = app.text();
    for expected in [
        "CRITICAL",
        "alpha.exe",
        " Detail ",
        "/tmp/alpha.exe",
        "q keluar",
    ] {
        assert!(
            screen.contains(expected),
            "{expected} tidak ada di:\n{screen}"
        );
    }
}

#[test]
fn a_stale_empty_queue_is_not_shown_as_empty() {
    let (app, _requests) = start(130, 36);
    deliver(&app, snapshot(vec![]));
    assert!(app.text().contains("HITL kosong"));
    let broken = Snapshot {
        hitl: Err("alert-log mati".to_owned()),
        ..snapshot(vec![])
    };
    deliver(&app, broken);
    let screen = app.text();
    assert!(!screen.contains("HITL kosong"));
    assert!(screen.contains("HITL ? (terakhir 0)") && screen.contains("Data lama"));
}

#[test]
fn clicking_away_from_the_search_box_releases_the_keys() {
    let (app, _requests) = start(130, 36);
    deliver(&app, snapshot(queue()));
    app.press("2");
    for (x, y, expected) in [(5, 5, "Agent"), (56, 1, "HITL"), (2, 1, "Total agent")] {
        app.press("/");
        app.render();
        app.click(x, y);
        assert!(app.text().contains(expected), "{}", app.text());
        assert!(!app.text().contains("Enter terapkan"));
        app.press("3");
        assert!(app.text().contains("Event 0/0"), "klik {x},{y}");
    }
    app.press("q");
    assert!(app.is_quitting());
}

#[test]
fn another_row_starts_its_detail_at_the_top() {
    let (app, _requests) = start(80, 16);
    deliver(&app, snapshot(queue()));
    app.press("4");
    app.render();
    app.press("enter");
    app.press("end");
    app.render();
    assert!(!app.text().contains("Severity      CRITICAL"));
    // Penyegaran data yang sama tidak mengganggu posisi baca.
    deliver(&app, snapshot(queue()));
    assert!(!app.text().contains("Severity      CRITICAL"));
    app.press("escape");
    app.press("down");
    app.render();
    assert!(app.text().contains("Severity      HIGH"), "{}", app.text());
}

#[test]
fn severity_does_not_apply_to_views_without_it() {
    let (app, _requests) = start(130, 36);
    deliver(&app, snapshot(queue()));
    app.press("4");
    app.press("e");
    app.press("2");
    let screen = app.text();
    assert!(screen.contains("Agent 2/2") && !screen.contains("[severity"));
}

/// `count` event INFO, didahului dua event berat: satu terbuka, satu sudah ditandai salah alarm.
fn many_events(count: usize) -> Snapshot {
    let event = |id: String, severity: &str, triage: &str| {
        json!({"id": id, "severity": severity, "triage_status": triage, "agent": "pc-budi",
            "ts": "2026-12-28T00:00:00+08:00", "path": format!("/tmp/{id}.bin")})
    };
    let mut events = vec![
        event("terbuka".to_owned(), "HIGH", "new"),
        event("selesai".to_owned(), "CRITICAL", "false_positive"),
    ];
    events.extend((0..count).map(|n| event(format!("biasa{n:03}"), "INFO", "new")));
    Snapshot {
        events: Ok(json!({"events": events})),
        ..snapshot(queue())
    }
}

#[test]
fn recent_events_fill_the_screen_height() {
    for (width, height, least) in [(130, 30, 12), (130, 60, 40), (80, 24, 1)] {
        let (app, _requests) = start(width, height);
        deliver(&app, many_events(200));
        let screen = app.text();
        let visible = screen.matches("biasa").count();
        assert!(visible >= least, "{width}x{height}: {visible}\n{screen}");
    }
}

#[test]
fn resizing_the_terminal_shows_more_events() {
    let (app, _requests) = start(130, 30);
    deliver(&app, many_events(200));
    let before = app.text().matches("biasa").count();
    app.resize(130, 60);
    app.render();
    assert!(app.text().matches("biasa").count() > before + 20);
}

#[test]
fn only_open_severe_events_need_attention() {
    let (app, _requests) = start(130, 40);
    deliver(&app, many_events(3));
    let screen = app.text();
    // Yang terbuka tampil di dua bagian, yang sudah ditriase hanya di event terbaru.
    assert_eq!(screen.matches("terbuka.bin").count(), 2, "{screen}");
    assert_eq!(screen.matches("selesai.bin").count(), 1, "{screen}");
}

#[test]
fn overview_columns_line_up() {
    let (app, _requests) = start(130, 40);
    deliver(&app, many_events(5));
    let capture = app.render();
    let starts: Vec<usize> = (0..40)
        .map(|y| capture.row(y))
        .filter_map(|row| row.find("biasa").map(|at| row[..at].chars().count()))
        .collect();
    assert!(starts.len() == 5 && starts.iter().all(|x| *x == starts[0]));
}
