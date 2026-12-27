//! Warna dan teks berwarna: ringkasan, panel detail, dan pewarnaan kolom pertama tabel.

use crate::data::{Data, Source};
use crate::rows::{self, Row};
use opentui::post::from_fn;
use opentui::prelude::*;
use serde_json::Value;

const BAR_WIDTH: i64 = 20;
const LABEL_WIDTH: usize = 13;
/// Nilai lebih panjang dari ini ditulis di baris sendiri di bawah labelnya.
const INLINE_VALUE: usize = 80;
/// Kata status terpanjang ("DISCONNECTED") masih muat.
const STATUS_WIDTH: u32 = 12;
const OVERVIEW_ROWS: usize = 6;

type Spans = Vec<Span<'static>>;

/// Warna untuk kata severity atau status. `None` untuk kata lain.
fn status_color(word: &str, theme: &Theme) -> Option<Color> {
    Some(match word {
        "CRITICAL" | "DOWN" | "PUTUS" => theme.error,
        "HIGH" => Color::hex(0xff9f43),
        "MEDIUM" => theme.warning,
        "UNVERIFIED" => Color::hex(0xc792ea),
        "LOW" | "INFO" => theme.focus,
        "OK" | "AKTIF" => theme.success,
        _ => return None,
    })
}

/// Mewarnai kata status di kolom pertama. `Table` hanya punya satu warna teks per baris,
/// jadi warnanya ditimpa setelah tabel digambar.
pub fn status_filter(theme: Theme) -> impl Filter {
    from_fn(move |surface, _elapsed| {
        for y in 1..surface.height() {
            let word: String = (0..STATUS_WIDTH.min(surface.width()))
                .map_while(|x| surface.char(x, y).filter(char::is_ascii_uppercase))
                .collect();
            if let Some(color) = status_color(&word, &theme) {
                (0..word.len() as u32).for_each(|x| surface.set_fg(x, y, color));
            }
        }
    })
}

fn heading(title: &str, theme: &Theme) -> Span<'static> {
    format!("{title}\n").fg(theme.accent).bold()
}

fn line(label: &str, value: String, color: Color, theme: &Theme) -> [Span<'static>; 2] {
    let label = format!("{label:<LABEL_WIDTH$} ");
    [label.fg(theme.muted), format!("{value}\n").fg(color)]
}

pub fn detail(row: &Row, theme: &Theme) -> Spans {
    row.detail
        .iter()
        .flat_map(|(label, value)| {
            if value.contains('\n') || value.chars().count() > INLINE_VALUE {
                let label = format!("\n{label}\n");
                // Menjorok, supaya isi berbaris banyak tidak bisa menyamar sebagai label.
                let value = value.replace('\n', "\n  ");
                return [
                    label.fg(theme.accent).bold(),
                    format!("  {value}\n").fg(theme.foreground),
                ];
            }
            let color = status_color(value, theme).unwrap_or(theme.foreground);
            line(label, value.clone(), color, theme)
        })
        .collect()
}

/// Panel kiri: angka armada, severity 24 jam, dan risiko host.
pub fn fleet_summary(data: &Data, theme: &Theme) -> Spans {
    let Some(fleet) = &data.fleet.body else {
        return vec![unavailable(data.fleet.error.is_some(), theme)];
    };
    let stats = fleet.get("stats").unwrap_or(&Value::Null);
    let count = |field| rows::number(stats, field);
    let offline = count("disconnected");
    let offline_color = if offline > 0 {
        theme.error
    } else {
        theme.muted
    };

    let mut spans = vec![heading("Armada", theme)];
    let mut put = |label: &str, value: i64, color| {
        spans.extend(line(label, value.to_string(), color, theme));
    };
    put("Total agent", count("total"), theme.foreground);
    put("Aktif", count("active"), theme.success);
    put("Putus", offline, offline_color);
    put("Event 24 jam", count("events_total"), theme.foreground);
    put("Event total", count("events_all_time"), theme.foreground);

    let severity = stats.get("severity").unwrap_or(&Value::Null);
    let names = ["CRITICAL", "HIGH", "MEDIUM", "UNVERIFIED", "INFO"];
    spans.push(heading("\nSeverity 24 jam", theme));
    spans.extend(bars(&names, severity, theme));

    let risk = stats.get("risk_summary").unwrap_or(&Value::Null);
    spans.push(heading("\nRisiko host 7 hari", theme));
    for (label, field, color) in [
        ("Tinggi", "high", theme.error),
        ("Sedang", "medium", theme.warning),
        ("Rendah", "low", theme.success),
    ] {
        spans.extend(line(
            label,
            rows::number(risk, field).to_string(),
            color,
            theme,
        ));
    }
    spans
}

fn bars(names: &[&str], counts: &Value, theme: &Theme) -> Spans {
    let count = |name: &&str| rows::number(counts, name).max(0);
    let most = names.iter().map(count).max().unwrap_or(0).max(1);
    names
        .iter()
        .flat_map(|name| {
            let count = count(name);
            // Dibulatkan ke atas, supaya satu CRITICAL di antara ribuan INFO tetap terlihat.
            let filled = (count * BAR_WIDTH + most - 1) / most;
            let bar = format!("{} {count}", "█".repeat(filled as usize));
            let color = status_color(name, theme).unwrap_or(theme.foreground);
            line(name, bar.trim_start().to_owned(), color, theme)
        })
        .collect()
}

/// Panel kanan: yang perlu ditangani sekarang, lalu event terbaru.
pub fn attention(data: &Data, theme: &Theme) -> Spans {
    let stale = |source: &Source| match (&source.body, &source.error) {
        (Some(_), Some(_)) => Some("Data lama, gagal disegarkan.\n".fg(theme.error)),
        _ => None,
    };
    let mut spans = vec![heading("Menunggu keputusan (HITL)", theme)];
    spans.extend(stale(&data.hitl));
    spans.extend(match data.hitl.body.as_ref() {
        None => vec![unavailable(data.hitl.error.is_some(), theme)],
        Some(body) => brief(rows::hitl(body), "Tidak ada antrean.", theme),
    });
    spans.push(heading("\nEvent terbaru", theme));
    spans.extend(stale(&data.events));
    spans.extend(match data.events.body.as_ref() {
        None => vec![unavailable(data.events.error.is_some(), theme)],
        Some(body) => brief(rows::events(body), "Belum ada event.", theme),
    });
    spans
}

fn unavailable(failed: bool, theme: &Theme) -> Span<'static> {
    if failed {
        "Data tidak terbaca.\n".fg(theme.error)
    } else {
        "Memuat...\n".fg(theme.muted)
    }
}

fn brief(rows: Vec<Row>, empty: &'static str, theme: &Theme) -> Spans {
    if rows.is_empty() {
        return vec![format!("{empty}\n").fg(theme.muted)];
    }
    let hidden = rows.len().saturating_sub(OVERVIEW_ROWS);
    let mut spans: Spans = rows
        .iter()
        .take(OVERVIEW_ROWS)
        .flat_map(|row| {
            let color = status_color(&row.severity, theme).unwrap_or(theme.foreground);
            let rest = row.cells[1..].iter().filter(|cell| !cell.is_empty());
            let rest = rest.map(String::as_str).collect::<Vec<_>>().join("  ");
            [
                format!("{:<11}", row.severity).fg(color).bold(),
                format!("{rest}\n").fg(theme.foreground),
            ]
        })
        .collect();
    if hidden > 0 {
        spans.push(format!("+{hidden} lagi\n").fg(theme.muted));
    }
    spans
}
