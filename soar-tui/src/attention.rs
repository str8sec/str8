//! Panel kanan ringkasan: antrean HITL, event berat yang masih terbuka, lalu event terbaru yang
//! mengisi sisa tinggi layar.

use crate::data::{Data, Source, View};
use crate::paint;
use crate::rows::{self, Row};
use opentui::prelude::{View as Panel, *};
use serde_json::Value;
use std::cell::Cell;

/// Tinggi layar per baris yang boleh dipakai dua bagian teratas, supaya di layar pendek event
/// terbaru tetap kebagian tempat.
const SCREEN_ROWS_PER_LINE: u16 = 8;
const MAX_LINES: u16 = 6;

struct Section {
    title: &'static str,
    empty: &'static str,
    heading: Text,
    table: Table,
}

pub struct Attention {
    theme: Theme,
    limit: Cell<usize>,
    queue: Section,
    severe: Section,
    recent: Section,
}

impl Section {
    fn new(app: &App, view: View, title: &'static str, empty: &'static str) -> Self {
        let table = Table::new(app)
            .set_columns(columns(view))
            .show_header(false)
            .focusable(false)
            .filter(paint::status_filter(app.theme()));
        // Tabel ini hanya untuk dibaca; klik tidak boleh meninggalkan baris tersorot.
        let clicked = table.clone();
        table.on_change(move |_cx, _index| {
            clicked.select(None);
        });
        let heading = Text::new(app, "")
            .truncate(true)
            .wrap(WrapMode::None)
            .height(1)
            .shrink(0.0);
        Self {
            title,
            empty,
            heading,
            table,
        }
    }

    /// `limit` kosong berarti tabel mengisi sisa layar dan memotong barisnya sendiri.
    fn fill(&self, rows: Vec<Row>, source: &Source, limit: Option<usize>, theme: &Theme) {
        let shown = rows.len().min(limit.unwrap_or(usize::MAX));
        let mut heading = vec![format!("{}  ", self.title).fg(theme.accent).bold()];
        heading.extend(match (&source.body, &source.error) {
            (None, Some(_)) => Some("Data tidak terbaca.  ".fg(theme.error)),
            (None, None) => Some("Memuat...  ".fg(theme.muted)),
            (Some(_), Some(_)) => Some("Data lama, gagal disegarkan.  ".fg(theme.error)),
            (Some(_), None) if rows.is_empty() => Some(self.empty.fg(theme.muted)),
            (Some(_), None) => None,
        });
        if rows.len() > shown {
            heading.push(format!("+{} lagi", rows.len() - shown).fg(theme.muted));
        }
        self.heading.set_text(heading);
        if limit.is_some() {
            self.table.height(shown as u32);
            self.table.visible(shown > 0);
        }
        self.table
            .set_rows(rows.into_iter().take(shown).map(|row| row.cells));
    }
}

impl Attention {
    pub fn new(app: &App, panel: &Panel) -> Self {
        let queue = Section::new(
            app,
            View::Hitl,
            "Menunggu keputusan (HITL)",
            "Tidak ada antrean.",
        );
        let severe = Section::new(
            app,
            View::Events,
            "CRITICAL / HIGH belum ditangani",
            "Tidak ada.",
        );
        let recent = Section::new(app, View::Events, "Event terbaru", "Belum ada event.");
        for section in [&queue, &severe] {
            section.table.shrink(0.0).margin_edge(Edge::Bottom, 1);
            panel.add(&section.heading).add(&section.table);
        }
        panel
            .add(&recent.heading)
            .add(&recent.table.grow(1.0).basis(0));
        Self {
            theme: app.theme(),
            limit: Cell::new(usize::from(MAX_LINES)),
            queue,
            severe,
            recent,
        }
    }

    pub fn resize(&self, height: u16) {
        let lines = (height / SCREEN_ROWS_PER_LINE).clamp(1, MAX_LINES);
        self.limit.set(usize::from(lines));
    }

    pub fn update(&self, data: &Data) {
        let limit = Some(self.limit.get());
        let rows = |source: &Source, build: fn(&Value) -> Vec<Row>| {
            source.body.as_ref().map(build).unwrap_or_default()
        };
        let events = rows(&data.events, rows::events);
        let severe = events.iter().filter(|row| rows::is_open_threat(row));
        let severe = severe.cloned().collect();
        self.queue
            .fill(rows(&data.hitl, rows::hitl), &data.hitl, limit, &self.theme);
        self.severe.fill(severe, &data.events, limit, &self.theme);
        self.recent.fill(events, &data.events, None, &self.theme);
    }
}

/// Kolom tabel untuk `view`; lebar 0 berarti mengisi sisa lebar.
pub fn columns(view: View) -> impl Iterator<Item = Column> {
    view.columns().iter().map(|(title, width)| {
        let column = Column::new(*title);
        match width {
            0 => column,
            cells => column.width(ColumnWidth::Cells(*cells)),
        }
    })
}
