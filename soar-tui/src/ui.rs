//! Susunan layar dan penanganan tombol. Tidak ada I/O di sini: data datang sebagai [`Snapshot`].

use crate::api::Snapshot;
use crate::data::{Data, View};
use crate::paint;
use crate::rows::{self, Row};
use opentui::prelude::{View as Panel, *};
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::mpsc::Sender;

const SEVERITIES: [&str; 7] = [
    "",
    "CRITICAL",
    "HIGH",
    "MEDIUM",
    "LOW",
    "UNVERIFIED",
    "INFO",
];
/// Di bawah lebar ini tabel dan detail ditumpuk, bukan bersebelahan.
const WIDE_COLUMNS: u16 = 110;
const HELP: &str = " 1-7/Tab view  / cari  e severity  Enter detail  Esc balik  r segar  q keluar";

struct State {
    view: View,
    data: Data,
    search: String,
    severity: usize,
    loading: bool,
    /// Baris yang isinya ada di panel detail; gulirannya direset saat berganti.
    detail_of: Option<(View, String)>,
    /// Baris yang sedang tampil, setelah pencarian dan saringan severity.
    shown: Vec<Row>,
}

struct Ui {
    theme: Theme,
    server: String,
    refresh: Sender<()>,
    state: RefCell<State>,
    header: Text,
    tabs: TabSelect,
    problems: Text,
    overview: Panel,
    fleet_text: Text,
    attention_text: Text,
    browser: Panel,
    table_panel: Panel,
    table: Table,
    detail_box: ScrollBox,
    detail_text: Text,
    search: Input,
}

/// Memasang UI di `app`. Mengirim [`Snapshot`] lewat proxy memperbarui layar; `refresh` dipakai
/// untuk meminta data baru.
pub fn build(app: &App, server: &str, refresh: Sender<()>) {
    let ui = Rc::new(Ui::new(app, server, refresh));
    ui.connect(app);
    ui.resize(app.size().0);
    ui.show(View::Overview);
}

fn panel(app: &App, title: &str) -> Panel {
    Panel::new(app)
        .border(BorderStyle::Rounded)
        .title(title)
        .highlight_focus()
}

fn scrolling(app: &App, content: &Text) -> ScrollBox {
    let scroll = ScrollBox::new(app).grow(1.0);
    scroll.add(content);
    scroll
}

impl Ui {
    fn new(app: &App, server: &str, refresh: Sender<()>) -> Self {
        let theme = app.theme();
        let text = || Text::new(app, "");
        let line = || text().truncate(true).wrap(WrapMode::None).height(1);

        let (header, problems, help) = (line(), line().fg(theme.error), line().fg(theme.muted));
        let tabs = TabSelect::new(app)
            .show_underline(false)
            .show_description(false)
            .focusable(false)
            .height(1);

        let (fleet_text, attention_text) = (text(), text());
        let overview = Panel::new(app)
            .grow(1.0)
            .child(
                &panel(app, " Ringkasan ")
                    .grow(1.0)
                    .child(&scrolling(app, &fleet_text)),
            )
            .child(
                &panel(app, " Perlu perhatian ")
                    .grow(2.0)
                    .child(&scrolling(app, &attention_text)),
            );

        let table = Table::new(app)
            .grow(1.0)
            .striped(true)
            .filter(paint::status_filter(theme));
        let table_panel = panel(app, "").grow(3.0).child(&table);
        let detail_text = text();
        let detail_box = scrolling(app, &detail_text);
        let detail_panel = panel(app, " Detail ").grow(2.0).child(&detail_box);
        let browser = Panel::new(app)
            .grow(1.0)
            .child(&table_panel)
            .child(&detail_panel);

        let search = Input::new(app)
            .placeholder("cari nama, IP, path, hash... (Enter terapkan, Esc hapus)")
            .height(1)
            .visible(false);
        app.root()
            .add(&header)
            .add(&tabs)
            .add(&problems)
            .add(&overview)
            .add(&browser)
            .add(&search)
            .add(&help.set_text(HELP));

        Self {
            theme,
            server: rows::clean(server),
            refresh,
            state: RefCell::new(State {
                view: View::Overview,
                data: Data::default(),
                search: String::new(),
                severity: 0,
                loading: true,
                detail_of: None,
                shown: Vec::new(),
            }),
            header,
            tabs,
            problems,
            overview,
            fleet_text,
            attention_text,
            browser,
            table_panel,
            table,
            detail_box,
            detail_text,
            search,
        }
    }

    fn connect(self: &Rc<Self>, app: &App) {
        let ui = self.clone();
        app.on_message(move |cx, snapshot: &SnapshotMessage| {
            if let Some(snapshot) = snapshot.take() {
                ui.receive(cx.app(), snapshot);
            }
        });
        let ui = self.clone();
        app.on_resize(move |_cx, width, _height| ui.resize(width));
        let ui = self.clone();
        app.on_key_capture(move |cx, key| {
            if ui.key(cx, key) {
                cx.prevent_default();
                cx.stop_propagation();
            }
        });
        let ui = self.clone();
        self.tabs
            .on_change(move |_cx, index, _tab| ui.show(View::ALL[index]));
        let ui = self.clone();
        self.table
            .on_change(move |_cx, index| ui.show_detail(Some(index)));
        let ui = self.clone();
        self.table
            .on_select(move |_cx, _index| ui.detail_box.focus());
        let ui = self.clone();
        // Klik di luar kotak cari juga menutupnya; kalau tidak, tombol global akan terkunci.
        self.search.on_focus(move |_cx, focused| {
            if !focused {
                ui.search.visible(false);
            }
        });
        let ui = self.clone();
        self.search.on_change(move |_cx, value| {
            ui.state.borrow_mut().search = value.to_owned();
            ui.refill();
        });
    }

    /// Menangani tombol global. `false` berarti tombol diteruskan ke widget yang fokus.
    fn key(&self, cx: &mut Cx<'_>, key: &KeyEvent) -> bool {
        let is = |name: &str| key.matches(name);
        if self.search.is_focused() {
            if is("escape") {
                self.end_search(true);
            } else if is("enter") {
                self.end_search(false);
            }
            return is("escape") || is("enter") || is("tab") || is("shift+tab");
        }
        let view = self.state.borrow().view;
        let position = View::ALL.iter().position(|other| *other == view);
        let step = |by: usize| View::ALL[(position.unwrap_or(0) + by) % View::ALL.len()];
        let digit = ["1", "2", "3", "4", "5", "6", "7"]
            .iter()
            .position(|name| is(name));
        if let Some(index) = digit {
            self.show(View::ALL[index]);
        } else if is("tab") {
            self.show(step(1));
        } else if is("shift+tab") {
            self.show(step(View::ALL.len() - 1));
        } else if is("q") {
            cx.quit();
        } else if is("r") {
            self.request_refresh();
        } else if is("/") && view != View::Overview {
            self.begin_search();
        } else if is("e") && view.has_severity() {
            let mut state = self.state.borrow_mut();
            state.severity = (state.severity + 1) % SEVERITIES.len();
            drop(state);
            self.refill();
        } else if is("escape") {
            self.back();
        } else {
            return false;
        }
        true
    }

    fn request_refresh(&self) {
        // Gagal kirim hanya terjadi kalau thread pengambil data sudah berhenti bersama aplikasi.
        self.state.borrow_mut().loading = self.refresh.send(()).is_ok();
        self.show_header();
    }

    fn begin_search(&self) {
        self.search.visible(true);
        self.search.focus();
    }

    fn end_search(&self, clear: bool) {
        if clear {
            self.clear_filters();
        }
        self.table.focus();
    }

    /// Esc: dari detail kembali ke tabel; dari tabel menghapus semua saringan.
    fn back(&self) {
        if self.detail_box.is_focused() {
            self.table.focus();
        } else {
            self.clear_filters();
        }
    }

    fn clear_filters(&self) {
        let mut state = self.state.borrow_mut();
        state.search.clear();
        state.severity = 0;
        drop(state);
        self.search.set_value("");
        self.refill();
    }

    fn resize(&self, width: u16) {
        for body in [&self.overview, &self.browser] {
            if width >= WIDE_COLUMNS {
                body.row();
            } else {
                body.column();
            }
        }
        let tabs = View::ALL.len() as u32;
        self.tabs.tab_width((u32::from(width) / tabs).clamp(11, 16));
    }

    fn show(&self, view: View) {
        self.state.borrow_mut().view = view;
        let index = View::ALL.iter().position(|other| *other == view);
        self.tabs.select(index.unwrap_or(0));
        let is_overview = view == View::Overview;
        self.overview.visible(is_overview);
        // Widget tersembunyi tidak bisa menerima fokus, jadi fokus dipindah sebelum disembunyikan.
        self.browser.visible(true);
        self.table.focus();
        self.browser.visible(!is_overview);
        let columns = view.columns().iter().map(|(title, width)| {
            let column = Column::new(*title);
            match width {
                0 => column,
                cells => column.width(ColumnWidth::Cells(*cells)),
            }
        });
        self.table.set_columns(columns).select(None);
        self.state.borrow_mut().shown.clear();
        self.refill();
        self.show_header();
    }

    fn receive(&self, app: &App, snapshot: Snapshot) {
        let mut state = self.state.borrow_mut();
        let before = state.data.pending();
        state.data = std::mem::take(&mut state.data).updated(snapshot);
        state.loading = false;
        let after = state.data.pending();
        drop(state);
        // Hanya angka: nama file dari endpoint tidak boleh masuk ke notifikasi desktop.
        if let (Some(before), Some(after)) = (before, after) {
            if after > before {
                let message = format!("{after} keputusan HITL menunggu");
                // `false` = terminal tidak mendukung notifikasi; angkanya tetap ada di header.
                let _supported = app.notify(&message, Some("str8 SOAR"));
            }
        }
        self.refill();
        self.show_header();
    }

    fn show_header(&self) {
        let state = self.state.borrow();
        let theme = &self.theme;
        let time = rows::clock(state.data.fleet.json(), "generated_at");
        let status = match (state.loading, time.is_empty()) {
            (true, _) => "memuat...".to_owned(),
            (false, true) => "belum ada data".to_owned(),
            (false, false) => format!("data {time}"),
        };
        let (queue, color) = match state.data.pending() {
            None => ("HITL ?".to_owned(), theme.muted),
            // Antrean lama tidak boleh tampak seperti antrean terkini, apalagi yang kosong.
            Some(count) if state.data.hitl.error.is_some() => {
                (format!("HITL ? (terakhir {count})"), theme.error)
            }
            Some(0) => ("HITL kosong".to_owned(), theme.success),
            Some(_) => (
                format!(
                    "{} HITL menunggu",
                    state.data.pending_label().unwrap_or_default()
                ),
                theme.warning,
            ),
        };
        self.header.set_text([
            " str8 SOAR ".fg(theme.accent).bold(),
            format!(" {queue} ").fg(color).bold(),
            format!(" {status}  {}", self.server).fg(theme.muted),
        ]);
        let problems = state.data.problems();
        self.problems.visible(!problems.is_empty());
        self.problems
            .set_text(format!(" Gagal menyegarkan {problems}"));
        let labels = View::ALL.iter().enumerate().map(|(index, view)| {
            let count = state.data.pending_label().filter(|count| count != "0");
            match (view, count) {
                (View::Hitl, Some(count)) => format!("{} HITL {count}", index + 1),
                _ => format!("{} {}", index + 1, view.label()),
            }
        });
        self.tabs.options(labels);
    }

    /// Menyusun ulang isi view aktif, dengan pilihan tetap pada baris yang sama.
    fn refill(&self) {
        let mut state = self.state.borrow_mut();
        if state.view == View::Overview {
            let data = &state.data;
            self.fleet_text
                .set_text(paint::fleet_summary(data, &self.theme));
            self.attention_text
                .set_text(paint::attention(data, &self.theme));
            return;
        }
        let severity = match state.view.has_severity() {
            true => SEVERITIES[state.severity],
            false => "",
        };
        let all = state.view.rows(&state.data);
        // Karantina dan kasus dipotong server, tapi `total`-nya jumlah sebenarnya.
        let server_total = rows::number(state.view.source(&state.data).json(), "total");
        let total = all.len().max(usize::try_from(server_total).unwrap_or(0));
        let shown: Vec<Row> = all
            .into_iter()
            .filter(|row| severity.is_empty() || row.severity == severity)
            .filter(|row| row.matches(&state.search))
            .collect();
        let old = self.table.selected();
        let old_key = old.and_then(|index| state.shown.get(index).map(|row| row.key.clone()));
        let same = old_key.and_then(|key| shown.iter().position(|row| row.key == key));
        let last = shown.len().checked_sub(1);
        let selected = same.or_else(|| last.map(|last| old.unwrap_or(0).min(last)));

        let title = format!(" {} {}/{total} ", state.view.label(), shown.len());
        let tags = [("severity", severity), ("cari", state.search.trim())];
        let tags = tags.iter().filter(|(_, value)| !value.is_empty());
        let tags: String = tags
            .map(|(name, value)| format!("[{name}: {}] ", rows::clean(value)))
            .collect();
        self.table_panel.title(title + &tags);
        self.table
            .set_rows(shown.iter().map(|row| row.cells.clone()));
        if selected != old {
            self.table.select(selected);
        }
        state.shown = shown;
        drop(state);
        self.show_detail(selected);
    }

    fn show_detail(&self, index: Option<usize>) {
        let mut state = self.state.borrow_mut();
        let row = index.and_then(|index| state.shown.get(index));
        let detail_of = row.map(|row| (state.view, row.key.clone()));
        if detail_of != state.detail_of {
            self.detail_box.scroll_to(0.0, 0.0);
            state.detail_of = detail_of;
        }
        let Some(row) = index.and_then(|index| state.shown.get(index)) else {
            let source = state.view.source(&state.data);
            let by_severity = state.view.has_severity() && state.severity > 0;
            let filtered = !state.search.trim().is_empty() || by_severity;
            let message = match (&source.body, &source.error) {
                (None, Some(error)) => format!("Gagal dimuat: {error}"),
                (None, None) => "Memuat...".to_owned(),
                _ if filtered => "Tidak ada yang cocok. Esc menghapus saringan.".to_owned(),
                _ => "Tidak ada data.".to_owned(),
            };
            self.detail_text.set_text(message.fg(self.theme.muted));
            return;
        };
        self.detail_text.set_text(paint::detail(row, &self.theme));
    }
}

/// Pembungkus agar [`Snapshot`] bisa dipindahkan keluar dari pesan yang hanya dipinjamkan.
pub struct SnapshotMessage(std::sync::Mutex<Option<Snapshot>>);

impl SnapshotMessage {
    pub fn new(snapshot: Snapshot) -> Self {
        Self(std::sync::Mutex::new(Some(snapshot)))
    }

    fn take(&self) -> Option<Snapshot> {
        self.0.lock().ok()?.take()
    }
}

#[cfg(test)]
#[path = "ui_tests.rs"]
mod tests;
