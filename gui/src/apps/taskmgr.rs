//! The Task Manager: the root task, the desktop and the jobs, with their
//! states; start a spinning process, end a job.

use super::{ButtonLook, Context, Control, Scroll, Ui, View, button, scrollbar};
use crate::canvas::Canvas;
use crate::font::{self, Style};
use crate::geom::{Point, Rect};
use crate::input::{Key, Press};
use crate::system::{self, Error, JOB_NONE, JOBS, Job, Memory, System};
use crate::text::{Grouped, Text};
use crate::theme::{self, Color};
use kcore::abi::thread_state;

const PAD: i32 = 16;
const CARD_H: i32 = 60;
const HEAD_H: i32 = 30;
const ROW_H: i32 = 30;
const BAR_H: i32 = 56;
const BUTTON_H: i32 = 32;
/// Button numbers.
const NEW: u8 = 0;
const END: u8 = 1;
const REFRESH: u8 = 2;
const BUTTONS: [(u8, &str, i32); 3] = [
    (REFRESH, "Refresh", 88),
    (END, "End task", 96),
    (NEW, "New spinner", 120),
];

/// A row of the table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Row {
    Init,
    Desktop,
    Job(usize),
}

/// The Task Manager's state.
pub struct TaskManager {
    jobs: [Job; JOBS],
    memory: Option<Memory>,
    selected: Option<Row>,
    first: i32,
    message: Text<80>,
    message_bad: bool,
}

impl TaskManager {
    /// A Task Manager that has not looked yet.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            jobs: [Job {
                kind: JOB_NONE,
                state: 0,
            }; JOBS],
            memory: None,
            selected: None,
            first: 0,
            message: Text::new(),
            message_bad: false,
        }
    }

    /// Reads the jobs and the memory figures again.
    pub fn refresh(&mut self, sys: &mut dyn System) {
        for (i, job) in self.jobs.iter_mut().enumerate() {
            *job = sys.job(i as u64).unwrap_or(Job {
                kind: JOB_NONE,
                state: 0,
            });
        }
        self.memory = sys.memory().ok();
        if let Some(Row::Job(i)) = self.selected
            && self.jobs[i].kind == JOB_NONE
        {
            self.selected = None;
        }
    }

    /// Starts a new session (the window opened).
    pub fn reset(&mut self, sys: &mut dyn System) {
        self.selected = None;
        self.first = 0;
        self.message.clear();
        self.refresh(sys);
    }

    fn rows(&self) -> impl Iterator<Item = Row> + '_ {
        [Row::Init, Row::Desktop].into_iter().chain(
            (0..JOBS)
                .filter(|&i| self.jobs[i].kind != JOB_NONE)
                .map(Row::Job),
        )
    }

    fn row_count(&self) -> i32 {
        self.rows().count() as i32
    }

    fn running(&self) -> usize {
        self.jobs.iter().filter(|j| j.kind != JOB_NONE).count()
    }

    // --- layout

    fn cards(client: Rect) -> Rect {
        Rect::new(client.x + PAD, client.y + PAD, client.w - 2 * PAD, CARD_H)
    }

    fn table(client: Rect) -> Rect {
        let top = client.y + PAD + CARD_H + 14;
        Rect::from_edges(
            client.x + PAD,
            top,
            client.right() - PAD,
            client.bottom() - BAR_H - 8,
        )
    }

    fn body(client: Rect) -> Rect {
        Self::table(client).below(HEAD_H)
    }

    fn visible(client: Rect) -> i32 {
        (Self::body(client).h / ROW_H).max(1)
    }

    fn button(client: Rect, n: u8) -> Rect {
        let mut right = client.right() - PAD;
        let y = client.bottom() - BAR_H + (BAR_H - BUTTON_H) / 2;
        for (id, _, w) in BUTTONS.iter().rev() {
            if *id == n {
                return Rect::new(right - w, y, *w, BUTTON_H);
            }
            right -= w + 8;
        }
        Rect::EMPTY
    }

    fn select(&mut self, row: Option<Row>, client: Rect) {
        self.selected = row;
        // Keep the selected row in view.
        if let Some(index) = row.and_then(|r| self.rows().position(|x| x == r)) {
            let index = index as i32;
            let visible = Self::visible(client);
            if index < self.first {
                self.first = index;
            } else if index >= self.first + visible {
                self.first = index - visible + 1;
            }
        }
    }

    fn end_task(&mut self, cx: &mut Context<'_>) {
        let Some(Row::Job(i)) = self.selected else {
            return;
        };
        match cx.sys.kill(i as u64) {
            Ok(()) => {
                self.message = Text::format(format_args!(
                    "job {} ended: its memory is back with the kernel",
                    i + 1
                ));
                self.message_bad = false;
            }
            Err(e) => {
                self.message = Text::format(format_args!(
                    "job {} could not be ended: {}",
                    i + 1,
                    e.name()
                ));
                self.message_bad = true;
            }
        }
        cx.effects.jobs_changed = true;
        self.refresh(cx.sys);
    }

    fn new_spinner(&mut self, client: Rect, cx: &mut Context<'_>) {
        match cx.sys.spin() {
            Ok(i) => {
                self.message = Text::format(format_args!(
                    "job {} started: it runs until you end it",
                    i + 1
                ));
                self.message_bad = false;
                cx.effects.jobs_changed = true;
                self.refresh(cx.sys);
                if (i as usize) < JOBS {
                    self.select(Some(Row::Job(i as usize)), client);
                }
            }
            Err(Error::OutOfMemory) => {
                self.message = Text::format(format_args!(
                    "all {JOBS} job slots are in use: end one first"
                ));
                self.message_bad = true;
            }
            Err(e) => {
                self.message = Text::format(format_args!("no new process: {}", e.name()));
                self.message_bad = true;
            }
        }
    }

    fn row_text(&self, row: Row) -> (Text<12>, &'static str, u64) {
        match row {
            Row::Init => (
                Text::format(format_args!("init")),
                "root task",
                thread_state::READY,
            ),
            Row::Desktop => (
                Text::format(format_args!("desktop")),
                "this desktop",
                thread_state::READY,
            ),
            Row::Job(i) => (
                Text::format(format_args!("job {}", i + 1)),
                if self.jobs[i].kind == system::JOB_SPIN {
                    "spinner: runs until ended"
                } else {
                    "process"
                },
                self.jobs[i].state,
            ),
        }
    }
}

impl Default for TaskManager {
    fn default() -> Self {
        Self::new()
    }
}

fn state_color(state: u64) -> Color {
    match state {
        thread_state::READY => theme::GREEN,
        thread_state::BLOCKED => theme::YELLOW,
        thread_state::INACTIVE => theme::TEXT_DIM,
        _ => theme::RED,
    }
}

/// `bytes` in KiB or MiB, with one decimal.
fn size(bytes: u64) -> Text<24> {
    let (unit, div) = if bytes >= 1 << 20 {
        ("MiB", 1u64 << 20)
    } else {
        ("KiB", 1 << 10)
    };
    let tenths = bytes.saturating_mul(10) / div;
    Text::format(format_args!(
        "{}.{} {unit}",
        Grouped(tenths / 10),
        tenths % 10
    ))
}

impl View for TaskManager {
    fn render(&self, cv: &mut Canvas<'_>, client: Rect, ui: &Ui) {
        cv.fill(client, theme::SURFACE);
        // Summary cards.
        let cards = Self::cards(client);
        let w = (cards.w - 3 * 8) / 4;
        let test = ui.info.test_kernel;
        let m = self.memory;
        let processes = Text::<24>::format(format_args!("{}", 2 + self.running()));
        let budget = m.map_or(Text::format(format_args!("?")), |m| size(m.budget));
        let frames =
            Text::<24>::format(format_args!("{}", Grouped(m.map_or(0, |m| m.free_frames))));
        let heap = m.map_or(Text::format(format_args!("?")), |m| size(m.heap_bytes));
        let na = Text::<24>::format(format_args!("test kernel only"));
        let items: [(&str, &Text<24>, bool); 4] = [
            ("Processes", &processes, true),
            ("Memory left", &budget, true),
            ("Free frames", if test { &frames } else { &na }, test),
            ("Kernel heap", if test { &heap } else { &na }, test),
        ];
        for (i, (label, value, real)) in items.into_iter().enumerate() {
            let r = Rect::new(cards.x + i as i32 * (w + 8), cards.y, w, CARD_H);
            cv.round_rect(r, 8, theme::CONTROL, 255);
            cv.round_frame(r, 8, theme::BORDER, 255);
            font::draw_fitted(
                cv,
                r.x + 12,
                r.y + 10,
                label,
                r.w - 20,
                theme::TEXT_DIM,
                Style::Regular,
            );
            let (color, style) = if real {
                (theme::TEXT_BRIGHT, Style::Bold)
            } else {
                (theme::TEXT_FAINT, Style::Regular)
            };
            font::draw_fitted(
                cv,
                r.x + 12,
                r.y + 32,
                value.as_str(),
                r.w - 20,
                color,
                style,
            );
        }
        // The table.
        let table = Self::table(client);
        let head = table.top_rows(HEAD_H);
        let col = [table.x + 12, table.x + 120, table.x + table.w * 62 / 100];
        cv.round_rect(table, 8, theme::BG, 255);
        cv.round_frame(table, 8, theme::BORDER, 255);
        cv.fill(
            Rect::new(head.x + 1, head.bottom() - 1, head.w - 2, 1),
            theme::BORDER,
        );
        for (x, name) in col.iter().zip(["Name", "What it is", "State"]) {
            font::draw(cv, *x, head.y + 7, name, theme::TEXT_DIM, Style::Bold);
        }
        let body = Self::body(client);
        let mut inner = cv.region(body.inset(1, 0));
        let visible = Self::visible(client);
        for (index, row) in self.rows().enumerate() {
            let index = index as i32;
            if index < self.first || index > self.first + visible {
                continue;
            }
            let y = body.y + (index - self.first) * ROW_H;
            let r = Rect::new(body.x + 1, y, body.w - 2, ROW_H);
            let selected = self.selected == Some(row);
            if selected {
                inner.fill(r, 0x1b2c58);
                inner.fill(Rect::new(r.x, r.y + 6, 3, r.h - 12), theme::BLUE);
            } else if ui.hover == Control::Row(index as u16) {
                inner.fill(r, theme::CONTROL);
            }
            let (name, what, state) = self.row_text(row);
            let ty = y + (ROW_H - 16) / 2;
            font::draw(
                &mut inner,
                col[0],
                ty,
                name.as_str(),
                theme::TEXT_BRIGHT,
                Style::Regular,
            );
            font::draw_fitted(
                &mut inner,
                col[1],
                ty,
                what,
                col[2] - col[1] - 12,
                theme::TEXT,
                Style::Regular,
            );
            let color = state_color(state);
            inner.disc(
                crate::sdf::px(col[2]) + crate::sdf::px(4),
                crate::sdf::px(y + ROW_H / 2),
                crate::sdf::px(4),
                color,
                255,
            );
            font::draw(
                &mut inner,
                col[2] + 14,
                ty,
                system::state_name(state),
                color,
                Style::Regular,
            );
        }
        if let Some(s) = self.scroll(client) {
            scrollbar(cv, &s, ui.hover, ui.pressed);
        }
        // The bar with the buttons.
        let bar = Rect::new(client.x, client.bottom() - BAR_H, client.w, BAR_H);
        cv.fill(bar.top_rows(1), theme::BORDER);
        let first_button = Self::button(client, REFRESH);
        let text_w = first_button.x - bar.x - PAD - 12;
        let (text, color) = if self.message.is_empty() {
            let used = self.running();
            (
                Text::<80>::format(format_args!("{used} of {JOBS} job slots in use")),
                theme::TEXT_DIM,
            )
        } else if self.message_bad {
            (self.message, theme::RED)
        } else {
            (self.message, theme::TEXT)
        };
        font::draw_fitted(
            cv,
            bar.x + PAD,
            bar.y + (BAR_H - 16) / 2,
            text.as_str(),
            text_w,
            color,
            Style::Regular,
        );
        for (id, label, _) in BUTTONS {
            let disabled = id == END && !matches!(self.selected, Some(Row::Job(_)));
            let look = ButtonLook {
                hover: ui.hover == Control::Button(id),
                pressed: ui.pressed == Control::Button(id) && ui.hover == Control::Button(id),
                disabled,
                primary: id == NEW,
            };
            button(cv, Self::button(client, id), label, look);
        }
    }

    fn hit(&self, client: Rect, p: Point) -> Control {
        for (id, _, _) in BUTTONS {
            if Self::button(client, id).contains_point(p) {
                return Control::Button(id);
            }
        }
        if let Some(s) = self.scroll(client) {
            let c = s.hit(p);
            if c != Control::None {
                return c;
            }
        }
        let body = Self::body(client);
        if body.contains_point(p) {
            let index = self.first + (p.y - body.y) / ROW_H;
            if index < self.row_count() {
                return Control::Row(index as u16);
            }
        }
        Control::None
    }

    fn press(&mut self, client: Rect, control: Control, cx: &mut Context<'_>) {
        match control {
            Control::Row(index) => {
                let row = self.rows().nth(usize::from(index));
                self.select(row, client);
            }
            Control::PageUp | Control::PageDown => {
                let visible = Self::visible(client);
                let delta = if control == Control::PageUp {
                    -visible
                } else {
                    visible
                };
                self.scroll_to(client, self.first + delta);
            }
            _ => return,
        }
        cx.effects.redraw = true;
    }

    fn click(&mut self, client: Rect, control: Control, cx: &mut Context<'_>) {
        match control {
            Control::Button(NEW) => self.new_spinner(client, cx),
            Control::Button(END) => self.end_task(cx),
            Control::Button(REFRESH) => {
                self.message.clear();
                self.refresh(cx.sys);
            }
            _ => return,
        }
        cx.effects.redraw = true;
    }

    fn key(&mut self, client: Rect, press: Press, cx: &mut Context<'_>) {
        let rows = self.row_count();
        let current = self
            .selected
            .and_then(|r| self.rows().position(|x| x == r))
            .map(|i| i as i32);
        let target = match press.key {
            Key::Up => Some(current.map_or(0, |i| (i - 1).max(0))),
            Key::Down => Some(current.map_or(0, |i| (i + 1).min(rows - 1))),
            Key::Home => Some(0),
            Key::End => Some(rows - 1),
            Key::Delete => {
                self.end_task(cx);
                cx.effects.redraw = true;
                return;
            }
            Key::Char(b'n') => {
                self.new_spinner(client, cx);
                cx.effects.redraw = true;
                return;
            }
            Key::Char(b'r') => {
                self.message.clear();
                self.refresh(cx.sys);
                cx.effects.redraw = true;
                return;
            }
            _ => None,
        };
        if let Some(t) = target {
            let row = self.rows().nth(t.max(0) as usize);
            self.select(row, client);
            cx.effects.redraw = true;
        }
    }

    fn scroll(&self, client: Rect) -> Option<Scroll> {
        let body = Self::body(client);
        let s = Scroll {
            track: Rect::new(body.right() - 10, body.y + 4, 6, body.h - 8),
            total: self.row_count(),
            visible: Self::visible(client),
            first: self.first,
        };
        s.active().then_some(s)
    }

    fn scroll_to(&mut self, client: Rect, first: i32) {
        let max = (self.row_count() - Self::visible(client)).max(0);
        self.first = first.clamp(0, max);
    }
}
