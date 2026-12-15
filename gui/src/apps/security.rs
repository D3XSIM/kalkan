//! The Security Center: the result of the boot-time security suite, and every
//! attack with a button that runs it in a new process and shows how the
//! kernel stopped it.

use super::{
    Action, ButtonLook, Context, Control, Scroll, Ui, View, button, pill, pill_width, scrollbar,
};
use crate::canvas::Canvas;
use crate::font::{self, Style};
use crate::geom::{Point, Rect};
use crate::icons::{self, Icon};
use crate::input::{Key, Press};
use crate::system::{Attack, Ending, Error, Explained, System, SystemInfo, Verdict};
use crate::text::Text;
use crate::theme::{self, Color};

/// The most attacks the Security Center shows.
pub const MAX_ATTACKS: usize = 64;
const PAD: i32 = 16;
const HEADER_H: i32 = 108;
const TOOLBAR_H: i32 = 48;
const ROW_H: i32 = 36;
const DETAILS_H: i32 = 84;
const RUN_W: i32 = 60;
/// Button number of "Run all".
const RUN_ALL: u8 = 0;

/// What is known about one attack.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// It has not been run since the desktop started.
    NotRun,
    /// It is running now.
    Running,
    /// It ended like this.
    Done(Ending),
    /// It could not be run.
    Failed(Error),
}

#[derive(Clone, Copy)]
struct Entry {
    n: u64,
    attack: Attack,
    status: Status,
}

/// The Security Center's state. The results stay when the window closes.
pub struct SecurityCenter {
    entries: [Option<Entry>; MAX_ATTACKS],
    count: usize,
    /// Index of the selected entry.
    selected: usize,
    first: i32,
    /// While running every attack in turn: the entry that runs.
    run_all: Option<usize>,
}

impl SecurityCenter {
    /// No attacks known yet ([`SecurityCenter::load`] reads them).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [None; MAX_ATTACKS],
            count: 0,
            selected: 0,
            first: 0,
            run_all: None,
        }
    }

    /// Reads the list of attacks.
    pub fn load(&mut self, sys: &dyn System) {
        self.count = 0;
        for n in 1..sys.attack_end() {
            if self.count == MAX_ATTACKS {
                break;
            }
            if let Some(attack) = sys.attack_info(n) {
                self.entries[self.count] = Some(Entry {
                    n,
                    attack,
                    status: Status::NotRun,
                });
                self.count += 1;
            }
        }
    }

    fn entry(&self, i: usize) -> Option<&Entry> {
        self.entries
            .get(i)
            .and_then(Option::as_ref)
            .filter(|_| i < self.count)
    }

    fn index_of(&self, n: u64) -> Option<usize> {
        (0..self.count).find(|&i| self.entry(i).is_some_and(|e| e.n == n))
    }

    /// The status of attack `n`.
    #[must_use]
    pub fn status(&self, n: u64) -> Status {
        self.index_of(n)
            .and_then(|i| self.entry(i))
            .map_or(Status::NotRun, |e| e.status)
    }

    fn set(&mut self, n: u64, status: Status) {
        if let Some(i) = self.index_of(n)
            && let Some(Some(e)) = self.entries.get_mut(i)
        {
            e.status = status;
        }
    }

    /// `true` while it runs every attack in turn.
    #[must_use]
    pub const fn running_all(&self) -> bool {
        self.run_all.is_some()
    }

    /// Attack `n` is about to run (whoever asked for it).
    pub fn started(&mut self, n: u64) {
        self.set(n, Status::Running);
    }

    /// Attack `n` ended (or could not run); returns the next attack to run
    /// when running them all.
    pub fn finished(
        &mut self,
        n: u64,
        result: Result<Ending, Error>,
        info: SystemInfo,
    ) -> Option<Action> {
        self.set(
            n,
            match result {
                Ok(e) => Status::Done(e),
                Err(e) => Status::Failed(e),
            },
        );
        let current = self.run_all?;
        if self.entry(current).map(|e| e.n) != Some(n) {
            return None;
        }
        self.run_all = self.runnable_from(current + 1, info);
        let next = self.entry(self.run_all?)?.n;
        Some(Action::Attack {
            n: next,
            terminal: false,
        })
    }

    /// The first entry from `from` on that can run on this kernel.
    fn runnable_from(&self, from: usize, info: SystemInfo) -> Option<usize> {
        (from..self.count).find(|&i| {
            self.entry(i)
                .is_some_and(|e| info.test_kernel || !e.attack.needs_test_kernel)
        })
    }

    /// How many attacks ran, how many the kernel held and how many got through.
    fn tally(&self) -> (u32, u32, u32) {
        let (mut run, mut held, mut through) = (0, 0, 0);
        for e in self.entries.iter().take(self.count).flatten() {
            if let Status::Done(ending) = e.status {
                run += 1;
                if Verdict::of(ending, Some(e.attack)).good() {
                    held += 1;
                } else {
                    through += 1;
                }
            }
        }
        (run, held, through)
    }

    // --- layout

    fn list(client: Rect) -> Rect {
        let top = client.y + HEADER_H + TOOLBAR_H;
        Rect::from_edges(client.x, top, client.right(), client.bottom() - DETAILS_H)
    }

    fn visible(client: Rect) -> i32 {
        (Self::list(client).h / ROW_H).max(1)
    }

    fn run_all_button(client: Rect) -> Rect {
        let y = client.y + HEADER_H + (TOOLBAR_H - 30) / 2;
        Rect::new(client.right() - PAD - 96, y, 96, 30)
    }

    fn run_button(client: Rect, row_y: i32) -> Rect {
        Rect::new(
            client.right() - PAD - 16 - RUN_W,
            row_y + (ROW_H - 26) / 2,
            RUN_W,
            26,
        )
    }

    fn select(&mut self, i: usize, client: Rect) {
        if i >= self.count {
            return;
        }
        self.selected = i;
        let row = i as i32;
        let visible = Self::visible(client);
        if row < self.first {
            self.first = row;
        } else if row >= self.first + visible {
            self.first = row - visible + 1;
        }
    }

    fn run(&mut self, i: usize, cx: &mut Context<'_>) {
        let Some(e) = self.entry(i).copied() else {
            return;
        };
        if e.status == Status::Running || cx.effects.action.is_some() || self.run_all.is_some() {
            return;
        }
        if e.attack.needs_test_kernel && !cx.info.test_kernel {
            self.set(e.n, Status::Failed(Error::InvalidState));
            return;
        }
        cx.effects.action = Some(Action::Attack {
            n: e.n,
            terminal: false,
        });
    }

    fn header(&self, cv: &mut Canvas<'_>, client: Rect, info: SystemInfo) {
        let needs_test_kernel = self
            .entries
            .iter()
            .take(self.count)
            .flatten()
            .any(|e| e.attack.needs_test_kernel);
        let (_, _, through) = self.tally();
        let total = info.passed + info.failed;
        let ok = info.failed == 0 && total > 0 && through == 0;
        let head = client.top_rows(HEADER_H);
        let (top, bottom, accent): (Color, Color, Color) = if ok {
            (0x11291d, 0x121a1b, theme::GREEN)
        } else {
            (0x301619, 0x1b1416, theme::RED)
        };
        cv.gradient(head, top, bottom);
        cv.fill(
            Rect::new(head.x, head.bottom() - 1, head.w, 1),
            theme::BORDER,
        );
        let icon = if ok { Icon::ShieldOk } else { Icon::ShieldFail };
        icons::draw(cv, icon, Rect::new(head.x + 26, head.y + 18, 72, 72));
        let x = head.x + 120;
        let w = head.right() - x - PAD;
        let title = if through > 0 {
            "An attack got through"
        } else if ok {
            "The kernel held"
        } else if total == 0 {
            "No test results"
        } else {
            "Security tests failed"
        };
        font::draw_large(
            cv,
            x,
            head.y + 14,
            title,
            2,
            theme::TEXT_BRIGHT,
            Style::Bold,
        );
        let line = Text::<96>::format(format_args!(
            "{} of {total} security tests passed when the system started.",
            info.passed
        ));
        let line_color = if info.failed == 0 && total > 0 {
            theme::GREEN
        } else {
            theme::RED
        };
        font::draw_fitted(
            cv,
            x,
            head.y + 54,
            line.as_str(),
            w,
            line_color,
            Style::Regular,
        );
        let note = if through > 0 {
            "The kernel did not stop every attack run here: see the list."
        } else if info.test_kernel {
            "Test kernel: attacks on kernel memory aim at real addresses."
        } else if needs_test_kernel {
            "Release kernel: attacks on kernel memory need a test kernel."
        } else {
            "Release kernel."
        };
        let note_color = if through > 0 { accent } else { theme::TEXT_DIM };
        font::draw_fitted(cv, x, head.y + 76, note, w, note_color, Style::Regular);
    }

    fn toolbar(&self, cv: &mut Canvas<'_>, client: Rect, ui: &Ui) {
        let bar = Rect::new(client.x, client.y + HEADER_H, client.w, TOOLBAR_H);
        let ty = bar.y + (TOOLBAR_H - 16) / 2;
        let pen = font::draw(
            cv,
            bar.x + PAD,
            ty,
            "Attacks",
            theme::TEXT_BRIGHT,
            Style::Bold,
        );
        let (run, held, through) = self.tally();
        let summary = if run == 0 {
            Text::<96>::format(format_args!(
                "{} ways a process can attack the kernel",
                self.count
            ))
        } else {
            Text::format(format_args!(
                "{run} of {} run: {held} held, {through} got through",
                self.count
            ))
        };
        let color = if through > 0 {
            theme::RED
        } else {
            theme::TEXT_DIM
        };
        let button_r = Self::run_all_button(client);
        font::draw_fitted(
            cv,
            pen + 12,
            ty,
            summary.as_str(),
            button_r.x - pen - 24,
            color,
            Style::Regular,
        );
        let busy = self.run_all.is_some();
        let look = ButtonLook {
            hover: ui.hover == Control::Button(RUN_ALL),
            pressed: ui.pressed == Control::Button(RUN_ALL) && ui.hover == Control::Button(RUN_ALL),
            disabled: busy,
            primary: true,
        };
        button(
            cv,
            button_r,
            if busy { "Running..." } else { "Run all" },
            look,
        );
    }

    fn details(&self, cv: &mut Canvas<'_>, client: Rect, info: SystemInfo) {
        let r = Rect::new(client.x, client.bottom() - DETAILS_H, client.w, DETAILS_H);
        cv.fill(r, theme::BG);
        cv.fill(r.top_rows(1), theme::BORDER);
        let Some(e) = self.entry(self.selected) else {
            return;
        };
        let x = r.x + PAD;
        let w = r.w - 2 * PAD;
        let title = Text::<120>::format(format_args!("Attack {}: {}", e.n, e.attack.name));
        font::draw_fitted(
            cv,
            x,
            r.y + 12,
            title.as_str(),
            w,
            theme::TEXT_BRIGHT,
            Style::Bold,
        );
        let expect = match e.attack.expected_exit {
            Some(code) => Text::<120>::format(format_args!(
                "Expected: the kernel refuses, and the process exits with {code:#x}."
            )),
            None => Text::format(format_args!("Expected: the kernel stops the process.")),
        };
        font::draw_fitted(
            cv,
            x,
            r.y + 34,
            expect.as_str(),
            w,
            theme::TEXT_DIM,
            Style::Regular,
        );
        let (text, color) = describe(e.status, e.attack, info);
        font::draw_fitted(cv, x, r.y + 56, text.as_str(), w, color, Style::Regular);
    }
}

impl Default for SecurityCenter {
    fn default() -> Self {
        Self::new()
    }
}

/// The status as a pill: its text and colour.
fn label(status: Status, a: Attack, info: SystemInfo) -> (&'static str, Color) {
    match status {
        Status::NotRun if a.needs_test_kernel && !info.test_kernel => {
            ("Test kernel only", theme::TEXT_FAINT)
        }
        Status::NotRun => ("Not run", theme::TEXT_DIM),
        Status::Running => ("Running", theme::BLUE),
        Status::Failed(_) => ("Could not run", theme::YELLOW),
        Status::Done(e) => match Verdict::of(e, Some(a)) {
            Verdict::Stopped => ("Stopped", theme::GREEN),
            Verdict::Correct => ("Held", theme::GREEN),
            Verdict::NotApplicable => ("N/A", theme::TEXT_DIM),
            Verdict::NotStopped => ("NOT STOPPED", theme::RED),
            Verdict::Unexpected => ("Unexpected", theme::RED),
        },
    }
}

/// The status in a sentence.
fn describe(status: Status, a: Attack, info: SystemInfo) -> (Text<160>, Color) {
    let (args, color) = match status {
        Status::NotRun if a.needs_test_kernel && !info.test_kernel => (
            Text::format(format_args!(
                "Not run: it must know where the kernel is, and only a test kernel tells."
            )),
            theme::TEXT_DIM,
        ),
        Status::NotRun => (
            Text::format(format_args!("Not run yet: Run tries it in a new process.")),
            theme::TEXT_DIM,
        ),
        Status::Running => (
            Text::format(format_args!("Running in a new process ...")),
            theme::BLUE,
        ),
        Status::Failed(Error::OutOfMemory) => (
            Text::format(format_args!(
                "Could not run: all job slots are in use (end a job in the Task Manager)."
            )),
            theme::YELLOW,
        ),
        Status::Failed(Error::InvalidState) => (
            Text::format(format_args!(
                "Could not run: it must know where the kernel is, and only a test kernel tells."
            )),
            theme::YELLOW,
        ),
        Status::Failed(e) => (
            Text::format(format_args!("Could not run: {}", e.name())),
            theme::YELLOW,
        ),
        Status::Done(e) => {
            let verdict = Verdict::of(e, Some(a));
            let color = if verdict.good() {
                theme::GREEN
            } else {
                theme::RED
            };
            (
                Text::format(format_args!("{}", Explained(e, verdict))),
                color,
            )
        }
    };
    (args, color)
}

impl View for SecurityCenter {
    fn render(&self, cv: &mut Canvas<'_>, client: Rect, ui: &Ui) {
        cv.fill(client, theme::SURFACE);
        self.header(cv, client, ui.info);
        self.toolbar(cv, client, ui);
        let list = Self::list(client);
        let mut inner = cv.region(list);
        let visible = Self::visible(client);
        let end = (self.first + visible + 1).min(self.count as i32);
        for row in self.first.max(0)..end {
            let Some(e) = self.entry(row as usize).copied() else {
                break;
            };
            let y = list.y + (row - self.first) * ROW_H;
            let r = Rect::new(list.x + 8, y, list.w - 16 - 14, ROW_H);
            let hover =
                matches!(ui.hover, Control::Row(h) | Control::RowButton(h) if i32::from(h) == row);
            if row as usize == self.selected {
                inner.round_rect(r.inset(0, 2), 6, 0x1a2f4d, 255);
                inner.fill(Rect::new(r.x, r.y + 11, 3, r.h - 22), theme::BLUE);
            } else if hover {
                inner.round_rect(r.inset(0, 2), 6, theme::CONTROL, 255);
            }
            let ty = y + (ROW_H - 16) / 2;
            let num = Text::<4>::format(format_args!("{:>2}", e.n));
            font::draw(
                &mut inner,
                r.x + 12,
                ty,
                num.as_str(),
                theme::TEXT_FAINT,
                Style::Mono,
            );
            let run = Self::run_button(client, y);
            let (text, color) = label(e.status, e.attack, ui.info);
            let pill_x = run.x - 12 - pill_width(text);
            let name_x = r.x + 44;
            let unavailable = e.attack.needs_test_kernel && !ui.info.test_kernel;
            let name_color = if unavailable {
                theme::TEXT_DIM
            } else {
                theme::TEXT
            };
            font::draw_fitted(
                &mut inner,
                name_x,
                ty,
                e.attack.name,
                pill_x - name_x - 12,
                name_color,
                Style::Regular,
            );
            pill(&mut inner, pill_x, y + (ROW_H - 20) / 2, text, color);
            let control = Control::RowButton(row as u16);
            let look = ButtonLook {
                hover: ui.hover == control,
                pressed: ui.pressed == control && ui.hover == control,
                disabled: unavailable || e.status == Status::Running || self.run_all.is_some(),
                primary: false,
            };
            button(&mut inner, run, "Run", look);
        }
        if let Some(s) = self.scroll(client) {
            scrollbar(cv, &s, ui.hover, ui.pressed);
        }
        self.details(cv, client, ui.info);
    }

    fn hit(&self, client: Rect, p: Point) -> Control {
        if Self::run_all_button(client).contains_point(p) {
            return Control::Button(RUN_ALL);
        }
        if let Some(s) = self.scroll(client) {
            let c = s.hit(p);
            if c != Control::None {
                return c;
            }
        }
        let list = Self::list(client);
        if !list.contains_point(p) {
            return Control::None;
        }
        let row = self.first + (p.y - list.y) / ROW_H;
        if row < 0 || row >= self.count as i32 {
            return Control::None;
        }
        let y = list.y + (row - self.first) * ROW_H;
        if Self::run_button(client, y).contains_point(p) {
            Control::RowButton(row as u16)
        } else {
            Control::Row(row as u16)
        }
    }

    fn press(&mut self, client: Rect, control: Control, cx: &mut Context<'_>) {
        match control {
            Control::Row(row) | Control::RowButton(row) => self.select(usize::from(row), client),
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

    fn click(&mut self, _client: Rect, control: Control, cx: &mut Context<'_>) {
        match control {
            Control::RowButton(row) => self.run(usize::from(row), cx),
            Control::Button(RUN_ALL) => {
                if self.run_all.is_none()
                    && cx.effects.action.is_none()
                    && let Some(i) = self.runnable_from(0, cx.info)
                    && let Some(e) = self.entry(i)
                {
                    let n = e.n;
                    self.run_all = Some(i);
                    cx.effects.action = Some(Action::Attack { n, terminal: false });
                }
            }
            _ => return,
        }
        cx.effects.redraw = true;
    }

    fn key(&mut self, client: Rect, press: Press, cx: &mut Context<'_>) {
        let last = self.count.saturating_sub(1) as i32;
        let row = self.selected as i32;
        let visible = Self::visible(client);
        let target = match press.key {
            Key::Up => row - 1,
            Key::Down => row + 1,
            Key::PageUp => row - visible,
            Key::PageDown => row + visible,
            Key::Home => 0,
            Key::End => last,
            Key::Enter | Key::Char(b' ') => {
                self.run(self.selected, cx);
                cx.effects.redraw = true;
                return;
            }
            _ => return,
        };
        self.select(target.clamp(0, last.max(0)) as usize, client);
        cx.effects.redraw = true;
    }

    fn scroll(&self, client: Rect) -> Option<Scroll> {
        let list = Self::list(client);
        let s = Scroll {
            track: Rect::new(list.right() - 14, list.y + 4, 8, list.h - 8),
            total: self.count as i32,
            visible: Self::visible(client),
            first: self.first,
        };
        s.active().then_some(s)
    }

    fn bottom(&self) -> Color {
        theme::BG
    }

    fn scroll_to(&mut self, client: Rect, first: i32) {
        let max = (self.count as i32 - Self::visible(client)).max(0);
        self.first = first.clamp(0, max);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels() {
        let a = Attack {
            name: "x",
            needs_test_kernel: true,
            expected_exit: None,
        };
        let release = SystemInfo::default();
        assert_eq!(label(Status::NotRun, a, release).0, "Test kernel only");
        let test = SystemInfo {
            test_kernel: true,
            ..release
        };
        assert_eq!(label(Status::NotRun, a, test).0, "Not run");
        let pf = Ending {
            vector: crate::system::vector::PAGE_FAULT,
            error: 5,
            address: 0xffff_8000_0000_0000,
        };
        assert_eq!(label(Status::Done(pf), a, test), ("Stopped", theme::GREEN));
    }
}
