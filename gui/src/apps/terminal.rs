//! The Terminal: a scrollback of lines, an input line with a cursor and a
//! history, and the shell's commands ([`super::shell`]).

use core::fmt;

use super::{Context, Control, Scroll, Ui, View, scrollbar, shell};
use crate::canvas::Canvas;
use crate::font::{self, CELL_H, CELL_W, Style};
use crate::geom::{Point, Rect};
use crate::input::{Key, Press};
use crate::text::Text;
use crate::theme::{self, Color};

/// The prompt in front of every command.
pub const PROMPT: &str = "root@kalkan> ";
/// Characters kept per line.
const COLS: usize = 120;
/// Lines kept.
const LINES: usize = 240;
/// Commands remembered.
const HISTORY: usize = 16;
/// Longest command.
const INPUT: usize = 100;
/// Space around the text.
const PAD_X: i32 = 10;
const PAD_Y: i32 = 8;
/// Width of the scroll bar.
const BAR_W: i32 = 8;

/// What a line of output is, which decides its colour.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Ordinary output.
    Output,
    /// A command as it was entered (prompt and command).
    Command,
    /// Something went wrong.
    Error,
    /// Something went right.
    Good,
    /// Less important.
    Dim,
}

#[derive(Clone, Copy)]
struct Line {
    text: [u8; COLS],
    len: u8,
    kind: Kind,
}

impl Line {
    const EMPTY: Self = Self {
        text: [0; COLS],
        len: 0,
        kind: Kind::Output,
    };

    fn bytes(&self) -> &[u8] {
        &self.text[..usize::from(self.len)]
    }
}

/// The Terminal's state.
pub struct Terminal {
    lines: [Line; LINES],
    first: usize,
    count: usize,
    input: [u8; INPUT],
    input_len: usize,
    cursor: usize,
    history: [[u8; INPUT]; HISTORY],
    history_len: [u8; HISTORY],
    history_count: usize,
    /// While browsing the history: how far back (0 is the latest command).
    browsing: Option<usize>,
    draft: [u8; INPUT],
    draft_len: usize,
    /// Rows scrolled back from the end.
    back: i32,
}

impl Terminal {
    /// An empty terminal.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            lines: [Line::EMPTY; LINES],
            first: 0,
            count: 0,
            input: [0; INPUT],
            input_len: 0,
            cursor: 0,
            history: [[0; INPUT]; HISTORY],
            history_len: [0; HISTORY],
            history_count: 0,
            browsing: None,
            draft: [0; INPUT],
            draft_len: 0,
            back: 0,
        }
    }

    /// Starts a new session: clears everything but the history.
    pub fn reset(&mut self) {
        self.clear();
        self.input_len = 0;
        self.cursor = 0;
        self.browsing = None;
        self.print(
            Kind::Dim,
            format_args!("Kalkan terminal: type \"help\" for the commands."),
        );
    }

    /// Removes every line of output.
    pub fn clear(&mut self) {
        self.first = 0;
        self.count = 0;
        self.back = 0;
    }

    /// Appends output (one line per `\n`).
    pub fn print(&mut self, kind: Kind, args: fmt::Arguments<'_>) {
        let text = Text::<{ COLS * 2 }>::format(args);
        for part in text.as_str().split('\n') {
            self.push(kind, part.as_bytes());
        }
    }

    fn push(&mut self, kind: Kind, bytes: &[u8]) {
        let mut line = Line::EMPTY;
        let n = bytes.len().min(COLS);
        line.text[..n].copy_from_slice(&bytes[..n]);
        line.len = n as u8;
        line.kind = kind;
        if self.count == LINES {
            self.lines[self.first] = line;
            self.first = (self.first + 1) % LINES;
        } else {
            self.lines[(self.first + self.count) % LINES] = line;
            self.count += 1;
        }
    }

    /// The lines of output, oldest first (for tests).
    pub fn lines(&self) -> impl Iterator<Item = (Kind, &str)> {
        (0..self.count).map(|i| {
            let line = &self.lines[(self.first + i) % LINES];
            (line.kind, core::str::from_utf8(line.bytes()).unwrap_or(""))
        })
    }

    /// The command being typed.
    #[must_use]
    pub fn input(&self) -> &str {
        core::str::from_utf8(&self.input[..self.input_len]).unwrap_or("")
    }

    fn set_input(&mut self, bytes: &[u8]) {
        let n = bytes.len().min(INPUT);
        self.input[..n].copy_from_slice(&bytes[..n]);
        self.input_len = n;
        self.cursor = n;
    }

    fn insert(&mut self, c: u8) {
        if self.input_len == INPUT {
            return;
        }
        self.input
            .copy_within(self.cursor..self.input_len, self.cursor + 1);
        self.input[self.cursor] = c;
        self.input_len += 1;
        self.cursor += 1;
    }

    fn remove(&mut self, at: usize) {
        if at < self.input_len {
            self.input.copy_within(at + 1..self.input_len, at);
            self.input_len -= 1;
        }
    }

    fn remember(&mut self, command: &[u8]) {
        if command.is_empty() {
            return;
        }
        let last = (self.history_count > 0).then(|| {
            let i = (self.history_count - 1) % HISTORY;
            &self.history[i][..usize::from(self.history_len[i])]
        });
        if last == Some(command) {
            return;
        }
        let i = self.history_count % HISTORY;
        let n = command.len().min(INPUT);
        self.history[i][..n].copy_from_slice(&command[..n]);
        self.history_len[i] = n as u8;
        self.history_count += 1;
    }

    /// Shows the command `back` steps back in the history (`None`: the draft).
    fn browse(&mut self, back: Option<usize>) {
        if self.browsing.is_none() {
            self.draft[..self.input_len].copy_from_slice(&self.input[..self.input_len]);
            self.draft_len = self.input_len;
        }
        self.browsing = back;
        match back {
            Some(b) => {
                let i = (self.history_count - 1 - b) % HISTORY;
                let entry = self.history[i];
                let len = usize::from(self.history_len[i]);
                self.set_input(&entry[..len]);
            }
            None => {
                let draft = self.draft;
                self.set_input(&draft[..self.draft_len]);
            }
        }
    }

    fn enter(&mut self, cx: &mut Context<'_>) {
        let mut command = Text::<INPUT>::new();
        for &b in &self.input[..self.input_len] {
            command.push(b);
        }
        self.print(Kind::Command, format_args!("{PROMPT}{}", command.as_str()));
        self.remember(command.as_str().trim().as_bytes());
        self.input_len = 0;
        self.cursor = 0;
        self.browsing = None;
        self.back = 0;
        let line = command.as_str().trim();
        if !line.is_empty() {
            cx.sys.log(format_args!("terminal: {line}"));
        }
        shell::run(self, line, cx);
    }

    /// Shows the end of an attack the Terminal started.
    pub fn attack_done(
        &mut self,
        n: u64,
        result: Result<crate::system::Ending, crate::system::Error>,
        cx: &mut Context<'_>,
    ) {
        shell::attack_done(self, n, result, cx);
        self.back = 0;
    }

    // --- layout

    fn text_area(client: Rect) -> Rect {
        let r = client.inset(PAD_X, PAD_Y);
        Rect::new(r.x, r.y, r.w - BAR_W - 4, r.h)
    }

    fn grid(client: Rect) -> (i32, i32) {
        let area = Self::text_area(client);
        ((area.w / CELL_W).max(1), (area.h / CELL_H).max(1))
    }

    fn rows_of(len: usize, cols: i32) -> i32 {
        let len = len as i32;
        ((len + cols - 1) / cols).max(1)
    }

    fn input_rows(&self, cols: i32) -> i32 {
        Self::rows_of(PROMPT.len() + self.input_len + 1, cols)
    }

    fn total_rows(&self, cols: i32) -> i32 {
        let mut total = self.input_rows(cols);
        for i in 0..self.count {
            let line = &self.lines[(self.first + i) % LINES];
            total += Self::rows_of(usize::from(line.len), cols);
        }
        total
    }

    /// The first visual row on the screen.
    fn top(&self, cols: i32, rows: i32) -> i32 {
        let total = self.total_rows(cols);
        if total <= rows {
            0
        } else {
            total - rows - self.back.clamp(0, total - rows)
        }
    }

    fn draw_row(cv: &mut Canvas<'_>, x: i32, y: i32, bytes: &[u8], start: usize, kind: Kind) {
        let text = core::str::from_utf8(bytes).unwrap_or("");
        let color = |kind: Kind| -> Color {
            match kind {
                Kind::Output => theme::TEXT,
                Kind::Command => theme::TEXT_BRIGHT,
                Kind::Error => theme::RED,
                Kind::Good => theme::GREEN,
                Kind::Dim => theme::TEXT_DIM,
            }
        };
        if kind == Kind::Command {
            // "root@kalkan>" in green, the command in white.
            let prompt = PROMPT.len() - 1;
            let split = prompt.saturating_sub(start).min(text.len());
            let (p, rest) = text.split_at(split);
            let pen = font::draw(cv, x, y, p, theme::GREEN, Style::Mono);
            font::draw(cv, pen, y, rest, color(kind), Style::Mono);
        } else {
            font::draw(cv, x, y, text, color(kind), Style::Mono);
        }
    }
}

impl Default for Terminal {
    fn default() -> Self {
        Self::new()
    }
}

impl View for Terminal {
    fn render(&self, cv: &mut Canvas<'_>, client: Rect, ui: &Ui) {
        cv.fill(client, theme::TERMINAL_BG);
        let area = Self::text_area(client);
        let (cols, rows) = Self::grid(client);
        let top = self.top(cols, rows);
        let clip = cv.clip();
        let row_y = |v: i32| area.y + (v - top) * CELL_H;
        let mut v = 0;
        let colsu = cols as usize;
        for i in 0..self.count {
            let line = &self.lines[(self.first + i) % LINES];
            let n = Self::rows_of(usize::from(line.len), cols);
            if v + n <= top {
                v += n;
                continue;
            }
            if v >= top + rows {
                break;
            }
            for r in 0..n {
                let y = row_y(v + r);
                if v + r < top || v + r >= top + rows || y >= clip.bottom() || y + CELL_H <= clip.y
                {
                    continue;
                }
                let bytes = line.bytes();
                let start = (r as usize * colsu).min(bytes.len());
                let end = (start + colsu).min(bytes.len());
                Self::draw_row(cv, area.x, y, &bytes[start..end], start, line.kind);
            }
            v += n;
        }
        // The input line, wrapped like the output.
        let mut text = Text::<{ INPUT + 16 }>::new();
        text.push_str(PROMPT);
        for &b in &self.input[..self.input_len] {
            text.push(b);
        }
        let bytes = text.as_bytes();
        for r in 0..self.input_rows(cols) {
            let vr = v + r;
            if vr < top || vr >= top + rows {
                continue;
            }
            let start = (r as usize * colsu).min(bytes.len());
            let end = (start + colsu).min(bytes.len());
            Self::draw_row(
                cv,
                area.x,
                row_y(vr),
                &bytes[start..end],
                start,
                Kind::Command,
            );
        }
        // The cursor.
        let at = PROMPT.len() + self.cursor;
        let (cr, cc) = ((at / colsu) as i32, (at % colsu) as i32);
        if v + cr >= top && v + cr < top + rows {
            let cell = Rect::new(area.x + cc * CELL_W, row_y(v + cr), CELL_W, CELL_H);
            if ui.focused {
                cv.fill(cell, theme::TEXT);
                if let Some(&c) = self
                    .input
                    .get(self.cursor)
                    .filter(|_| self.cursor < self.input_len)
                {
                    let s = [c];
                    let s = core::str::from_utf8(&s).unwrap_or(" ");
                    font::draw(cv, cell.x, cell.y, s, theme::TERMINAL_BG, Style::Mono);
                }
            } else {
                cv.frame(cell, theme::TEXT_DIM, 255);
            }
        }
        if let Some(s) = self.scroll(client) {
            scrollbar(cv, &s, ui.hover, ui.pressed);
        }
    }

    fn hit(&self, client: Rect, p: Point) -> Control {
        self.scroll(client).map_or(Control::None, |s| s.hit(p))
    }

    fn press(&mut self, client: Rect, control: Control, cx: &mut Context<'_>) {
        let Some(s) = self.scroll(client) else {
            return;
        };
        let first = match control {
            Control::PageUp => s.first - (s.visible - 1).max(1),
            Control::PageDown => s.first + (s.visible - 1).max(1),
            _ => return,
        };
        self.scroll_to(client, first);
        cx.effects.redraw = true;
    }

    fn key(&mut self, client: Rect, press: Press, cx: &mut Context<'_>) {
        let (cols, rows) = Self::grid(client);
        cx.effects.redraw = true;
        if press.ctrl()
            && let Key::Char(c) = press.key
        {
            match c.to_ascii_lowercase() {
                b'l' => self.clear(),
                b'u' => {
                    self.input_len = 0;
                    self.cursor = 0;
                }
                b'c' => {
                    let mut line = Text::<{ INPUT + 4 }>::new();
                    for &b in &self.input[..self.input_len] {
                        line.push(b);
                    }
                    self.print(Kind::Command, format_args!("{PROMPT}{}^C", line.as_str()));
                    self.input_len = 0;
                    self.cursor = 0;
                }
                b'a' => self.cursor = 0,
                b'e' => self.cursor = self.input_len,
                _ => cx.effects.redraw = false,
            }
            self.back = 0;
            return;
        }
        match press.key {
            Key::PageUp => {
                let total = self.total_rows(cols);
                self.back = (self.back + rows - 1).min((total - rows).max(0));
                return;
            }
            Key::PageDown => {
                self.back = (self.back - (rows - 1)).max(0);
                return;
            }
            _ => {}
        }
        self.back = 0;
        match press.key {
            Key::Char(c) => self.insert(c),
            Key::Backspace => {
                if self.cursor > 0 {
                    self.cursor -= 1;
                    self.remove(self.cursor);
                }
            }
            Key::Delete => self.remove(self.cursor),
            Key::Left => self.cursor = self.cursor.saturating_sub(1),
            Key::Right => self.cursor = (self.cursor + 1).min(self.input_len),
            Key::Home => self.cursor = 0,
            Key::End => self.cursor = self.input_len,
            Key::Up => {
                let stored = self.history_count.min(HISTORY);
                let next = self.browsing.map_or(0, |b| b + 1);
                if next < stored {
                    self.browse(Some(next));
                }
            }
            Key::Down => match self.browsing {
                Some(0) => self.browse(None),
                Some(b) => self.browse(Some(b - 1)),
                None => {}
            },
            Key::Escape => {
                self.input_len = 0;
                self.cursor = 0;
                self.browsing = None;
            }
            Key::Tab => shell::complete(self, cx),
            Key::Enter => self.enter(cx),
            _ => cx.effects.redraw = false,
        }
    }

    fn scroll(&self, client: Rect) -> Option<Scroll> {
        let (cols, rows) = Self::grid(client);
        let total = self.total_rows(cols);
        let area = Self::text_area(client);
        let track = Rect::new(client.right() - BAR_W - 4, area.y, BAR_W, area.h);
        Some(Scroll {
            track,
            total,
            visible: rows,
            first: self.top(cols, rows),
        })
    }

    fn bottom(&self) -> Color {
        theme::TERMINAL_BG
    }

    fn scroll_to(&mut self, client: Rect, first: i32) {
        let (cols, rows) = Self::grid(client);
        let total = self.total_rows(cols);
        let max = (total - rows).max(0);
        self.back = max - first.clamp(0, max);
    }
}

impl Terminal {
    /// Replaces the command being typed (Tab completion).
    pub(super) fn complete_to(&mut self, text: &str) {
        self.set_input(text.as_bytes());
    }
}
