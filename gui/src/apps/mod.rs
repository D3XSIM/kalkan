//! The apps that run in the desktop's windows, and what they share: the
//! interface the window manager drives them through and a few widgets.

pub mod about;
pub mod security;
pub mod shell;
pub mod taskmgr;
pub mod terminal;

use crate::canvas::Canvas;
use crate::font::{self, Style};
use crate::geom::{Point, Rect};
use crate::icons::Icon;
use crate::input::Press;
use crate::system::{System, SystemInfo};
use crate::theme::{self, Color};

/// The apps. Each has at most one window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum App {
    /// The shell's commands.
    Terminal,
    /// The processes and the jobs.
    TaskManager,
    /// The security suite and the attacks.
    Security,
    /// The version and the desktop's own capabilities.
    About,
}

impl App {
    /// Every app, in the order of the desktop icons and the start menu.
    pub const ALL: [Self; 4] = [
        Self::Terminal,
        Self::TaskManager,
        Self::Security,
        Self::About,
    ];

    /// The name in title bars and in the serial log.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Terminal => "Terminal",
            Self::TaskManager => "Task Manager",
            Self::Security => "Security Center",
            Self::About => "About Kalkan",
        }
    }

    /// Position in [`App::ALL`].
    #[must_use]
    pub const fn index(self) -> usize {
        self as usize
    }

    /// The app's icon.
    #[must_use]
    pub const fn icon(self) -> Icon {
        match self {
            Self::Terminal => Icon::Terminal,
            Self::TaskManager => Icon::TaskManager,
            Self::Security => Icon::Security,
            Self::About => Icon::About,
        }
    }

    /// Size of a new window (outer frame).
    #[must_use]
    pub const fn default_size(self) -> (i32, i32) {
        match self {
            Self::Terminal => (684, 436),
            Self::TaskManager => (600, 440),
            Self::Security => (720, 540),
            Self::About => (580, 470),
        }
    }

    /// The smallest a window can be made.
    #[must_use]
    pub const fn min_size(self) -> (i32, i32) {
        match self {
            Self::Terminal => (320, 200),
            Self::TaskManager => (460, 320),
            Self::Security => (520, 380),
            Self::About => (440, 420),
        }
    }
}

/// An interactive part of an app's window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Control {
    /// Nothing interactive.
    None,
    /// Button number `n` of the app.
    Button(u8),
    /// Row `n` of a list.
    Row(u16),
    /// The button in row `n` of a list.
    RowButton(u16),
    /// A scroll bar's track above its thumb.
    PageUp,
    /// A scroll bar's track below its thumb.
    PageDown,
    /// A scroll bar's thumb.
    Thumb,
}

/// Something that takes long: the desktop draws first, then does it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Run attack `n`; `terminal` if the Terminal asked for it.
    Attack {
        /// The attack's number.
        n: u64,
        /// The Terminal asked (and shows the result).
        terminal: bool,
    },
    /// Switch the machine off.
    Shutdown,
}

/// What an app's reaction to input asks of the desktop.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Effects {
    /// The app's window must be drawn again.
    pub redraw: bool,
    /// Something to do after drawing.
    pub action: Option<Action>,
    /// Jobs were started or killed: views of them are out of date.
    pub jobs_changed: bool,
    /// The app wants its window closed.
    pub close: bool,
}

/// What an app gets to work with while it reacts to input.
pub struct Context<'a> {
    /// The rest of the system.
    pub sys: &'a mut dyn System,
    /// The result of the boot-time security suite.
    pub info: SystemInfo,
    /// What the app asks for.
    pub effects: Effects,
}

/// How the window around an app looks right now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ui {
    /// The window has the keyboard focus.
    pub focused: bool,
    /// The control under the pointer.
    pub hover: Control,
    /// The control the left button went down on (while it is held).
    pub pressed: Control,
    /// The result of the boot-time security suite.
    pub info: SystemInfo,
}

/// A scrolled list's position: `first` of `total` rows, `visible` at a time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scroll {
    /// The scroll bar's track.
    pub track: Rect,
    /// Rows in all.
    pub total: i32,
    /// Rows that fit.
    pub visible: i32,
    /// The first row shown.
    pub first: i32,
}

impl Scroll {
    /// `true` if there is something to scroll.
    #[must_use]
    pub const fn active(&self) -> bool {
        self.total > self.visible && self.visible > 0
    }

    /// The thumb.
    #[must_use]
    pub fn thumb(&self) -> Rect {
        if !self.active() {
            return Rect::EMPTY;
        }
        let t = self.track;
        let h = (i64::from(t.h) * i64::from(self.visible) / i64::from(self.total)) as i32;
        let h = h.clamp(20.min(t.h), t.h);
        let room = i64::from(t.h - h);
        let range = i64::from(self.total - self.visible);
        let y =
            t.y + (room * i64::from(self.first.clamp(0, self.total - self.visible)) / range) as i32;
        Rect::new(t.x, y, t.w, h)
    }

    /// The first row when the thumb's top is dragged to row `y` of the screen.
    #[must_use]
    pub fn first_at(&self, y: i32) -> i32 {
        let thumb = self.thumb();
        let room = i64::from(self.track.h - thumb.h);
        if room <= 0 {
            return 0;
        }
        let range = i64::from(self.total - self.visible);
        let offset = i64::from(y - self.track.y).clamp(0, room);
        ((offset * range + room / 2) / room) as i32
    }

    /// What part of the scroll bar the point `p` is on.
    #[must_use]
    pub fn hit(&self, p: Point) -> Control {
        if !self.active() || !self.track.contains_point(p) {
            return Control::None;
        }
        let thumb = self.thumb();
        if p.y < thumb.y {
            Control::PageUp
        } else if p.y >= thumb.bottom() {
            Control::PageDown
        } else {
            Control::Thumb
        }
    }
}

/// The interface the window manager drives an app through. Positions are in
/// screen coordinates; `client` is the window's area below the title bar.
pub trait View {
    /// Draws the app (the canvas is clipped to `client`).
    fn render(&self, cv: &mut Canvas<'_>, client: Rect, ui: &Ui);
    /// The control at `p`.
    fn hit(&self, client: Rect, p: Point) -> Control;
    /// The left button went down on `control`.
    fn press(&mut self, client: Rect, control: Control, cx: &mut Context<'_>) {
        let _ = (client, control, cx);
    }
    /// The left button went down and up on `control`.
    fn click(&mut self, client: Rect, control: Control, cx: &mut Context<'_>) {
        let _ = (client, control, cx);
    }
    /// A key was pressed while the window has the focus.
    fn key(&mut self, client: Rect, press: Press, cx: &mut Context<'_>) {
        let _ = (client, press, cx);
    }
    /// The scrolled list, if the app has one.
    fn scroll(&self, client: Rect) -> Option<Scroll> {
        let _ = client;
        None
    }
    /// Scrolls the list to show row `first` at the top.
    fn scroll_to(&mut self, client: Rect, first: i32) {
        let _ = (client, first);
    }
    /// The colour along the bottom edge (the window's round corners show it).
    fn bottom(&self) -> Color {
        theme::SURFACE
    }
}

/// How a button looks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ButtonLook {
    /// The pointer is over it.
    pub hover: bool,
    /// It is being pressed.
    pub pressed: bool,
    /// It cannot be used.
    pub disabled: bool,
    /// It is the main action.
    pub primary: bool,
}

/// Draws a push button.
pub fn button(cv: &mut Canvas<'_>, r: Rect, label: &str, look: ButtonLook) {
    let (bg, border, text): (Color, Color, Color) = if look.disabled {
        (theme::SURFACE, theme::SEPARATOR, theme::TEXT_FAINT)
    } else if look.primary {
        let bg = if look.pressed {
            0x1a5fd0
        } else if look.hover {
            0x388bfd
        } else {
            theme::BLUE_STRONG
        };
        (bg, 0x388bfd, theme::WHITE)
    } else {
        let bg = if look.pressed {
            theme::CONTROL_DOWN
        } else if look.hover {
            theme::CONTROL_HOVER
        } else {
            theme::CONTROL
        };
        (bg, 0x3d444d, theme::TEXT_BRIGHT)
    };
    cv.round_rect(r, 6, border, 255);
    cv.round_rect(r.inset(1, 1), 5, bg, 255);
    let r = if look.pressed { r.offset(0, 1) } else { r };
    font::draw_centered(cv, r, label, text, Style::Regular);
}

/// Draws a scroll bar.
pub fn scrollbar(cv: &mut Canvas<'_>, s: &Scroll, hover: Control, pressed: Control) {
    if !s.active() {
        return;
    }
    cv.round_rect(s.track, s.track.w / 2, theme::BLACK, 40);
    let thumb = s.thumb().inset(1, 0);
    let color = if pressed == Control::Thumb {
        0x8b949e
    } else if hover == Control::Thumb {
        0x6e7681
    } else {
        0x484f58
    };
    cv.round_rect(thumb, thumb.w / 2, color, 255);
}

/// Draws a small rounded label (`text` in `color` on a tint of it).
pub fn pill(cv: &mut Canvas<'_>, x: i32, y: i32, text: &str, color: Color) -> Rect {
    let w = font::width(text, Style::Regular) + 14;
    let r = Rect::new(x, y, w, 20);
    cv.round_rect(r, 10, color, 40);
    font::draw(cv, x + 7, y + 2, text, color, Style::Regular);
    r
}

/// Width of a [`pill`] with `text`.
#[must_use]
pub fn pill_width(text: &str) -> i32 {
    font::width(text, Style::Regular) + 14
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scroll_geometry() {
        let s = Scroll {
            track: Rect::new(0, 100, 10, 200),
            total: 100,
            visible: 20,
            first: 0,
        };
        assert_eq!(s.thumb(), Rect::new(0, 100, 10, 40));
        let end = Scroll { first: 80, ..s };
        assert_eq!(end.thumb().bottom(), 300);
        assert_eq!(s.first_at(100), 0);
        assert_eq!(s.first_at(260), 80);
        assert_eq!(s.first_at(9999), 80);
        assert_eq!(s.hit(Point::new(5, 120)), Control::Thumb);
        assert_eq!(s.hit(Point::new(5, 200)), Control::PageDown);
        assert_eq!(end.hit(Point::new(5, 120)), Control::PageUp);
        let none = Scroll { total: 10, ..s };
        assert!(!none.active());
        assert_eq!(none.thumb(), Rect::EMPTY);
    }
}
