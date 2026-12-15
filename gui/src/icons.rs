//! Icons, drawn from shapes at any size, and the mouse pointer.

use crate::canvas::Canvas;
use crate::geom::Rect;
use crate::sdf::{self, ONE};
use crate::theme::{self, Color};

/// The icons the desktop uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Icon {
    /// The Terminal app.
    Terminal,
    /// The Task Manager app.
    TaskManager,
    /// The Security Center app.
    Security,
    /// The About Kalkan app.
    About,
    /// Kalkan's shield.
    Kalkan,
    /// A green shield with a check mark: everything held.
    ShieldOk,
    /// A red shield with a cross: something failed.
    ShieldFail,
    /// Shut down.
    Power,
}

/// Fixed-point helpers for an icon of side `s` at `(x, y)`: `at(u)` is the
/// position `u`/1000 of the way across the icon.
#[derive(Clone, Copy)]
struct Frame {
    x: i32,
    y: i32,
    s: i32,
}

impl Frame {
    fn new(r: Rect) -> Self {
        Self {
            x: sdf::px(r.x),
            y: sdf::px(r.y),
            s: sdf::px(r.w.min(r.h)),
        }
    }

    fn len(self, u: i32) -> i32 {
        (i64::from(self.s) * i64::from(u) / 1000) as i32
    }

    fn at(self, u: i32, v: i32) -> (i32, i32) {
        (
            self.x.saturating_add(self.len(u)),
            self.y.saturating_add(self.len(v)),
        )
    }
}

/// Draws `icon` into the square `r`.
pub fn draw(cv: &mut Canvas<'_>, icon: Icon, r: Rect) {
    if !r.intersects(cv.clip()) {
        return;
    }
    match icon {
        Icon::Terminal => terminal(cv, r),
        Icon::TaskManager => task_manager(cv, r),
        Icon::Security => {
            shield(cv, r, theme::BLUE, theme::BLUE_STRONG);
            check(cv, r, theme::WHITE);
        }
        Icon::About => about(cv, r),
        Icon::Kalkan => {
            shield(cv, r, theme::BLUE, theme::BLUE_STRONG);
            monogram(cv, r);
        }
        Icon::ShieldOk => {
            shield(cv, r, 0x56d364, theme::GREEN_STRONG);
            check(cv, r, theme::WHITE);
        }
        Icon::ShieldFail => {
            shield(cv, r, 0xff8f87, theme::RED_STRONG);
            cross(cv, r, theme::WHITE);
        }
        Icon::Power => power(cv, r),
    }
}

/// A shield filling the height of `r`: lighter on the left, darker on the
/// right, like a ridge down the middle.
pub fn shield(cv: &mut Canvas<'_>, r: Rect, left: Color, right: Color) {
    let h = r.h.min(r.w * 6 / 5);
    let w = h * 5 / 6;
    let x0 = r.x + (r.w - w) / 2;
    let y0 = r.y + (r.h - h) / 2;
    let (fw, fh) = (sdf::px(w), sdf::px(h));
    let (ox, oy) = (sdf::px(x0), sdf::px(y0));
    let mid = sdf::px(x0) + fw / 2;
    let bbox = Rect::new(x0 - 1, y0 - 1, w + 2, h + 2);
    cv.shape(bbox, left, 255, |x, y| {
        if sdf::center(x) < mid {
            sdf::coverage(sdf::shield(
                sdf::center(x) - ox,
                sdf::center(y) - oy,
                fw,
                fh,
            ))
        } else {
            0
        }
    });
    cv.shape(bbox, right, 255, |x, y| {
        let cx = sdf::center(x);
        let d = sdf::shield(cx - ox, sdf::center(y) - oy, fw, fh);
        // Share the ridge pixel with the left half.
        let part = (cx - mid + sdf::HALF).clamp(0, ONE) as u32;
        sdf::coverage(d) * part / 256
    });
    // A thin light rim along the top edge.
    if h >= 24 {
        let rim = Rect::new(x0 + 1, y0, w - 2, 1);
        cv.blend(rim, theme::WHITE, 70);
    }
}

fn check(cv: &mut Canvas<'_>, r: Rect, color: Color) {
    let f = Frame::new(r);
    let w = f.len(95).max(ONE + ONE / 2);
    cv.line(f.at(310, 470), f.at(450, 610), w, color, 255);
    cv.line(f.at(450, 610), f.at(700, 340), w, color, 255);
}

fn cross(cv: &mut Canvas<'_>, r: Rect, color: Color) {
    let f = Frame::new(r);
    let w = f.len(95).max(ONE + ONE / 2);
    cv.line(f.at(350, 320), f.at(650, 620), w, color, 255);
    cv.line(f.at(650, 320), f.at(350, 620), w, color, 255);
}

/// A "K" on Kalkan's shield.
fn monogram(cv: &mut Canvas<'_>, r: Rect) {
    let f = Frame::new(r);
    let w = f.len(85).max(ONE + ONE / 4);
    let c = theme::WHITE;
    cv.line(f.at(385, 270), f.at(385, 680), w, c, 255);
    cv.line(f.at(630, 270), f.at(400, 480), w, c, 255);
    cv.line(f.at(460, 430), f.at(640, 670), w, c, 255);
}

fn terminal(cv: &mut Canvas<'_>, r: Rect) {
    let s = r.w.min(r.h);
    let body = Rect::new(r.x, r.y + s / 10, s, s - s / 5);
    let radius = (s / 8).max(2);
    cv.round_rect(body, radius, 0x30363d, 255);
    let inner = body.inset(1, 1);
    cv.round_rect(inner, radius - 1, 0x0d1117, 255);
    // Title strip with three dots.
    let strip = Rect::new(inner.x, inner.y, inner.w, (s / 7).max(2));
    cv.round_rect(strip.offset(0, 0), radius - 1, 0x21262d, 255);
    cv.fill(
        Rect::new(
            strip.x,
            strip.y + strip.h / 2,
            strip.w,
            strip.h - strip.h / 2,
        ),
        0x21262d,
    );
    let f = Frame::new(r);
    if s >= 24 {
        let dot = f.len(28);
        let cy = sdf::px(strip.y) + sdf::px(strip.h) / 2;
        for (i, color) in [0xff7b72u32, 0xd29922, 0x3fb950].into_iter().enumerate() {
            let cx = sdf::px(inner.x) + f.len(90 + 70 * i as i32);
            cv.disc(cx, cy, dot, color, 255);
        }
    }
    // The prompt: a chevron and a cursor.
    let w = f.len(80).max(ONE + ONE / 4);
    cv.line(f.at(230, 420), f.at(380, 540), w, theme::GREEN, 255);
    cv.line(f.at(380, 540), f.at(230, 660), w, theme::GREEN, 255);
    cv.line(f.at(450, 680), f.at(700, 680), w, theme::TEXT, 255);
}

fn task_manager(cv: &mut Canvas<'_>, r: Rect) {
    let s = r.w.min(r.h);
    let body = Rect::new(r.x, r.y + s / 10, s, s - s / 5);
    let radius = (s / 8).max(2);
    cv.round_rect(body, radius, 0x30363d, 255);
    cv.round_rect(body.inset(1, 1), radius - 1, 0x161b22, 255);
    let f = Frame::new(r);
    // A graph line over a few bars.
    let base = body.bottom() - (s / 6).max(2);
    let bar_w = (s / 8).max(2);
    for (i, (h, color)) in [
        (30, theme::BLUE_STRONG),
        (52, theme::BLUE),
        (40, theme::BLUE_STRONG),
    ]
    .into_iter()
    .enumerate()
    {
        let bh = s * h / 100;
        let bx = r.x + s * (22 + 22 * i as i32) / 100;
        cv.fill(Rect::new(bx, base - bh, bar_w, bh), color);
    }
    let w = f.len(65).max(ONE + ONE / 4);
    let pts = [(150, 560), (330, 400), (480, 470), (640, 290), (850, 330)];
    for pair in pts.windows(2) {
        cv.line(
            f.at(pair[0].0, pair[0].1),
            f.at(pair[1].0, pair[1].1),
            w,
            theme::GREEN,
            255,
        );
    }
}

fn about(cv: &mut Canvas<'_>, r: Rect) {
    let f = Frame::new(r);
    let (cx, cy) = f.at(500, 500);
    cv.disc(cx, cy, f.len(460), theme::BLUE_STRONG, 255);
    cv.ring(cx, cy, f.len(440), f.len(40).max(ONE / 2), theme::BLUE, 255);
    let w = f.len(110).max(ONE + ONE / 4);
    cv.disc(
        f.at(500, 300).0,
        f.at(500, 300).1,
        w * 7 / 10,
        theme::WHITE,
        255,
    );
    cv.line(f.at(500, 450), f.at(500, 720), w, theme::WHITE, 255);
}

fn power(cv: &mut Canvas<'_>, r: Rect) {
    let f = Frame::new(r);
    let (cx, cy) = f.at(500, 540);
    let rad = f.len(330);
    let w = f.len(90).max(ONE + ONE / 4);
    let color = theme::TEXT;
    let gap_top = cy - rad / 3;
    let gap = f.len(170);
    let bbox = Rect::new(r.x, r.y, r.w, r.h);
    cv.shape(bbox, color, 255, |x, y| {
        let (px, py) = (sdf::center(x), sdf::center(y));
        if py < gap_top && (px - cx).abs() < gap {
            return 0;
        }
        sdf::stroke(sdf::circle(px, py, cx, cy, rad), w)
    });
    cv.line(f.at(500, 120), f.at(500, 500), w, color, 255);
}

/// The pointer: an arrow with its tip at the hot spot (`X` outline, `o` fill).
const ARROW: [&[u8; 12]; 19] = [
    b"X           ",
    b"XX          ",
    b"XoX         ",
    b"XooX        ",
    b"XoooX       ",
    b"XooooX      ",
    b"XoooooX     ",
    b"XooooooX    ",
    b"XoooooooX   ",
    b"XooooooooX  ",
    b"XoooooooooX ",
    b"XooooooXXXXX",
    b"XoooXooX    ",
    b"XooXXooX    ",
    b"XoX  XooX   ",
    b"XX   XooX   ",
    b"X     XooX  ",
    b"      XooX  ",
    b"       XX   ",
];

/// The rectangle the pointer covers with its tip at `(x, y)` (shadow included).
#[must_use]
pub const fn pointer_rect(x: i32, y: i32) -> Rect {
    Rect::new(x, y, 14, 21)
}

/// Draws the pointer with its tip at `(x, y)`.
pub fn pointer(cv: &mut Canvas<'_>, x: i32, y: i32) {
    if !pointer_rect(x, y).intersects(cv.clip()) {
        return;
    }
    // A soft shadow one pixel down and right, then the arrow.
    for (dy, row) in (0..).zip(ARROW.iter()) {
        for (dx, &c) in (0..).zip(row.iter()) {
            if c != b' ' {
                cv.pixel(x + dx + 1, y + dy + 1, theme::BLACK, 70);
            }
        }
    }
    for (dy, row) in (0..).zip(ARROW.iter()) {
        for (dx, &c) in (0..).zip(row.iter()) {
            match c {
                b'X' => cv.pixel(x + dx, y + dy, theme::BLACK, 256),
                b'o' => cv.pixel(x + dx, y + dy, theme::WHITE, 256),
                _ => {}
            }
        }
    }
}
