//! Icons, drawn from shapes at any size, and the mouse pointer.
//!
//! The apps share one look: a rounded tile lit from above, with a white glyph
//! on it. Kalkan's own mark, and the security status, are the shield.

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

/// The square of `r`'s shorter side, centred in `r`.
fn square(r: Rect) -> Rect {
    let s = r.w.min(r.h);
    Rect::new(r.x + (r.w - s) / 2, r.y + (r.h - s) / 2, s, s)
}

/// Draws `icon` into the square `r`.
pub fn draw(cv: &mut Canvas<'_>, icon: Icon, r: Rect) {
    // The edges are antialiased: they reach a pixel past the square.
    if !r.outset(2).intersects(cv.clip()) {
        return;
    }
    let r = square(r);
    match icon {
        Icon::Terminal => {
            tile(cv, r, 0x364268, 0x141a31);
            terminal(cv, r);
        }
        Icon::TaskManager => {
            tile(cv, r, 0x3ee8c6, 0x2e6bf0);
            bars(cv, r);
        }
        Icon::Security => {
            tile(cv, r, 0x8eacff, 0x6046ee);
            let (x, y) = (r.x + r.w * 26 / 100, r.y + r.h * 20 / 100);
            let (w, h) = (r.w * 48 / 100, r.h * 58 / 100);
            shield_fill(cv, Rect::new(x, y, w, h), theme::WHITE, 255);
            // The check, on the body of the shield.
            let side = w * 112 / 100;
            let (cx, cy) = (x + w / 2, y + h * 42 / 100);
            let mark = Rect::new(cx - side / 2, cy - side / 2, side, side);
            check(cv, mark, 0x5b5cf0, 1000);
        }
        Icon::About => {
            tile(cv, r, 0x5cd4ff, 0x4d68ee);
            info(cv, r);
        }
        Icon::Kalkan => {
            shield(cv, r, 0x93b5ff, 0x5a48ee);
            monogram(cv, r);
        }
        Icon::ShieldOk => {
            shield(cv, r, 0x7af5c4, 0x1ea974);
            check(cv, r, theme::WHITE, 1000);
        }
        Icon::ShieldFail => {
            shield(cv, r, 0xff93a8, 0xe0364f);
            cross(cv, r, theme::WHITE);
        }
        Icon::Power => power(cv, r),
    }
}

/// An app's tile: a rounded square lit from above, with a sheen and a rim.
fn tile(cv: &mut Canvas<'_>, r: Rect, top: Color, bottom: Color) {
    let radius = (r.w * 26 / 100).max(3);
    cv.round_paint(r, radius, (top, 255), (bottom, 255));
    if r.w >= 20 {
        let sheen = Rect::new(r.x, r.y, r.w, r.h * 56 / 100);
        cv.round_paint(sheen, radius, (theme::WHITE, 58), (theme::WHITE, 0));
        cv.round_frame(r, radius, theme::WHITE, 34);
    }
}

/// A shield filling the height of `r`: lit from above (`top` fades into
/// `bottom`), with a lighter left half like a ridge down the middle.
pub fn shield(cv: &mut Canvas<'_>, r: Rect, top: Color, bottom: Color) {
    let h = r.h.min(r.w * 6 / 5);
    let w = h * 5 / 6;
    let x0 = r.x + (r.w - w) / 2;
    let y0 = r.y + (r.h - h) / 2;
    let (fw, fh) = (sdf::px(w), sdf::px(h));
    let (ox, oy) = (sdf::px(x0), sdf::px(y0));
    let mid = ox + fw / 2;
    let bbox = Rect::new(x0 - 1, y0 - 1, w + 2, h + 2);
    let cover = |x: i32, y: i32| {
        sdf::coverage(sdf::shield(
            sdf::center(x) - ox,
            sdf::center(y) - oy,
            fw,
            fh,
        ))
    };
    cv.shape(bbox, bottom, 255, cover);
    cv.shape(bbox, top, 255, |x, y| {
        let t = ((y - y0) * 256 / h.max(1)).clamp(0, 256) as u32;
        cover(x, y) * (256 - t) / 256
    });
    cv.shape(bbox, theme::WHITE, 255, |x, y| {
        if sdf::center(x) < mid {
            cover(x, y) * 36 / 256
        } else {
            0
        }
    });
    // A thin light rim along the top edge.
    if h >= 24 {
        cv.blend(Rect::new(x0 + 1, y0, w - 2, 1), theme::WHITE, 90);
    }
}

/// A plain shield in `rect` (its box, any proportions).
fn shield_fill(cv: &mut Canvas<'_>, rect: Rect, color: Color, a: u8) {
    let (fw, fh) = (sdf::px(rect.w), sdf::px(rect.h));
    let (ox, oy) = (sdf::px(rect.x), sdf::px(rect.y));
    cv.shape(rect.outset(1), color, a, |x, y| {
        sdf::coverage(sdf::shield(
            sdf::center(x) - ox,
            sdf::center(y) - oy,
            fw,
            fh,
        ))
    });
}

/// A check mark in the middle of `r`, `per_mille`/1000 of its usual size.
fn check(cv: &mut Canvas<'_>, r: Rect, color: Color, per_mille: i32) {
    let f = Frame::new(r);
    let w = (f.len(95) / 1000 * per_mille + f.len(95) % 1000 * per_mille / 1000).max(ONE + ONE / 2);
    let k = |u: i32| 500 + (u - 500) * per_mille / 1000;
    cv.line(f.at(k(310), k(470)), f.at(k(450), k(610)), w, color, 255);
    cv.line(f.at(k(450), k(610)), f.at(k(700), k(340)), w, color, 255);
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

/// The Terminal's glyph: a prompt, a chevron and a cursor.
fn terminal(cv: &mut Canvas<'_>, r: Rect) {
    let f = Frame::new(r);
    let w = f.len(88).max(ONE + ONE / 3);
    cv.line(f.at(280, 340), f.at(450, 500), w, theme::GREEN, 255);
    cv.line(f.at(450, 500), f.at(280, 660), w, theme::GREEN, 255);
    cv.line(f.at(530, 690), f.at(740, 690), w, theme::TEXT_BRIGHT, 255);
}

/// The Task Manager's glyph: three bars.
fn bars(cv: &mut Canvas<'_>, r: Rect) {
    let s = r.w;
    let base = r.y + s * 78 / 100;
    let bar_w = (s * 14 / 100).max(2);
    for (i, (h, a)) in [(30, 215u8), (52, 255), (40, 235)].into_iter().enumerate() {
        let bh = s * h / 100;
        let bx = r.x + s * (24 + 22 * i as i32) / 100;
        cv.round_rect(
            Rect::new(bx, base - bh, bar_w, bh),
            bar_w / 2,
            theme::WHITE,
            a,
        );
    }
}

/// The About app's glyph: an "i".
fn info(cv: &mut Canvas<'_>, r: Rect) {
    let f = Frame::new(r);
    let w = f.len(120).max(ONE + ONE / 2);
    let (cx, cy) = f.at(500, 285);
    cv.disc(cx, cy, w * 6 / 10, theme::WHITE, 255);
    cv.line(f.at(500, 450), f.at(500, 735), w, theme::WHITE, 255);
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
