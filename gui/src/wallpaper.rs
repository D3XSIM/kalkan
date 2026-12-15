//! The wallpaper: a calm, dithered gradient with a soft glow, Kalkan's shield
//! as a large, faint emblem and the word KALKAN below it. Every pixel is
//! computed on the fly (there is no buffer to keep a picture in), with
//! integer arithmetic only.

use crate::canvas::Canvas;
use crate::geom::Rect;
use crate::sdf::{self, ONE};
use crate::theme::{self, Color};

/// Colour at the top of the screen.
const TOP: Color = 0x10203a;
/// Colour at the bottom.
const BOTTOM: Color = 0x080b11;
/// Colour of the glow behind the emblem.
const GLOW: Color = 0x2a6fdb;

/// A 4x4 ordered dither: the fraction each pixel adds before rounding down.
const BAYER: [[i32; 4]; 4] = [[0, 8, 2, 10], [12, 4, 14, 6], [3, 11, 1, 9], [15, 7, 13, 5]];

/// Where the emblem goes on a desktop of `area`.
struct Layout {
    shield: Rect,
    glow_x: i64,
    glow_y: i64,
    glow_r2: i64,
    word: Rect,
    letter_h: i32,
}

fn layout(area: Rect) -> Layout {
    let h = (area.h * 30 / 100).clamp(40, 600);
    let w = h * 5 / 6;
    let cx = area.center_x();
    let top = area.y + area.h * 20 / 100;
    let shield = Rect::new(cx - w / 2, top, w, h);
    let letter_h = (h * 13 / 100).max(10);
    let word_w = word_width(letter_h);
    let word = Rect::new(
        cx - word_w / 2,
        shield.bottom() + h * 16 / 100,
        word_w,
        letter_h,
    );
    let r = i64::from(area.w.max(area.h)) * 55 / 100;
    Layout {
        shield,
        glow_x: i64::from(cx),
        glow_y: i64::from(shield.center_y()),
        glow_r2: (r * r).max(1),
        word,
        letter_h,
    }
}

/// Fills the part of `area` inside the canvas's clip with the wallpaper.
pub fn draw(cv: &mut Canvas<'_>, area: Rect) {
    let clip = cv.clip().intersect(area);
    if clip.is_empty() {
        return;
    }
    let l = layout(area);
    background(cv, area, clip, &l);
    if l.shield.outset(4).intersects(clip) {
        emblem(cv, l.shield);
    }
    if l.word.outset(4).intersects(clip) {
        word(cv, l.word, l.letter_h);
    }
}

fn background(cv: &mut Canvas<'_>, area: Rect, clip: Rect, l: &Layout) {
    let h = i64::from(area.h.max(1));
    // 1 / r^2 as a 32-bit fraction, so the glow needs no division per pixel.
    let inv = (1i64 << 32) / l.glow_r2;
    let (top, bottom, glow) = (channels(TOP), channels(BOTTOM), channels(GLOW));
    for y in clip.y..clip.bottom() {
        let t = (i64::from(y - area.y) * 256 / h).clamp(0, 256);
        // Each channel in 8.8 fixed point.
        let base: [i64; 3] = core::array::from_fn(|i| top[i] * (256 - t) + bottom[i] * t);
        let dy = i64::from(y) - l.glow_y;
        let dy2 = dy * dy;
        let dither = &BAYER[(y & 3) as usize];
        let Some((x0, row)) = cv.row(y, clip.x, clip.right()) else {
            continue;
        };
        for (x, p) in (x0..).zip(row.iter_mut()) {
            let dx = i64::from(x) - l.glow_x;
            let d2 = dx * dx + dy2;
            let g = if d2 < l.glow_r2 {
                let g = ((l.glow_r2 - d2) * inv) >> 24; // 0..=256
                (g * g) >> 8
            } else {
                0
            };
            let d = i64::from(dither[(x & 3) as usize]) * 16 + 8;
            let c: [u32; 3] = core::array::from_fn(|i| {
                let v = base[i] + glow[i] * g * 40 / 256 + d;
                (v >> 8).clamp(0, 255) as u32
            });
            *p = c[0] << 16 | c[1] << 8 | c[2];
        }
    }
}

fn channels(c: Color) -> [i64; 3] {
    [
        i64::from(theme::red(c)),
        i64::from(theme::green(c)),
        i64::from(theme::blue(c)),
    ]
}

fn emblem(cv: &mut Canvas<'_>, s: Rect) {
    let (ox, oy, w, h) = (sdf::px(s.x), sdf::px(s.y), sdf::px(s.w), sdf::px(s.h));
    let mid = s.center_x();
    // The rim along the edge, and an inner line a tenth of the width inside.
    let rim = (s.h / 90).max(1) * ONE + ONE / 2;
    let inset = sdf::px((s.w / 10).max(3));
    let bbox = s.outset(2).intersect(cv.clip());
    for y in bbox.y..bbox.bottom() {
        let Some((x0, row)) = cv.row(y, bbox.x, bbox.right()) else {
            continue;
        };
        let py = sdf::center(y) - oy;
        // The ridge fades out towards the point.
        let t = ((y - s.y) * 256 / s.h.max(1)).clamp(0, 256) as u32;
        let ridge = 48 - t * 40 / 256;
        for (x, p) in (x0..).zip(row.iter_mut()) {
            let d = sdf::shield(sdf::center(x) - ox, py, w, h);
            if d >= ONE {
                continue;
            }
            // The body: a faint fill, lighter left of the ridge.
            let level = if x < mid { 14 } else { 7 };
            let mut c = theme::blend(*p, theme::WHITE, sdf::coverage(d) * level / 256);
            let edge = sdf::stroke(d + rim / 2, rim) * 80 / 256;
            if edge > 0 {
                c = theme::blend(c, theme::BLUE, edge);
            }
            let line = sdf::stroke(d + inset, ONE) * 45 / 256;
            if line > 0 {
                c = theme::blend(c, theme::BLUE, line);
            }
            if x == mid && d < -inset {
                c = theme::blend(c, theme::BLUE, ridge);
            }
            *p = c;
        }
    }
}

/// A stroke of a letter: from one point to another, in a box 1000 units tall.
type Stroke = ((i32, i32), (i32, i32));

/// Letters of the word, as strokes.
const K: &[Stroke] = &[
    ((0, 0), (0, 1000)),
    ((560, 0), (40, 560)),
    ((200, 390), (600, 1000)),
];
const A: &[Stroke] = &[
    ((0, 1000), (320, 0)),
    ((320, 0), (640, 1000)),
    ((110, 680), (530, 680)),
];
const L: &[Stroke] = &[((0, 0), (0, 1000)), ((0, 1000), (520, 1000))];
const N: &[Stroke] = &[
    ((0, 1000), (0, 0)),
    ((0, 0), (600, 1000)),
    ((600, 1000), (600, 0)),
];
/// The letters of KALKAN with their widths.
const WORD: [(&[Stroke], i32); 6] = [(K, 600), (A, 640), (L, 520), (K, 600), (A, 640), (N, 600)];
/// Space between letters, in the same units.
const TRACKING: i32 = 420;
/// Stroke width, in the same units.
const STROKE: i32 = 105;

fn word_width(letter_h: i32) -> i32 {
    let units: i32 = WORD.iter().map(|(_, w)| w + TRACKING).sum::<i32>() - TRACKING;
    (i64::from(units) * i64::from(letter_h) / 1000) as i32
}

fn word(cv: &mut Canvas<'_>, r: Rect, letter_h: i32) {
    let scale = |u: i32| (i64::from(u) * i64::from(sdf::px(letter_h)) / 1000) as i32;
    let mut pen = sdf::px(r.x);
    let top = sdf::px(r.y);
    let half = scale(STROKE) / 2;
    for (strokes, w) in WORD {
        let x0 = pen;
        let bbox = Rect::new(x0 / ONE - 2, r.y - 2, scale(w) / ONE + 5, r.h + 5);
        cv.shape(bbox, theme::TEXT, 255, |x, y| {
            let (px, py) = (sdf::center(x), sdf::center(y));
            let mut d = i32::MAX;
            for &((ax, ay), (bx, by)) in strokes {
                let s = sdf::segment(
                    px,
                    py,
                    x0 + scale(ax),
                    top + scale(ay),
                    x0 + scale(bx),
                    top + scale(by),
                );
                d = d.min(s);
            }
            sdf::coverage(d - half) * 70 / 256
        });
        pen += scale(w + TRACKING);
    }
}
