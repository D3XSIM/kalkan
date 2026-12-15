//! The wallpaper: a deep night with three soft lights (violet, blue and
//! cyan), Kalkan's shield as a glass emblem and the word KALKAN below it. Every
//! pixel is computed on the fly (there is no buffer to keep a picture in), with
//! integer arithmetic only.

use crate::canvas::Canvas;
use crate::font::{self, Style};
use crate::geom::Rect;
use crate::sdf::{self, ONE};
use crate::theme::{self, Color};

/// Colour at the top of the screen.
const TOP: Color = 0x0c1531;
/// Colour at the bottom.
const BOTTOM: Color = 0x060914;

/// A soft light: where it sits and how far it reaches (percent of the
/// screen's longer side, and of its width and height), its colour and how
/// strongly it shines (0..=256).
struct Light {
    x: i64,
    y: i64,
    reach: i64,
    color: Color,
    strength: i64,
}

/// The three lights.
const LIGHTS: [Light; 3] = [
    // Violet, high on the right.
    Light {
        x: 84,
        y: 6,
        reach: 52,
        color: 0x7a58ff,
        strength: 92,
    },
    // Blue, behind the emblem.
    Light {
        x: 50,
        y: 36,
        reach: 38,
        color: 0x2f62ff,
        strength: 58,
    },
    // Cyan, low on the left.
    Light {
        x: 6,
        y: 100,
        reach: 46,
        color: 0x14b8d0,
        strength: 66,
    },
];

/// A 4x4 ordered dither: the fraction each pixel adds before rounding down.
const BAYER: [[i32; 4]; 4] = [[0, 8, 2, 10], [12, 4, 14, 6], [3, 11, 1, 9], [15, 7, 13, 5]];

/// Where the emblem goes on a desktop of `area`.
struct Layout {
    shield: Rect,
    word: Rect,
    letter_h: i32,
    tagline_y: i32,
    centre_x: i32,
}

fn layout(area: Rect) -> Layout {
    let h = (area.h * 30 / 100).clamp(40, 600);
    let w = h * 5 / 6;
    let cx = area.center_x();
    let top = area.y + area.h * 18 / 100;
    let shield = Rect::new(cx - w / 2, top, w, h);
    let letter_h = (h * 11 / 100).max(10);
    let word_w = word_width(letter_h);
    let word = Rect::new(
        cx - word_w / 2,
        shield.bottom() + h * 14 / 100,
        word_w,
        letter_h,
    );
    Layout {
        shield,
        word,
        letter_h,
        tagline_y: word.bottom() + h * 9 / 100,
        centre_x: cx,
    }
}

/// Fills the part of `area` inside the canvas's clip with the wallpaper.
pub fn draw(cv: &mut Canvas<'_>, area: Rect) {
    let clip = cv.clip().intersect(area);
    if clip.is_empty() {
        return;
    }
    let l = layout(area);
    background(cv, area, clip);
    if l.shield.outset(40).intersects(clip) {
        emblem(cv, l.shield);
    }
    if l.word.outset(4).intersects(clip) {
        word(cv, l.word, l.letter_h);
    }
    let tagline = "A capability-based microkernel";
    let w = font::width(tagline, Style::Regular);
    let tag = Rect::new(l.centre_x - w / 2, l.tagline_y, w, 16);
    if tag.intersects(clip) && area.h >= 360 {
        font::draw(cv, tag.x, tag.y, tagline, theme::TEXT_DIM, Style::Regular);
    }
}

/// A light as the integers the per-pixel loop needs.
struct Lamp {
    x: i64,
    y: i64,
    r2: i64,
    /// `1 / r2` as a 32-bit fraction, so a light needs no division per pixel.
    inv: i64,
    color: [i64; 3],
    strength: i64,
}

fn background(cv: &mut Canvas<'_>, area: Rect, clip: Rect) {
    let h = i64::from(area.h.max(1));
    let reach = i64::from(area.w.max(area.h));
    let lamps: [Lamp; 3] = core::array::from_fn(|i| {
        let l = &LIGHTS[i];
        let r = reach * l.reach / 100;
        let r2 = (r * r).max(1);
        Lamp {
            x: i64::from(area.x) + i64::from(area.w) * l.x / 100,
            y: i64::from(area.y) + h * l.y / 100,
            r2,
            inv: (1i64 << 32) / r2,
            color: channels(l.color),
            strength: l.strength,
        }
    });
    let (top, bottom) = (channels(TOP), channels(BOTTOM));
    for y in clip.y..clip.bottom() {
        let t = (i64::from(y - area.y) * 256 / h).clamp(0, 256);
        // Each channel in 8.8 fixed point.
        let base: [i64; 3] = core::array::from_fn(|i| top[i] * (256 - t) + bottom[i] * t);
        let dy2: [i64; 3] = core::array::from_fn(|i| {
            let dy = i64::from(y) - lamps[i].y;
            dy * dy
        });
        let dither = &BAYER[(y & 3) as usize];
        let Some((x0, row)) = cv.row(y, clip.x, clip.right()) else {
            continue;
        };
        for (x, p) in (x0..).zip(row.iter_mut()) {
            let mut c = base;
            for (lamp, dy2) in lamps.iter().zip(dy2) {
                let dx = i64::from(x) - lamp.x;
                let d2 = dx * dx + dy2;
                if d2 >= lamp.r2 {
                    continue;
                }
                let g = ((lamp.r2 - d2) * lamp.inv) >> 24; // 0..=256
                let g = (g * g) >> 8;
                let k = g * lamp.strength / 256;
                for (c, l) in c.iter_mut().zip(lamp.color) {
                    *c += l * k;
                }
            }
            let d = i64::from(dither[(x & 3) as usize]) * 16 + 8;
            let out: [u32; 3] = core::array::from_fn(|i| ((c[i] + d) >> 8).clamp(0, 255) as u32);
            *p = out[0] << 16 | out[1] << 8 | out[2];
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

/// The emblem: a shield of glass, lit along its rim from blue to violet, with
/// a halo around it and a ridge down the middle.
fn emblem(cv: &mut Canvas<'_>, s: Rect) {
    let (ox, oy, w, h) = (sdf::px(s.x), sdf::px(s.y), sdf::px(s.w), sdf::px(s.h));
    let mid = s.center_x();
    let rim = (s.h / 110).max(1) * ONE + ONE / 2;
    let inset = sdf::px((s.w / 11).max(3));
    let halo = sdf::px((s.h / 5).max(8));
    let bbox = s.outset(s.h / 5 + 2).intersect(cv.clip());
    for y in bbox.y..bbox.bottom() {
        let Some((x0, row)) = cv.row(y, bbox.x, bbox.right()) else {
            continue;
        };
        let py = sdf::center(y) - oy;
        let t = ((y - s.y) * 256 / s.h.max(1)).clamp(0, 256) as u32;
        // The ridge fades out towards the point.
        let ridge = 70 - t * 60 / 256;
        for (x, p) in (x0..).zip(row.iter_mut()) {
            let d = sdf::shield(sdf::center(x) - ox, py, w, h);
            if d >= halo {
                continue;
            }
            if d >= ONE {
                // Outside: a halo that fades away over a fifth of the height.
                let f = (halo - d) * 256 / halo;
                let a = (f * f / 256) as u32 * 26 / 256;
                *p = theme::blend(*p, theme::BLUE, a);
                continue;
            }
            // The body: glass, brighter near the top.
            let level = 30 - t * 22 / 256;
            let mut c = theme::blend(*p, theme::WHITE, sdf::coverage(d) * level / 256);
            // The rim runs from blue at the top to violet at the point.
            let across = (((x - s.x) * 256 / s.w.max(1)) as u32).min(256);
            let tone = theme::mix(theme::BLUE, theme::VIOLET, (t + across) / 2);
            let edge = sdf::stroke(d + rim / 2, rim) * 150 / 256;
            if edge > 0 {
                c = theme::blend(c, tone, edge);
            }
            let line = sdf::stroke(d + inset, ONE) * 50 / 256;
            if line > 0 {
                c = theme::blend(c, tone, line);
            }
            if x == mid && d < -inset {
                c = theme::blend(c, theme::WHITE, ridge);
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
