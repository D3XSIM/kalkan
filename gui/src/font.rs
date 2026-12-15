//! Text: the 8x16 bitmap font, set monospaced (the terminal) or proportionally
//! (everything else), regular or bold, and smoothly enlarged for headings.

use crate::canvas::Canvas;
use crate::font_data::GLYPHS;
use crate::geom::Rect;
use crate::sdf;
use crate::theme::Color;

/// Width of a character cell.
pub const CELL_W: i32 = 8;
/// Height of a character cell (and of a line of text).
pub const CELL_H: i32 = 16;

/// How text is set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Style {
    /// Every character in an 8-pixel cell.
    Mono,
    /// Characters as wide as their ink, one pixel apart.
    Regular,
    /// Like `Regular`, with every stroke doubled.
    Bold,
}

/// The bitmap of character `c` (anything outside printable ASCII shows as `?`).
#[must_use]
pub fn glyph(c: u8) -> &'static [u8; 16] {
    let i = if (b' '..=b'~').contains(&c) {
        c - b' '
    } else {
        b'?' - b' '
    };
    &GLYPHS[usize::from(i)]
}

/// The first and last inked column of every glyph (`(8, 0)` if it has none).
static INK: [(u8, u8); 95] = ink(&GLYPHS);

const fn ink(glyphs: &[[u8; 16]; 95]) -> [(u8, u8); 95] {
    let mut out = [(8u8, 0u8); 95];
    let mut g = 0;
    while g < 95 {
        let mut bits = 0u8;
        let mut row = 0;
        while row < 16 {
            bits |= glyphs[g][row];
            row += 1;
        }
        if bits != 0 {
            out[g] = (bits.leading_zeros() as u8, 7 - bits.trailing_zeros() as u8);
        }
        g += 1;
    }
    out
}

/// Width of a space in proportional text.
const SPACE: i32 = 4;

/// Where the glyph of `c` starts in its cell and how far the pen moves after it.
fn metrics(c: u8, style: Style) -> (i32, i32) {
    match style {
        Style::Mono => (0, CELL_W),
        Style::Regular | Style::Bold => {
            let bold = i32::from(style == Style::Bold);
            if c == b' ' {
                return (0, SPACE + bold);
            }
            let (first, last) = INK[usize::from(glyph_index(c))];
            if first > last {
                return (0, SPACE + bold);
            }
            let width = i32::from(last) - i32::from(first) + 1;
            (i32::from(first), width + 1 + bold)
        }
    }
}

fn glyph_index(c: u8) -> u8 {
    if (b' '..=b'~').contains(&c) {
        c - b' '
    } else {
        b'?' - b' '
    }
}

/// Width of `text` set in `style`.
#[must_use]
pub fn width(text: &str, style: Style) -> i32 {
    text.bytes()
        .map(|c| metrics(c, style).1)
        .fold(0i32, i32::saturating_add)
}

/// The longest prefix of `text` (in bytes) that fits in `max` pixels.
#[must_use]
pub fn fit(text: &str, style: Style, max: i32) -> usize {
    let mut w = 0i32;
    for (i, c) in text.bytes().enumerate() {
        w = w.saturating_add(metrics(c, style).1);
        if w > max {
            return i;
        }
    }
    text.len()
}

/// Draws `text` with its cell's top left corner at `(x, y)`; returns the
/// column after the last character.
pub fn draw(cv: &mut Canvas<'_>, x: i32, y: i32, text: &str, color: Color, style: Style) -> i32 {
    let clip = cv.clip();
    let mut pen = x;
    let rows = Rect::new(i32::MIN / 2, y, i32::MAX, CELL_H).intersect(clip);
    for c in text.bytes() {
        let (first, advance) = metrics(c, style);
        let left = pen.saturating_sub(first);
        pen = pen.saturating_add(advance);
        if c == b' ' || left >= clip.right() || left.saturating_add(CELL_W + 1) <= clip.x {
            continue;
        }
        if rows.is_empty() {
            continue;
        }
        let bitmap = glyph(c);
        for py in rows.y..rows.bottom() {
            let mut bits = u16::from(bitmap[(py - y) as usize]) << 1;
            if style == Style::Bold {
                bits |= bits >> 1;
            }
            // Bit 8 is column 0, bit 0 is column 8 (the bold overhang).
            while bits != 0 {
                let col = 15 - bits.leading_zeros() as i32;
                bits &= !(1 << col);
                let px = left.saturating_add(8 - col);
                cv.pixel(px, py, color, 256);
            }
        }
    }
    pen
}

/// Draws `text` centred horizontally in `r` and vertically on its middle row.
pub fn draw_centered(cv: &mut Canvas<'_>, r: Rect, text: &str, color: Color, style: Style) {
    let w = width(text, style);
    let x = r.x.saturating_add((r.w - w) / 2);
    let y = r.y.saturating_add((r.h - CELL_H) / 2);
    draw(cv, x, y, text, color, style);
}

/// Draws as much of `text` as fits in `max` pixels, ending with `...` if it
/// had to be shortened.
pub fn draw_fitted(
    cv: &mut Canvas<'_>,
    x: i32,
    y: i32,
    text: &str,
    max: i32,
    color: Color,
    style: Style,
) -> i32 {
    if width(text, style) <= max {
        return draw(cv, x, y, text, color, style);
    }
    let dots = width("...", style);
    let n = fit(text, style, max.saturating_sub(dots));
    let pen = draw(
        cv,
        x,
        y,
        text.get(..n).unwrap_or("").trim_end(),
        color,
        style,
    );
    draw(cv, pen, y, "...", color, style)
}

/// Width of `text` enlarged `scale` times by [`draw_large`].
#[must_use]
pub fn large_width(text: &str, scale: i32, style: Style) -> i32 {
    width(text, style).saturating_mul(scale)
}

/// Draws `text` enlarged `scale` times (2 to 6) with smoothed outlines: the
/// glyph bitmaps are sampled between their pixels and the samples turned into
/// antialiased edges.
pub fn draw_large(
    cv: &mut Canvas<'_>,
    x: i32,
    y: i32,
    text: &str,
    scale: i32,
    color: Color,
    style: Style,
) -> i32 {
    let s = scale.clamp(2, 6);
    let clip = cv.clip();
    let mut pen = x;
    for c in text.bytes() {
        let (first, advance) = metrics(c, style);
        let left = pen.saturating_sub(first.saturating_mul(s));
        pen = pen.saturating_add(advance.saturating_mul(s));
        if c == b' ' {
            continue;
        }
        let cell = Rect::new(left.saturating_sub(s), y, (CELL_W + 2) * s, CELL_H * s);
        if !cell.intersects(clip) {
            continue;
        }
        let bitmap = glyph(c);
        let bold = style == Style::Bold;
        // Ink of source pixel (column, row), with the bold overhang.
        let ink = |col: i32, row: i32| -> i32 {
            if !(0..16).contains(&row) || !(0..9).contains(&col) {
                return 0;
            }
            let bits = u16::from(bitmap[row as usize]) << 1;
            let bits = if bold { bits | bits >> 1 } else { bits };
            i32::from(bits >> (8 - col) & 1)
        };
        cv.shape(cell, color, 255, |px, py| {
            // The pixel's centre in source pixels, in fixed point.
            let fx = (sdf::center(px - left)) / s - sdf::HALF;
            let fy = (sdf::center(py - y)) / s - sdf::HALF;
            let (cx, cy) = (fx.div_euclid(sdf::ONE), fy.div_euclid(sdf::ONE));
            let (tx, ty) = (fx.rem_euclid(sdf::ONE), fy.rem_euclid(sdf::ONE));
            let top = ink(cx, cy) * (sdf::ONE - tx) + ink(cx + 1, cy) * tx;
            let bottom = ink(cx, cy + 1) * (sdf::ONE - tx) + ink(cx + 1, cy + 1) * tx;
            let v = (top * (sdf::ONE - ty) + bottom * ty) / sdf::ONE;
            // Sharpen around the half-way level into a crisp, smooth edge.
            ((v - 96) * 256 / 80).clamp(0, 256) as u32
        });
    }
    pen
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_printable_character_has_a_glyph() {
        for c in b'!'..=b'~' {
            let g = glyph(c);
            assert!(g.iter().any(|&row| row != 0), "{} has no ink", c as char);
        }
        assert!(glyph(b' ').iter().all(|&row| row == 0));
        // Distinct characters look distinct.
        for a in b' '..=b'~' {
            for b in a + 1..=b'~' {
                assert_ne!(
                    glyph(a),
                    glyph(b),
                    "{} and {} look the same",
                    a as char,
                    b as char
                );
            }
        }
        assert_eq!(glyph(0x07), glyph(b'?'));
        assert_eq!(glyph(0xc3), glyph(b'?'));
    }

    #[test]
    fn widths() {
        assert_eq!(width("abc", Style::Mono), 24);
        assert!(width("ill", Style::Regular) < width("mmm", Style::Regular));
        assert!(width("Kalkan", Style::Bold) > width("Kalkan", Style::Regular));
        assert_eq!(fit("abcdef", Style::Mono, 20), 2);
        assert_eq!(fit("abc", Style::Mono, 100), 3);
    }
}
