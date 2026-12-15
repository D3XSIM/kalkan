//! Text: smooth, antialiased type set monospaced (the terminal) or
//! proportionally (everything else), regular or bold, and in two larger sizes
//! for headings.
//!
//! The glyphs are bitmaps of coverage baked from Roboto and Roboto Mono (see
//! `fontdata/NOTICE`): there is no heap and no file system to rasterise
//! outlines with. The pen moves in sixteenths of a pixel, so a line of text is
//! as long as its font says it is and not as long as its rounded letters.

use crate::canvas::Canvas;
use crate::fontdata::{self, Face, Glyph};
use crate::geom::Rect;
use crate::theme::{Color, alpha, blend};

/// Width of a character cell (the terminal's grid).
pub const CELL_W: i32 = 8;
/// Height of a character cell (and of a line of text).
pub const CELL_H: i32 = 16;

/// How text is set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Style {
    /// Every character in an 8-pixel cell.
    Mono,
    /// Characters as wide as the font makes them.
    Regular,
    /// Like `Regular`, in a heavier weight.
    Bold,
}

/// The face `style` is set in at `scale` (1 is body text; 2 and 3 are headings).
fn face(style: Style, scale: i32) -> &'static Face {
    match scale {
        ..=1 => match style {
            Style::Mono => &fontdata::MONO,
            Style::Regular => &fontdata::UI,
            Style::Bold => &fontdata::UI_BOLD,
        },
        2 => &fontdata::DISPLAY2,
        _ => &fontdata::DISPLAY3,
    }
}

/// The glyph of `c` (anything outside printable ASCII is a `?`).
fn glyph(face: &Face, c: u8) -> &Glyph {
    let i = if (b' '..=b'~').contains(&c) {
        c - b' '
    } else {
        b'?' - b' '
    };
    &face.glyphs[usize::from(i)]
}

/// Sixteenths of a pixel to whole pixels, rounding up.
const fn ceil16(v: i32) -> i32 {
    v.saturating_add(15) >> 4
}

/// Width of `text` set in `style`.
#[must_use]
pub fn width(text: &str, style: Style) -> i32 {
    advance(text, face(style, 1))
}

fn advance(text: &str, face: &Face) -> i32 {
    let sum = text.bytes().fold(0i32, |sum, c| {
        sum.saturating_add(i32::from(glyph(face, c).advance))
    });
    ceil16(sum)
}

/// The longest prefix of `text` (in bytes) that fits in `max` pixels.
#[must_use]
pub fn fit(text: &str, style: Style, max: i32) -> usize {
    let face = face(style, 1);
    let mut pen = 0i32;
    for (i, c) in text.bytes().enumerate() {
        pen = pen.saturating_add(i32::from(glyph(face, c).advance));
        if ceil16(pen) > max {
            return i;
        }
    }
    text.len()
}

/// Draws `text` with its cell's top left corner at `(x, y)`; returns the
/// column after the last character.
pub fn draw(cv: &mut Canvas<'_>, x: i32, y: i32, text: &str, color: Color, style: Style) -> i32 {
    set(cv, face(style, 1), x, y, text, color)
}

/// Draws `text` in `face` with the top left corner of its line at `(x, y)`.
fn set(cv: &mut Canvas<'_>, face: &Face, x: i32, y: i32, text: &str, color: Color) -> i32 {
    let clip = cv.clip();
    let baseline = y.saturating_add(face.baseline);
    // A line is never taller than 64 rows around its baseline; one that lies
    // outside the clip draws nothing, but its pen still moves.
    let in_rows =
        baseline.saturating_add(64) > clip.y && baseline.saturating_sub(64) < clip.bottom();
    let mut pen = x.saturating_mul(16);
    for c in text.bytes() {
        let g = glyph(face, c);
        let at = (pen.saturating_add(8) >> 4).saturating_add(i32::from(g.left));
        pen = pen.saturating_add(i32::from(g.advance));
        if g.w == 0 || !in_rows {
            continue;
        }
        let (w, h) = (i32::from(g.w), i32::from(g.h));
        if at >= clip.right() || at.saturating_add(w) <= clip.x {
            continue;
        }
        let top = baseline.saturating_sub(i32::from(g.top));
        let first = top.max(clip.y);
        let last = top.saturating_add(h).min(clip.bottom());
        for py in first..last {
            let line = g.at as usize + (py - top) as usize * usize::from(g.w);
            let Some(coverage) = face.coverage.get(line..line + usize::from(g.w)) else {
                continue;
            };
            let Some((x0, row)) = cv.row(py, at, at + w) else {
                continue;
            };
            let skip = (x0 - at) as usize;
            for (p, &cov) in row.iter_mut().zip(coverage.iter().skip(skip)) {
                if cov != 0 {
                    *p = blend(*p, color, alpha(cov));
                }
            }
        }
    }
    ceil16(pen)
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

/// Width of `text` set at `scale` by [`draw_large`].
#[must_use]
pub fn large_width(text: &str, scale: i32, _style: Style) -> i32 {
    advance(text, face(Style::Bold, scale.clamp(2, 3)))
}

/// Draws `text` as a heading: `scale` 2 is 28 pixels high, 3 is 42 (the
/// line is `16 * scale` pixels high, like the lines of body text before it).
pub fn draw_large(
    cv: &mut Canvas<'_>,
    x: i32,
    y: i32,
    text: &str,
    scale: i32,
    color: Color,
    _style: Style,
) -> i32 {
    set(cv, face(Style::Bold, scale.clamp(2, 3)), x, y, text, color)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_printable_character_has_a_glyph() {
        for style in [Style::Regular, Style::Bold, Style::Mono] {
            let face = face(style, 1);
            for c in b'!'..=b'~' {
                let g = glyph(face, c);
                assert!(g.w > 0 && g.h > 0, "{} has no ink", c as char);
                let end = g.at as usize + usize::from(g.w) * usize::from(g.h);
                let ink = &face.coverage[g.at as usize..end];
                assert!(ink.iter().any(|&v| v > 128), "{} is too faint", c as char);
            }
            assert_eq!(glyph(face, b' ').w, 0);
        }
        // Anything else is a question mark.
        let face = face(Style::Regular, 1);
        assert_eq!(glyph(face, 0x07).at, glyph(face, b'?').at);
        assert_eq!(glyph(face, 0xc3).at, glyph(face, b'?').at);
    }

    #[test]
    fn every_glyph_lies_inside_its_coverage() {
        for face in [
            &fontdata::UI,
            &fontdata::UI_BOLD,
            &fontdata::MONO,
            &fontdata::DISPLAY2,
            &fontdata::DISPLAY3,
        ] {
            for g in &face.glyphs {
                let end = g.at as usize + usize::from(g.w) * usize::from(g.h);
                assert!(end <= face.coverage.len());
            }
        }
    }

    #[test]
    fn widths() {
        assert_eq!(width("abc", Style::Mono), 24);
        assert!(width("ill", Style::Regular) < width("mmm", Style::Regular));
        // The weights set about alike: switching one for the other keeps layouts.
        let (regular, bold) = (
            width("Kalkan Security", Style::Regular),
            width("Kalkan Security", Style::Bold),
        );
        assert!((regular - bold).abs() * 10 < regular, "{regular} vs {bold}");
        assert_eq!(fit("abcdef", Style::Mono, 20), 2);
        assert_eq!(fit("abc", Style::Mono, 100), 3);
        assert!(large_width("Kalkan", 3, Style::Bold) > large_width("Kalkan", 2, Style::Bold));
    }

    #[test]
    fn the_monospace_face_has_an_eight_pixel_cell() {
        for g in &fontdata::MONO.glyphs {
            assert_eq!(i32::from(g.advance), CELL_W * 16);
        }
    }
}
