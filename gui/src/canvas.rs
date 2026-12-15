//! Drawing into a buffer of ordinary memory.
//!
//! A [`Canvas`] covers some rows of the screen (the desktop draws one band of
//! rows at a time) and clips every operation to a rectangle inside them. All
//! coordinates are screen coordinates. Whatever the arguments, no operation
//! touches a pixel outside the clip rectangle: every loop runs over the
//! intersection of its shape with the clip, which lies inside the buffer.

use crate::geom::{Point, Rect};
use crate::sdf;
use crate::theme::{Color, alpha, blend};

/// A clipped view of a pixel buffer (`0x00RRGGBB` per pixel).
pub struct Canvas<'a> {
    px: &'a mut [u32],
    stride: usize,
    origin: Point,
    clip: Rect,
}

impl<'a> Canvas<'a> {
    /// A canvas over `px`, whose rows are `stride` pixels apart and whose first
    /// pixel is the screen pixel `origin`. Drawing is clipped to `clip` (and to
    /// the buffer).
    #[must_use]
    pub fn new(px: &'a mut [u32], stride: usize, origin: Point, clip: Rect) -> Self {
        let rows = px.len().checked_div(stride).unwrap_or(0);
        let bounds = Rect::new(
            origin.x,
            origin.y,
            i32::try_from(stride).unwrap_or(i32::MAX),
            i32::try_from(rows).unwrap_or(i32::MAX),
        );
        Self {
            px,
            stride,
            origin,
            clip: clip.intersect(bounds),
        }
    }

    /// The rectangle drawing is clipped to.
    #[must_use]
    pub const fn clip(&self) -> Rect {
        self.clip
    }

    /// A canvas on the same pixels, clipped further to `r`.
    pub fn region(&mut self, r: Rect) -> Canvas<'_> {
        Canvas {
            px: self.px,
            stride: self.stride,
            origin: self.origin,
            clip: self.clip.intersect(r),
        }
    }

    /// The pixels `x0..x1` of row `y`, which must lie inside the clip.
    fn span(&mut self, y: i32, x0: i32, x1: i32) -> &mut [u32] {
        // The clip lies inside the buffer and the caller stays inside the
        // clip, so these differences are never negative.
        let row = (y - self.origin.y) as usize * self.stride;
        let a = row + (x0 - self.origin.x) as usize;
        let b = row + (x1 - self.origin.x) as usize;
        &mut self.px[a..b]
    }

    /// The pixels of row `y` from column `x0` up to `x1`, clipped, with the
    /// column of the first one (`None` if nothing of it is inside the clip).
    pub fn row(&mut self, y: i32, x0: i32, x1: i32) -> Option<(i32, &mut [u32])> {
        let r = Rect::from_edges(x0, y, x1, y.saturating_add(1)).intersect(self.clip);
        if r.is_empty() {
            return None;
        }
        Some((r.x, self.span(y, r.x, r.right())))
    }

    /// Fills `r` with `color`.
    pub fn fill(&mut self, r: Rect, color: Color) {
        let r = r.intersect(self.clip);
        for y in r.y..r.bottom() {
            self.span(y, r.x, r.right()).fill(color);
        }
    }

    /// Blends `color` over `r` with opacity `a` (0..=255).
    pub fn blend(&mut self, r: Rect, color: Color, a: u8) {
        let a = alpha(a);
        if a == 0 {
            return;
        }
        let r = r.intersect(self.clip);
        for y in r.y..r.bottom() {
            for p in self.span(y, r.x, r.right()) {
                *p = blend(*p, color, a);
            }
        }
    }

    /// Blends `color` over one pixel with opacity `a` (0..=256).
    #[inline]
    pub fn pixel(&mut self, x: i32, y: i32, color: Color, a: u32) {
        if a == 0 || !self.clip.contains(x, y) {
            return;
        }
        let i = (y - self.origin.y) as usize * self.stride + (x - self.origin.x) as usize;
        if let Some(p) = self.px.get_mut(i) {
            *p = blend(*p, color, a);
        }
    }

    /// Draws the 1-pixel outline of `r`.
    pub fn frame(&mut self, r: Rect, color: Color, a: u8) {
        if r.is_empty() {
            return;
        }
        self.blend(r.top_rows(1), color, a);
        self.blend(r.below(r.h - 1), color, a);
        let side = r.inset(0, 1);
        self.blend(Rect::new(side.x, side.y, 1, side.h), color, a);
        self.blend(
            Rect::new(side.right().saturating_sub(1), side.y, 1, side.h),
            color,
            a,
        );
    }

    /// Fills the rows of `r` with a vertical gradient from `top` to `bottom`.
    pub fn gradient(&mut self, r: Rect, top: Color, bottom: Color) {
        let c = r.intersect(self.clip);
        let h = i64::from(r.h.max(1));
        for y in c.y..c.bottom() {
            let t = (i64::from(y) - i64::from(r.y)) * 256 / h;
            let color = blend(top, bottom, t.clamp(0, 256) as u32);
            self.span(y, c.x, c.right()).fill(color);
        }
    }

    /// Covers `bbox` with `color`, each pixel as much as `coverage(x, y)`
    /// (0..=256) says, at opacity `a`.
    pub fn shape(
        &mut self,
        bbox: Rect,
        color: Color,
        a: u8,
        mut coverage: impl FnMut(i32, i32) -> u32,
    ) {
        let a = alpha(a);
        let r = bbox.intersect(self.clip);
        for y in r.y..r.bottom() {
            let x0 = r.x;
            for (x, p) in (x0..).zip(self.span(y, r.x, r.right()).iter_mut()) {
                let c = coverage(x, y).min(256) * a / 256;
                if c > 0 {
                    *p = blend(*p, color, c);
                }
            }
        }
    }

    /// Fills `r` with rounded corners of `radius` pixels (antialiased).
    pub fn round_rect(&mut self, r: Rect, radius: i32, color: Color, a: u8) {
        let radius = radius.clamp(0, r.w.min(r.h) / 2);
        if radius == 0 {
            if a == 255 {
                self.fill(r, color);
            } else {
                self.blend(r, color, a);
            }
            return;
        }
        // The middle rows are plain spans; only the corner rows need shading.
        let middle = r.inset(0, radius);
        if a == 255 {
            self.fill(middle, color);
        } else {
            self.blend(middle, color, a);
        }
        let inner = r.inset(radius, 0);
        for band in [r.top_rows(radius), r.below(r.h - radius)] {
            if a == 255 {
                self.fill(band.intersect(inner), color);
            } else {
                self.blend(band.intersect(inner), color, a);
            }
            let (l, t, rt, b, rad) = (
                sdf::px(r.x),
                sdf::px(r.y),
                sdf::px(r.right()),
                sdf::px(r.bottom()),
                sdf::px(radius),
            );
            for side in [
                Rect::new(r.x, band.y, radius, band.h),
                Rect::new(r.right().saturating_sub(radius), band.y, radius, band.h),
            ] {
                self.shape(side, color, a, |x, y| {
                    sdf::coverage(sdf::round_rect(
                        sdf::center(x),
                        sdf::center(y),
                        l,
                        t,
                        rt,
                        b,
                        rad,
                    ))
                });
            }
        }
    }

    /// Fills `r` with rounded corners of `radius` pixels, painted from `top`
    /// (colour and opacity 0..=255) in its first row to `bottom` in its last.
    /// A vertical gradient of colour and of opacity at once: a lit tile, a
    /// sheen fading away, a panel of glass.
    pub fn round_paint(&mut self, r: Rect, radius: i32, top: (Color, u8), bottom: (Color, u8)) {
        let area = r.intersect(self.clip);
        if area.is_empty() {
            return;
        }
        let radius = radius.clamp(0, r.w.min(r.h) / 2);
        let (l, t, rt, b, rad) = (
            sdf::px(r.x),
            sdf::px(r.y),
            sdf::px(r.right()),
            sdf::px(r.bottom()),
            sdf::px(radius),
        );
        let span_h = i64::from(r.h.max(2) - 1);
        let ((c0, a0), (c1, a1)) = (top, bottom);
        for y in area.y..area.bottom() {
            let f = (i64::from(y - r.y) * 256 / span_h).clamp(0, 256) as u32;
            let color = blend(c0, c1, f);
            let a = (u32::from(a0) * (256 - f) + u32::from(a1) * f) / 256;
            let a = alpha(a.min(255) as u8);
            if a == 0 {
                continue;
            }
            let corner = radius > 0 && (y < r.y + radius || y >= r.bottom() - radius);
            let row = self.span(y, area.x, area.right());
            for (x, p) in (area.x..).zip(row.iter_mut()) {
                let c = if corner && (x < r.x + radius || x >= r.right() - radius) {
                    let d = sdf::round_rect(sdf::center(x), sdf::center(y), l, t, rt, b, rad);
                    sdf::coverage(d) * a / 256
                } else {
                    a
                };
                if c > 0 {
                    *p = blend(*p, color, c);
                }
            }
        }
    }

    /// Draws a 1-pixel antialiased outline just inside the rounded rectangle `r`.
    pub fn round_frame(&mut self, r: Rect, radius: i32, color: Color, a: u8) {
        let radius = radius.clamp(0, r.w.min(r.h) / 2);
        if radius == 0 {
            self.frame(r, color, a);
            return;
        }
        // Straight edges.
        let across = r.inset(radius, 0);
        let down = r.inset(0, radius);
        self.blend(across.top_rows(1), color, a);
        self.blend(across.below(across.h - 1), color, a);
        self.blend(Rect::new(down.x, down.y, 1, down.h), color, a);
        self.blend(
            Rect::new(down.right().saturating_sub(1), down.y, 1, down.h),
            color,
            a,
        );
        // Corners: a ring of width one pixel along the outline.
        let (l, t, rt, b, rad) = (
            sdf::px(r.x),
            sdf::px(r.y),
            sdf::px(r.right()),
            sdf::px(r.bottom()),
            sdf::px(radius),
        );
        let (x1, y1) = (
            r.right().saturating_sub(radius),
            r.bottom().saturating_sub(radius),
        );
        for (cx, cy) in [(r.x, r.y), (x1, r.y), (r.x, y1), (x1, y1)] {
            self.shape(Rect::new(cx, cy, radius, radius), color, a, |x, y| {
                let d = sdf::round_rect(sdf::center(x), sdf::center(y), l, t, rt, b, rad);
                sdf::stroke(d + sdf::HALF, sdf::ONE)
            });
        }
    }

    /// A soft shadow under the rounded rectangle `r`: darkest at its edge,
    /// fading out over `blur` pixels, at most `strength` (0..=255) dark.
    pub fn shadow(&mut self, r: Rect, radius: i32, blur: i32, strength: u8) {
        self.drop_shadow(r, 0, radius, blur, strength);
    }

    /// The shadow of the rounded rectangle `r` (which the caller draws
    /// afterwards, over it), thrown `dy` pixels down.
    pub fn drop_shadow(&mut self, r: Rect, dy: i32, radius: i32, blur: i32, strength: u8) {
        let blur = blur.max(1);
        let cast = r.offset(0, dy);
        let area = cast.outset(blur).intersect(self.clip);
        if area.is_empty() {
            return;
        }
        let radius = radius.clamp(0, r.w.min(r.h) / 2);
        let (l, t, rt, b, rad) = (
            sdf::px(cast.x),
            sdf::px(cast.y),
            sdf::px(cast.right()),
            sdf::px(cast.bottom()),
            sdf::px(radius),
        );
        let range = i64::from(sdf::px(blur));
        let strength = i64::from(alpha(strength));
        // Inside the rectangle that casts it (away from the corners) the
        // shadow is hidden under it: skip those pixels.
        let hidden = [r.inset(0, radius), r.inset(radius, 0)];
        for y in area.y..area.bottom() {
            let mut x = area.x;
            while x < area.right() {
                if let Some(under) = hidden.iter().find(|h| h.contains(x, y)) {
                    x = under.right().min(area.right());
                    continue;
                }
                let d = sdf::round_rect(sdf::center(x), sdf::center(y), l, t, rt, b, rad);
                let d = i64::from(d.max(0));
                if d < range {
                    let f = (range - d) * 256 / range;
                    let a = (f * f / 256 * strength / 256) as u32;
                    self.pixel(x, y, 0, a);
                }
                x += 1;
            }
        }
    }

    /// Draws a line `width` pixels wide with round ends between two points
    /// given in fixed point ([`sdf::ONE`] per pixel).
    pub fn line(&mut self, a: (i32, i32), b: (i32, i32), width: i32, color: Color, alpha8: u8) {
        let pad = width.max(0) / sdf::ONE + 2;
        let bbox = Rect::from_edges(
            (a.0.min(b.0) / sdf::ONE).saturating_sub(pad),
            (a.1.min(b.1) / sdf::ONE).saturating_sub(pad),
            (a.0.max(b.0) / sdf::ONE).saturating_add(pad + 1),
            (a.1.max(b.1) / sdf::ONE).saturating_add(pad + 1),
        );
        self.shape(bbox, color, alpha8, |x, y| {
            let d = sdf::segment(sdf::center(x), sdf::center(y), a.0, a.1, b.0, b.1);
            sdf::coverage(d.saturating_sub(width / 2))
        });
    }

    /// The pixels a circle of radius `reach` around a fixed-point centre may touch.
    fn around(cx: i32, cy: i32, reach: i32) -> Rect {
        let reach = reach.max(0);
        Rect::from_edges(
            (cx.saturating_sub(reach) / sdf::ONE).saturating_sub(1),
            (cy.saturating_sub(reach) / sdf::ONE).saturating_sub(1),
            (cx.saturating_add(reach) / sdf::ONE).saturating_add(2),
            (cy.saturating_add(reach) / sdf::ONE).saturating_add(2),
        )
    }

    /// Fills a circle (antialiased); centre and radius in fixed point.
    pub fn disc(&mut self, cx: i32, cy: i32, r: i32, color: Color, a: u8) {
        self.shape(Self::around(cx, cy, r), color, a, |x, y| {
            sdf::coverage(sdf::circle(sdf::center(x), sdf::center(y), cx, cy, r))
        });
    }

    /// Draws a ring `width` wide centred on a circle (fixed point).
    pub fn ring(&mut self, cx: i32, cy: i32, r: i32, width: i32, color: Color, a: u8) {
        self.shape(
            Self::around(cx, cy, r.saturating_add(width)),
            color,
            a,
            |x, y| {
                sdf::stroke(
                    sdf::circle(sdf::center(x), sdf::center(y), cx, cy, r),
                    width,
                )
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec;

    /// A buffer with a fence of sentinel pixels around the part the canvas
    /// may use.
    fn check_no_escape(draw: impl Fn(&mut Canvas<'_>)) {
        const W: usize = 64;
        const SENTINEL: u32 = 0xdead_beef;
        let mut buf = vec![SENTINEL; W * 40];
        // The canvas sees rows 10..30 of the buffer as screen rows 100..120,
        // and may only draw in columns 8..56, rows 104..116.
        let (head, rest) = buf.split_at_mut(W * 10);
        let (mid, tail) = rest.split_at_mut(W * 20);
        for p in mid.iter_mut() {
            *p = 0;
        }
        let clip = Rect::new(8, 104, 48, 12);
        let mut cv = Canvas::new(mid, W, Point::new(0, 100), clip);
        draw(&mut cv);
        assert!(head.iter().chain(tail.iter()).all(|&p| p == SENTINEL));
        for (i, &p) in mid.iter().enumerate() {
            let (x, y) = ((i % W) as i32, (i / W) as i32 + 100);
            if !clip.contains(x, y) {
                assert_eq!(p, 0, "pixel {x},{y} outside the clip was drawn");
            }
        }
    }

    #[test]
    fn nothing_escapes_the_clip() {
        let v = [
            i32::MIN,
            i32::MIN / 2,
            -1000,
            -3,
            0,
            5,
            50,
            103,
            110,
            1000,
            i32::MAX / 2,
            i32::MAX,
        ];
        for &x in &v {
            for &y in &v {
                for &s in &v {
                    let r = Rect::new(x, y, s, s.saturating_add(7));
                    check_no_escape(|cv| {
                        cv.fill(r, 0xffffff);
                        cv.blend(r, 0xff0000, 128);
                        cv.frame(r, 0x00ff00, 255);
                        cv.gradient(r, 0x111111, 0xeeeeee);
                        cv.round_rect(r, 6, 0x123456, 255);
                        cv.round_rect(r, s, 0x123456, 100);
                        cv.round_frame(r, 8, 0x654321, 200);
                        cv.shadow(r, 8, 16, 120);
                        cv.pixel(x, y, 0xffffff, 256);
                        cv.line((x, y), (s, x), 512, 0xffffff, 255);
                        cv.disc(x, y, s, 0xffffff, 255);
                        cv.ring(x, y, s, 300, 0xffffff, 255);
                        let mut sub = cv.region(Rect::new(x, y, s, s));
                        sub.fill(Rect::new(-5, -5, 1000, 1000), 0x777777);
                    });
                }
            }
        }
    }

    #[test]
    fn fill_and_blend() {
        let mut buf = vec![0u32; 16 * 4];
        let mut cv = Canvas::new(&mut buf, 16, Point::new(0, 10), Rect::new(0, 0, 100, 100));
        assert_eq!(cv.clip(), Rect::new(0, 10, 16, 4));
        cv.fill(Rect::new(2, 11, 3, 2), 0x00ff_ffff);
        cv.blend(Rect::new(3, 12, 1, 1), 0, 128);
        assert_eq!(buf[16 + 2], 0x00ff_ffff);
        assert_eq!(buf[16 + 1], 0);
        assert_eq!(buf[2 * 16 + 3], 0x007e_7e7e);
    }
}
