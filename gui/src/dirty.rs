//! The parts of the screen that changed since they were last drawn.

use crate::geom::Rect;

/// How many separate rectangles are kept before they are merged.
const CAPACITY: usize = 16;

/// A small set of rectangles that need drawing.
#[derive(Clone, Copy, Debug)]
pub struct Dirty {
    rects: [Rect; CAPACITY],
    len: usize,
}

impl Dirty {
    /// Nothing to draw.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            rects: [Rect::EMPTY; CAPACITY],
            len: 0,
        }
    }

    /// The rectangles to draw; they lie inside the bounds they were added with.
    #[must_use]
    pub fn rects(&self) -> &[Rect] {
        &self.rects[..self.len]
    }

    /// `true` if nothing needs drawing.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Forgets everything (after drawing it).
    pub fn clear(&mut self) {
        self.len = 0;
    }

    /// Marks `r` (clipped to `bounds`) as changed.
    pub fn add(&mut self, r: Rect, bounds: Rect) {
        let mut r = r.intersect(bounds);
        if r.is_empty() {
            return;
        }
        // Absorb every rectangle that `r` overlaps cheaply; repeat, since the
        // union may now overlap others.
        loop {
            let mut merged = false;
            let mut i = 0;
            while i < self.len {
                let e = self.rects[i];
                if e.contains_rect(r) {
                    return;
                }
                let u = e.union(r);
                let cheap = u.area() <= (e.area() + r.area()) * 5 / 4;
                if r.contains_rect(e) || (e.intersects(r) && cheap) {
                    r = u;
                    self.len -= 1;
                    self.rects[i] = self.rects[self.len];
                    merged = true;
                } else {
                    i += 1;
                }
            }
            if !merged {
                break;
            }
        }
        if self.len < CAPACITY {
            self.rects[self.len] = r;
            self.len += 1;
            return;
        }
        // Full: grow the rectangle that grows least.
        let mut best = 0;
        let mut best_growth = i64::MAX;
        for (i, e) in self.rects.iter().enumerate() {
            let growth = e.union(r).area() - e.area();
            if growth < best_growth {
                best = i;
                best_growth = growth;
            }
        }
        self.rects[best] = self.rects[best].union(r);
    }
}

impl Default for Dirty {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCREEN: Rect = Rect::new(0, 0, 1000, 800);

    fn covered(d: &Dirty, x: i32, y: i32) -> bool {
        d.rects().iter().any(|r| r.contains(x, y))
    }

    #[test]
    fn merges_and_clips() {
        let mut d = Dirty::new();
        d.add(Rect::new(-50, -50, 100, 100), SCREEN);
        assert_eq!(d.rects(), &[Rect::new(0, 0, 50, 50)]);
        d.add(Rect::new(10, 10, 5, 5), SCREEN);
        assert_eq!(d.rects().len(), 1);
        d.add(Rect::new(500, 500, 10, 10), SCREEN);
        assert_eq!(d.rects().len(), 2);
        d.add(Rect::new(0, 0, 1000, 800), SCREEN);
        assert_eq!(d.rects(), &[SCREEN]);
        d.clear();
        assert!(d.is_empty());
        d.add(Rect::new(2000, 0, 10, 10), SCREEN);
        assert!(d.is_empty());
    }

    #[test]
    fn never_loses_an_area() {
        let mut d = Dirty::new();
        let mut added = std::vec::Vec::new();
        for i in 0..100 {
            let r = Rect::new((i * 37) % 900, (i * 53) % 700, 10 + i % 7, 12 + i % 5);
            d.add(r, SCREEN);
            added.push(r);
            assert!(d.rects().len() <= CAPACITY);
        }
        for r in added {
            assert!(covered(&d, r.x, r.y) && covered(&d, r.right() - 1, r.bottom() - 1));
        }
    }
}
