//! Integer geometry. Every operation saturates, so no rectangle — however
//! large, small or negative its coordinates — can overflow a computation.

/// A point in screen coordinates.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Point {
    /// Column.
    pub x: i32,
    /// Row.
    pub y: i32,
}

impl Point {
    /// A point.
    #[must_use]
    pub const fn new(x: i32, y: i32) -> Self {
        Self { x, y }
    }
}

/// A rectangle: `w` columns from `x`, `h` rows from `y`. A negative size counts
/// as empty.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rect {
    /// Left column.
    pub x: i32,
    /// Top row.
    pub y: i32,
    /// Width.
    pub w: i32,
    /// Height.
    pub h: i32,
}

impl Rect {
    /// The empty rectangle at the origin.
    pub const EMPTY: Self = Self::new(0, 0, 0, 0);

    /// A rectangle; negative sizes become 0.
    #[must_use]
    pub const fn new(x: i32, y: i32, w: i32, h: i32) -> Self {
        Self {
            x,
            y,
            w: if w < 0 { 0 } else { w },
            h: if h < 0 { 0 } else { h },
        }
    }

    /// The rectangle between two edges (`right` and `bottom` exclusive).
    #[must_use]
    pub const fn from_edges(left: i32, top: i32, right: i32, bottom: i32) -> Self {
        Self::new(
            left,
            top,
            right.saturating_sub(left),
            bottom.saturating_sub(top),
        )
    }

    /// One past the last column.
    #[must_use]
    pub const fn right(self) -> i32 {
        self.x.saturating_add(self.w)
    }

    /// One past the last row.
    #[must_use]
    pub const fn bottom(self) -> i32 {
        self.y.saturating_add(self.h)
    }

    /// `true` if the rectangle contains no pixel.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.w <= 0 || self.h <= 0
    }

    /// `true` if the pixel `(x, y)` lies inside.
    #[must_use]
    pub const fn contains(self, x: i32, y: i32) -> bool {
        x >= self.x && x < self.right() && y >= self.y && y < self.bottom()
    }

    /// `true` if the point lies inside.
    #[must_use]
    pub const fn contains_point(self, p: Point) -> bool {
        self.contains(p.x, p.y)
    }

    /// `true` if every pixel of `other` lies inside (an empty `other` always does).
    #[must_use]
    pub const fn contains_rect(self, other: Self) -> bool {
        other.is_empty()
            || (other.x >= self.x
                && other.y >= self.y
                && other.right() <= self.right()
                && other.bottom() <= self.bottom())
    }

    /// The pixels both rectangles contain (empty if none).
    #[must_use]
    pub const fn intersect(self, other: Self) -> Self {
        let left = if self.x > other.x { self.x } else { other.x };
        let top = if self.y > other.y { self.y } else { other.y };
        let right = if self.right() < other.right() {
            self.right()
        } else {
            other.right()
        };
        let bottom = if self.bottom() < other.bottom() {
            self.bottom()
        } else {
            other.bottom()
        };
        if right <= left || bottom <= top {
            Self::EMPTY
        } else {
            Self::from_edges(left, top, right, bottom)
        }
    }

    /// `true` if the rectangles share at least one pixel.
    #[must_use]
    pub const fn intersects(self, other: Self) -> bool {
        !self.intersect(other).is_empty()
    }

    /// The smallest rectangle containing both (empty rectangles are ignored).
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        if self.is_empty() {
            return other;
        }
        if other.is_empty() {
            return self;
        }
        let left = if self.x < other.x { self.x } else { other.x };
        let top = if self.y < other.y { self.y } else { other.y };
        let right = if self.right() > other.right() {
            self.right()
        } else {
            other.right()
        };
        let bottom = if self.bottom() > other.bottom() {
            self.bottom()
        } else {
            other.bottom()
        };
        Self::from_edges(left, top, right, bottom)
    }

    /// The rectangle shrunk by `dx` columns on both sides and `dy` rows at the
    /// top and the bottom (grown for negative values).
    #[must_use]
    pub const fn inset(self, dx: i32, dy: i32) -> Self {
        Self::new(
            self.x.saturating_add(dx),
            self.y.saturating_add(dy),
            self.w.saturating_sub(dx.saturating_mul(2)),
            self.h.saturating_sub(dy.saturating_mul(2)),
        )
    }

    /// The rectangle grown by `d` pixels on every side.
    #[must_use]
    pub const fn outset(self, d: i32) -> Self {
        self.inset(d.saturating_neg(), d.saturating_neg())
    }

    /// The rectangle moved by `(dx, dy)`.
    #[must_use]
    pub const fn offset(self, dx: i32, dy: i32) -> Self {
        Self::new(
            self.x.saturating_add(dx),
            self.y.saturating_add(dy),
            self.w,
            self.h,
        )
    }

    /// The rectangle moved so that its top left corner is `(x, y)`.
    #[must_use]
    pub const fn at(self, x: i32, y: i32) -> Self {
        Self::new(x, y, self.w, self.h)
    }

    /// Number of pixels.
    #[must_use]
    pub const fn area(self) -> i64 {
        if self.is_empty() {
            0
        } else {
            self.w as i64 * self.h as i64
        }
    }

    /// The column in the middle.
    #[must_use]
    pub const fn center_x(self) -> i32 {
        self.x.saturating_add(self.w / 2)
    }

    /// The row in the middle.
    #[must_use]
    pub const fn center_y(self) -> i32 {
        self.y.saturating_add(self.h / 2)
    }

    /// The top `h` rows.
    #[must_use]
    pub const fn top_rows(self, h: i32) -> Self {
        Self::new(self.x, self.y, self.w, if h < self.h { h } else { self.h })
    }

    /// Everything below the top `h` rows.
    #[must_use]
    pub const fn below(self, h: i32) -> Self {
        let h = if h < self.h { h } else { self.h };
        Self::new(self.x, self.y.saturating_add(h), self.w, self.h - h)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn intersection_and_union() {
        let a = Rect::new(0, 0, 10, 10);
        let b = Rect::new(5, 5, 10, 10);
        assert_eq!(a.intersect(b), Rect::new(5, 5, 5, 5));
        assert_eq!(a.union(b), Rect::new(0, 0, 15, 15));
        assert!(a.intersect(Rect::new(10, 0, 5, 5)).is_empty());
        assert_eq!(a.union(Rect::EMPTY), a);
        assert!(a.contains_rect(Rect::new(2, 2, 8, 8)));
        assert!(!a.contains_rect(b));
    }

    #[test]
    fn extreme_coordinates_saturate() {
        let huge = Rect::new(i32::MAX - 5, i32::MIN, i32::MAX, i32::MAX);
        assert_eq!(huge.right(), i32::MAX);
        let screen = Rect::new(0, 0, 1280, 800);
        assert!(huge.intersect(screen).is_empty());
        let r = Rect::new(i32::MIN, i32::MIN, i32::MAX, i32::MAX).outset(i32::MAX);
        assert!(r.w >= 0 && r.h >= 0);
        assert!(Rect::new(3, 3, -5, 7).is_empty());
        assert_eq!(Rect::new(0, 0, 4, 4).inset(3, 3), Rect::new(3, 3, 0, 0));
    }
}
