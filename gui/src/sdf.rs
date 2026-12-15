//! Signed distances in fixed point, for antialiased shapes without floating
//! point (user space has no FPU state).
//!
//! Distances are in 1/256 of a pixel ([`ONE`]); a negative distance is inside
//! the shape. [`coverage`] turns a distance at a pixel's centre into how much of
//! the pixel the shape covers. Every computation is done in 64 bits and
//! saturates, so no input can overflow.

/// One pixel.
pub const ONE: i32 = 256;
/// Half a pixel.
pub const HALF: i32 = 128;

/// The centre of pixel column or row `v`, in fixed point.
#[inline]
#[must_use]
pub const fn center(v: i32) -> i32 {
    v.saturating_mul(ONE).saturating_add(HALF)
}

/// `v` pixels in fixed point.
#[inline]
#[must_use]
pub const fn px(v: i32) -> i32 {
    v.saturating_mul(ONE)
}

/// Integer square root (rounded down).
#[must_use]
pub const fn isqrt(mut v: u64) -> u64 {
    let mut res = 0u64;
    let mut bit = 1u64 << 62;
    while bit > v {
        bit >>= 2;
    }
    while bit != 0 {
        if v >= res + bit {
            v -= res + bit;
            res = (res >> 1) + bit;
        } else {
            res >>= 1;
        }
        bit >>= 2;
    }
    res
}

const fn clamp_i32(v: i64) -> i32 {
    if v > i32::MAX as i64 {
        i32::MAX
    } else if v < i32::MIN as i64 {
        i32::MIN
    } else {
        v as i32
    }
}

const fn hypot(dx: i64, dy: i64) -> i64 {
    let dx = dx.unsigned_abs();
    let dy = dy.unsigned_abs();
    // Coordinates are 32-bit values: the sum of the squares fits in 64 bits.
    let dx = if dx > u32::MAX as u64 {
        u32::MAX as u64
    } else {
        dx
    };
    let dy = if dy > u32::MAX as u64 {
        u32::MAX as u64
    } else {
        dy
    };
    isqrt(dx * dx / 2 + dy * dy / 2).saturating_mul(1414) as i64 / 1000
}

/// Length of the vector `(dx, dy)` (fixed point in, fixed point out).
#[inline]
#[must_use]
pub const fn length(dx: i32, dy: i32) -> i32 {
    let ax = dx.unsigned_abs() as u64;
    let ay = dy.unsigned_abs() as u64;
    clamp_i32(isqrt(ax * ax + ay * ay) as i64)
}

/// How much (0..=256) of a pixel a shape covers whose signed distance at the
/// pixel's centre is `d`.
#[inline]
#[must_use]
pub const fn coverage(d: i32) -> u32 {
    if d <= -HALF {
        256
    } else if d >= HALF {
        0
    } else {
        (HALF - d) as u32
    }
}

/// Coverage of a stroke of width `w` centred on the outline of a shape whose
/// signed distance is `d`.
#[inline]
#[must_use]
pub const fn stroke(d: i32, w: i32) -> u32 {
    coverage(d.saturating_abs().saturating_sub(w / 2))
}

/// Signed distance to a circle.
#[inline]
#[must_use]
pub const fn circle(x: i32, y: i32, cx: i32, cy: i32, r: i32) -> i32 {
    let dx = x as i64 - cx as i64;
    let dy = y as i64 - cy as i64;
    let len = if dx.unsigned_abs() < (1 << 31) && dy.unsigned_abs() < (1 << 31) {
        isqrt((dx * dx + dy * dy) as u64) as i64
    } else {
        hypot(dx, dy)
    };
    clamp_i32(len - r as i64)
}

/// Distance to the segment from `(ax, ay)` to `(bx, by)`.
#[must_use]
pub const fn segment(x: i32, y: i32, ax: i32, ay: i32, bx: i32, by: i32) -> i32 {
    let (px, py) = (x as i64 - ax as i64, y as i64 - ay as i64);
    let (dx, dy) = (bx as i64 - ax as i64, by as i64 - ay as i64);
    // Keep the products within 64 bits: shapes are small, far points are far.
    if px.unsigned_abs() >= 1 << 28
        || py.unsigned_abs() >= 1 << 28
        || dx.unsigned_abs() >= 1 << 28
        || dy.unsigned_abs() >= 1 << 28
    {
        return i32::MAX;
    }
    let len2 = dx * dx + dy * dy;
    let t = if len2 == 0 {
        0
    } else {
        let t = (px * dx + py * dy) * 4096 / len2;
        if t < 0 {
            0
        } else if t > 4096 {
            4096
        } else {
            t
        }
    };
    let qx = px - dx * t / 4096;
    let qy = py - dy * t / 4096;
    clamp_i32(isqrt((qx * qx + qy * qy) as u64) as i64)
}

/// Signed distance to a rectangle with rounded corners (`left`, `top`, `right`,
/// `bottom` are its edges; all values fixed point).
#[must_use]
pub const fn round_rect(
    x: i32,
    y: i32,
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
    radius: i32,
) -> i32 {
    let (x, y, r) = (x as i64, y as i64, radius as i64);
    let (left, top, right, bottom) = (left as i64, top as i64, right as i64, bottom as i64);
    let (ix0, ix1, iy0, iy1) = (left + r, right - r, top + r, bottom - r);
    let dx = if x < ix0 {
        ix0 - x
    } else if x > ix1 {
        x - ix1
    } else {
        0
    };
    let dy = if y < iy0 {
        iy0 - y
    } else if y > iy1 {
        y - iy1
    } else {
        0
    };
    if dx > 0 && dy > 0 {
        let len = if dx < (1 << 31) && dy < (1 << 31) {
            isqrt((dx * dx + dy * dy) as u64) as i64
        } else {
            hypot(dx, dy)
        };
        clamp_i32(len - r)
    } else if dx > 0 || dy > 0 {
        clamp_i32(if dx > dy { dx } else { dy } - r)
    } else {
        // Inside the inner rectangle: the nearest edge.
        let mut d = x - left;
        if right - x < d {
            d = right - x;
        }
        if y - top < d {
            d = y - top;
        }
        if bottom - y < d {
            d = bottom - y;
        }
        clamp_i32(-d)
    }
}

/// The shape of Kalkan's shield inside a box of `w` x `h` (fixed point, local
/// coordinates): a straight top, straight sides down to 40% of the height, and
/// two arcs that meet in a point at the bottom. Returns the signed distance.
#[must_use]
pub const fn shield(x: i32, y: i32, w: i32, h: i32) -> i32 {
    if w <= 0 || h <= 0 {
        return i32::MAX;
    }
    let s = (h as i64 * 2 / 5) as i32;
    // Each lower side is an arc of a circle centred on the line y = s that
    // passes through the side (0, s) and the point (w/2, h).
    let half = (w / 2) as i64;
    let rest = (h - s) as i64;
    let c = clamp_i32((half * half + rest * rest) / w as i64);
    let (xl, yl, wl) = (x as i64, y as i64, w as i64);
    let top = -yl;
    let left = -xl;
    let right = xl - wl;
    let mut d = if top > left { top } else { left };
    if right > d {
        d = right;
    }
    let d = clamp_i32(d);
    if y <= s {
        return d;
    }
    let dl = circle(x, y, c, s, c);
    let dr = circle(x, y, clamp_i32(wl - c as i64), s, c);
    let arcs = if dl > dr { dl } else { dr };
    if arcs > d { arcs } else { d }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn square_roots() {
        for v in [
            0u64,
            1,
            2,
            3,
            4,
            15,
            16,
            17,
            1 << 20,
            (1 << 40) + 12345,
            u64::MAX >> 2,
            u64::MAX,
        ] {
            let r = isqrt(v);
            assert!(r * r <= v, "isqrt({v}) = {r}");
            assert!(
                (r + 1).checked_mul(r + 1).is_none_or(|sq| sq > v),
                "isqrt({v}) = {r}"
            );
        }
    }

    #[test]
    fn distances() {
        assert_eq!(length(px(3), px(4)), px(5));
        assert_eq!(circle(px(10), 0, 0, 0, px(4)), px(6));
        assert_eq!(segment(px(5), px(3), 0, 0, px(10), 0), px(3));
        assert_eq!(segment(px(-4), px(3), 0, 0, px(10), 0), px(5));
        assert_eq!(coverage(-px(2)), 256);
        assert_eq!(coverage(px(2)), 0);
        assert_eq!(coverage(0), 128);
        let (w, h) = (px(40), px(48));
        assert!(shield(px(20), px(10), w, h) < 0);
        assert!(shield(px(20), px(47), w, h) < 0);
        assert!(shield(px(2), px(45), w, h) > 0);
        assert!(shield(px(-1), px(10), w, h) > 0);
        assert!(round_rect(px(1), px(1), 0, 0, px(10), px(10), px(4)) > 0);
        assert!(round_rect(px(5), px(5), 0, 0, px(10), px(10), px(4)) < 0);
    }

    #[test]
    fn extreme_inputs_do_not_overflow() {
        let v = [i32::MIN, i32::MIN + 1, -1, 0, 1, i32::MAX - 1, i32::MAX];
        for &a in &v {
            for &b in &v {
                let _ = length(a, b);
                let _ = circle(a, b, b, a, a);
                let _ = segment(a, b, b, a, a, a);
                let _ = round_rect(a, b, a, b, b, a, a);
                let _ = shield(a, b, b, a);
                let _ = stroke(a, b);
                let _ = center(a);
            }
        }
    }
}
