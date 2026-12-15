//! Text in fixed-size buffers (there is no heap in the desktop process).

use core::fmt;

/// Up to `N` bytes of printable ASCII. Formatting into it never fails: text
/// that does not fit is cut off, and other characters become `?`.
#[derive(Clone, Copy)]
pub struct Text<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> Text<N> {
    /// Empty text.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            buf: [0; N],
            len: 0,
        }
    }

    /// The text formatted from `args`.
    #[must_use]
    pub fn format(args: fmt::Arguments<'_>) -> Self {
        let mut t = Self::new();
        let _ = fmt::write(&mut t, args);
        t
    }

    /// The text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        // Only printable ASCII is ever stored.
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }

    /// The text as bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    /// Length in bytes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// `true` if empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Removes everything.
    pub fn clear(&mut self) {
        self.len = 0;
    }

    /// Appends one byte (if it fits); anything but printable ASCII becomes `?`.
    pub fn push(&mut self, b: u8) {
        if self.len < N {
            self.buf[self.len] = if (b' '..=b'~').contains(&b) { b } else { b'?' };
            self.len += 1;
        }
    }

    /// Appends `s` (as much as fits).
    pub fn push_str(&mut self, s: &str) {
        for b in s.bytes() {
            self.push(b);
        }
    }
}

impl<const N: usize> Default for Text<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> fmt::Write for Text<N> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.push_str(s);
        Ok(())
    }
}

impl<const N: usize> fmt::Debug for Text<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}

impl<const N: usize> PartialEq<&str> for Text<N> {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

/// A number with thousands separators (`1,234,567`).
#[derive(Clone, Copy, Debug)]
pub struct Grouped(pub u64);

impl fmt::Display for Grouped {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut digits = [0u8; 26];
        let mut n = self.0;
        let mut i = digits.len();
        let mut count = 0;
        loop {
            if count == 3 {
                i -= 1;
                digits[i] = b',';
                count = 0;
            }
            i -= 1;
            digits[i] = b'0' + (n % 10) as u8;
            n /= 10;
            count += 1;
            if n == 0 {
                break;
            }
        }
        f.write_str(core::str::from_utf8(&digits[i..]).unwrap_or("?"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::fmt::Write;
    use std::format;

    #[test]
    fn text_is_bounded_and_printable() {
        let mut t = Text::<8>::new();
        let _ = write!(t, "ab\x07{}", 123_456_789);
        assert_eq!(t.as_str(), "ab?12345");
        t.clear();
        t.push_str("x\u{e9}y");
        assert_eq!(t.as_str(), "x??y");
        assert_eq!(
            Text::<4>::format(format_args!("{}", "toolong")).as_str(),
            "tool"
        );
    }

    #[test]
    fn grouping() {
        assert_eq!(format!("{}", Grouped(0)), "0");
        assert_eq!(format!("{}", Grouped(999)), "999");
        assert_eq!(format!("{}", Grouped(1000)), "1,000");
        assert_eq!(format!("{}", Grouped(1_234_567)), "1,234,567");
        assert_eq!(
            format!("{}", Grouped(u64::MAX)),
            "18,446,744,073,709,551,615"
        );
    }
}
