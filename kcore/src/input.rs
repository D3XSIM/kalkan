//! Console input: a PS/2 scan code decoder and a one-line editor.
//!
//! Both are pure state machines, so the kernel's handling of whatever arrives
//! from a keyboard or a serial line is tested on the host. Input is hostile like
//! everything else that enters the kernel: every byte value is accepted, and
//! nothing but printable ASCII ever reaches a line.

/// Longest line the editor accepts. A line is returned to user space in five
/// registers, so this is `5 * 8` bytes.
pub const MAX_LINE: usize = 40;

/// Decoder for PS/2 scan code set 1 (US layout).
#[derive(Clone, Copy, Debug, Default)]
pub struct Keyboard {
    shift: bool,
    caps_lock: bool,
    /// The previous byte was the `0xE0` prefix of an extended key.
    extended: bool,
}

/// Keys with scan codes `0x02..=0x39`, without and with shift.
const PLAIN: &[u8; 56] = b"1234567890-=\x08\tqwertyuiop[]\n\0asdfghjkl;'`\0\\zxcvbnm,./\0*\0 ";
const SHIFTED: &[u8; 56] = b"!@#$%^&*()_+\x08\tQWERTYUIOP{}\n\0ASDFGHJKL:\"~\0|ZXCVBNM<>?\0*\0 ";

impl Keyboard {
    /// A keyboard with no key held.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            shift: false,
            caps_lock: false,
            extended: false,
        }
    }

    /// Feeds one scan code byte; returns the character a key press produced.
    pub fn feed(&mut self, code: u8) -> Option<u8> {
        if code == 0xe0 {
            self.extended = true;
            return None;
        }
        let extended = core::mem::take(&mut self.extended);
        let (key, pressed) = (code & 0x7f, code & 0x80 == 0);
        if extended {
            // Of the extended keys only the keypad's Enter and `/` are text.
            return match key {
                0x1c if pressed => Some(b'\n'),
                0x35 if pressed => Some(b'/'),
                _ => None,
            };
        }
        match key {
            0x2a | 0x36 => self.shift = pressed,
            0x3a if pressed => self.caps_lock = !self.caps_lock,
            0x02..=0x39 if pressed => {
                let index = usize::from(key - 0x02);
                let plain = PLAIN[index];
                // Caps lock affects letters only and is undone by shift.
                let upper = self.shift != (self.caps_lock && plain.is_ascii_lowercase());
                let c = if upper { SHIFTED[index] } else { plain };
                return (c != 0).then_some(c);
            }
            _ => {}
        }
        None
    }
}

/// What the console should show in response to one byte of input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Echo {
    /// Nothing.
    None,
    /// The first character of a new line.
    First(u8),
    /// A further character.
    Char(u8),
    /// The last character was erased.
    Erase,
    /// The line is complete.
    Done,
}

/// Collects one line of input. While a complete line waits to be taken, further
/// input is dropped.
#[derive(Clone, Copy, Debug)]
pub struct Line {
    bytes: [u8; MAX_LINE],
    len: usize,
    complete: bool,
}

impl Default for Line {
    fn default() -> Self {
        Self::new()
    }
}

impl Line {
    /// An empty line.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            bytes: [0; MAX_LINE],
            len: 0,
            complete: false,
        }
    }

    /// Handles one byte of input.
    pub fn input(&mut self, byte: u8) -> Echo {
        if self.complete {
            return Echo::None;
        }
        match byte {
            b'\r' | b'\n' if self.len > 0 => {
                self.complete = true;
                Echo::Done
            }
            0x08 | 0x7f if self.len > 0 => {
                self.len -= 1;
                Echo::Erase
            }
            0x20..=0x7e if self.len < MAX_LINE => {
                self.bytes[self.len] = byte;
                self.len += 1;
                if self.len == 1 {
                    Echo::First(byte)
                } else {
                    Echo::Char(byte)
                }
            }
            _ => Echo::None,
        }
    }

    /// Takes the line if it is complete: its bytes (zero padded) and length.
    pub fn take(&mut self) -> Option<([u8; MAX_LINE], usize)> {
        if !self.complete {
            return None;
        }
        let mut line = [0; MAX_LINE];
        line[..self.len].copy_from_slice(&self.bytes[..self.len]);
        let len = self.len;
        *self = Self::new();
        Some((line, len))
    }
}

#[cfg(test)]
mod tests {
    extern crate alloc;
    use alloc::vec::Vec;

    use super::*;

    fn typed(codes: &[u8]) -> Vec<u8> {
        let mut k = Keyboard::new();
        codes.iter().filter_map(|&c| k.feed(c)).collect()
    }

    #[test]
    fn letters_digits_and_enter() {
        // h e l p <enter>, each press followed by its release.
        let codes = [0x23, 0xa3, 0x12, 0x92, 0x26, 0xa6, 0x19, 0x99, 0x1c, 0x9c];
        assert_eq!(typed(&codes), b"help\n");
        assert_eq!(typed(&[0x02, 0x0b, 0x39]), b"10 ");
    }

    #[test]
    fn shift_and_caps_lock() {
        // shift down, a, 1, shift up, a
        assert_eq!(typed(&[0x2a, 0x1e, 0x02, 0xaa, 0x1e]), b"A!a");
        // right shift works too
        assert_eq!(typed(&[0x36, 0x35, 0xb6, 0x35]), b"?/");
        // caps lock: letters only; shift undoes it
        assert_eq!(
            typed(&[0x3a, 0x1e, 0x02, 0x2a, 0x1e, 0xaa, 0x3a, 0x1e]),
            b"A1aa"
        );
    }

    #[test]
    fn extended_keys_do_not_type() {
        // arrow up (E0 48), right ctrl (E0 1D), keypad enter (E0 1C), then `a`
        assert_eq!(
            typed(&[0xe0, 0x48, 0xe0, 0xc8, 0xe0, 0x1d, 0xe0, 0x1c, 0x1e]),
            b"\na"
        );
        // An extended code must not be mistaken for the plain key with that code
        // (E0 2A is a "fake shift" some keyboards send).
        assert_eq!(typed(&[0xe0, 0x2a, 0x1e]), b"a");
    }

    #[test]
    fn every_byte_is_harmless() {
        let mut k = Keyboard::new();
        for round in 0..4 {
            for code in 0..=255u8 {
                if let Some(c) = k.feed(code.wrapping_mul(7).wrapping_add(round)) {
                    assert!(c == b'\n' || c == 0x08 || c == b'\t' || (0x20..=0x7e).contains(&c));
                }
            }
        }
    }

    #[test]
    fn line_editing() {
        let mut line = Line::new();
        assert_eq!(line.input(b'\n'), Echo::None, "empty lines are ignored");
        assert_eq!(line.input(0x08), Echo::None);
        assert_eq!(line.input(b'p'), Echo::First(b'p'));
        assert_eq!(line.input(b'x'), Echo::Char(b'x'));
        assert_eq!(line.input(0x7f), Echo::Erase);
        assert_eq!(line.input(b's'), Echo::Char(b's'));
        assert_eq!(
            line.input(0x1b),
            Echo::None,
            "control characters are dropped"
        );
        assert_eq!(line.input(0xff), Echo::None);
        assert!(line.take().is_none());
        assert_eq!(line.input(b'\r'), Echo::Done);
        assert_eq!(
            line.input(b'z'),
            Echo::None,
            "a complete line is not changed"
        );
        let (bytes, len) = line.take().expect("complete");
        assert_eq!(&bytes[..len], b"ps");
        assert!(bytes[len..].iter().all(|&b| b == 0));
        assert!(line.take().is_none());
        assert_eq!(line.input(b'a'), Echo::First(b'a'));
    }

    #[test]
    fn line_length_is_bounded() {
        let mut line = Line::new();
        for _ in 0..1000 {
            line.input(b'a');
        }
        assert_eq!(line.input(b'\n'), Echo::Done);
        assert_eq!(line.take().expect("complete").1, MAX_LINE);
    }
}
