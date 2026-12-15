//! Keys as the desktop understands them, from keyboard events and from bytes
//! typed on the serial line (including the escape sequences terminals send
//! for arrows and the like).

use kcore::abi::input::{key, modifier};

/// A key that does something.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Key {
    /// A printable character.
    Char(u8),
    /// Enter.
    Enter,
    /// Backspace.
    Backspace,
    /// Delete.
    Delete,
    /// Tab.
    Tab,
    /// Escape.
    Escape,
    /// Arrow up.
    Up,
    /// Arrow down.
    Down,
    /// Arrow left.
    Left,
    /// Arrow right.
    Right,
    /// Home.
    Home,
    /// End.
    End,
    /// Page up.
    PageUp,
    /// Page down.
    PageDown,
    /// F4.
    F4,
    /// Anything else.
    Other,
}

/// A key press with the modifiers held.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Press {
    /// The key.
    pub key: Key,
    /// Modifier bits (`abi::input::modifier`).
    pub modifiers: u8,
}

impl Press {
    /// A press without modifiers.
    #[must_use]
    pub const fn plain(key: Key) -> Self {
        Self { key, modifiers: 0 }
    }

    /// Ctrl is held.
    #[must_use]
    pub const fn ctrl(self) -> bool {
        self.modifiers & modifier::CTRL != 0
    }

    /// Alt is held.
    #[must_use]
    pub const fn alt(self) -> bool {
        self.modifiers & modifier::ALT != 0
    }

    /// Shift is held.
    #[must_use]
    pub const fn shift(self) -> bool {
        self.modifiers & modifier::SHIFT != 0
    }
}

/// The key of a keyboard event (key code `code`, typing `ch`).
#[must_use]
pub const fn translate(code: u8, ch: u8) -> Key {
    match code {
        key::ENTER => Key::Enter,
        key::BACKSPACE => Key::Backspace,
        key::TAB => Key::Tab,
        key::ESCAPE => Key::Escape,
        key::UP => Key::Up,
        key::DOWN => Key::Down,
        key::LEFT => Key::Left,
        key::RIGHT => Key::Right,
        key::HOME => Key::Home,
        key::END => Key::End,
        key::PAGE_UP => Key::PageUp,
        key::PAGE_DOWN => Key::PageDown,
        key::DELETE => Key::Delete,
        key::F4 => Key::F4,
        _ => match ch {
            b'\n' => Key::Enter,
            0x08 => Key::Backspace,
            b'\t' => Key::Tab,
            0x1b => Key::Escape,
            0x20..=0x7e => Key::Char(ch),
            _ => Key::Other,
        },
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Idle,
    Escape,
    Sequence(u8),
}

/// Turns the bytes typed on the serial line into keys.
#[derive(Clone, Copy, Debug)]
pub struct Serial {
    state: State,
}

impl Serial {
    /// A decoder in its initial state.
    #[must_use]
    pub const fn new() -> Self {
        Self { state: State::Idle }
    }

    /// Feeds one byte; returns the keys it completes (at most two: a lone
    /// Escape followed by the key that showed it was alone).
    pub fn feed(&mut self, b: u8) -> [Option<Key>; 2] {
        match self.state {
            State::Idle => {
                if b == 0x1b {
                    self.state = State::Escape;
                    [None, None]
                } else {
                    [Some(plain(b)), None]
                }
            }
            State::Escape => {
                if b == b'[' || b == b'O' {
                    self.state = State::Sequence(0);
                    [None, None]
                } else if b == 0x1b {
                    [Some(Key::Escape), None]
                } else {
                    self.state = State::Idle;
                    [Some(Key::Escape), Some(plain(b))]
                }
            }
            State::Sequence(n) => {
                if b.is_ascii_digit() {
                    self.state = State::Sequence(n.saturating_mul(10).saturating_add(b - b'0'));
                    return [None, None];
                }
                self.state = State::Idle;
                let k = match (b, n) {
                    (b'A', _) => Key::Up,
                    (b'B', _) => Key::Down,
                    (b'C', _) => Key::Right,
                    (b'D', _) => Key::Left,
                    (b'H', _) | (b'~', 1 | 7) => Key::Home,
                    (b'F', _) | (b'~', 4 | 8) => Key::End,
                    (b'~', 3) => Key::Delete,
                    (b'~', 5) => Key::PageUp,
                    (b'~', 6) => Key::PageDown,
                    _ => Key::Other,
                };
                [Some(k), None]
            }
        }
    }

    /// Called when no more bytes are waiting: an Escape that started no
    /// sequence was a key of its own.
    pub fn flush(&mut self) -> Option<Key> {
        if self.state == State::Escape {
            self.state = State::Idle;
            Some(Key::Escape)
        } else {
            None
        }
    }
}

impl Default for Serial {
    fn default() -> Self {
        Self::new()
    }
}

const fn plain(b: u8) -> Key {
    match b {
        b'\n' | b'\r' => Key::Enter,
        0x08 | 0x7f => Key::Backspace,
        b'\t' => Key::Tab,
        0x20..=0x7e => Key::Char(b),
        _ => Key::Other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(bytes: &[u8]) -> std::vec::Vec<Key> {
        let mut s = Serial::new();
        let mut out = std::vec::Vec::new();
        for &b in bytes {
            out.extend(s.feed(b).into_iter().flatten());
        }
        out.extend(s.flush());
        out
    }

    #[test]
    fn serial_sequences() {
        assert_eq!(
            keys(b"ab\n"),
            [Key::Char(b'a'), Key::Char(b'b'), Key::Enter]
        );
        assert_eq!(
            keys(b"\x1b[A\x1b[B\x1bOC"),
            [Key::Up, Key::Down, Key::Right]
        );
        assert_eq!(
            keys(b"\x1b[3~\x1b[5~\x1b[6~"),
            [Key::Delete, Key::PageUp, Key::PageDown]
        );
        assert_eq!(keys(b"\x1b"), [Key::Escape]);
        assert_eq!(keys(b"\x1bx"), [Key::Escape, Key::Char(b'x')]);
        assert_eq!(keys(b"\x1b[999999~"), [Key::Other]);
        assert_eq!(
            keys(b"\x08\x7f\x01"),
            [Key::Backspace, Key::Backspace, Key::Other]
        );
    }

    #[test]
    fn keyboard_keys() {
        assert_eq!(translate(key::UP, 0), Key::Up);
        assert_eq!(translate(0x1e, b'a'), Key::Char(b'a'));
        assert_eq!(translate(0x80 | 0x1c, b'\n'), Key::Enter);
        assert_eq!(translate(key::F4, 0), Key::F4);
        assert_eq!(translate(0x3b, 0), Key::Other);
    }
}
