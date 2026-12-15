//! Console input: what is typed on the keyboard or the serial line, and what the
//! mouse does, on its way to user space.
//!
//! Input reaches user space in one of two ways ([`Mode`]). In *line mode*, the
//! default, characters are collected into one line ([`Line`]) that the kernel
//! echoes and `console_read` hands out; the mouse is ignored. In *event mode*
//! nothing is echoed: every key that goes down or up, every byte from the
//! serial line and every move of the mouse becomes an [`Event`] in a bounded
//! queue ([`Queue`]) that `input_read` empties. [`Input`] holds the decoders,
//! the line and the queue together.
//!
//! All of it is pure state machines, so the kernel's handling of whatever
//! arrives from a keyboard, a mouse or a serial line is tested on the host.
//! Input is hostile like everything else that enters the kernel: every byte
//! value is accepted in every state, nothing but printable ASCII ever reaches a
//! line, and no amount of input makes anything grow.

use crate::abi::input::{EVENTS, Event, LINES, key, modifier};
use crate::mouse::Mouse;

/// Longest line the editor accepts. A line is returned to user space in five
/// registers, so this is `5 * 8` bytes.
pub const MAX_LINE: usize = 40;

/// Most events the queue holds.
pub const QUEUE_LEN: usize = 128;

/// Key code of Pause. The key has no scan code of its own: pressing it sends
/// `E1 1D 45 E1 9D C5` and releasing it sends nothing, so its press and its
/// release arrive together.
pub const PAUSE: u8 = crate::abi::input::key::PAUSE;

/// Key code of Print Screen (`E0 37`). Its "fake shift" bytes, `E0 2A` before
/// and `E0 AA` after, are ignored like those of every other key.
pub const PRINT_SCREEN: u8 = crate::abi::input::key::PRINT_SCREEN;

/// Decoder for PS/2 scan code set 1 (US layout): bytes from the keyboard in,
/// key events out.
#[derive(Clone, Copy, Debug, Default)]
pub struct Keyboard {
    /// The prefix bytes of the key being received.
    prefix: Prefix,
    /// The modifier keys held: bit `i` for `MODIFIER_KEYS[i]`.
    held: u8,
    caps_lock: bool,
    /// Caps Lock is down: its repeats do not toggle it again.
    caps_held: bool,
}

/// How far into a sequence of several bytes the keyboard is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Prefix {
    #[default]
    None,
    /// `E0`: the next byte is an extended key.
    Extended,
    /// `E1`: Pause has begun.
    Pause,
    /// `E1 1D`: Pause is being pressed.
    PauseMake,
    /// `E1 9D`: Pause is being released.
    PauseBreak,
}

/// The modifier keys, each with the modifier it is.
const MODIFIER_KEYS: [(u8, u8); 8] = [
    (key::LEFT_SHIFT, modifier::SHIFT),
    (key::RIGHT_SHIFT, modifier::SHIFT),
    (key::LEFT_CTRL, modifier::CTRL),
    (key::RIGHT_CTRL, modifier::CTRL),
    (key::LEFT_ALT, modifier::ALT),
    (key::RIGHT_ALT, modifier::ALT),
    (key::LEFT_GUI, modifier::GUI),
    (key::RIGHT_GUI, modifier::GUI),
];

/// Keys with scan codes `0x02..=0x39`, without and with shift.
const PLAIN: &[u8; 56] = b"1234567890-=\x08\tqwertyuiop[]\n\0asdfghjkl;'`\0\\zxcvbnm,./\0*\0 ";
const SHIFTED: &[u8; 56] = b"!@#$%^&*()_+\x08\tQWERTYUIOP{}\n\0ASDFGHJKL:\"~\0|ZXCVBNM<>?\0*\0 ";

impl Keyboard {
    /// A keyboard with no key held and Caps Lock off.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            prefix: Prefix::None,
            held: 0,
            caps_lock: false,
            caps_held: false,
        }
    }

    /// Feeds one byte from the keyboard; returns the event of the key it
    /// completes.
    ///
    /// A byte that does not continue the sequence under way ends it: the
    /// bytes before it are dropped, and the byte is taken on its own. So no
    /// byte can leave the decoder waiting for more than the rest of one key.
    pub fn feed(&mut self, byte: u8) -> Option<Event> {
        let prefix = core::mem::take(&mut self.prefix);
        let code = match (prefix, byte) {
            // 0x00 and 0xFF report a keyboard error or lost keys; 0x80 would
            // be the release of a key that does not exist.
            (_, 0x00 | 0x80 | 0xff) => return None,
            (Prefix::Pause, 0x1d) => {
                self.prefix = Prefix::PauseMake;
                return None;
            }
            (Prefix::Pause, 0x9d) => {
                self.prefix = Prefix::PauseBreak;
                return None;
            }
            (Prefix::PauseMake, 0x45) => return Some(self.key(PAUSE, true)),
            (Prefix::PauseBreak, 0xc5) => return Some(self.key(PAUSE, false)),
            (_, 0xe0) => {
                self.prefix = Prefix::Extended;
                return None;
            }
            (_, 0xe1) => {
                self.prefix = Prefix::Pause;
                return None;
            }
            // "Fake shifts": some keyboards wrap extended keys in these, to
            // cancel or restore Shift for systems that do not know the keys.
            (Prefix::Extended, 0x2a | 0xaa | 0x36 | 0xb6) => return None,
            (Prefix::Extended, _) => 0x80 | (byte & 0x7f),
            _ => byte & 0x7f,
        };
        Some(self.key(code, byte & 0x80 == 0))
    }

    /// The event of `code` going down or up, which first updates the modifiers.
    fn key(&mut self, code: u8, pressed: bool) -> Event {
        if let Some(i) = MODIFIER_KEYS.iter().position(|&(k, _)| k == code) {
            if pressed {
                self.held |= 1 << i;
            } else {
                self.held &= !(1 << i);
            }
        } else if code == key::CAPS_LOCK {
            if pressed && !self.caps_held {
                self.caps_lock = !self.caps_lock;
            }
            self.caps_held = pressed;
        }
        Event::Key {
            code,
            pressed,
            ch: if pressed { self.character(code) } else { 0 },
            modifiers: self.modifiers(),
        }
    }

    /// The modifiers in effect ([`modifier`] bits).
    fn modifiers(&self) -> u8 {
        let mut modifiers = if self.caps_lock {
            modifier::CAPS_LOCK
        } else {
            0
        };
        for (i, &(_, m)) in MODIFIER_KEYS.iter().enumerate() {
            if self.held & (1 << i) != 0 {
                modifiers |= m;
            }
        }
        modifiers
    }

    /// The character the key `code` types with the modifiers in effect, 0 if
    /// none. Only Shift and Caps Lock change it.
    fn character(&self, code: u8) -> u8 {
        match code {
            0x01 => 0x1b, // Escape
            0x02..=0x39 => {
                let index = usize::from(code - 0x02);
                let plain = PLAIN[index];
                let shift = self.modifiers() & modifier::SHIFT != 0;
                // Caps Lock affects letters only and is undone by Shift.
                let upper = shift != (self.caps_lock && plain.is_ascii_lowercase());
                if upper { SHIFTED[index] } else { plain }
            }
            // Of the extended keys only the keypad's Enter and `/` type.
            0x9c => b'\n',
            0xb5 => b'/',
            _ => 0,
        }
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
    /// Enter ended a line whose characters were all erased again: there is no
    /// line to take, but the line on the screen (its marker, at least) ends as
    /// a complete one does.
    Abandoned,
}

/// Collects one line of input. While a complete line waits to be taken, further
/// input is dropped.
#[derive(Clone, Copy, Debug)]
pub struct Line {
    bytes: [u8; MAX_LINE],
    len: usize,
    complete: bool,
    /// A character of this line was echoed, so the line is on the screen even
    /// if everything typed was erased again.
    shown: bool,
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
            shown: false,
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
            // An empty line is never taken, but one that was on the screen
            // must end there, or the next line would continue it.
            b'\r' | b'\n' if self.shown => {
                self.shown = false;
                Echo::Abandoned
            }
            0x08 | 0x7f if self.len > 0 => {
                self.len -= 1;
                Echo::Erase
            }
            // The marker goes with the first character the line shows: a line
            // whose characters were erased keeps its marker on the screen, so
            // typing again continues it (`> h`, not `> > h`).
            0x20..=0x7e if self.len < MAX_LINE => {
                self.bytes[self.len] = byte;
                self.len += 1;
                if self.shown {
                    Echo::Char(byte)
                } else {
                    self.shown = true;
                    Echo::First(byte)
                }
            }
            _ => Echo::None,
        }
    }

    /// `true` if a complete line waits to be taken.
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        self.complete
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

/// The events waiting for `input_read`, oldest first, in a fixed ring of
/// [`QUEUE_LEN`] places.
///
/// A mouse move that leaves the buttons as they are is merged into the newest
/// queued event if that is such a move too: the reader learns where the mouse
/// went, not every step on the way, and a moving mouse takes one place in the
/// queue however long nobody reads it. Every other event takes a place of its
/// own; when the queue is full, it is dropped. Events are never reordered, and
/// a change of the buttons is never merged with anything, so the reader knows
/// exactly where the mouse was whenever a button went down or up.
#[derive(Clone, Copy, Debug)]
pub struct Queue {
    events: [Event; QUEUE_LEN],
    /// Index of the oldest event.
    head: usize,
    len: usize,
    /// The buttons held according to the newest mouse event queued (or read,
    /// if none is queued): what the reader will believe once it has read
    /// everything.
    buttons: u8,
    /// The newest queued event is a mouse move that left the buttons as they
    /// were, so it can take in the next such move.
    mergeable: bool,
}

impl Default for Queue {
    fn default() -> Self {
        Self::new()
    }
}

impl Queue {
    /// An empty queue.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            events: [Event::Mouse {
                dx: 0,
                dy: 0,
                buttons: 0,
            }; QUEUE_LEN],
            head: 0,
            len: 0,
            buttons: 0,
            mergeable: false,
        }
    }

    /// Number of events queued.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// `true` if no event is queued.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Queues an event, or merges it into the newest one; `false` if it was
    /// dropped because the queue is full.
    pub fn push(&mut self, event: Event) -> bool {
        let mut still = false;
        if let Event::Mouse { dx, dy, buttons } = event {
            still = buttons == self.buttons;
            if still && self.mergeable && self.len > 0 {
                let newest = (self.head + self.len - 1) % QUEUE_LEN;
                if let Event::Mouse {
                    dx: queued_dx,
                    dy: queued_dy,
                    ..
                } = &mut self.events[newest]
                    && let (Some(x), Some(y)) =
                        (queued_dx.checked_add(dx), queued_dy.checked_add(dy))
                {
                    (*queued_dx, *queued_dy) = (x, y);
                    return true;
                }
            }
        }
        if self.len == QUEUE_LEN {
            return false;
        }
        self.events[(self.head + self.len) % QUEUE_LEN] = event;
        self.len += 1;
        self.mergeable = still;
        if let Event::Mouse { buttons, .. } = event {
            self.buttons = buttons;
        }
        true
    }

    /// Takes the oldest event.
    pub fn pop(&mut self) -> Option<Event> {
        if self.len == 0 {
            return None;
        }
        let event = self.events[self.head];
        self.head = (self.head + 1) % QUEUE_LEN;
        self.len -= 1;
        if self.len == 0 {
            // The newest event is gone: nothing to merge into.
            self.mergeable = false;
        }
        Some(event)
    }

    /// Drops every queued event. The reader starts afresh, believing that no
    /// button is held.
    pub fn clear(&mut self) {
        *self = Self::new();
    }
}

/// How input reaches user space.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Mode {
    /// Typed lines for `console_read` (the default).
    #[default]
    Lines,
    /// Events for `input_read`.
    Events,
}

impl Mode {
    /// The mode an argument of `input_mode` names, if any.
    #[must_use]
    pub const fn from_abi(mode: u64) -> Option<Self> {
        match mode {
            LINES => Some(Self::Lines),
            EVENTS => Some(Self::Events),
            _ => None,
        }
    }
}

/// Where a byte of input comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// The serial line: one character per byte.
    Serial,
    /// The PS/2 keyboard: scan code set 1.
    Keyboard,
    /// The PS/2 mouse: three-byte packets.
    Mouse,
}

/// What one byte of input did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Nothing anyone needs to know about.
    None,
    /// Line mode: the line changed; show it like this. Never [`Echo::None`].
    Echo(Echo),
    /// Event mode: an event was queued, or merged into the newest one.
    Event,
}

/// The console's input: the decoders of the three devices, the line being
/// typed and the event queue.
///
/// The decoders follow their devices in both modes, so a key held or half a
/// mouse packet received when the mode changes is not misread afterwards.
#[derive(Clone, Copy, Debug, Default)]
pub struct Input {
    mode: Mode,
    keyboard: Keyboard,
    mouse: Mouse,
    line: Line,
    queue: Queue,
    /// Event mode: the last byte from the serial line was `\r`.
    after_cr: bool,
}

impl Input {
    /// Line mode, nothing typed, no key held.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            mode: Mode::Lines,
            keyboard: Keyboard::new(),
            mouse: Mouse::new(),
            line: Line::new(),
            queue: Queue::new(),
            after_cr: false,
        }
    }

    /// The current mode.
    #[must_use]
    pub const fn mode(&self) -> Mode {
        self.mode
    }

    /// Switches to `mode` (or stays in it): the half-typed or complete line
    /// and the queued events are discarded either way.
    pub fn set_mode(&mut self, mode: Mode) {
        self.mode = mode;
        self.line = Line::new();
        self.queue.clear();
        self.after_cr = false;
    }

    /// Handles one byte from `source`.
    pub fn feed(&mut self, source: Source, byte: u8) -> Action {
        match (self.mode, source) {
            (Mode::Lines, Source::Serial) => self.edit(byte),
            (Mode::Lines, Source::Keyboard) => match self.keyboard.feed(byte) {
                Some(Event::Key {
                    pressed: true, ch, ..
                }) if ch != 0 => self.edit(ch),
                _ => Action::None,
            },
            (Mode::Lines, Source::Mouse) => {
                // Decoded only to stay in step with the packets.
                let _ = self.mouse.feed(byte);
                Action::None
            }
            (Mode::Events, Source::Serial) => {
                let after_cr = core::mem::replace(&mut self.after_cr, byte == b'\r');
                let ch = match byte {
                    // The second half of `\r\n`: one Enter, as in line mode.
                    b'\n' if after_cr => return Action::None,
                    // Not a character (0 means "none"), or not ASCII.
                    0x00 | 0x80..=0xff => return Action::None,
                    b'\r' => b'\n',
                    0x7f => 0x08,
                    _ => byte,
                };
                self.queue_event(Event::Key {
                    code: key::SERIAL,
                    pressed: true,
                    ch,
                    modifiers: 0,
                })
            }
            (Mode::Events, Source::Keyboard) => match self.keyboard.feed(byte) {
                Some(event) => self.queue_event(event),
                None => Action::None,
            },
            (Mode::Events, Source::Mouse) => match self.mouse.feed(byte) {
                Some(event) => self.queue_event(event),
                None => Action::None,
            },
        }
    }

    fn edit(&mut self, byte: u8) -> Action {
        match self.line.input(byte) {
            Echo::None => Action::None,
            echo => Action::Echo(echo),
        }
    }

    fn queue_event(&mut self, event: Event) -> Action {
        if self.queue.push(event) {
            Action::Event
        } else {
            Action::None
        }
    }

    /// `true` if there is something to read: a complete line in line mode, an
    /// event in event mode.
    #[must_use]
    pub const fn is_ready(&self) -> bool {
        match self.mode {
            Mode::Lines => self.line.is_complete(),
            Mode::Events => !self.queue.is_empty(),
        }
    }

    /// Takes the typed line if it is complete (never in event mode, where
    /// nothing is typed into it).
    pub fn take_line(&mut self) -> Option<([u8; MAX_LINE], usize)> {
        self.line.take()
    }

    /// Takes as many queued events as fit into `out`, encoded as `input_read`
    /// returns them, and returns their number. `None` in line mode.
    pub fn read_events(&mut self, out: &mut [u64]) -> Option<usize> {
        if self.mode != Mode::Events {
            return None;
        }
        let mut count = 0;
        for word in out.iter_mut() {
            let Some(event) = self.queue.pop() else {
                break;
            };
            *word = event.encode();
            count += 1;
        }
        Some(count)
    }
}

#[cfg(test)]
mod tests {
    extern crate alloc;
    use alloc::string::String;
    use alloc::vec::Vec;

    use super::*;
    use crate::abi::input::button;
    use crate::testutil::XorShift;

    fn events(k: &mut Keyboard, codes: &[u8]) -> Vec<Event> {
        codes.iter().filter_map(|&c| k.feed(c)).collect()
    }

    /// The characters typed (by key presses).
    fn typed(codes: &[u8]) -> Vec<u8> {
        let mut k = Keyboard::new();
        events(&mut k, codes)
            .into_iter()
            .filter_map(|e| match e {
                Event::Key {
                    pressed: true, ch, ..
                } if ch != 0 => Some(ch),
                _ => None,
            })
            .collect()
    }

    fn key(code: u8, pressed: bool, ch: u8, modifiers: u8) -> Event {
        Event::Key {
            code,
            pressed,
            ch,
            modifiers,
        }
    }

    const SHIFT: u8 = modifier::SHIFT;
    const CTRL: u8 = modifier::CTRL;
    const ALT: u8 = modifier::ALT;
    const CAPS: u8 = modifier::CAPS_LOCK;
    const GUI: u8 = modifier::GUI;

    #[test]
    fn letters_digits_and_enter() {
        // h e l p <enter>, each press followed by its release.
        let codes = [0x23, 0xa3, 0x12, 0x92, 0x26, 0xa6, 0x19, 0x99, 0x1c, 0x9c];
        assert_eq!(typed(&codes), b"help\n");
        assert_eq!(typed(&[0x02, 0x0b, 0x39]), b"10 ");
        assert_eq!(typed(&[0x0e, 0x0f, 0x01]), b"\x08\t\x1b");
    }

    #[test]
    fn shift_and_caps_lock() {
        // shift down, a, 1, shift up, a
        assert_eq!(typed(&[0x2a, 0x1e, 0x02, 0xaa, 0x1e]), b"A!a");
        // right shift works too
        assert_eq!(typed(&[0x36, 0x35, 0xb6, 0x35]), b"?/");
        // caps lock: letters only; shift undoes it
        assert_eq!(
            typed(&[0x3a, 0xba, 0x1e, 0x02, 0x2a, 0x1e, 0xaa, 0x3a, 0xba, 0x1e]),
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
        // An extended code must not be mistaken for the plain key with that code.
        assert_eq!(typed(&[0xe0, 0x2a, 0x1e]), b"a");
        assert_eq!(typed(&[0xe0, 0x35, 0x2a, 0xe0, 0x35]), b"//");
    }

    #[test]
    fn key_events() {
        let mut k = Keyboard::new();
        assert_eq!(
            events(&mut k, &[0x1e, 0x1e, 0x9e]),
            [
                key(0x1e, true, b'a', 0),
                key(0x1e, true, b'a', 0), // a repeat
                key(0x1e, false, 0, 0),   // a release types nothing
            ]
        );
        assert_eq!(
            events(&mut k, &[0x2a, 0xe0, 0x1d, 0x2e, 0xae, 0xe0, 0x9d, 0xaa]),
            [
                key(key::LEFT_SHIFT, true, 0, SHIFT),
                key(key::RIGHT_CTRL, true, 0, SHIFT | CTRL),
                // Ctrl does not change the character, Shift does.
                key(0x2e, true, b'C', SHIFT | CTRL),
                key(0x2e, false, 0, SHIFT | CTRL),
                key(key::RIGHT_CTRL, false, 0, SHIFT),
                key(key::LEFT_SHIFT, false, 0, 0),
            ]
        );
        assert_eq!(
            events(&mut k, &[0x38, 0xe0, 0x5b, 0x0f, 0x8f, 0xe0, 0xdb, 0xb8]),
            [
                key(key::LEFT_ALT, true, 0, ALT),
                key(key::LEFT_GUI, true, 0, ALT | GUI),
                key(key::TAB, true, b'\t', ALT | GUI),
                key(key::TAB, false, 0, ALT | GUI),
                key(key::LEFT_GUI, false, 0, ALT),
                key(key::LEFT_ALT, false, 0, 0),
            ]
        );
        let extended = [0xe0, 0x48, 0xe0, 0xc8, 0xe0, 0x38, 0xe0, 0x5c, 0xe0, 0x53];
        assert_eq!(
            events(&mut k, &extended),
            [
                key(key::UP, true, 0, 0),
                key(key::UP, false, 0, 0),
                key(key::RIGHT_ALT, true, 0, ALT),
                key(key::RIGHT_GUI, true, 0, ALT | GUI),
                key(key::DELETE, true, 0, ALT | GUI),
            ]
        );
        // Keys without a name arrive with their scan code all the same.
        assert_eq!(
            events(&mut Keyboard::new(), &[0x45, 0xc5, 0x7f, 0xe0, 0x7f]),
            [
                key(0x45, true, 0, 0),
                key(0x45, false, 0, 0),
                key(0x7f, true, 0, 0),
                key(0xff, true, 0, 0),
            ]
        );
    }

    #[test]
    fn modifiers_are_tracked_per_key() {
        let mut k = Keyboard::new();
        // Both shifts down, the left one up: Shift is still held.
        let _ = events(&mut k, &[0x2a, 0x36, 0xaa]);
        assert_eq!(k.feed(0x1e), Some(key(0x1e, true, b'A', SHIFT)));
        let _ = events(&mut k, &[0xb6, 0x1d, 0xe0, 0x1d, 0x9d]);
        assert_eq!(k.feed(0x1e), Some(key(0x1e, true, b'a', CTRL)));
        let _ = events(&mut k, &[0xe0, 0x9d]);
        assert_eq!(k.feed(0x1e), Some(key(0x1e, true, b'a', 0)));
        // A release of a key that is not held changes nothing.
        let _ = events(&mut k, &[0xaa, 0xe0, 0xb8]);
        assert_eq!(k.feed(0x1e), Some(key(0x1e, true, b'a', 0)));
    }

    #[test]
    fn caps_lock_toggles_once_per_press() {
        let mut k = Keyboard::new();
        assert_eq!(
            events(&mut k, &[0x3a, 0x3a, 0x3a, 0xba, 0x1e]),
            [
                key(key::CAPS_LOCK, true, 0, CAPS),
                key(key::CAPS_LOCK, true, 0, CAPS), // repeats
                key(key::CAPS_LOCK, true, 0, CAPS),
                key(key::CAPS_LOCK, false, 0, CAPS),
                key(0x1e, true, b'A', CAPS),
            ]
        );
        assert_eq!(
            events(&mut k, &[0x3a, 0xba, 0x1e]),
            [
                key(key::CAPS_LOCK, true, 0, 0),
                key(key::CAPS_LOCK, false, 0, 0),
                key(0x1e, true, b'a', 0),
            ]
        );
        // E0 3A is not Caps Lock.
        assert_eq!(k.feed(0xe0), None);
        assert_eq!(k.feed(0x3a), Some(key(0xba, true, 0, 0)));
    }

    #[test]
    fn pause_and_print_screen() {
        let mut k = Keyboard::new();
        let pause = [0xe1, 0x1d, 0x45, 0xe1, 0x9d, 0xc5];
        assert_eq!(
            events(&mut k, &pause),
            [key(PAUSE, true, 0, 0), key(PAUSE, false, 0, 0)],
            "no Ctrl and no Num Lock on the way"
        );
        assert_eq!(k.modifiers(), 0);
        let print_screen = [0xe0, 0x2a, 0xe0, 0x37, 0xe0, 0xb7, 0xe0, 0xaa];
        assert_eq!(
            events(&mut k, &print_screen),
            [
                key(PRINT_SCREEN, true, 0, 0),
                key(PRINT_SCREEN, false, 0, 0)
            ],
            "the fake shifts are ignored"
        );
        // With Shift held, the keyboard pretends to release it before the key
        // and to press it again after: Shift stays held all the same.
        let shifted = [0x2a, 0xe0, 0xaa, 0xe0, 0x37, 0xe0, 0xb7, 0xe0, 0x2a, 0x1e];
        assert_eq!(
            events(&mut k, &shifted),
            [
                key(key::LEFT_SHIFT, true, 0, SHIFT),
                key(PRINT_SCREEN, true, 0, SHIFT),
                key(PRINT_SCREEN, false, 0, SHIFT),
                key(0x1e, true, b'A', SHIFT),
            ]
        );
        // Ctrl+Pause sends Break: E0 46 E0 C6.
        assert_eq!(
            events(&mut Keyboard::new(), &[0x1d, 0xe0, 0x46, 0xe0, 0xc6, 0x9d]),
            [
                key(key::LEFT_CTRL, true, 0, CTRL),
                key(0xc6, true, 0, CTRL),
                key(0xc6, false, 0, CTRL),
                key(key::LEFT_CTRL, false, 0, 0),
            ]
        );
    }

    #[test]
    fn broken_sequences_do_not_desynchronise() {
        let cases: [(&[u8], &[Event]); 6] = [
            // A Pause cut short: the next key is read on its own.
            (&[0xe1, 0x1e], &[key(0x1e, true, b'a', 0)]),
            (&[0xe1, 0x1d, 0x1e], &[key(0x1e, true, b'a', 0)]),
            (&[0xe1, 0x9d, 0x1e], &[key(0x1e, true, b'a', 0)]),
            // An extended key cut short by a new prefix.
            (&[0xe0, 0xe1, 0x1d, 0x45], &[key(PAUSE, true, 0, 0)]),
            (&[0xe1, 0xe0, 0x48], &[key(key::UP, true, 0, 0)]),
            // An error byte ends whatever was under way.
            (
                &[0xe0, 0xff, 0x1e, 0xe1, 0x00, 0x1d],
                &[key(0x1e, true, b'a', 0), key(key::LEFT_CTRL, true, 0, CTRL)],
            ),
        ];
        for (codes, expected) in cases {
            assert_eq!(
                events(&mut Keyboard::new(), codes),
                expected,
                "{codes:02x?}"
            );
        }
    }

    /// The states a keyboard can be in, between keys and within one.
    const SETUPS: [&[u8]; 5] = [&[], &[0xe0], &[0xe1], &[0xe1, 0x1d], &[0xe1, 0x9d]];

    fn assert_well_formed(event: Event) {
        let Event::Key {
            code,
            pressed,
            ch,
            modifiers,
        } = event
        else {
            panic!("a keyboard has no mouse: {event:?}");
        };
        assert_ne!(code, key::SERIAL, "code 0 is the serial line's");
        assert!(pressed || ch == 0, "{event:?}");
        assert!(
            matches!(ch, 0 | 0x08 | b'\t' | b'\n' | 0x1b | 0x20..=0x7e),
            "{event:?}"
        );
        assert_eq!(modifiers & !0x1f, 0, "{event:?}");
    }

    #[test]
    fn every_byte_in_every_state() {
        for setup in SETUPS {
            for byte in 0..=255u8 {
                let mut k = Keyboard::new();
                let mut seen = events(&mut k, setup);
                seen.extend(k.feed(byte));
                seen.iter().copied().for_each(assert_well_formed);
                // Waiting for more only within a sequence that is still possible.
                let waiting = byte == 0xe0
                    || byte == 0xe1
                    || (setup == [0xe1] && (byte == 0x1d || byte == 0x9d));
                assert_eq!(
                    k.prefix != Prefix::None,
                    waiting,
                    "{setup:02x?} {byte:#04x}"
                );
                // Whatever came before, the next key after the sequence is read right.
                if !waiting {
                    let next = k.feed(0x10).expect("a key event");
                    assert!(matches!(
                        next,
                        Event::Key {
                            code: 0x10,
                            pressed: true,
                            ch: b'q' | b'Q',
                            ..
                        }
                    ));
                }
            }
        }
    }

    /// Long-running variant: every sequence of three bytes after every state
    /// (`cargo test -p kalkan-core --release -- --ignored`).
    #[test]
    #[ignore = "stress test, takes a while without --release"]
    fn every_three_bytes_stress() {
        for setup in SETUPS {
            let mut start = Keyboard::new();
            let _ = events(&mut start, setup);
            for a in 0..=255u8 {
                for b in 0..=255u8 {
                    for c in 0..=255u8 {
                        let mut k = start;
                        for byte in [a, b, c] {
                            if let Some(event) = k.feed(byte) {
                                assert_well_formed(event);
                            }
                        }
                        // One more byte ends any sequence.
                        let _ = k.feed(0x45);
                        assert_eq!(k.prefix, Prefix::None);
                    }
                }
            }
        }
    }

    /// The decoder line mode used before key events existed (it returned the
    /// typed character only), with its two flaws fixed: the shift keys are
    /// tracked separately, and holding Caps Lock toggles it once.
    #[derive(Default)]
    struct Typist {
        left_shift: bool,
        right_shift: bool,
        caps_lock: bool,
        caps_held: bool,
        extended: bool,
    }

    impl Typist {
        fn feed(&mut self, code: u8) -> Option<u8> {
            if code == 0xe0 {
                self.extended = true;
                return None;
            }
            let extended = core::mem::take(&mut self.extended);
            let (key, pressed) = (code & 0x7f, code & 0x80 == 0);
            if extended {
                return match key {
                    0x1c if pressed => Some(b'\n'),
                    0x35 if pressed => Some(b'/'),
                    _ => None,
                };
            }
            match key {
                0x2a => self.left_shift = pressed,
                0x36 => self.right_shift = pressed,
                0x3a => {
                    if pressed && !self.caps_held {
                        self.caps_lock = !self.caps_lock;
                    }
                    self.caps_held = pressed;
                }
                0x02..=0x39 if pressed => {
                    let index = usize::from(key - 0x02);
                    let plain = PLAIN[index];
                    let shift = self.left_shift || self.right_shift;
                    let upper = shift != (self.caps_lock && plain.is_ascii_lowercase());
                    let c = if upper { SHIFTED[index] } else { plain };
                    return (c != 0).then_some(c);
                }
                _ => {}
            }
            None
        }
    }

    /// Mostly the bytes that matter: prefixes, modifiers, error codes.
    fn keyboard_byte(rng: &mut XorShift) -> u8 {
        const INTERESTING: [u8; 26] = [
            0xe0, 0xe1, 0x1d, 0x9d, 0x45, 0xc5, 0x2a, 0xaa, 0x36, 0xb6, 0x3a, 0xba, 0x1e, 0x9e,
            0x1c, 0x9c, 0x35, 0xb5, 0x00, 0x80, 0xff, 0x37, 0xb7, 0x38, 0x5b, 0x01,
        ];
        if rng.below(2) == 0 {
            INTERESTING[rng.below(INTERESTING.len() as u64) as usize]
        } else {
            rng.next() as u8
        }
    }

    /// Line mode types exactly what it typed before key events existed (Escape
    /// aside, which no line accepts).
    #[test]
    fn line_mode_types_what_it_always_typed() {
        let mut rng = XorShift::new(0x7e57_ab1e);
        for _ in 0..300 {
            let (mut typist, mut k) = (Typist::default(), Keyboard::new());
            for _ in 0..1000 {
                let byte = keyboard_byte(&mut rng);
                let expected = typist.feed(byte);
                let got = match k.feed(byte) {
                    Some(Event::Key {
                        pressed: true, ch, ..
                    }) if ch != 0 && ch != 0x1b => Some(ch),
                    _ => None,
                };
                assert_eq!(got, expected, "byte {byte:#04x}");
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
        assert!(!line.is_complete());
        assert!(line.take().is_none());
        assert_eq!(line.input(b'\r'), Echo::Done);
        assert!(line.is_complete());
        assert_eq!(
            line.input(b'z'),
            Echo::None,
            "a complete line is not changed"
        );
        let (bytes, len) = line.take().expect("complete");
        assert_eq!(&bytes[..len], b"ps");
        assert!(bytes[len..].iter().all(|&b| b == 0));
        assert!(!line.is_complete());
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

    /// What the console shows when `typed` arrives, echoed as the kernel
    /// echoes it (`Kernel::poll_input`): one string per line on the screen.
    /// A complete line is taken at once, as by a shell waiting for it.
    fn screen(typed: &[u8]) -> Vec<String> {
        let mut line = Line::new();
        let mut rows = alloc::vec![String::new()];
        for &byte in typed {
            let echo = line.input(byte);
            let row = rows.last_mut().expect("a row");
            match echo {
                Echo::None => {}
                Echo::First(c) => {
                    row.push_str("> ");
                    row.push(char::from(c));
                }
                Echo::Char(c) => row.push(char::from(c)),
                // "\x08 \x08": back, blank out, back.
                Echo::Erase => {
                    row.pop();
                }
                Echo::Done => {
                    assert!(line.take().is_some());
                    rows.push(String::new());
                }
                Echo::Abandoned => rows.push(String::new()),
            }
        }
        rows
    }

    /// Enter on a line whose characters were all erased again delivers no
    /// line, as on a line where nothing was typed, but ends the line on the
    /// screen: the next one must not continue it (`> t^H ^H> help`).
    #[test]
    fn an_emptied_line_ends_on_the_screen() {
        let mut line = Line::new();
        assert_eq!(line.input(b't'), Echo::First(b't'));
        assert_eq!(line.input(0x08), Echo::Erase);
        assert_eq!(line.input(b'\r'), Echo::Abandoned);
        assert!(!line.is_complete());
        assert!(line.take().is_none(), "no line is delivered");
        assert_eq!(line.input(b'\n'), Echo::None, "it has ended already");
        assert_eq!(line.input(b'h'), Echo::First(b'h'), "a new line, marked");

        // The same on the keyboard: T, Backspace, Enter, each pressed and
        // released.
        let mut input = Input::new();
        assert_eq!(
            feed_all(
                &mut input,
                Source::Keyboard,
                &[0x14, 0x94, 0x0e, 0x8e, 0x1c, 0x9c]
            ),
            [
                Action::Echo(Echo::First(b't')),
                Action::None,
                Action::Echo(Echo::Erase),
                Action::None,
                Action::Echo(Echo::Abandoned),
                Action::None,
            ]
        );
        assert!(!input.is_ready());
        assert_eq!(input.take_line(), None);

        assert_eq!(screen(b"t\x08\rhelp\r"), ["> ", "> help", ""]);
        assert_eq!(
            screen(b"t\x7f\r\nhelp\r\n"),
            ["> ", "> help", ""],
            "\\r\\n is one Enter"
        );
        // Everything else is echoed as before.
        assert_eq!(
            screen(b"\r\n\rps\r\n"),
            ["> ps", ""],
            "Enter on a line where nothing was typed shows nothing"
        );
        assert_eq!(screen(b"\x08ab\x08c\r"), ["> ac", ""]);
    }

    /// Typing again on a line whose characters were all erased continues the
    /// line on the screen: its marker is still there (`> h`, not `> > h`).
    #[test]
    fn an_emptied_line_keeps_its_marker() {
        let mut line = Line::new();
        assert_eq!(line.input(b't'), Echo::First(b't'));
        assert_eq!(line.input(0x08), Echo::Erase);
        assert_eq!(line.input(b'h'), Echo::Char(b'h'), "the marker is shown");
        assert_eq!(line.input(b'\r'), Echo::Done);
        let (bytes, len) = line.take().expect("complete");
        assert_eq!(&bytes[..len], b"h");
        assert_eq!(line.input(b'p'), Echo::First(b'p'), "a new line, marked");

        assert_eq!(screen(b"t\x08help\r"), ["> help", ""]);
        assert_eq!(screen(b"ab\x08\x08\x08cd\x7fe\r"), ["> ce", ""]);
    }

    fn moved(dx: i16, dy: i16, buttons: u8) -> Event {
        Event::Mouse { dx, dy, buttons }
    }

    fn drain(q: &mut Queue) -> Vec<Event> {
        core::iter::from_fn(|| q.pop()).collect()
    }

    #[test]
    fn queue_order_and_wrap_around() {
        let mut q = Queue::new();
        assert!(q.is_empty());
        assert_eq!(q.pop(), None);
        for round in 0..5u8 {
            for i in 0..100 {
                assert!(q.push(key(i, true, round, 0)));
            }
            assert_eq!(q.len(), 100);
            for i in 0..100 {
                assert_eq!(q.pop(), Some(key(i, true, round, 0)));
            }
            assert!(q.is_empty());
        }
    }

    #[test]
    fn a_full_queue_drops_new_events() {
        let mut q = Queue::new();
        for i in 0..QUEUE_LEN {
            assert!(q.push(key(i as u8, true, 0, 0)));
        }
        assert!(!q.push(key(0xaa, true, 0, 0)));
        assert!(!q.push(moved(1, 1, 0)), "nothing to merge into");
        assert_eq!(q.len(), QUEUE_LEN);
        assert_eq!(q.pop(), Some(key(0, true, 0, 0)));
        // One place free: a move, then further moves merge into it.
        assert!(q.push(moved(1, 2, 0)));
        assert!(q.push(moved(3, 4, 0)));
        assert!(
            !q.push(moved(0, 0, button::LEFT)),
            "a button change does not merge"
        );
        let events = drain(&mut q);
        assert_eq!(events.len(), QUEUE_LEN);
        assert_eq!(events[0], key(1, true, 0, 0));
        assert_eq!(events[QUEUE_LEN - 2], key(QUEUE_LEN as u8 - 1, true, 0, 0));
        assert_eq!(events[QUEUE_LEN - 1], moved(4, 6, 0));
    }

    #[test]
    fn mouse_moves_merge() {
        let mut q = Queue::new();
        for _ in 0..1000 {
            assert!(q.push(moved(2, -1, 0)));
        }
        assert_eq!(drain(&mut q), [moved(2000, -1000, 0)]);

        // A button change is never merged, neither into a move nor with one.
        for event in [
            moved(1, 0, 0),
            moved(1, 0, 0),
            moved(0, 1, button::LEFT),
            moved(5, 0, button::LEFT),
            moved(5, 0, button::LEFT),
            moved(2, 2, 0),
        ] {
            assert!(q.push(event));
        }
        assert_eq!(
            drain(&mut q),
            [
                moved(2, 0, 0),
                moved(0, 1, button::LEFT),
                moved(10, 0, button::LEFT),
                moved(2, 2, 0),
            ]
        );

        // A key in between keeps the moves apart.
        for event in [moved(1, 0, 0), key(0x1e, true, b'a', 0), moved(1, 0, 0)] {
            assert!(q.push(event));
        }
        assert_eq!(
            drain(&mut q),
            [moved(1, 0, 0), key(0x1e, true, b'a', 0), moved(1, 0, 0)]
        );

        // An event that has been read is not changed any more.
        assert!(q.push(moved(1, 1, 0)));
        assert_eq!(q.pop(), Some(moved(1, 1, 0)));
        assert!(q.push(moved(1, 1, 0)));
        assert_eq!(drain(&mut q), [moved(1, 1, 0)]);

        // Sums that do not fit take a new place.
        for _ in 0..200 {
            assert!(q.push(moved(255, -256, 0)));
        }
        let merged = drain(&mut q);
        assert_eq!(merged.len(), 2);
        let total = merged.iter().fold((0i64, 0i64), |(x, y), e| match *e {
            Event::Mouse { dx, dy, .. } => (x + i64::from(dx), y + i64::from(dy)),
            Event::Key { .. } => panic!("no keys were queued"),
        });
        assert_eq!(total, (200 * 255, 200 * -256));
    }

    #[test]
    fn clearing_forgets_the_buttons() {
        let mut q = Queue::new();
        assert!(q.push(moved(0, 0, button::RIGHT)));
        assert!(q.push(moved(1, 0, button::RIGHT)));
        q.clear();
        assert!(q.is_empty());
        // After a clear, held buttons are news to the reader again.
        assert!(q.push(moved(1, 0, button::RIGHT)));
        assert!(q.push(moved(1, 0, button::RIGHT)));
        assert_eq!(
            drain(&mut q),
            [moved(1, 0, button::RIGHT), moved(1, 0, button::RIGHT)]
        );
    }

    /// Random events, read at random moments: whatever is not dropped arrives
    /// in order, every mouse movement adds up, and every button change arrives
    /// as it happened, at the same position.
    #[test]
    fn queue_keeps_what_matters() {
        let mut rng = XorShift::new(0x0e0e_0e0e);
        for round in 0..200 {
            let mut q = Queue::new();
            let mut sent = Vec::new();
            let mut read = Vec::new();
            let mut buttons = 0;
            // Small rounds never fill the queue, large ones do.
            let reads_one_in = if round % 2 == 0 { 2 } else { 400 };
            for _ in 0..2000 {
                let event = match rng.below(10) {
                    0 => key(rng.next() as u8, rng.below(2) == 0, 0, 0),
                    1 => {
                        buttons = rng.below(8) as u8;
                        moved(rng.below(9) as i16 - 4, rng.below(9) as i16 - 4, buttons)
                    }
                    _ => moved(rng.below(9) as i16 - 4, rng.below(9) as i16 - 4, buttons),
                };
                if q.push(event) {
                    sent.push(event);
                } else {
                    assert_eq!(q.len(), QUEUE_LEN, "dropped only when full");
                    if round % 2 == 0 {
                        panic!("dropped although read often");
                    }
                }
                assert!(q.len() <= QUEUE_LEN);
                if rng.below(reads_one_in) == 0 {
                    read.extend(q.pop());
                }
            }
            read.extend(drain(&mut q));
            if round % 2 == 1 {
                continue; // events were dropped: the rest says nothing about them
            }
            let keys = |events: &[Event]| -> Vec<Event> {
                events
                    .iter()
                    .copied()
                    .filter(|e| matches!(e, Event::Key { .. }))
                    .collect()
            };
            assert_eq!(keys(&read), keys(&sent));
            // Where the mouse is at every button change (and at the end).
            let changes = |events: &[Event]| {
                let (mut x, mut y, mut held) = (0i64, 0i64, 0u8);
                let mut seen = Vec::new();
                for e in events {
                    if let Event::Mouse { dx, dy, buttons } = *e {
                        x += i64::from(dx);
                        y += i64::from(dy);
                        if buttons != held {
                            seen.push((x, y, buttons));
                            held = buttons;
                        }
                    }
                }
                seen.push((x, y, held));
                seen
            };
            assert_eq!(changes(&read), changes(&sent));
            assert!(read.len() <= sent.len());
        }
    }

    fn feed_all(input: &mut Input, source: Source, bytes: &[u8]) -> Vec<Action> {
        bytes.iter().map(|&b| input.feed(source, b)).collect()
    }

    fn read_all(input: &mut Input) -> Vec<Event> {
        let mut events = Vec::new();
        loop {
            let mut words = [0; 5];
            let count = input.read_events(&mut words).expect("event mode");
            if count == 0 {
                return events;
            }
            assert!(
                words[count..].iter().all(|&w| w == 0),
                "unused words stay 0"
            );
            events.extend(
                words[..count]
                    .iter()
                    .map(|&w| Event::decode(w).expect("valid")),
            );
        }
    }

    #[test]
    fn line_mode() {
        let mut input = Input::new();
        assert_eq!(input.mode(), Mode::Lines);
        assert_eq!(
            feed_all(&mut input, Source::Serial, b"hi\x7fo\r"),
            [
                Action::Echo(Echo::First(b'h')),
                Action::Echo(Echo::Char(b'i')),
                Action::Echo(Echo::Erase),
                Action::Echo(Echo::Char(b'o')),
                Action::Echo(Echo::Done),
            ]
        );
        assert!(input.is_ready());
        assert_eq!(
            input.read_events(&mut [0; 5]),
            None,
            "no events in line mode"
        );
        let (bytes, len) = input.take_line().expect("complete");
        assert_eq!(&bytes[..len], b"ho");
        assert!(!input.is_ready());
        // Keys type into the same line; the mouse is ignored.
        let mouse = feed_all(&mut input, Source::Mouse, &[0x09, 0x10, 0x10, 0x08, 0, 0]);
        assert!(mouse.iter().all(|&a| a == Action::None));
        assert_eq!(
            feed_all(
                &mut input,
                Source::Keyboard,
                &[0x2a, 0x23, 0xa3, 0xaa, 0x01, 0x1c]
            ),
            [
                Action::None,
                Action::Echo(Echo::First(b'H')),
                Action::None,
                Action::None,
                Action::None, // Escape types nothing into a line
                Action::Echo(Echo::Done),
            ]
        );
        let (bytes, len) = input.take_line().expect("complete");
        assert_eq!(&bytes[..len], b"H");
    }

    #[test]
    fn event_mode() {
        let mut input = Input::new();
        input.set_mode(Mode::Events);
        assert_eq!(input.mode(), Mode::Events);
        assert!(!input.is_ready());
        assert_eq!(input.read_events(&mut [0; 5]), Some(0));
        assert_eq!(
            feed_all(&mut input, Source::Keyboard, &[0x1e, 0x9e]),
            [Action::Event, Action::Event]
        );
        assert_eq!(
            feed_all(&mut input, Source::Mouse, &[0x29, 0x02, 0xff]),
            [Action::None, Action::None, Action::Event]
        );
        assert_eq!(
            feed_all(&mut input, Source::Serial, b"a\x00\xc3\r\n\x7f\x1b"),
            [
                Action::Event,
                Action::None, // not a character
                Action::None, // not ASCII
                Action::Event,
                Action::None, // \r\n is one Enter
                Action::Event,
                Action::Event,
            ]
        );
        assert!(input.is_ready());
        assert_eq!(input.take_line(), None, "nothing is typed in event mode");
        let serial = |ch| key(key::SERIAL, true, ch, 0);
        assert_eq!(
            read_all(&mut input),
            [
                key(0x1e, true, b'a', 0),
                key(0x1e, false, 0, 0),
                moved(2, 1, button::LEFT),
                serial(b'a'),
                serial(b'\n'),
                serial(0x08),
                serial(0x1b),
            ]
        );
        assert!(!input.is_ready());
        // Every line ending is one Enter.
        let _ = feed_all(&mut input, Source::Serial, b"\n\n\r\r\r\nx\n");
        let enters: Vec<u8> = read_all(&mut input)
            .into_iter()
            .map(|e| match e {
                Event::Key { ch, .. } => ch,
                Event::Mouse { .. } => panic!("no mouse here"),
            })
            .collect();
        assert_eq!(enters, b"\n\n\n\n\nx\n");
    }

    #[test]
    fn switching_modes_discards_input_but_not_device_state() {
        let mut input = Input::new();
        let _ = feed_all(&mut input, Source::Serial, b"half");
        input.set_mode(Mode::Events);
        assert!(!input.is_ready(), "the half-typed line is gone");
        let _ = feed_all(&mut input, Source::Serial, b"xyz");
        // Shift goes down, half a mouse packet arrives...
        let _ = feed_all(&mut input, Source::Keyboard, &[0x2a]);
        let _ = feed_all(&mut input, Source::Mouse, &[0x08, 0x05]);
        assert!(input.is_ready());
        input.set_mode(Mode::Events);
        assert!(!input.is_ready(), "the queued events are gone");
        // ... and both are still known after the switch.
        let _ = feed_all(&mut input, Source::Mouse, &[0x00]);
        let _ = feed_all(&mut input, Source::Keyboard, &[0x1e]);
        assert_eq!(
            read_all(&mut input),
            [moved(5, 0, 0), key(0x1e, true, b'A', SHIFT)]
        );
        input.set_mode(Mode::Lines);
        assert_eq!(input.read_events(&mut [0; 5]), None);
        let _ = feed_all(&mut input, Source::Keyboard, &[0x1e, 0xaa, 0x1e]);
        let _ = feed_all(&mut input, Source::Serial, b"\n");
        let (bytes, len) = input.take_line().expect("complete");
        assert_eq!(&bytes[..len], b"Aa");
        // Staying in line mode discards the line all the same, complete or not.
        let _ = feed_all(&mut input, Source::Serial, b"abc");
        input.set_mode(Mode::Lines);
        let _ = feed_all(&mut input, Source::Serial, b"d\n");
        input.set_mode(Mode::Lines);
        assert_eq!(input.take_line(), None);
        // A `\r` before a switch does not swallow a `\n` after it.
        input.set_mode(Mode::Events);
        let _ = feed_all(&mut input, Source::Serial, b"\r");
        input.set_mode(Mode::Events);
        let _ = feed_all(&mut input, Source::Serial, b"\n");
        assert_eq!(read_all(&mut input), [key(key::SERIAL, true, b'\n', 0)]);
    }

    #[test]
    fn mode_arguments() {
        assert_eq!(Mode::from_abi(LINES), Some(Mode::Lines));
        assert_eq!(Mode::from_abi(EVENTS), Some(Mode::Events));
        for bad in [2, 3, 0x100, u64::MAX] {
            assert_eq!(Mode::from_abi(bad), None);
        }
    }

    /// Any input from any device, in any mode, read at any moment: nothing
    /// panics, the queue stays bounded, and everything read is well formed.
    #[test]
    fn random_input_from_every_device() {
        let mut rng = XorShift::new(0xd35c_7001);
        let mut input = Input::new();
        let mut lines = 0;
        let mut events = 0;
        for _ in 0..200_000 {
            let source = match rng.below(3) {
                0 => Source::Serial,
                1 => Source::Keyboard,
                _ => Source::Mouse,
            };
            let byte = if source == Source::Keyboard {
                keyboard_byte(&mut rng)
            } else {
                rng.next() as u8
            };
            match input.feed(source, byte) {
                Action::Echo(echo) => {
                    assert_eq!(input.mode(), Mode::Lines);
                    assert_ne!(echo, Echo::None);
                    if let Echo::First(c) | Echo::Char(c) = echo {
                        assert!((0x20..=0x7e).contains(&c));
                    }
                }
                Action::Event => assert!(input.is_ready()),
                Action::None => {}
            }
            assert!(input.queue.len() <= QUEUE_LEN);
            match rng.below(500) {
                0 => input.set_mode(Mode::Lines),
                1 => input.set_mode(Mode::Events),
                2..=20 => {
                    if let Some((bytes, len)) = input.take_line() {
                        assert!(bytes[..len].iter().all(|b| (0x20..=0x7e).contains(b)));
                        assert!(bytes[len..].iter().all(|&b| b == 0));
                        lines += 1;
                    }
                    let mut words = [0; 5];
                    if let Some(count) = input.read_events(&mut words) {
                        for &word in &words[..count] {
                            match Event::decode(word).expect("valid") {
                                Event::Key { code, ch, .. } => {
                                    assert!(code != key::SERIAL || ch != 0);
                                }
                                Event::Mouse { buttons, .. } => assert_eq!(buttons & !7, 0),
                            }
                            events += 1;
                        }
                    }
                }
                _ => {}
            }
        }
        assert!(
            lines > 100 && events > 10_000,
            "{lines} lines, {events} events"
        );
    }
}
