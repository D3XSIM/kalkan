//! The PS/2 mouse: its three-byte packets, decoded into mouse events.
//!
//! | Byte | Bits |
//! |------|------|
//! | 0    | 0 left, 1 right, 2 middle button held; 3 always set; 4 sign of X; 5 sign of Y; 6 X overflow; 7 Y overflow |
//! | 1    | X movement: the low 8 bits of a 9-bit two's complement number (right is positive) |
//! | 2    | Y movement, likewise (up is positive)                                               |
//!
//! The decoder is a pure state machine, tested on the host with every first
//! byte and every movement (and with all 2^24 sequences of three bytes in a
//! stress test). Nothing in a packet marks where it begins except bit 3 of its
//! first byte, so a byte can only start a packet if that bit is set **and both
//! overflow bits are clear**; any other byte that arrives where a packet should
//! begin is dropped. That is how the decoder finds the packet boundaries again
//! after a byte was lost: a random movement byte passes for the start of a
//! packet one time in eight (a movement of less than 8 units either way never
//! does), and every byte that does not brings the decoder one byte closer to
//! the real start. Overflow is the price: it reports a movement too fast to be
//! measured, which at the default settings the kernel sets (100 reports a
//! second, 4 units per millimetre) takes a hand faster than six metres a
//! second, so such packets are dropped rather than guessed.
//!
//! The same rule copes with a mouse that the firmware, or the system that ran
//! before a warm reboot, left in IntelliMouse mode (the kernel sets the
//! defaults but does not reset the mouse, which can take longer than the
//! kernel waits): such a mouse sends the wheel's movement in a fourth byte,
//! and a movement of -8..=7 never makes a byte that can start a packet, so it
//! is dropped and the packets around it decode as they would without it.

use crate::abi::input::{Event, button};

/// Bits of a packet's first byte.
const LEFT: u8 = 1 << 0;
const RIGHT: u8 = 1 << 1;
const MIDDLE: u8 = 1 << 2;
const ALWAYS_SET: u8 = 1 << 3;
const X_NEGATIVE: u8 = 1 << 4;
const Y_NEGATIVE: u8 = 1 << 5;
const X_OVERFLOW: u8 = 1 << 6;
const Y_OVERFLOW: u8 = 1 << 7;

/// Decoder for the standard three-byte packets of a PS/2 mouse.
#[derive(Clone, Copy, Debug, Default)]
pub struct Mouse {
    /// The first two bytes of the packet being received.
    packet: [u8; 2],
    /// How many bytes of it have arrived (0, 1 or 2).
    len: u8,
    /// The buttons held according to the last event ([`button`] bits).
    buttons: u8,
}

impl Mouse {
    /// A mouse that has sent nothing yet, with no button held.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            packet: [0; 2],
            len: 0,
            buttons: 0,
        }
    }

    /// `true` if `byte` can be the first byte of a packet.
    #[must_use]
    pub const fn starts_packet(byte: u8) -> bool {
        byte & (ALWAYS_SET | X_OVERFLOW | Y_OVERFLOW) == ALWAYS_SET
    }

    /// Feeds one byte from the mouse; returns the event of the packet it
    /// completes. A packet that neither moves nor changes a button is no event.
    pub fn feed(&mut self, byte: u8) -> Option<Event> {
        match self.len {
            // Out of step with the packets: wait for one to begin.
            0 if !Self::starts_packet(byte) => None,
            0 | 1 => {
                self.packet[usize::from(self.len)] = byte;
                self.len += 1;
                None
            }
            _ => {
                self.len = 0;
                let [flags, x] = self.packet;
                let dx = delta(x, flags & X_NEGATIVE != 0);
                // Up is positive on the wire, down in an event.
                let dy = -delta(byte, flags & Y_NEGATIVE != 0);
                let buttons = buttons(flags);
                if dx == 0 && dy == 0 && buttons == self.buttons {
                    return None;
                }
                self.buttons = buttons;
                Some(Event::Mouse { dx, dy, buttons })
            }
        }
    }
}

/// A 9-bit two's complement number: its low 8 bits and its sign.
const fn delta(low: u8, negative: bool) -> i16 {
    low as i16 - if negative { 256 } else { 0 }
}

/// The [`button`] bits for the buttons in a packet's first byte.
const fn buttons(flags: u8) -> u8 {
    let mut held = 0;
    if flags & LEFT != 0 {
        held |= button::LEFT;
    }
    if flags & RIGHT != 0 {
        held |= button::RIGHT;
    }
    if flags & MIDDLE != 0 {
        held |= button::MIDDLE;
    }
    held
}

#[cfg(test)]
mod tests {
    extern crate alloc;
    use alloc::vec::Vec;

    use super::*;
    use crate::testutil::XorShift;

    /// What a packet means, read straight from the protocol description.
    fn meaning(packet: [u8; 3]) -> (i16, i16, u8) {
        let signed = |low: u8, negative: bool| i16::from(low) - if negative { 256 } else { 0 };
        let dx = signed(packet[1], packet[0] & 0x10 != 0);
        let up = signed(packet[2], packet[0] & 0x20 != 0);
        let mut held = 0;
        for (bit, name) in [(1, button::LEFT), (2, button::RIGHT), (4, button::MIDDLE)] {
            if packet[0] & bit != 0 {
                held |= name;
            }
        }
        (dx, -up, held)
    }

    fn feed_all(m: &mut Mouse, bytes: &[u8]) -> Vec<Event> {
        bytes.iter().filter_map(|&b| m.feed(b)).collect()
    }

    fn moved(dx: i16, dy: i16, buttons: u8) -> Event {
        Event::Mouse { dx, dy, buttons }
    }

    #[test]
    fn packets() {
        let mut m = Mouse::new();
        assert_eq!(feed_all(&mut m, &[0x08, 0, 0]), [], "nothing happened");
        assert_eq!(
            feed_all(&mut m, &[0x08, 1, 1]),
            [moved(1, -1, 0)],
            "right, up"
        );
        assert_eq!(feed_all(&mut m, &[0x38, 0xff, 0xfe]), [moved(-1, 2, 0)]);
        assert_eq!(
            feed_all(&mut m, &[0x09, 0, 0]),
            [moved(0, 0, button::LEFT)],
            "a press without movement"
        );
        assert_eq!(
            feed_all(&mut m, &[0x09, 0, 0]),
            [],
            "the same buttons, no movement"
        );
        assert_eq!(
            feed_all(&mut m, &[0x0e, 3, 0]),
            [moved(3, 0, button::RIGHT | button::MIDDLE)]
        );
        assert_eq!(
            feed_all(&mut m, &[0x08, 0, 0]),
            [moved(0, 0, 0)],
            "released"
        );
        // The extremes of a 9-bit number.
        assert_eq!(feed_all(&mut m, &[0x18, 0x00, 0]), [moved(-256, 0, 0)]);
        assert_eq!(feed_all(&mut m, &[0x08, 0xff, 0]), [moved(255, 0, 0)]);
        assert_eq!(feed_all(&mut m, &[0x28, 0, 0x00]), [moved(0, 256, 0)]);
        assert_eq!(feed_all(&mut m, &[0x08, 0, 0xff]), [moved(0, -255, 0)]);
    }

    /// Every packet followed by the fourth byte of IntelliMouse mode, for every
    /// wheel movement of -8..=7, decodes as the packet alone does.
    #[test]
    fn a_wheel_byte_after_each_packet_is_dropped() {
        let mut with_wheel = Mouse::new();
        let mut without = Mouse::new();
        for flags in (0..=255).filter(|&b| Mouse::starts_packet(b)) {
            for x in 0..=255u8 {
                for wheel in -8i8..=7 {
                    let y = x.wrapping_mul(29) ^ wheel.cast_unsigned();
                    let expected = feed_all(&mut without, &[flags, x, y]);
                    assert_eq!(
                        feed_all(&mut with_wheel, &[flags, x, y, wheel.cast_unsigned()]),
                        expected,
                        "{flags:#04x} {x:#04x} {y:#04x}, wheel {wheel}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_packet_starts_only_with_bit_3_and_no_overflow() {
        for byte in 0..=255u8 {
            let expected = byte & 0x08 != 0 && byte & 0xc0 == 0;
            assert_eq!(Mouse::starts_packet(byte), expected, "{byte:#04x}");
        }
        // Overflow: the first byte is dropped, and so is the packet.
        let mut m = Mouse::new();
        for first in [0x48, 0x88, 0xc8, 0x4f, 0xff] {
            assert_eq!(feed_all(&mut m, &[first, 0x00, 0x00]), []);
            assert_eq!(m.len, 0);
        }
        assert_eq!(feed_all(&mut m, &[0x08, 0x05, 0x00]), [moved(5, 0, 0)]);
    }

    /// Every first byte with every value of each movement byte.
    #[test]
    fn every_first_byte_and_movement() {
        for first in 0..=255u8 {
            for value in 0..=255u8 {
                for packet in [[first, value, 0], [first, 0, value]] {
                    let mut m = Mouse::new();
                    let events = feed_all(&mut m, &packet);
                    if Mouse::starts_packet(first) {
                        let (dx, dy, buttons) = meaning(packet);
                        let expected: Vec<Event> = (dx != 0 || dy != 0 || buttons != 0)
                            .then_some(moved(dx, dy, buttons))
                            .into_iter()
                            .collect();
                        assert_eq!(events, expected, "{packet:02x?}");
                        assert_eq!(m.len, 0, "a packet is three bytes");
                    } else {
                        // The first byte is dropped: two bytes are no packet.
                        assert_eq!(events, [], "{packet:02x?}");
                    }
                }
            }
        }
    }

    /// Long-running variant: every one of the 2^24 three-byte sequences
    /// (`cargo test -p kalkan-core --release -- --ignored`).
    #[test]
    #[ignore = "stress test, takes a while without --release"]
    fn every_packet_stress() {
        for first in 0..=255u8 {
            for x in 0..=255u8 {
                for y in 0..=255u8 {
                    let packet = [first, x, y];
                    let mut m = Mouse::new();
                    let event = packet.iter().fold(None, |_, &b| m.feed(b));
                    let (dx, dy, buttons) = meaning(packet);
                    let moves = dx != 0 || dy != 0 || buttons != 0;
                    if Mouse::starts_packet(first) && moves {
                        assert_eq!(event, Some(moved(dx, dy, buttons)));
                    } else {
                        assert_eq!(event, None);
                    }
                    assert!(m.len < 3);
                }
            }
        }
    }

    /// A random packet that a mouse could send, with some movement.
    fn random_packet(rng: &mut XorShift, buttons: u8) -> [u8; 3] {
        loop {
            let first = 0x08 | buttons | ((rng.below(4) as u8) << 4);
            let packet = [first, rng.next() as u8, rng.next() as u8];
            if meaning(packet).0 != 0 {
                return packet;
            }
        }
    }

    #[test]
    fn in_step_again_one_packet_after_garbage() {
        let mut rng = XorShift::new(0x5e_c0de);
        for _ in 0..3000 {
            let mut m = Mouse::new();
            let len = rng.below(12) as usize;
            let garbage = rng.bytes(len);
            let _ = feed_all(&mut m, &garbage);
            for round in 0..6 {
                // Movement bytes that cannot be taken for the start of a packet.
                let packet = loop {
                    let buttons = rng.below(8) as u8;
                    let mut packet = random_packet(&mut rng, buttons);
                    for b in &mut packet[1..] {
                        *b &= !0x08;
                    }
                    if meaning(packet).0 != 0 {
                        break packet;
                    }
                };
                let events = feed_all(&mut m, &packet);
                if round > 0 {
                    let (dx, dy, buttons) = meaning(packet);
                    assert_eq!(events, [moved(dx, dy, buttons)], "{garbage:02x?}");
                }
            }
        }
    }

    /// With movement bytes that can look like the start of a packet, getting
    /// back in step can take a few packets; once in step, the decoder stays.
    #[test]
    fn in_step_again_after_garbage_with_any_movement() {
        let mut rng = XorShift::new(0x0dd_ba11);
        let mut slowest = 0;
        for _ in 0..3000 {
            let mut m = Mouse::new();
            let len = rng.below(12) as usize;
            let garbage = rng.bytes(len);
            let _ = feed_all(&mut m, &garbage);
            let mut in_step = None;
            for i in 0..40 {
                let buttons = rng.below(8) as u8;
                let packet = random_packet(&mut rng, buttons);
                // Nothing pending where a packet begins: in step from here on.
                if in_step.is_none() && m.len == 0 {
                    in_step = Some(i);
                }
                let events = feed_all(&mut m, &packet);
                if in_step.is_some() {
                    let (dx, dy, buttons) = meaning(packet);
                    assert_eq!(events, [moved(dx, dy, buttons)], "{garbage:02x?}");
                }
            }
            slowest = slowest.max(in_step.expect("in step within 40 packets"));
        }
        assert!(slowest <= 10, "took {slowest} packets");
    }

    #[test]
    fn random_bytes_give_well_formed_events() {
        let mut rng = XorShift::new(0xb17e5);
        let mut m = Mouse::new();
        let mut buttons = 0;
        for _ in 0..200_000 {
            if let Some(event) = m.feed(rng.next() as u8) {
                let Event::Mouse {
                    dx,
                    dy,
                    buttons: held,
                } = event
                else {
                    panic!("a mouse sends no keys: {event:?}");
                };
                assert!((-256..=255).contains(&dx) && (-255..=256).contains(&dy));
                assert_eq!(held & !0b111, 0);
                assert!(dx != 0 || dy != 0 || held != buttons, "an empty event");
                buttons = held;
            }
            assert!(m.len < 3);
        }
    }
}
