//! Input devices, polled: the serial port's receiver and the PS/2 keyboard.
//!
//! Nothing here uses interrupts. The kernel looks at both devices on every timer
//! tick and whenever a process asks for input, which keeps the interrupt paths
//! (and their attack surface) exactly as small as they were.

use kcore::input::Keyboard;

use super::Racy;
use super::port::inb;

const COM1: u16 = 0x3f8;
const PS2_DATA: u16 = 0x60;
const PS2_STATUS: u16 = 0x64;
/// Most bytes taken from one device per poll: a babbling device cannot stall
/// the kernel.
const BURST: usize = 32;

static KEYBOARD: Racy<Keyboard> = Racy::new(Keyboard::new());

/// Calls `sink` with every character that has arrived since the last poll.
pub fn poll(mut sink: impl FnMut(u8)) {
    // SAFETY: reading the line status and receive registers of COM1 has no
    // effect beyond taking the received byte.
    unsafe {
        for _ in 0..BURST {
            let status = inb(COM1 + 5);
            // 0xff: there is no UART at this address.
            if status == 0xff || status & 1 == 0 {
                break;
            }
            sink(inb(COM1));
        }
    }
    // SAFETY: single CPU, never re-entered (see `Racy`).
    let keyboard = unsafe { &mut *KEYBOARD.get() };
    // SAFETY: reading the status and output registers of the keyboard
    // controller takes one byte the device sent, nothing else.
    unsafe {
        for _ in 0..BURST {
            let status = inb(PS2_STATUS);
            // 0xff: no controller. Bit 0: a byte is waiting.
            if status == 0xff || status & 1 == 0 {
                break;
            }
            let code = inb(PS2_DATA);
            // Bit 5: the byte comes from the mouse port.
            if status & 0x20 == 0
                && let Some(c) = keyboard.feed(code)
            {
                sink(c);
            }
        }
    }
}
