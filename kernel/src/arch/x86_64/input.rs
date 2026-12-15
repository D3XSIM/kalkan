//! Input devices, polled: the serial port's receiver, and the PS/2 controller
//! with its keyboard and mouse.
//!
//! Nothing here uses interrupts. The kernel looks at the devices on every timer
//! tick and whenever a process asks for input, which keeps the interrupt paths
//! (and their attack surface) exactly as small as they were. [`init`] turns the
//! mouse on at boot, and leaves the controller's interrupts off.
//!
//! The bytes go to [`kcore::input`], where they are decoded; nothing here
//! interprets them.

use kcore::input::Source;

use super::port::{inb, outb};

const COM1: u16 = 0x3f8;
const PS2_DATA: u16 = 0x60;
/// Read: the controller's status. Written: a command for the controller.
const PS2_STATUS: u16 = 0x64;
const PS2_COMMAND: u16 = 0x64;

/// Status: a byte waits in `PS2_DATA`.
const OUTPUT_FULL: u8 = 1 << 0;
/// Status: the controller has not taken the last byte written to it yet.
const INPUT_FULL: u8 = 1 << 1;
/// Status: the waiting byte comes from the mouse.
const FROM_MOUSE: u8 = 1 << 5;

/// Controller commands.
const READ_CONFIG: u8 = 0x20;
const WRITE_CONFIG: u8 = 0x60;
const DISABLE_MOUSE_PORT: u8 = 0xa7;
const ENABLE_MOUSE_PORT: u8 = 0xa8;
const DISABLE_KEYBOARD_PORT: u8 = 0xad;
const ENABLE_KEYBOARD_PORT: u8 = 0xae;
/// The next data byte goes to the mouse.
const TO_MOUSE: u8 = 0xd4;

/// Configuration byte: interrupts for the keyboard and for the mouse.
const IRQS: u8 = 0b11;
/// Configuration byte: the mouse's clock is off (the port is disabled).
const MOUSE_CLOCK_OFF: u8 = 1 << 5;

/// Mouse commands, and its answers.
const SET_DEFAULTS: u8 = 0xf6;
const ENABLE_REPORTING: u8 = 0xf4;
const ACK: u8 = 0xfa;
const RESEND: u8 = 0xfe;
const ERROR: u8 = 0xfc;

/// Most bytes taken from one device per poll: a babbling device cannot stall
/// the kernel. The keyboard and the mouse share the controller.
const BURST: usize = 32;
/// How many times the status register is read before a controller or a mouse
/// counts as absent (comfortably longer than the 20 ms a PS/2 device may take
/// to answer, at about a microsecond per read).
const PATIENCE: u32 = 100_000;

/// What [`init`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ps2 {
    /// No PS/2 controller: input comes from the serial line only.
    Absent,
    /// A controller (and maybe a keyboard), but no mouse that answered.
    NoMouse,
    /// A controller, and a mouse that now reports its movements.
    Mouse,
}

/// Prepares the PS/2 controller: both ports enabled, the mouse reporting with
/// its default settings (three-byte packets, 100 a second), and no interrupts.
/// Every wait is bounded, so a machine without a controller or without a mouse
/// only takes a little longer to boot; whatever fails, the keyboard port is
/// enabled again.
pub fn init() -> Ps2 {
    if status() == 0xff {
        return Ps2::Absent;
    }
    // SAFETY: the ports belong to the PS/2 controller, which is there. The
    // commands below only switch its two ports off and on and set up the
    // mouse; the configuration byte keeps the firmware's settings, except that
    // both interrupts are turned off (nothing would handle them).
    unsafe {
        // Quiet while the controller is configured.
        let quiet = command(DISABLE_KEYBOARD_PORT) && command(DISABLE_MOUSE_PORT);
        flush();
        // Written before the mouse port is enabled, which turns the mouse's
        // clock on: the byte read here still has it off.
        let configured = quiet
            && command(READ_CONFIG)
            && read(false).is_some_and(|config| command(WRITE_CONFIG) && write(config & !IRQS));
        let mouse = configured
            && command(ENABLE_MOUSE_PORT)
            // A controller with a single port leaves the mouse's clock off.
            && command(READ_CONFIG)
            && read(false).is_some_and(|config| config & MOUSE_CLOCK_OFF == 0)
            && mouse_command(SET_DEFAULTS)
            && mouse_command(ENABLE_REPORTING);
        if !mouse {
            command(DISABLE_MOUSE_PORT);
        }
        if !command(ENABLE_KEYBOARD_PORT) {
            Ps2::Absent
        } else if mouse {
            Ps2::Mouse
        } else {
            Ps2::NoMouse
        }
    }
}

/// The controller's status register (0xff if there is no controller).
fn status() -> u8 {
    // SAFETY: reading the status register has no side effects.
    unsafe { inb(PS2_STATUS) }
}

/// Waits until the controller can take a byte.
fn ready_for_input() -> bool {
    (0..PATIENCE).any(|_| status() & INPUT_FULL == 0)
}

/// Writes a command for the controller, once it can take one.
///
/// # Safety
///
/// `c` must be a command whose effect the caller wants.
unsafe fn command(c: u8) -> bool {
    if !ready_for_input() {
        return false;
    }
    // SAFETY: the command is the caller's.
    unsafe { outb(PS2_COMMAND, c) };
    true
}

/// Writes a data byte for the controller or a device, once it can take one.
///
/// # Safety
///
/// The byte must be what the controller or the device expects next.
unsafe fn write(byte: u8) -> bool {
    if !ready_for_input() {
        return false;
    }
    // SAFETY: the byte is the caller's.
    unsafe { outb(PS2_DATA, byte) };
    true
}

/// Waits for a byte from the mouse (`from_mouse`) or else from the controller,
/// and takes it. Bytes from the other one are dropped meanwhile.
fn read(from_mouse: bool) -> Option<u8> {
    for _ in 0..PATIENCE {
        let status = status();
        if status & OUTPUT_FULL != 0 {
            // SAFETY: reading the data register takes the waiting byte.
            let byte = unsafe { inb(PS2_DATA) };
            if (status & FROM_MOUSE != 0) == from_mouse {
                return Some(byte);
            }
        }
    }
    None
}

/// Drops the bytes that are waiting.
fn flush() {
    for _ in 0..BURST {
        if status() & OUTPUT_FULL == 0 {
            return;
        }
        // SAFETY: reading the data register takes the waiting byte.
        unsafe { inb(PS2_DATA) };
    }
}

/// Sends a command to the mouse; `true` once the mouse acknowledged it. Other
/// bytes from the mouse meanwhile (if it was reporting already) are dropped.
///
/// # Safety
///
/// `c` must be a mouse command whose effect the caller wants.
unsafe fn mouse_command(c: u8) -> bool {
    // SAFETY: the command is the caller's.
    if !unsafe { command(TO_MOUSE) && write(c) } {
        return false;
    }
    // A few bytes of a packet may still be on their way.
    for _ in 0..BURST {
        match read(true) {
            Some(ACK) => return true,
            Some(RESEND | ERROR) | None => return false,
            Some(_) => {}
        }
    }
    false
}

/// Calls `sink` with every byte that has arrived since the last poll, and the
/// device it came from.
pub fn poll(mut sink: impl FnMut(Source, u8)) {
    // SAFETY: reading the line status and receive registers of COM1 has no
    // effect beyond taking the received byte.
    unsafe {
        for _ in 0..BURST {
            let status = inb(COM1 + 5);
            // 0xff: there is no UART at this address.
            if status == 0xff || status & 1 == 0 {
                break;
            }
            sink(Source::Serial, inb(COM1));
        }
    }
    // SAFETY: reading the status and output registers of the PS/2 controller
    // takes one byte a device sent, nothing else.
    unsafe {
        for _ in 0..2 * BURST {
            let status = inb(PS2_STATUS);
            // 0xff: no controller.
            if status == 0xff || status & OUTPUT_FULL == 0 {
                break;
            }
            let byte = inb(PS2_DATA);
            let source = if status & FROM_MOUSE != 0 {
                Source::Mouse
            } else {
                Source::Keyboard
            };
            sink(source, byte);
        }
    }
}
