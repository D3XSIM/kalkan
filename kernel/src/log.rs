//! Kernel log: on the serial port and, if the machine has a framebuffer, on the
//! screen.

use core::fmt::{self, Write};

use crate::arch::{fbcon, serial};
use crate::sync::SpinLock;

/// Sends bytes to every log device.
fn emit(bytes: &[u8]) {
    serial::write_bytes(bytes);
    fbcon::write(bytes);
}

struct Sink;

impl Write for Sink {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        emit(s.as_bytes());
        Ok(())
    }
}

static LOG: SpinLock<()> = SpinLock::new(());

/// An address in a kernel log line.
///
/// Test kernels (feature `selftest`) print it; every other kernel prints
/// `<hidden>`. The console may be captured, shared or readable by others, and an
/// address on it would give away the KASLR slide or the layout of an address
/// space. (Panic messages still print addresses: the system halts right after,
/// and the next boot is randomised afresh.)
#[derive(Clone, Copy, Debug)]
pub struct Addr(pub u64);

impl fmt::Display for Addr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if cfg!(feature = "selftest") {
            write!(f, "{:#x}", self.0)
        } else {
            f.write_str("<hidden>")
        }
    }
}

#[doc(hidden)]
pub fn _print(args: fmt::Arguments<'_>) {
    let _guard = LOG.lock();
    let _ = Sink.write_fmt(args);
    fbcon::flush();
}

/// Prints even if the log lock is held (panic path only).
pub fn print_force(args: fmt::Arguments<'_>) {
    // Even in the middle of a process's output, this is the kernel speaking.
    fbcon::untrusted(false);
    let _ = Sink.write_fmt(args);
    fbcon::flush();
}

/// Writes bytes that originate from user space.
///
/// Untrusted output is sanitised: only printable ASCII, newline and tab pass
/// through; everything else (including ESC) is replaced by `?`. A process can
/// therefore never inject terminal escape sequences into the operator's console
/// or forge kernel log lines. Nor does its output ever reach the strip at the
/// bottom of the screen, which shows the kernel's own lines only.
pub fn write_untrusted(prefix: &str, bytes: &[u8]) {
    let _guard = LOG.lock();
    fbcon::untrusted(true);
    let mut line_start = true;
    for &b in bytes {
        if line_start {
            // On the screen the name of the process is coloured, so that lines
            // from untrusted processes are told apart from the kernel's at a
            // glance. (The escape codes come from the kernel, not the process.)
            serial::write_bytes(prefix.as_bytes());
            fbcon::write(b"[36m");
            fbcon::write(prefix.as_bytes());
            fbcon::write(b"[0m");
            line_start = false;
        }
        let c = match b {
            b'\n' => {
                line_start = true;
                b'\n'
            }
            b'\t' | 0x20..=0x7e => b,
            _ => b'?',
        };
        emit(&[c]);
    }
    if !line_start {
        emit(b"\n");
    }
    fbcon::untrusted(false);
    fbcon::flush();
}

/// Prints to the kernel log.
#[macro_export]
macro_rules! kprint {
    ($($arg:tt)*) => { $crate::log::_print(format_args!($($arg)*)) };
}

/// Prints a line to the kernel log.
#[macro_export]
macro_rules! kprintln {
    () => { $crate::kprint!("\n") };
    ($($arg:tt)*) => { $crate::log::_print(format_args!("{}\n", format_args!($($arg)*))) };
}
