//! The Kalkan desktop: windows, a taskbar, a start menu and a few apps, in an
//! untrusted process (`docs/DESKTOP.md`).
//!
//! Everything the desktop shows and does lives in `kalkan-gui`; this process
//! only moves data between it and the kernel. It maps the screen through its
//! screen capability, switches console input to events and sleeps on its
//! notification until input arrives. Each change is drawn into a band of rows
//! in ordinary memory and copied to the screen (video memory is never read).
//! Whatever needs authority is a request to the root task on the desktop
//! endpoint ([`Root`]).
//!
//! The process holds five capabilities and nothing else: it can draw above the
//! kernel's strip and read the keyboard and the mouse, and it can ask.

#![no_std]
#![no_main]

use core::cell::UnsafeCell;
use core::fmt;

use gui::system::{self, Attack, Cap, Ending, Job, Memory, System, SystemInfo};
use gui::{Canvas, Desktop, Point, Rect};
use libkalkan::desktop::{flags, request, slot};
use libkalkan::selftest::{self, Expect, Target};
use libkalkan::{self as k, Error, Rights, abi, println};

/// Where the screen is mapped in the desktop's address space.
const SCREEN_VA: u64 = 0x0000_6000_0000_0000;
/// Pixels composed at a time: a band of rows of a dirty rectangle.
const BAND_PIXELS: usize = 64 * 1024;
/// The largest screen the desktop accepts.
const MAX_SIDE: u64 = 16_384;

/// A static the desktop's only thread uses (see [`run`]).
struct Static<T>(UnsafeCell<T>);

// SAFETY: the desktop process has a single thread, and `run` takes the one
// reference to each `Static` once.
unsafe impl<T> Sync for Static<T> {}

/// The band (256 KiB, in `.bss`: the stack is far too small for it).
static BAND: Static<[u32; BAND_PIXELS]> = Static(UnsafeCell::new([0; BAND_PIXELS]));
/// Everything the desktop shows (in `.bss` too).
static DESKTOP: Static<Desktop> = Static(UnsafeCell::new(Desktop::new(env!("CARGO_PKG_VERSION"))));

// The attack outcomes are reproduced in `kalkan-gui`; they must agree.
const _: () = assert!(system::EXIT_ESCAPED == selftest::EXIT_ESCAPED);
const _: () = assert!(system::EXIT_NOT_APPLICABLE == selftest::EXIT_NOT_APPLICABLE);
const _: () = assert!(system::JOBS as u64 == libkalkan::desktop::JOBS);
const _: () = assert!(system::JOB_NONE == libkalkan::desktop::job::NONE);
const _: () = assert!(system::JOB_SPIN == libkalkan::desktop::job::SPIN);

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    k::set_console(slot::CONSOLE);
    let code = match run() {
        Ok(never) => match never {},
        Err(e) => {
            println!("error: {e}");
            1
        }
    };
    k::thread_exit(code)
}

/// Why the desktop could not start.
enum Failure {
    Call(&'static str, Error),
    Screen(&'static str),
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Call(what, e) => write!(f, "{what}: {}", e.name()),
            Self::Screen(what) => write!(f, "unusable screen: {what}"),
        }
    }
}

/// How the screen's memory is laid out.
#[derive(Clone, Copy)]
struct Screen {
    width: i32,
    height: i32,
    /// Pixels (not bytes) from one row to the next.
    stride: usize,
    /// How a colour `0x00RRGGBB` becomes a pixel.
    format: Format,
}

#[derive(Clone, Copy)]
enum Format {
    /// The pixel is the colour.
    Native,
    /// Each channel is cut to `bits` and moved to `shift`.
    Packed {
        red: (u32, u32),
        green: (u32, u32),
        blue: (u32, u32),
    },
}

impl Format {
    fn new(format: u64) -> Result<Self, Failure> {
        let channels = [
            abi::screen::red(format),
            abi::screen::green(format),
            abi::screen::blue(format),
        ];
        for (bits, shift) in channels {
            if !(1..=8).contains(&bits) || u32::from(shift) + u32::from(bits) > 32 {
                return Err(Failure::Screen("pixel format"));
            }
        }
        if channels == [(8, 16), (8, 8), (8, 0)] {
            return Ok(Self::Native);
        }
        let c = |(bits, shift): (u8, u8)| (u32::from(bits), u32::from(shift));
        Ok(Self::Packed {
            red: c(channels[0]),
            green: c(channels[1]),
            blue: c(channels[2]),
        })
    }

    fn pixel(self, rgb: u32) -> u32 {
        match self {
            Self::Native => rgb,
            Self::Packed { red, green, blue } => {
                let channel =
                    |value: u32, (bits, shift): (u32, u32)| ((value & 0xff) >> (8 - bits)) << shift;
                channel(rgb >> 16, red) | channel(rgb >> 8, green) | channel(rgb, blue)
            }
        }
    }
}

/// Maps the screen and learns its layout.
fn map_screen() -> Result<Screen, Failure> {
    let info = k::screen_info(slot::SCREEN).map_err(|e| Failure::Call("screen_info", e))?;
    let format = Format::new(info.format)?;
    if info.width == 0 || info.height == 0 || info.width > MAX_SIDE || info.height > MAX_SIDE {
        return Err(Failure::Screen("size"));
    }
    if info.pitch % 4 != 0 || info.pitch < info.width * 4 {
        return Err(Failure::Screen("pitch"));
    }
    // The last row drawn must end inside the mapping.
    let needed = (info.height - 1) * info.pitch + info.width * 4;
    if info.bytes < needed {
        return Err(Failure::Screen("mapping too small"));
    }
    k::screen_map(slot::SCREEN, slot::VSPACE, SCREEN_VA)
        .map_err(|e| Failure::Call("screen_map", e))?;
    Ok(Screen {
        width: info.width as i32,
        height: info.height as i32,
        stride: (info.pitch / 4) as usize,
        format,
    })
}

fn run() -> Result<core::convert::Infallible, Failure> {
    let screen = map_screen()?;
    let mut root = Root;
    let info = root
        .system()
        .map_err(|e| Failure::Call("the root task does not answer", e))?;
    k::input_mode(slot::CONSOLE, abi::input::EVENTS).map_err(|e| Failure::Call("input_mode", e))?;
    k::console_notify(slot::CONSOLE, Some(slot::INPUT))
        .map_err(|e| Failure::Call("console_notify", e))?;

    // SAFETY: `run` runs once, on the process's only thread, and this is the
    // only place that takes references to `DESKTOP` and `BAND`: nothing else
    // aliases them.
    let (desktop, band) = unsafe { (&mut *DESKTOP.0.get(), &mut *BAND.0.get()) };
    desktop.start(screen.width, screen.height, info, &mut root);
    draw(desktop, band, &screen);
    let s = desktop.start_button();
    println!(
        "ready {}x{}, start button {},{} {}x{}",
        screen.width, screen.height, s.x, s.y, s.w, s.h
    );
    // Either call fails only if a capability is unusable: then the desktop
    // cannot work, and exits (the root task falls back to the shell).
    loop {
        // Sleep until input arrives, unless work is waiting.
        if !desktop.busy() {
            k::notify_wait(slot::INPUT).map_err(|e| Failure::Call("notify_wait", e))?;
        }
        loop {
            let events =
                k::input_read(slot::CONSOLE).map_err(|e| Failure::Call("input_read", e))?;
            if events.is_empty() {
                break;
            }
            for event in events.iter() {
                desktop.event(event, &mut root);
            }
        }
        desktop.input_done(&mut root);
        draw(desktop, band, &screen);
        // Something that takes long: the screen already says it is coming.
        if let Some(action) = desktop.take_action() {
            desktop.perform(action, &mut root);
            draw(desktop, band, &screen);
        }
    }
}

/// Draws every dirty rectangle, a band of rows at a time.
fn draw(desktop: &mut Desktop, band: &mut [u32; BAND_PIXELS], screen: &Screen) {
    let bounds = Rect::new(0, 0, screen.width, screen.height);
    for &dirty in desktop.dirty() {
        let r = dirty.intersect(bounds);
        if r.is_empty() {
            continue;
        }
        let w = r.w as usize;
        let rows_per_band = (BAND_PIXELS / w).max(1) as i32;
        let mut y = r.y;
        while y < r.bottom() {
            let rows = rows_per_band.min(r.bottom() - y);
            let pixels = &mut band[..w * rows as usize];
            let clip = Rect::new(r.x, y, r.w, rows);
            desktop.render(&mut Canvas::new(pixels, w, Point::new(r.x, y), clip));
            for (row, line) in pixels.chunks_exact(w).enumerate() {
                copy_row(screen, r.x as usize, y as usize + row, line);
            }
            y += rows;
        }
    }
    desktop.clear_dirty();
}

/// Copies one row of composed pixels to the screen at `(x, y)`.
fn copy_row(screen: &Screen, x: usize, y: usize, line: &[u32]) {
    // Inside the screen: `draw` clips every rectangle to it.
    debug_assert!(x + line.len() <= screen.width as usize && y < screen.height as usize);
    let start = SCREEN_VA as usize + (y * screen.stride + x) * 4;
    let dst = start as *mut u32;
    match screen.format {
        Format::Native => {
            // SAFETY: `map_screen` mapped `bytes` writable bytes at SCREEN_VA,
            // enough for every row up to `height` with `pitch` bytes between
            // rows; (x, y) and the row's length lie inside `width` x `height`.
            // The band is ordinary memory and never overlaps the mapping.
            unsafe { core::ptr::copy_nonoverlapping(line.as_ptr(), dst, line.len()) };
        }
        format => {
            for (i, &rgb) in line.iter().enumerate() {
                // SAFETY: as above, each pixel of the row lies inside the
                // mapping; volatile, so every write reaches video memory.
                unsafe { dst.add(i).write_volatile(format.pixel(rgb)) };
            }
        }
    }
}

/// The rest of the system: the root task, asked on the desktop endpoint.
struct Root;

impl Root {
    /// Sends request `code` with `argument`; the three result words.
    fn ask(code: u64, argument: u64) -> Result<[u64; 3], Error> {
        let [status, a, b, c] = k::call(slot::ENDPOINT, [code, argument, 0, 0], None)?;
        if status == 0 {
            Ok([a, b, c])
        } else {
            Err(Error::from_raw(status).unwrap_or(Error::InvalidArgument))
        }
    }
}

impl System for Root {
    fn log(&mut self, line: fmt::Arguments<'_>) {
        println!("{line}");
    }

    fn system(&mut self) -> Result<SystemInfo, Error> {
        let [passed, failed, f] = Self::ask(request::SYSTEM, 0)?;
        Ok(SystemInfo {
            passed,
            failed,
            test_kernel: f & flags::TEST_KERNEL != 0,
        })
    }

    fn job(&mut self, index: u64) -> Result<Job, Error> {
        let [kind, state, _] = Self::ask(request::JOB, index)?;
        Ok(Job { kind, state })
    }

    fn spin(&mut self) -> Result<u64, Error> {
        Self::ask(request::SPIN, 0).map(|[index, _, _]| index)
    }

    fn kill(&mut self, index: u64) -> Result<(), Error> {
        Self::ask(request::KILL, index).map(|_| ())
    }

    fn attack(&mut self, n: u64) -> Result<Ending, Error> {
        Self::ask(request::ATTACK, n)?;
        let [vector, error, address] = Self::ask(request::RESULT, 0)?;
        Ok(Ending {
            vector,
            error,
            address,
        })
    }

    fn memory(&mut self) -> Result<Memory, Error> {
        let [budget, free_frames, heap_bytes] = Self::ask(request::MEMORY, 0)?;
        Ok(Memory {
            budget,
            free_frames,
            heap_bytes,
        })
    }

    fn root_cap(&mut self, slot: u64) -> Result<Cap, Error> {
        let [kind, rights, badge] = Self::ask(request::CAP, slot)?;
        Ok(Cap {
            kind,
            rights: Rights::from_bits(rights).unwrap_or(Rights::NONE),
            badge,
        })
    }

    fn own_cap(&mut self, slot: u64) -> Result<Cap, Error> {
        let info = k::cap_info(slot)?;
        Ok(Cap {
            kind: info.obj_type,
            rights: info.rights,
            badge: info.badge,
        })
    }

    fn shutdown(&mut self) -> Result<(), Error> {
        Self::ask(request::SHUTDOWN, 0).map(|_| ())
    }

    fn attack_info(&self, n: u64) -> Option<Attack> {
        // Numbered from 1 like the root task's `attacks`; the fuzzer is not an
        // attack a single process makes.
        let probe = selftest::PROBES.get(usize::try_from(n.checked_sub(1)?).ok()?)?;
        if probe.mode == selftest::mode::FUZZ {
            return None;
        }
        Some(Attack {
            name: probe.name,
            needs_test_kernel: !matches!(probe.target, Target::None),
            expected_exit: match probe.expect {
                Expect::Exit(code) => Some(code),
                _ => None,
            },
        })
    }

    fn attack_end(&self) -> u64 {
        selftest::PROBES.len() as u64 + 1
    }
}
