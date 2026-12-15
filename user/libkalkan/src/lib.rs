//! # libkalkan
//!
//! Thin, typed wrappers around the Kalkan system call interface.
//!
//! Every kernel object is named by a capability *slot* in the calling thread's
//! capability space. The kernel validates every argument; nothing here is trusted.

#![no_std]

use core::fmt;
use core::sync::atomic::{AtomicU64, Ordering};

pub use kcore::abi::{self, Error};
pub use kcore::rights::Rights;

/// Result of a system call.
pub type Result<T> = core::result::Result<T, Error>;

/// Raw register state returned by a system call.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Regs {
    /// Status (0 or an [`Error`] code).
    pub rax: u64,
    /// Return value 0.
    pub rdi: u64,
    /// Return value 1.
    pub rsi: u64,
    /// Return value 2.
    pub rdx: u64,
    /// Return value 3.
    pub r10: u64,
    /// Return value 4.
    pub r8: u64,
    /// Return value 5.
    pub r9: u64,
}

impl Regs {
    /// Converts the status register into a `Result`.
    pub fn status(&self) -> Result<()> {
        status(self.rax)
    }
}

fn status(rax: u64) -> Result<()> {
    if rax == 0 {
        Ok(())
    } else {
        Err(Error::from_raw(rax).unwrap_or(Error::InvalidArgument))
    }
}

/// Issues a raw system call.
///
/// # Safety
///
/// The kernel validates every argument, so this cannot compromise the kernel or
/// other processes. It can, however, break the *calling* program's own memory
/// safety (for example by unmapping memory that Rust code is still using).
#[inline(always)]
pub unsafe fn syscall(n: u64, a: [u64; 6]) -> Regs {
    let (rax, rdi, rsi, rdx, r10, r8, r9);
    // SAFETY: `syscall` only clobbers rcx/r11 (declared) and the argument registers
    // (declared as in/out). The kernel preserves every other register.
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") n => rax,
            inlateout("rdi") a[0] => rdi,
            inlateout("rsi") a[1] => rsi,
            inlateout("rdx") a[2] => rdx,
            inlateout("r10") a[3] => r10,
            inlateout("r8") a[4] => r8,
            inlateout("r9") a[5] => r9,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    Regs {
        rax,
        rdi,
        rsi,
        rdx,
        r10,
        r8,
        r9,
    }
}

#[inline(always)]
fn sys(n: u64, a: [u64; 6]) -> Regs {
    // SAFETY: the wrappers below only issue system calls that cannot invalidate
    // memory used by Rust code (unmapping goes through `vspace_unmap`, which is
    // itself `unsafe`).
    unsafe { syscall(n, a) }
}

/// Writes text to the kernel debug console (requires `WRITE` on the console cap).
pub fn debug_write(console: u64, text: &str) -> Result<()> {
    let r = sys(
        abi::sys::DEBUG_WRITE,
        [console, text.as_ptr() as u64, text.len() as u64, 0, 0, 0],
    );
    r.status()
}

/// Derives a copy of `src` into `dst` with (a subset of) its rights and an optional badge.
pub fn cap_mint(src: u64, dst: u64, rights: Rights, badge: u64) -> Result<()> {
    sys(abi::sys::CAP_MINT, [src, dst, rights.bits(), badge, 0, 0]).status()
}

/// Copies a capability with identical rights.
pub fn cap_copy(src: u64, dst: u64) -> Result<()> {
    let info = cap_info(src)?;
    cap_mint(src, dst, info.rights, 0)
}

/// Deletes a capability.
pub fn cap_delete(slot: u64) -> Result<()> {
    sys(abi::sys::CAP_DELETE, [slot, 0, 0, 0, 0, 0]).status()
}

/// Deletes every capability derived from `slot`.
pub fn cap_revoke(slot: u64) -> Result<()> {
    sys(abi::sys::CAP_REVOKE, [slot, 0, 0, 0, 0, 0]).status()
}

/// Information about a capability.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapInfo {
    /// Object type (see [`abi::obj`]).
    pub obj_type: u64,
    /// Rights.
    pub rights: Rights,
    /// Badge.
    pub badge: u64,
    /// One more fact about the object: the state of a thread
    /// ([`abi::thread_state`]), the bytes left in a memory budget, otherwise 0.
    pub detail: u64,
}

/// Inspects a capability.
pub fn cap_info(slot: u64) -> Result<CapInfo> {
    let r = sys(abi::sys::CAP_INFO, [slot, 0, 0, 0, 0, 0]);
    r.status()?;
    Ok(CapInfo {
        obj_type: r.rdi,
        rights: Rights::from_bits(r.rsi).unwrap_or_default(),
        badge: r.rdx,
        detail: r.r10,
    })
}

/// Creates a new kernel object of `obj_type` from an untyped budget.
pub fn retype(untyped: u64, obj_type: u64, dst: u64) -> Result<()> {
    sys(abi::sys::UNTYPED_RETYPE, [untyped, obj_type, dst, 0, 0, 0]).status()
}

/// Maps a frame at `vaddr` with `perms` (READ / WRITE / EXEC; never WRITE + EXEC).
pub fn vspace_map(vspace: u64, frame: u64, vaddr: u64, perms: Rights) -> Result<()> {
    sys(
        abi::sys::VSPACE_MAP,
        [vspace, frame, vaddr, perms.bits(), 0, 0],
    )
    .status()
}

/// Unmaps a frame.
///
/// # Safety
///
/// No Rust reference may point into the unmapped page afterwards.
pub unsafe fn vspace_unmap(frame: u64) -> Result<()> {
    sys(abi::sys::VSPACE_UNMAP, [frame, 0, 0, 0, 0, 0]).status()
}

/// Mints `src` into slot `dst` of another thread's capability space.
pub fn thread_grant(thread: u64, src: u64, dst: u64, rights: Rights, badge: u64) -> Result<()> {
    sys(
        abi::sys::THREAD_GRANT,
        [thread, src, dst, rights.bits(), badge, 0],
    )
    .status()
}

/// Starts an inactive thread.
pub fn thread_start(thread: u64) -> Result<()> {
    sys(abi::sys::THREAD_START, [thread, 0, 0, 0, 0, 0]).status()
}

/// Routes the faults of `thread` to `endpoint` (the badge of the endpoint cap is
/// delivered with every fault message).
pub fn thread_set_fault_ep(thread: u64, endpoint: u64) -> Result<()> {
    sys(
        abi::sys::THREAD_SET_FAULT_EP,
        [thread, endpoint, 0, 0, 0, 0],
    )
    .status()
}

/// Terminates the calling thread.
pub fn thread_exit(code: u64) -> ! {
    sys(abi::sys::THREAD_EXIT, [code, 0, 0, 0, 0, 0]);
    // The kernel never returns from a successful exit; spin defensively.
    loop {
        core::hint::spin_loop();
    }
}

/// Gives up the remaining time slice.
pub fn yield_now() {
    sys(abi::sys::YIELD, [0; 6]);
}

/// Returns 64 bits from the kernel CSPRNG (requires `READ` on an entropy
/// capability).
pub fn random(entropy: u64) -> Result<u64> {
    let r = sys(abi::sys::RANDOM, [entropy, 0, 0, 0, 0, 0]);
    r.status()?;
    Ok(r.rdi)
}

/// Terminates a thread and releases everything it owns (requires `WRITE` on the
/// thread capability). Its supervisor receives no report. Does not return if
/// `thread` is the caller itself.
pub fn thread_kill(thread: u64) -> Result<()> {
    sys(abi::sys::THREAD_KILL, [thread, 0, 0, 0, 0, 0]).status()
}

/// Aggregate kernel resource usage (see [`kernel_stats`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KernelStats {
    /// Physical frames that are free or held by the kernel heap for reuse (so
    /// that the heap growing to its working size does not look like a leak).
    pub free_frames: u64,
    /// Bytes allocated on the kernel heap.
    pub heap_bytes: u64,
    /// Live capabilities in all capability spaces.
    pub capabilities: u64,
    /// Live threads.
    pub threads: u64,
    /// Live frame objects.
    pub frames: u64,
    /// Live IPC objects: endpoints and notifications.
    pub endpoints: u64,
}

/// Reads the kernel's resource statistics (requires `READ` on the console cap).
///
/// Test kernels only; other kernels return [`Error::NoSys`].
pub fn kernel_stats(console: u64) -> Result<KernelStats> {
    let r = sys(abi::sys::KERNEL_STATS, [console, 0, 0, 0, 0, 0]);
    r.status()?;
    Ok(KernelStats {
        free_frames: r.rdi,
        heap_bytes: r.rsi,
        capabilities: r.rdx,
        threads: r.r10,
        frames: r.r8,
        endpoints: r.r9,
    })
}

/// Addresses of live kernel memory (see [`kernel_layout`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KernelLayout {
    /// Start of the kernel's code.
    pub text: u64,
    /// Start of the kernel's writable data.
    pub data: u64,
    /// The kernel image as seen through the direct map of physical memory.
    pub direct_map: u64,
    /// A word on the kernel stack.
    pub stack: u64,
    /// A live kernel heap object.
    pub heap: u64,
}

/// Reads the addresses of live kernel memory, so that the self-test suite can aim
/// its attacks at the real kernel despite KASLR (requires `READ` on the console
/// cap).
///
/// Test kernels only; other kernels return [`Error::NoSys`] and never reveal
/// their layout.
pub fn kernel_layout(console: u64) -> Result<KernelLayout> {
    let r = sys(abi::sys::KERNEL_LAYOUT, [console, 0, 0, 0, 0, 0]);
    r.status()?;
    Ok(KernelLayout {
        text: r.rdi,
        data: r.rsi,
        direct_map: r.rdx,
        stack: r.r10,
        heap: r.r8,
    })
}

/// A line of console input (see [`console_read`]).
#[derive(Clone, Copy, Debug)]
pub struct InputLine {
    bytes: [u8; 40],
    len: usize,
}

impl InputLine {
    /// The text of the line (printable ASCII, without the line end).
    #[must_use]
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.bytes[..self.len.min(self.bytes.len())]).unwrap_or("")
    }
}

/// Returns the next line typed on the keyboard or the serial line, or `None` if
/// no line is complete yet; never blocks (requires `READ` on the console cap).
pub fn console_read(console: u64) -> Result<Option<InputLine>> {
    let r = sys(abi::sys::CONSOLE_READ, [console, 0, 0, 0, 0, 0]);
    r.status()?;
    if r.rdi == 0 {
        return Ok(None);
    }
    let mut bytes = [0u8; 40];
    for (i, word) in [r.rsi, r.rdx, r.r10, r.r8, r.r9].into_iter().enumerate() {
        bytes[i * 8..i * 8 + 8].copy_from_slice(&word.to_le_bytes());
    }
    Ok(Some(InputLine {
        bytes,
        len: r.rdi as usize,
    }))
}

/// Creates a new, inactive process from a boot image and puts its thread and
/// address space capabilities into two free slots (requires `EXEC` on the image
/// capability).
pub fn process_spawn(image: u64, thread_dst: u64, vspace_dst: u64) -> Result<()> {
    sys(
        abi::sys::PROCESS_SPAWN,
        [image, thread_dst, vspace_dst, 0, 0, 0],
    )
    .status()
}

/// Signals a notification: sets the badge of the capability (bit 0 if it is
/// unbadged) in its word and wakes one waiting thread. Never blocks (requires
/// `WRITE` on the notification).
pub fn notify_signal(notification: u64) -> Result<()> {
    sys(abi::sys::NOTIFY_SIGNAL, [notification, 0, 0, 0, 0, 0]).status()
}

/// Blocks until a notification has been signalled; returns the signalled bits
/// and clears them (requires `READ` on the notification).
pub fn notify_wait(notification: u64) -> Result<u64> {
    let r = sys(abi::sys::NOTIFY_WAIT, [notification, 0, 0, 0, 0, 0]);
    r.status()?;
    Ok(r.rdi)
}

/// Returns and clears the bits signalled so far, 0 if none; never blocks
/// (requires `READ` on the notification).
pub fn notify_poll(notification: u64) -> Result<u64> {
    let r = sys(abi::sys::NOTIFY_POLL, [notification, 0, 0, 0, 0, 0]);
    r.status()?;
    Ok(r.rdi)
}

/// Has the kernel signal `notification` whenever input is ready: a typed line
/// for [`console_read`] in line mode, events for [`input_read`] in event mode
/// (at once if some are already waiting); `None` removes the binding (requires
/// `READ` on the console and `WRITE` on the notification).
pub fn console_notify(console: u64, notification: Option<u64>) -> Result<()> {
    sys(
        abi::sys::CONSOLE_NOTIFY,
        [console, cap_arg(notification), 0, 0, 0, 0],
    )
    .status()
}

/// The screen's geometry (see [`screen_info`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScreenInfo {
    /// Pixels per row.
    pub width: u64,
    /// Rows the holder may draw: every row above the kernel's strip.
    pub height: u64,
    /// Bytes per row of pixels.
    pub pitch: u64,
    /// Pixel format (see [`abi::screen`]).
    pub format: u64,
    /// Size of the mapping [`screen_map`] creates, in bytes.
    pub bytes: u64,
}

/// The screen's geometry (requires `READ` on a screen capability).
pub fn screen_info(screen: u64) -> Result<ScreenInfo> {
    let r = sys(abi::sys::SCREEN_INFO, [screen, 0, 0, 0, 0, 0]);
    r.status()?;
    Ok(ScreenInfo {
        width: r.rdi,
        height: r.rsi,
        pitch: r.rdx,
        format: r.r10,
        bytes: r.r8,
    })
}

/// Maps the screen's pixels read-write at `vaddr` in `vspace` (requires `WRITE`
/// on the screen and on the address space).
pub fn screen_map(screen: u64, vspace: u64, vaddr: u64) -> Result<()> {
    sys(abi::sys::SCREEN_MAP, [screen, vspace, vaddr, 0, 0, 0]).status()
}

/// Removes the mapping made through `screen`.
///
/// # Safety
///
/// No Rust reference to the mapped pixels may be used afterwards.
pub unsafe fn screen_unmap(screen: u64) -> Result<()> {
    sys(abi::sys::SCREEN_UNMAP, [screen, 0, 0, 0, 0, 0]).status()
}

/// Selects line mode ([`abi::input::LINES`]) or event mode
/// ([`abi::input::EVENTS`]) for console input (requires `READ` on the console).
pub fn input_mode(console: u64, mode: u64) -> Result<()> {
    sys(abi::sys::INPUT_MODE, [console, mode, 0, 0, 0, 0]).status()
}

/// Up to five input events taken by [`input_read`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InputEvents {
    count: usize,
    words: [u64; 5],
}

impl InputEvents {
    /// Number of events.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.count
    }

    /// `true` if no event was queued.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// The events, oldest first (words of an unknown kind are skipped).
    pub fn iter(&self) -> impl Iterator<Item = abi::input::Event> + '_ {
        self.words[..self.count]
            .iter()
            .filter_map(|&w| abi::input::Event::decode(w))
    }
}

/// Takes up to five queued input events; never blocks (requires `READ` on the
/// console, which must be in event mode).
pub fn input_read(console: u64) -> Result<InputEvents> {
    let r = sys(abi::sys::INPUT_READ, [console, 0, 0, 0, 0, 0]);
    r.status()?;
    Ok(InputEvents {
        count: (r.rdi as usize).min(5),
        words: [r.rsi, r.rdx, r.r10, r.r8, r.r9],
    })
}

fn cap_arg(cap: Option<u64>) -> u64 {
    cap.unwrap_or(abi::NO_CAP)
}

/// Blocking send of four message words and optionally one capability.
pub fn send(ep: u64, msg: [u64; 4], cap: Option<u64>) -> Result<()> {
    sys(
        abi::sys::EP_SEND,
        [ep, msg[0], msg[1], msg[2], msg[3], cap_arg(cap)],
    )
    .status()
}

/// A received message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Message {
    /// Badge of the capability the sender used.
    pub badge: u64,
    /// Message words.
    pub words: [u64; 4],
    /// Flags (see [`abi::msg`]).
    pub info: u64,
}

impl Message {
    /// `true` if this is a kernel-generated fault report.
    #[must_use]
    pub const fn is_fault(&self) -> bool {
        self.info & abi::msg::FAULT != 0
    }
}

/// Blocking receive. A transferred capability (if any) lands in `recv_slot`.
pub fn recv(ep: u64, recv_slot: Option<u64>) -> Result<Message> {
    let r = sys(abi::sys::EP_RECV, [ep, cap_arg(recv_slot), 0, 0, 0, 0]);
    r.status()?;
    Ok(Message {
        badge: r.rdi,
        words: [r.rsi, r.rdx, r.r10, r.r8],
        info: r.r9,
    })
}

/// Sends a message and blocks until the receiver replies.
pub fn call(ep: u64, msg: [u64; 4], cap: Option<u64>) -> Result<[u64; 4]> {
    let r = sys(
        abi::sys::EP_CALL,
        [ep, msg[0], msg[1], msg[2], msg[3], cap_arg(cap)],
    );
    r.status()?;
    Ok([r.rsi, r.rdx, r.r10, r.r8])
}

/// Replies to the thread whose call was received last (one-shot).
pub fn reply(msg: [u64; 4]) -> Result<()> {
    sys(abi::sys::EP_REPLY, [msg[0], msg[1], msg[2], msg[3], 0, 0]).status()
}

pub mod desktop;
pub mod selftest;

static CONSOLE: AtomicU64 = AtomicU64::new(abi::slot::NULL);

/// Selects the console capability used by [`print!`] / [`println!`] and panics.
pub fn set_console(slot: u64) {
    CONSOLE.store(slot, Ordering::Relaxed);
}

/// Formatting sink that writes to the console capability.
#[derive(Debug)]
pub struct Console;

impl fmt::Write for Console {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        debug_write(CONSOLE.load(Ordering::Relaxed), s).map_err(|_| fmt::Error)
    }
}

#[doc(hidden)]
pub fn _print(args: fmt::Arguments<'_>) {
    // Format into a small stack buffer so each line is one system call.
    struct Buf {
        data: [u8; 256],
        len: usize,
    }
    impl fmt::Write for Buf {
        fn write_str(&mut self, s: &str) -> fmt::Result {
            for &b in s.as_bytes() {
                if self.len == self.data.len() {
                    flush(self);
                }
                self.data[self.len] = b;
                self.len += 1;
            }
            Ok(())
        }
    }
    fn flush(b: &mut Buf) {
        if let Ok(s) = core::str::from_utf8(&b.data[..b.len]) {
            let _ = debug_write(CONSOLE.load(Ordering::Relaxed), s);
        }
        b.len = 0;
    }
    let mut buf = Buf {
        data: [0; 256],
        len: 0,
    };
    let _ = fmt::write(&mut buf, args);
    flush(&mut buf);
}

/// Prints to the console capability selected with [`set_console`].
#[macro_export]
macro_rules! print {
    ($($arg:tt)*) => { $crate::_print(format_args!($($arg)*)) };
}

/// Prints a line to the console capability selected with [`set_console`].
#[macro_export]
macro_rules! println {
    () => { $crate::print!("\n") };
    ($($arg:tt)*) => { $crate::_print(format_args!("{}\n", format_args!($($arg)*))) };
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    println!("user panic: {}", info.message());
    thread_exit(0xdead);
}
