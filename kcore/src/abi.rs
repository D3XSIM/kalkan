//! The user/kernel ABI.
//!
//! This module is shared verbatim between the kernel and user space so that both
//! sides agree on system call numbers, error codes and the initial capability
//! layout.
//!
//! ## Calling convention
//!
//! System calls use the `syscall` instruction:
//!
//! | Register | In                    | Out                         |
//! |----------|-----------------------|-----------------------------|
//! | `rax`    | system call number    | status ([`Error`] or 0)     |
//! | `rdi`    | argument 0            | return value 0 (e.g. badge) |
//! | `rsi`    | argument 1            | return value 1              |
//! | `rdx`    | argument 2            | return value 2              |
//! | `r10`    | argument 3            | return value 3              |
//! | `r8`     | argument 4            | return value 4              |
//! | `r9`     | argument 5            | return value 5              |
//!
//! `rcx` and `r11` are clobbered by the CPU. All other registers are preserved.

/// System call numbers.
pub mod sys {
    /// `debug_write(console, ptr, len)` — write UTF-8 text to the kernel console.
    pub const DEBUG_WRITE: u64 = 0;
    /// `cap_mint(src, dst, rights, badge)` — derive a (weaker) copy of a capability.
    pub const CAP_MINT: u64 = 1;
    /// `cap_delete(slot)` — delete a capability.
    pub const CAP_DELETE: u64 = 2;
    /// `cap_revoke(slot)` — delete every capability derived from `slot`.
    pub const CAP_REVOKE: u64 = 3;
    /// `cap_info(slot) -> (type, rights, badge)`.
    pub const CAP_INFO: u64 = 4;
    /// `untyped_retype(untyped, obj_type, dst)` — create a new kernel object.
    pub const UNTYPED_RETYPE: u64 = 5;
    /// `vspace_map(vspace, frame, vaddr, perms)` — map a frame into an address space.
    pub const VSPACE_MAP: u64 = 6;
    /// `vspace_unmap(frame)` — unmap a previously mapped frame.
    pub const VSPACE_UNMAP: u64 = 7;
    /// `thread_grant(thread, src, dst, rights, badge)` — mint a capability into
    /// another thread's capability space.
    pub const THREAD_GRANT: u64 = 8;
    /// `thread_start(thread)` — make an inactive thread runnable.
    pub const THREAD_START: u64 = 9;
    /// `thread_set_fault_ep(thread, endpoint)` — route faults to an endpoint.
    pub const THREAD_SET_FAULT_EP: u64 = 10;
    /// `thread_exit(code)` — terminate the calling thread.
    pub const THREAD_EXIT: u64 = 11;
    /// `yield()` — give up the rest of the time slice.
    pub const YIELD: u64 = 12;
    /// `ep_send(ep, m0, m1, m2, m3, cap)` — blocking send.
    pub const EP_SEND: u64 = 13;
    /// `ep_recv(ep, recv_slot) -> (badge, m0, m1, m2, m3, info)` — blocking receive.
    pub const EP_RECV: u64 = 14;
    /// `ep_call(ep, m0, m1, m2, m3, cap) -> (_, m0, m1, m2, m3)` — send and wait for reply.
    pub const EP_CALL: u64 = 15;
    /// `ep_reply(m0, m1, m2, m3)` — reply to the last caller (one-shot).
    pub const EP_REPLY: u64 = 16;
    /// `random(entropy) -> value` — 64 bits from the kernel CSPRNG. Requires `READ`
    /// on an entropy capability: like everything else, randomness is not ambient.
    pub const RANDOM: u64 = 17;
    /// `thread_kill(thread)` — terminate another thread (or the caller itself) and
    /// release everything it owns. Requires `WRITE` on the thread capability.
    pub const THREAD_KILL: u64 = 18;
    /// `kernel_stats(console) -> (available frames, heap bytes, capabilities, threads,
    /// frame objects, endpoints + notifications)` — aggregate kernel resource usage. Requires `READ`
    /// on a console capability. **Test kernels only** (`selftest` feature); other
    /// kernels return [`super::Error::NoSys`].
    pub const KERNEL_STATS: u64 = 19;
    /// `kernel_layout(console) -> (text, data, direct map, stack, heap)` — addresses
    /// of live kernel memory, so the test suite can aim its attacks at the real
    /// kernel despite KASLR. Requires `READ` on a console capability. **Test kernels
    /// only**; other kernels return [`super::Error::NoSys`].
    pub const KERNEL_LAYOUT: u64 = 20;
    /// `console_read(console) -> (length, 5 words of text)` — the next line typed on
    /// the keyboard or the serial line, or length 0 if none is complete yet (never
    /// blocks). Requires `READ` on a console capability: keystrokes are not
    /// ambient either. The kernel echoes the line while it is typed.
    pub const CONSOLE_READ: u64 = 21;
    /// `process_spawn(image, thread_dst, vspace_dst)` — create a new, inactive
    /// process from a boot image (which the kernel verified at boot) and put its
    /// thread and address space capabilities into two free slots. Requires `EXEC`
    /// on the image capability.
    pub const PROCESS_SPAWN: u64 = 22;
    /// `notify_signal(notification)` — set the badge of the capability (or bit 0
    /// if it is unbadged) in the notification's word and wake one waiting
    /// thread. Never blocks. Requires `WRITE` on the notification.
    pub const NOTIFY_SIGNAL: u64 = 23;
    /// `notify_wait(notification) -> bits` — block until the word is non-zero,
    /// then return it and clear it. Requires `READ` on the notification.
    pub const NOTIFY_WAIT: u64 = 24;
    /// `notify_poll(notification) -> bits` — like `notify_wait`, but returns 0 at
    /// once if nothing was signalled. Requires `READ` on the notification.
    pub const NOTIFY_POLL: u64 = 25;
    /// `console_notify(console, notification)` — signal `notification` whenever
    /// a typed line is ready for `console_read` (line mode) or input events are
    /// queued for `input_read` (event mode), so a reader can wait instead of
    /// polling; [`super::NO_CAP`] removes the binding. Requires `READ` on the
    /// console and `WRITE` on the notification.
    pub const CONSOLE_NOTIFY: u64 = 26;
    /// `screen_info(screen) -> (width, height, pitch, format, bytes)` — the
    /// screen's geometry: pixels per row, the number of rows the holder may draw
    /// (every row above the kernel's own strip at the bottom), bytes per row, the
    /// pixel format (see [`super::screen`]) and the size in bytes of the mapping
    /// `screen_map` creates. Requires `READ` on a screen capability.
    pub const SCREEN_INFO: u64 = 27;
    /// `screen_map(screen, vspace, vaddr)` — map the screen's pixels (the rows
    /// `screen_info` reports, never the kernel's strip) read-write, never
    /// executable, at the page-aligned `vaddr`. A capability holds at most one
    /// mapping; deleting or revoking it removes the mapping. While any mapping
    /// exists, the kernel draws its console only in its strip. Requires `WRITE`
    /// on the screen and on the address space.
    pub const SCREEN_MAP: u64 = 28;
    /// `screen_unmap(screen)` — remove the mapping made through this capability.
    pub const SCREEN_UNMAP: u64 = 29;
    /// `input_mode(console, mode)` — how the keyboard, the mouse and the serial
    /// line reach user space: as typed lines ([`super::input::LINES`], the
    /// default) or as events ([`super::input::EVENTS`]). Queued input is
    /// discarded. Requires `READ` on a console capability.
    pub const INPUT_MODE: u64 = 30;
    /// `input_read(console) -> (count, e0, e1, e2, e3, e4)` — take up to five
    /// queued input events (encoded as in [`super::input`]); `count` is 0 if none
    /// is queued. Never blocks. Fails with `ESTATE` in line mode. Requires `READ`
    /// on a console capability.
    pub const INPUT_READ: u64 = 31;
    /// Number of system calls. Any number `>= COUNT` returns [`super::Error::NoSys`].
    pub const COUNT: u64 = 32;
}

/// The fourth value of `cap_info` for a thread capability.
pub mod thread_state {
    /// Created but not started.
    pub const INACTIVE: u64 = 0;
    /// Running or ready to run.
    pub const READY: u64 = 1;
    /// Waiting in IPC or on a notification.
    pub const BLOCKED: u64 = 2;
    /// Terminated.
    pub const DEAD: u64 = 3;
}

/// Flags the kernel passes to the root task in its first argument register.
pub mod boot {
    /// The boot configuration asks for the interactive shell (`cmdline: shell`).
    pub const SHELL: u64 = 1 << 0;
    /// The boot configuration asks for the graphical desktop (`cmdline:
    /// desktop`); without a screen the root task falls back to the shell.
    pub const DESKTOP: u64 = 1 << 1;
}

/// Error codes returned in `rax`. `0` means success.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum Error {
    /// An argument was malformed (misaligned address, unknown flag bits, ...).
    InvalidArgument = 1,
    /// The capability does not carry the rights required by the operation.
    PermissionDenied = 2,
    /// The capability slot index is outside the capability space.
    BadSlot = 3,
    /// The capability slot is empty.
    EmptySlot = 4,
    /// The destination slot is already occupied.
    SlotOccupied = 5,
    /// The capability refers to an object of the wrong type.
    WrongType = 6,
    /// A memory budget or kernel limit was exhausted.
    OutOfMemory = 7,
    /// A user pointer was invalid (kernel address, overflow, unmapped).
    BadAddress = 8,
    /// Unknown system call.
    NoSys = 9,
    /// The object is not in a state that allows the operation.
    InvalidState = 10,
    /// The peer object was destroyed while the operation was pending.
    Dead = 11,
    /// The address is already mapped.
    AlreadyMapped = 12,
    /// A W+X mapping or another W^X violation was requested.
    WxViolation = 13,
}

impl Error {
    /// Converts a raw status value back into an [`Error`].
    #[must_use]
    pub const fn from_raw(raw: u64) -> Option<Self> {
        Some(match raw {
            1 => Self::InvalidArgument,
            2 => Self::PermissionDenied,
            3 => Self::BadSlot,
            4 => Self::EmptySlot,
            5 => Self::SlotOccupied,
            6 => Self::WrongType,
            7 => Self::OutOfMemory,
            8 => Self::BadAddress,
            9 => Self::NoSys,
            10 => Self::InvalidState,
            11 => Self::Dead,
            12 => Self::AlreadyMapped,
            13 => Self::WxViolation,
            _ => return None,
        })
    }

    /// Short human readable name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::InvalidArgument => "EINVAL",
            Self::PermissionDenied => "EPERM",
            Self::BadSlot => "EBADSLOT",
            Self::EmptySlot => "EEMPTY",
            Self::SlotOccupied => "EEXIST",
            Self::WrongType => "ETYPE",
            Self::OutOfMemory => "ENOMEM",
            Self::BadAddress => "EFAULT",
            Self::NoSys => "ENOSYS",
            Self::InvalidState => "ESTATE",
            Self::Dead => "EDEAD",
            Self::AlreadyMapped => "EMAPPED",
            Self::WxViolation => "EWX",
        }
    }
}

/// Object types for `untyped_retype` and `cap_info`.
pub mod obj {
    /// An untyped memory budget.
    pub const UNTYPED: u64 = 1;
    /// One 4 KiB physical page frame.
    pub const FRAME: u64 = 2;
    /// An address space.
    pub const VSPACE: u64 = 3;
    /// A thread.
    pub const THREAD: u64 = 4;
    /// An IPC endpoint.
    pub const ENDPOINT: u64 = 5;
    /// The kernel debug console.
    pub const CONSOLE: u64 = 6;
    /// The kernel's random number generator.
    pub const ENTROPY: u64 = 7;
    /// A boot image: a program the kernel verified at boot and can start again.
    pub const IMAGE: u64 = 8;
    /// A notification: a word of signal bits that threads can wait on.
    pub const NOTIFICATION: u64 = 9;
    /// The screen: the pixels of the framebuffer, minus the kernel's strip.
    pub const SCREEN: u64 = 10;
}

/// Kernel-charged cost (in bytes of the untyped budget) of each retypable object.
pub mod cost {
    /// A frame costs exactly its size.
    pub const FRAME: u64 = 4096;
    /// Endpoints are small kernel objects.
    pub const ENDPOINT: u64 = 256;
    /// Notifications are smaller still: one word and a queue of waiters.
    pub const NOTIFICATION: u64 = 128;
}

/// Well-known capability slots in the initial capability space of the root task.
pub mod slot {
    /// Slot 0 is the null slot: it is always empty and is rejected as a
    /// destination, so a zeroed argument can never name a capability.
    pub const NULL: u64 = 0;
    /// The root task's own address space.
    pub const SELF_VSPACE: u64 = 1;
    /// The root task's own thread.
    pub const SELF_THREAD: u64 = 2;
    /// An untyped memory budget.
    pub const UNTYPED: u64 = 3;
    /// The kernel debug console (`READ | WRITE | GRANT`).
    pub const CONSOLE: u64 = 4;
    /// The (not yet started) sandbox thread.
    pub const SANDBOX_THREAD: u64 = 5;
    /// The sandbox's address space.
    pub const SANDBOX_VSPACE: u64 = 6;
    /// The kernel's random number generator (`READ | GRANT`).
    pub const ENTROPY: u64 = 7;
    /// First slot that is free for the root task to use.
    pub const FIRST_FREE: u64 = 8;
    /// Thread capabilities of the probe processes (`PROBE_COUNT` slots).
    pub const PROBE_THREAD_FIRST: u64 = 64;
    /// Address space capabilities of the probe processes (`PROBE_COUNT` slots).
    pub const PROBE_VSPACE_FIRST: u64 = 128;
    /// The boot images, in the order of the boot modules (`EXEC | GRANT`).
    pub const IMAGE_INIT: u64 = 240;
    /// The image of the untrusted sandbox program.
    pub const IMAGE_SANDBOX: u64 = 241;
    /// The image of the desktop program.
    pub const IMAGE_DESKTOP: u64 = 242;
    /// The screen (`READ | WRITE | GRANT`), if the machine has a framebuffer the
    /// kernel can hand out; otherwise the slot is empty.
    pub const SCREEN: u64 = 243;
}

/// The pixel format word of `screen_info`: where each colour channel lies in a
/// 32-bit pixel, as `(bits, shift)` — byte 0 and 1 for red, 2 and 3 for green,
/// 4 and 5 for blue.
pub mod screen {
    /// Packs the channels into a format word.
    #[must_use]
    pub const fn format(red: (u8, u8), green: (u8, u8), blue: (u8, u8)) -> u64 {
        red.0 as u64
            | (red.1 as u64) << 8
            | (green.0 as u64) << 16
            | (green.1 as u64) << 24
            | (blue.0 as u64) << 32
            | (blue.1 as u64) << 40
    }

    const fn channel(format: u64, at: u32) -> (u8, u8) {
        ((format >> at) as u8, (format >> (at + 8)) as u8)
    }

    /// `(bits, shift)` of the red channel.
    #[must_use]
    pub const fn red(format: u64) -> (u8, u8) {
        channel(format, 0)
    }

    /// `(bits, shift)` of the green channel.
    #[must_use]
    pub const fn green(format: u64) -> (u8, u8) {
        channel(format, 16)
    }

    /// `(bits, shift)` of the blue channel.
    #[must_use]
    pub const fn blue(format: u64) -> (u8, u8) {
        channel(format, 32)
    }
}

/// Input events, as `input_read` returns them: one event per 64-bit word.
///
/// | Bits   | Key event (kind [`KEY`])              | Mouse event (kind [`MOUSE`])         |
/// |--------|---------------------------------------|--------------------------------------|
/// | 0..8   | kind                                  | kind                                 |
/// | 8..16  | key code ([`key`])                    | `dx` as `i16` in bits 8..24          |
/// | 16     | 1 pressed, 0 released                 | (right is positive)                  |
/// | 24..32 | character typed (ASCII), 0 if none    | `dy` as `i16` in bits 24..40         |
/// | 32..40 | modifiers held ([`modifier`])         | (down is positive)                   |
/// | 40..48 | —                                     | buttons held ([`button`])            |
///
/// Key codes are the PS/2 scan code set 1 make codes; keys sent with the `E0`
/// prefix have bit 7 set. The character is what the key types with the
/// modifiers held (Enter `\n`, Backspace `0x08`, Tab `\t`, Escape `0x1b`); with
/// Ctrl or Alt held it is still the plain character, so programs decide what a
/// shortcut means. A byte from the serial line arrives as a pressed key with
/// code 0 (`\r` becomes `\n`, `0x7f` becomes `0x08`). Consecutive mouse moves
/// with the same buttons may be merged.
pub mod input {
    /// `input_mode`: typed lines for `console_read` (the default).
    pub const LINES: u64 = 0;
    /// `input_mode`: events for `input_read`.
    pub const EVENTS: u64 = 1;

    /// Event kind: a key went down or up.
    pub const KEY: u8 = 1;
    /// Event kind: the mouse moved or a button changed.
    pub const MOUSE: u8 = 2;

    /// Key codes (PS/2 scan code set 1; `0x80 |` for keys with the `E0` prefix).
    /// Only the keys user space commonly needs are named; every other key
    /// arrives with its scan code all the same.
    #[allow(missing_docs)] // the names say it all
    pub mod key {
        /// A character from the serial line (no physical key).
        pub const SERIAL: u8 = 0x00;
        pub const ESCAPE: u8 = 0x01;
        pub const BACKSPACE: u8 = 0x0e;
        pub const TAB: u8 = 0x0f;
        pub const ENTER: u8 = 0x1c;
        pub const LEFT_CTRL: u8 = 0x1d;
        pub const LEFT_SHIFT: u8 = 0x2a;
        pub const RIGHT_SHIFT: u8 = 0x36;
        pub const LEFT_ALT: u8 = 0x38;
        pub const SPACE: u8 = 0x39;
        pub const CAPS_LOCK: u8 = 0x3a;
        pub const F1: u8 = 0x3b;
        pub const F2: u8 = 0x3c;
        pub const F3: u8 = 0x3d;
        pub const F4: u8 = 0x3e;
        pub const F5: u8 = 0x3f;
        pub const F6: u8 = 0x40;
        pub const F7: u8 = 0x41;
        pub const F8: u8 = 0x42;
        pub const F9: u8 = 0x43;
        pub const F10: u8 = 0x44;
        pub const F11: u8 = 0x57;
        pub const F12: u8 = 0x58;
        pub const RIGHT_CTRL: u8 = 0x80 | 0x1d;
        pub const RIGHT_ALT: u8 = 0x80 | 0x38;
        pub const HOME: u8 = 0x80 | 0x47;
        pub const UP: u8 = 0x80 | 0x48;
        pub const PAGE_UP: u8 = 0x80 | 0x49;
        pub const LEFT: u8 = 0x80 | 0x4b;
        pub const RIGHT: u8 = 0x80 | 0x4d;
        pub const END: u8 = 0x80 | 0x4f;
        pub const DOWN: u8 = 0x80 | 0x50;
        pub const PAGE_DOWN: u8 = 0x80 | 0x51;
        pub const INSERT: u8 = 0x80 | 0x52;
        pub const DELETE: u8 = 0x80 | 0x53;
        /// The left "Windows" key.
        pub const LEFT_GUI: u8 = 0x80 | 0x5b;
        pub const RIGHT_GUI: u8 = 0x80 | 0x5c;
        pub const MENU: u8 = 0x80 | 0x5d;
        /// Pause: pressing it sends `E1 1D 45 E1 9D C5` and releasing it
        /// sends nothing, so its press and its release arrive together.
        pub const PAUSE: u8 = 0x80 | 0x45;
        /// Print Screen (`E0 37`).
        pub const PRINT_SCREEN: u8 = 0x80 | 0x37;
    }

    /// Modifier bits of a key event.
    #[allow(missing_docs)] // the names say it all
    pub mod modifier {
        pub const SHIFT: u8 = 1 << 0;
        pub const CTRL: u8 = 1 << 1;
        pub const ALT: u8 = 1 << 2;
        pub const CAPS_LOCK: u8 = 1 << 3;
        /// A "Windows" key is held.
        pub const GUI: u8 = 1 << 4;
    }

    /// Mouse button bits.
    #[allow(missing_docs)] // the names say it all
    pub mod button {
        pub const LEFT: u8 = 1 << 0;
        pub const RIGHT: u8 = 1 << 1;
        pub const MIDDLE: u8 = 1 << 2;
    }

    /// One input event.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Event {
        /// A key went down (again, when it repeats) or up.
        Key {
            /// Which key ([`key`]).
            code: u8,
            /// `true` when the key went down.
            pressed: bool,
            /// The character the key types (ASCII), 0 if none.
            ch: u8,
            /// The modifiers held ([`modifier`]).
            modifiers: u8,
        },
        /// The mouse moved or a button changed.
        Mouse {
            /// Movement to the right, in mouse units.
            dx: i16,
            /// Movement downwards, in mouse units.
            dy: i16,
            /// The buttons held after the event ([`button`]).
            buttons: u8,
        },
    }

    impl Event {
        /// The event as `input_read` returns it.
        #[must_use]
        pub const fn encode(self) -> u64 {
            match self {
                Self::Key {
                    code,
                    pressed,
                    ch,
                    modifiers,
                } => {
                    KEY as u64
                        | (code as u64) << 8
                        | (pressed as u64) << 16
                        | (ch as u64) << 24
                        | (modifiers as u64) << 32
                }
                Self::Mouse { dx, dy, buttons } => {
                    MOUSE as u64
                        | (dx as u16 as u64) << 8
                        | (dy as u16 as u64) << 24
                        | (buttons as u64) << 40
                }
            }
        }

        /// Decodes a word from `input_read`; `None` for an unknown kind.
        #[must_use]
        pub const fn decode(word: u64) -> Option<Self> {
            match word as u8 {
                KEY => Some(Self::Key {
                    code: (word >> 8) as u8,
                    pressed: (word >> 16) & 1 != 0,
                    ch: (word >> 24) as u8,
                    modifiers: (word >> 32) as u8,
                }),
                MOUSE => Some(Self::Mouse {
                    dx: (word >> 8) as u16 as i16,
                    dy: (word >> 24) as u16 as i16,
                    buttons: (word >> 40) as u8,
                }),
                _ => None,
            }
        }
    }
}

/// Number of *probe* processes a test kernel (`selftest` feature) creates at boot
/// besides the sandbox: extra, never-started instances of the sandbox image. The
/// self-test suite starts each one to perform a single attack that is expected to
/// get it killed. Other kernels create none.
pub const PROBE_COUNT: u64 = 61;

/// Number of slots in every capability space.
pub const CSPACE_SLOTS: usize = 256;

/// Value meaning "no capability" in cap-transfer arguments.
pub const NO_CAP: u64 = u64::MAX;

/// Flags returned in `r9` by `ep_recv`.
pub mod msg {
    /// A capability was transferred into the receive slot.
    pub const CAP_TRANSFERRED: u64 = 1 << 0;
    /// The sender tried to transfer a capability but the transfer was refused.
    pub const CAP_REFUSED: u64 = 1 << 1;
    /// This message is a report about a supervised thread generated by the kernel
    /// (a fault, or a voluntary exit — see [`super::EXIT_VECTOR`]).
    pub const FAULT: u64 = 1 << 2;
}

/// Pseudo vector in `words[0]` of a fault message reporting a voluntary exit
/// (`words[1]` holds the exit code).
pub const EXIT_VECTOR: u64 = 0x100;

/// Size of the user portion of every address space: `[0, USER_TOP)`.
///
/// The last 64 KiB below the canonical hole are deliberately left unusable so that
/// no user mapping can ever be adjacent to a non-canonical address.
pub const USER_TOP: u64 = 0x0000_7fff_ffff_0000;

/// Lowest address user mappings may use (the first 4 MiB are never mapped so that
/// null-pointer dereferences with offsets always fault).
pub const USER_BOTTOM: u64 = 0x0000_0000_0040_0000;

/// Page size.
pub const PAGE_SIZE: u64 = 4096;

/// Returns `true` if `[addr, addr + len)` lies entirely within user space.
#[must_use]
pub const fn is_user_range(addr: u64, len: u64) -> bool {
    match addr.checked_add(len) {
        Some(end) => addr >= USER_BOTTOM && end <= USER_TOP,
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_roundtrip() {
        for raw in 1..=13 {
            let e = Error::from_raw(raw).expect("valid error code");
            assert_eq!(e as u64, raw);
        }
        assert_eq!(Error::from_raw(0), None);
        assert_eq!(Error::from_raw(14), None);
    }

    #[test]
    fn input_events_roundtrip() {
        use input::Event;
        let events = [
            Event::Key {
                code: input::key::ENTER,
                pressed: true,
                ch: b'\n',
                modifiers: input::modifier::SHIFT | input::modifier::GUI,
            },
            Event::Key {
                code: input::key::LEFT_GUI,
                pressed: false,
                ch: 0,
                modifiers: 0,
            },
            Event::Mouse {
                dx: -300,
                dy: 255,
                buttons: input::button::LEFT | input::button::MIDDLE,
            },
            Event::Mouse {
                dx: i16::MIN,
                dy: i16::MAX,
                buttons: 0,
            },
        ];
        for e in events {
            assert_eq!(Event::decode(e.encode()), Some(e));
        }
        assert_eq!(Event::decode(0), None);
        assert_eq!(Event::decode(0xff), None);
    }

    #[test]
    fn screen_format_roundtrip() {
        let f = screen::format((8, 16), (8, 8), (8, 0));
        assert_eq!(screen::red(f), (8, 16));
        assert_eq!(screen::green(f), (8, 8));
        assert_eq!(screen::blue(f), (8, 0));
    }

    #[test]
    fn user_range() {
        assert!(is_user_range(USER_BOTTOM, PAGE_SIZE));
        assert!(!is_user_range(0, 1));
        assert!(!is_user_range(USER_TOP - 1, 2));
        assert!(!is_user_range(u64::MAX - 4, 16));
        assert!(!is_user_range(0xffff_8000_0000_0000, 8));
        assert!(is_user_range(USER_TOP - 8, 8));
    }
}
