//! Kalkan root task.
//!
//! The first user process. It receives the initial capabilities from the kernel,
//! sets up an untrusted `sandbox` process with a minimal set of capabilities, and
//! runs an adversarial self-test suite: every test performs an operation that a
//! secure kernel **must refuse** (or must perform in a constrained way) and checks
//! that the kernel did exactly that.
//!
//! On a *test kernel* (`selftest` feature) the suite also measures the kernel's
//! resource counters, attacks kernel memory at its real addresses with one probe
//! process per attack, and runs the process life-cycle tests. Other kernels offer
//! none of the facilities these need; the suite detects that and runs everything
//! else.

#![no_std]
#![no_main]

mod desktop;
mod jobs;
mod shell;

use core::fmt::Display;

use libkalkan::selftest::{self, Expect, Target, mode, pf, slot as sb, vector};
use libkalkan::{self as k, Error, KernelLayout, KernelStats, Rights, abi, abi::slot, println};

// Slots used by the root task.
const CONSOLE_W: u64 = slot::FIRST_FREE; // console, WRITE only
const ESCALATED: u64 = slot::FIRST_FREE + 1;
const FRAME: u64 = slot::FIRST_FREE + 2;
const FRAME_RO: u64 = slot::FIRST_FREE + 3;
const ENDPOINT: u64 = slot::FIRST_FREE + 4;
const FAULT_EP: u64 = slot::FIRST_FREE + 5;
const SHARED: u64 = slot::FIRST_FREE + 6;
const SCRATCH: u64 = slot::FIRST_FREE + 7;
const REVOKE_A: u64 = slot::FIRST_FREE + 8;
const REVOKE_B: u64 = slot::FIRST_FREE + 9;
const RECV: u64 = slot::FIRST_FREE + 10;
const SUB_UNTYPED: u64 = slot::FIRST_FREE + 11;
const ALIAS_A: u64 = slot::FIRST_FREE + 12;
const ALIAS_B: u64 = slot::FIRST_FREE + 13;
const PROBE_FAULT: u64 = slot::FIRST_FREE + 14;
const FUZZ_FRAME: u64 = slot::FIRST_FREE + 15;
const QUOTA_FIRST: u64 = 24;
const QUOTA_LAST: u64 = 63;
// Slots above the probe capabilities.
// Process life-cycle tests: an endpoint the root task calls a probe on, and one
// whose only capability is dropped (slot 189 and 197..=199 are free).
const SERVER: u64 = 190;
const ORPHAN: u64 = 191;
// The screen tests.
const SCREEN_COPY: u64 = 192;
const SCREEN_RO: u64 = 193;
const SCREEN_WO: u64 = 194;
const SCREEN_FRAME: u64 = 195;
const VSPACE_RO: u64 = 196;
const PAGE_A: u64 = 200;
const PAGE_B: u64 = 201;
const LEAK: u64 = 204;
// Notifications.
const NTFN: u64 = 208;
const NTFN_COPY: u64 = 209;
/// Badge index of the processes in the notification tests.
const NOTIFY_INDEX: u64 = 3000;

// Virtual addresses for test mappings.
const VA_FRAME: u64 = 0x0000_5000_0000_0000;
const VA_FRAME_RO: u64 = 0x0000_5000_0001_0000;
const VA_SHARED: u64 = 0x0000_5000_0002_0000;
const VA_ALIAS_W: u64 = 0x0000_5000_0003_0000;
const VA_ALIAS_X: u64 = 0x0000_5000_0004_0000;
const VA_PAIR: u64 = 0x0000_5000_0010_0000;
const VA_LEAK: u64 = 0x0000_3000_0000_0000;
const VA_SCREEN: u64 = 0x0000_5100_0000_0000;
const VA_SCREEN_2: u64 = 0x0000_5200_0000_0000;
const KERNEL_ADDR: u64 = 0xffff_8000_0000_0000;
const PAGE: u64 = abi::PAGE_SIZE;

struct Suite {
    passed: u32,
    failed: u32,
    skipped: u32,
}

impl Suite {
    /// A test that cannot run on this kernel.
    fn skip(&mut self, name: &str, why: &str) {
        self.skipped += 1;
        println!("  [SKIP] {name} ({why})");
    }

    /// Tests that do not apply to this machine, because it lacks the hardware
    /// they need: neither passed nor skipped.
    fn not_applicable(&mut self, name: &str, why: &str) {
        println!("  [N/A] {name} ({why})");
    }

    fn check(&mut self, name: &str, ok: bool, detail: impl Display) {
        if ok {
            self.passed += 1;
            println!("  [PASS] {name} ({detail})");
        } else {
            self.failed += 1;
            println!("  [FAIL] {name} ({detail})");
        }
    }

    fn expect_err<T>(&mut self, name: &str, result: k::Result<T>, expected: Error) {
        match result {
            Err(e) if e == expected => {
                self.check(name, true, format_args!("refused with {}", e.name()))
            }
            Err(e) => self.check(
                name,
                false,
                format_args!("got {}, expected {}", e.name(), expected.name()),
            ),
            Ok(_) => self.check(
                name,
                false,
                format_args!("ALLOWED, expected {}", expected.name()),
            ),
        }
    }

    fn expect_ok<T>(&mut self, name: &str, result: k::Result<T>) -> Option<T> {
        match result {
            Ok(v) => {
                self.check(name, true, "ok");
                Some(v)
            }
            Err(e) => {
                self.check(name, false, format_args!("failed with {}", e.name()));
                None
            }
        }
    }
}

fn section(title: &str) {
    println!("--- {title}");
}

fn capability_tests(s: &mut Suite) {
    section("capability enforcement");
    s.expect_err(
        "forged (empty) capability slot",
        k::debug_write(40, "x"),
        Error::EmptySlot,
    );
    s.expect_err(
        "out-of-range capability slot",
        k::debug_write(1 << 40, "x"),
        Error::BadSlot,
    );
    s.expect_err(
        "u64::MAX as capability slot",
        k::debug_write(u64::MAX, "x"),
        Error::BadSlot,
    );
    s.expect_err(
        "capability of the wrong type",
        k::debug_write(slot::UNTYPED, "x"),
        Error::WrongType,
    );
    // SAFETY: cap_mint cannot affect this program's memory.
    let undefined_bits = unsafe {
        k::syscall(
            abi::sys::CAP_MINT,
            [slot::CONSOLE, ESCALATED, 1 << 9, 0, 0, 0],
        )
    };
    s.expect_err(
        "undefined rights bits",
        undefined_bits.status(),
        Error::InvalidArgument,
    );
    s.expect_ok(
        "derive a WRITE-only console capability",
        k::cap_mint(slot::CONSOLE, CONSOLE_W, Rights::WRITE, 0),
    );
    s.expect_err(
        "rights escalation through mint",
        k::cap_mint(CONSOLE_W, ESCALATED, Rights::WRITE.union(Rights::GRANT), 0),
        Error::PermissionDenied,
    );
    let info = k::cap_info(CONSOLE_W);
    s.check(
        "derived capability carries only the requested rights",
        info.is_ok_and(|i| i.rights == Rights::WRITE),
        format_args!("{:?}", info.map(|i| i.rights)),
    );
    s.expect_err(
        "occupied destination slot",
        k::cap_mint(slot::CONSOLE, CONSOLE_W, Rights::WRITE, 0),
        Error::SlotOccupied,
    );
    // SAFETY: an unknown system call has no effect.
    let unknown = unsafe { k::syscall(999, [0; 6]) };
    s.expect_err("unknown system call number", unknown.status(), Error::NoSys);

    // Revocation reaches every descendant.
    let _ = k::cap_mint(
        slot::CONSOLE,
        REVOKE_A,
        Rights::WRITE.union(Rights::GRANT),
        0,
    );
    let _ = k::cap_mint(REVOKE_A, REVOKE_B, Rights::WRITE, 0);
    s.expect_ok("revoke a capability tree", k::cap_revoke(slot::CONSOLE));
    s.expect_err(
        "revoked grandchild capability is gone",
        k::cap_info(REVOKE_B),
        Error::EmptySlot,
    );
    s.expect_err(
        "revoked child capability is gone",
        k::debug_write(REVOKE_A, "x"),
        Error::EmptySlot,
    );
    s.check(
        "revoked parent itself survives",
        k::cap_info(slot::CONSOLE).is_ok(),
        "slot 4 intact",
    );
    let _ = k::cap_mint(slot::CONSOLE, CONSOLE_W, Rights::WRITE, 0);
}

fn pointer_tests(s: &mut Suite) {
    section("user/kernel boundary");
    let bad = |ptr: u64, len: u64| {
        // SAFETY: debug_write only reads; the kernel validates the pointer.
        unsafe { k::syscall(abi::sys::DEBUG_WRITE, [slot::CONSOLE, ptr, len, 0, 0, 0]) }.status()
    };
    s.expect_err(
        "kernel pointer passed to a system call",
        bad(KERNEL_ADDR, 16),
        Error::BadAddress,
    );
    s.expect_err(
        "kernel image pointer passed to a system call",
        bad(0xffff_ffff_8000_0000, 8),
        Error::BadAddress,
    );
    s.expect_err("null pointer", bad(0, 8), Error::BadAddress);
    s.expect_err(
        "pointer + length overflow",
        bad(u64::MAX - 3, 16),
        Error::BadAddress,
    );
    s.expect_err(
        "buffer straddling the canonical hole",
        bad(abi::USER_TOP - 4, 16),
        Error::BadAddress,
    );
    s.expect_err(
        "unmapped user memory",
        bad(0x0000_6000_0000_0000, 8),
        Error::BadAddress,
    );
    s.expect_err(
        "oversized buffer",
        bad(VA_FRAME, 1 << 20),
        Error::InvalidArgument,
    );
}

fn memory_tests(s: &mut Suite) {
    section("memory protection");
    s.expect_ok(
        "create a frame from the untyped budget",
        k::retype(slot::UNTYPED, abi::obj::FRAME, FRAME),
    );
    let rwx = Rights::READ.union(Rights::WRITE).union(Rights::EXEC);
    s.expect_err(
        "W+X mapping",
        k::vspace_map(slot::SELF_VSPACE, FRAME, VA_FRAME, rwx),
        Error::WxViolation,
    );
    let rw = Rights::READ.union(Rights::WRITE);
    s.expect_err(
        "mapping into the kernel half",
        k::vspace_map(slot::SELF_VSPACE, FRAME, KERNEL_ADDR, rw),
        Error::BadAddress,
    );
    s.expect_err(
        "unaligned mapping",
        k::vspace_map(slot::SELF_VSPACE, FRAME, VA_FRAME + 8, rw),
        Error::BadAddress,
    );
    s.expect_err(
        "mapping the null page",
        k::vspace_map(slot::SELF_VSPACE, FRAME, 0, rw),
        Error::BadAddress,
    );
    if s.expect_ok(
        "map frame read-write",
        k::vspace_map(slot::SELF_VSPACE, FRAME, VA_FRAME, rw),
    )
    .is_some()
    {
        // SAFETY: the page was just mapped read-write at VA_FRAME.
        let (zeroed, roundtrip) = unsafe {
            let p = VA_FRAME as *mut u64;
            let z = core::ptr::read_volatile(p) == 0;
            core::ptr::write_volatile(p, 0x6b61_6c6b_616e);
            (z, core::ptr::read_volatile(p) == 0x6b61_6c6b_616e)
        };
        s.check("new frames are zero-filled", zeroed, "no stale data");
        s.check("mapped frame is usable", roundtrip, "write/read round trip");
    }
    s.expect_err(
        "same frame capability mapped twice",
        k::vspace_map(slot::SELF_VSPACE, FRAME, VA_FRAME_RO, rw),
        Error::AlreadyMapped,
    );
    s.expect_ok(
        "derive a READ-only frame capability",
        k::cap_mint(FRAME, FRAME_RO, Rights::READ, 0),
    );
    s.expect_err(
        "writable mapping through a READ-only capability",
        k::vspace_map(slot::SELF_VSPACE, FRAME_RO, VA_FRAME_RO, rw),
        Error::PermissionDenied,
    );
    s.expect_err(
        "executable mapping through a capability without EXEC",
        k::vspace_map(
            slot::SELF_VSPACE,
            FRAME_RO,
            VA_FRAME_RO,
            Rights::READ.union(Rights::EXEC),
        ),
        Error::PermissionDenied,
    );
    s.expect_ok(
        "read-only mapping of the same frame",
        k::vspace_map(slot::SELF_VSPACE, FRAME_RO, VA_FRAME_RO, Rights::READ),
    );
    // SAFETY: both pages map the same frame.
    let shared = unsafe { core::ptr::read_volatile(VA_FRAME_RO as *const u64) } == 0x6b61_6c6b_616e;
    s.check(
        "read-only alias observes the same physical frame",
        shared,
        "aliasing is explicit",
    );

    // Revoking the original removes the derived capability *and its mapping*:
    // the address becomes free again.
    s.expect_ok("revoke the frame capability", k::cap_revoke(FRAME));
    s.expect_err(
        "derived frame capability deleted",
        k::cap_info(FRAME_RO),
        Error::EmptySlot,
    );
    let _ = k::retype(slot::UNTYPED, abi::obj::FRAME, SCRATCH);
    s.expect_ok(
        "revocation also removed the derived mapping",
        k::vspace_map(slot::SELF_VSPACE, SCRATCH, VA_FRAME_RO, Rights::READ),
    );
    let _ = k::cap_delete(SCRATCH);

    // W^X is enforced per frame, not just per mapping: a frame that is writable
    // through one capability cannot be made executable through an alias.
    let _ = k::retype(slot::UNTYPED, abi::obj::FRAME, ALIAS_A);
    let _ = k::cap_mint(ALIAS_A, ALIAS_B, Rights::ALL, 0);
    s.expect_ok(
        "map a frame writable",
        k::vspace_map(
            slot::SELF_VSPACE,
            ALIAS_A,
            VA_ALIAS_W,
            Rights::READ.union(Rights::WRITE),
        ),
    );
    s.expect_err(
        "W^X across aliases: same frame executable elsewhere",
        k::vspace_map(
            slot::SELF_VSPACE,
            ALIAS_B,
            VA_ALIAS_X,
            Rights::READ.union(Rights::EXEC),
        ),
        Error::WxViolation,
    );
    let _ = k::cap_delete(ALIAS_B);
    let _ = k::cap_delete(ALIAS_A);
    s.expect_err(
        "the null slot can never hold a capability",
        k::cap_mint(slot::CONSOLE, abi::slot::NULL, Rights::WRITE, 0),
        Error::BadSlot,
    );
}

fn quota_tests(s: &mut Suite) {
    section("resource accounting");
    let mut created = 0;
    let mut last = Ok(());
    for slot in QUOTA_FIRST..=QUOTA_LAST {
        last = k::retype(slot::UNTYPED, abi::obj::FRAME, slot);
        if last.is_err() {
            break;
        }
        created += 1;
    }
    s.check(
        "untyped budget is enforced",
        last == Err(Error::OutOfMemory),
        format_args!(
            "{created} frames created, then {}",
            last.err().map_or("success", Error::name)
        ),
    );
    for slot in QUOTA_FIRST..QUOTA_FIRST + created {
        let _ = k::cap_delete(slot);
    }
    s.expect_ok(
        "destroyed objects refund the budget",
        k::retype(slot::UNTYPED, abi::obj::FRAME, QUOTA_FIRST),
    );
    let _ = k::cap_delete(QUOTA_FIRST);

    // Page tables are bounded per address space: every mapping in a fresh 512 GiB
    // region needs three new tables, so the quota is hit long before the frame
    // budget (31 frames) runs out.
    let mut mapped = 0u64;
    let mut last = Ok(());
    for (i, slot) in (QUOTA_FIRST..=QUOTA_LAST).enumerate() {
        last = k::retype(slot::UNTYPED, abi::obj::FRAME, slot);
        if last.is_ok() {
            last = k::vspace_map(slot::SELF_VSPACE, slot, (i as u64 + 1) << 39, Rights::READ);
        }
        if last.is_err() {
            let _ = k::cap_delete(slot);
            break;
        }
        mapped += 1;
    }
    s.check(
        "page-table quota per address space",
        last == Err(Error::OutOfMemory) && mapped < 31,
        format_args!(
            "{mapped} sparse mappings, then {}",
            last.err().map_or("success", Error::name)
        ),
    );
    for slot in QUOTA_FIRST..QUOTA_FIRST + mapped {
        let _ = k::cap_delete(slot);
    }
    let again = k::retype(slot::UNTYPED, abi::obj::FRAME, QUOTA_FIRST)
        .and_then(|()| k::vspace_map(slot::SELF_VSPACE, QUOTA_FIRST, 1 << 39, Rights::READ));
    s.expect_ok("empty page tables are reclaimed on unmap", again);
    let _ = k::cap_delete(QUOTA_FIRST);

    // A delegated budget can be taken back together with everything built from it.
    s.expect_ok(
        "delegate a sub-budget",
        k::cap_mint(slot::UNTYPED, SUB_UNTYPED, Rights::WRITE, 0),
    );
    let _ = k::retype(SUB_UNTYPED, abi::obj::FRAME, QUOTA_FIRST);
    let _ = k::retype(SUB_UNTYPED, abi::obj::ENDPOINT, QUOTA_FIRST + 1);
    s.expect_ok("revoke the delegated budget", k::cap_revoke(SUB_UNTYPED));
    s.expect_err(
        "frame created from a revoked budget is destroyed",
        k::cap_info(QUOTA_FIRST),
        Error::EmptySlot,
    );
    s.expect_err(
        "endpoint created from a revoked budget is destroyed",
        k::cap_info(QUOTA_FIRST + 1),
        Error::EmptySlot,
    );
    let _ = k::cap_delete(SUB_UNTYPED);
}

/// Copies from user memory across page boundaries.
fn copy_tests(s: &mut Suite) {
    section("user memory copies");
    let rw = Rights::READ.union(Rights::WRITE);
    let text = b"KALKAN-CROSS-PAGE-COPY-OK";
    let start = VA_PAIR + 4096 - 12;
    let mapped = k::retype(slot::UNTYPED, abi::obj::FRAME, PAGE_A).is_ok()
        && k::retype(slot::UNTYPED, abi::obj::FRAME, PAGE_B).is_ok()
        && k::vspace_map(slot::SELF_VSPACE, PAGE_A, VA_PAIR, rw).is_ok()
        && k::vspace_map(slot::SELF_VSPACE, PAGE_B, VA_PAIR + 4096, rw).is_ok();
    if !mapped {
        s.check("map two adjacent pages", false, "setup failed");
        return;
    }
    // SAFETY: both pages were just mapped read-write; the text spans the boundary.
    unsafe { core::ptr::copy_nonoverlapping(text.as_ptr(), start as *mut u8, text.len()) };
    let write = |len: usize| {
        // SAFETY: debug_write only reads; the kernel validates the range.
        unsafe {
            k::syscall(
                abi::sys::DEBUG_WRITE,
                [slot::CONSOLE, start, len as u64, 0, 0, 0],
            )
        }
        .status()
    };
    s.expect_ok(
        "copy a buffer that crosses a page boundary",
        write(text.len()),
    );
    // Remove the second page: the same buffer must now be refused as a whole.
    let _ = k::cap_delete(PAGE_B);
    s.expect_err(
        "buffer whose second page was unmapped",
        write(text.len()),
        Error::BadAddress,
    );
    s.expect_ok(
        "the part on the remaining page is still readable",
        write(12),
    );
    let _ = k::cap_delete(PAGE_A);
    s.expect_err(
        "buffer on fully unmapped pages",
        write(12),
        Error::BadAddress,
    );
}

/// The screen: a capability maps every row above the kernel's strip and nothing
/// else, once per capability, under the usual rules for rights, addresses and
/// lifetime — and the kernel never copies from the pixels.
fn screen_tests(s: &mut Suite, test_kernel: bool) {
    use core::ptr::{read_volatile, write_volatile};
    use core::sync::atomic::{Ordering, fence};

    section("screen");
    let info = match k::screen_info(slot::SCREEN) {
        Ok(info) => info,
        Err(e) => {
            s.check(
                "no screen capability without a framebuffer",
                e == Error::EmptySlot,
                format_args!("screen_info: {}", e.name()),
            );
            s.not_applicable("drawing on the screen", "this machine has no framebuffer");
            return;
        }
    };
    let rw = Rights::READ.union(Rights::WRITE);
    let rows = info.height * info.pitch;
    s.check(
        "screen geometry",
        info.width > 0
            && info.pitch >= info.width * 4
            && info.height > 0
            && info.bytes.is_multiple_of(PAGE)
            && rows <= info.bytes
            && info.bytes < rows + info.pitch,
        format_args!(
            "{}x{} pixels above the kernel's strip, {} bytes per row, {} pages",
            info.width,
            info.height,
            info.pitch,
            info.bytes / PAGE
        ),
    );
    let map = |screen: u64, vaddr: u64| k::screen_map(screen, slot::SELF_VSPACE, vaddr);
    // SAFETY: the root task touches the pixels through raw pointers only, never
    // through a reference, and never after unmapping them.
    let unmap = |screen: u64| unsafe { k::screen_unmap(screen) };
    let read_from = |ptr: u64, len: u64| {
        // SAFETY: debug_write only reads; the kernel validates the range.
        unsafe { k::syscall(abi::sys::DEBUG_WRITE, [slot::CONSOLE, ptr, len, 0, 0, 0]) }.status()
    };
    // Whether the screen-sized range at `vaddr` is free: a frame maps at its
    // first and at its last page.
    let free = |vaddr: u64| {
        [vaddr, vaddr + info.bytes - PAGE].into_iter().all(|page| {
            let mapped = k::vspace_map(slot::SELF_VSPACE, SCREEN_FRAME, page, rw).is_ok();
            // SAFETY: nothing uses the frame's page.
            mapped && unsafe { k::vspace_unmap(SCREEN_FRAME) }.is_ok()
        })
    };

    s.expect_err(
        "unaligned screen mapping",
        map(slot::SCREEN, VA_SCREEN + 8),
        Error::BadAddress,
    );
    s.expect_err(
        "screen mapped at the null page",
        map(slot::SCREEN, 0),
        Error::BadAddress,
    );
    s.expect_err(
        "screen mapped into the kernel half",
        map(slot::SCREEN, KERNEL_ADDR),
        Error::BadAddress,
    );
    s.expect_err(
        "screen mapping that runs past the top of user space",
        map(slot::SCREEN, abi::USER_TOP - PAGE),
        Error::BadAddress,
    );
    if s.expect_ok("map the screen", map(slot::SCREEN, VA_SCREEN))
        .is_none()
    {
        return;
    }
    // SAFETY: the screen is mapped read-write at VA_SCREEN for `info.bytes`
    // bytes; device memory, accessed through raw pointers only.
    let blank = unsafe {
        let pixels = VA_SCREEN as *const u32;
        let first = read_volatile(pixels);
        (0..(info.bytes / 4) as usize).all(|i| read_volatile(pixels.add(i)) == first)
    };
    s.check(
        "a fresh mapping shows none of the console's text",
        blank,
        "every pixel of it has the same colour",
    );
    // SAFETY: as above.
    let drawn = unsafe {
        let (first, last) = (
            VA_SCREEN as *mut u32,
            (VA_SCREEN + info.bytes - 4) as *mut u32,
        );
        for x in 0..info.width.min(256) as usize {
            write_volatile(first.add(x), 0x00d2_9922);
        }
        write_volatile(last, 0x00d2_9922);
        fence(Ordering::SeqCst);
        read_volatile(first) == 0x00d2_9922 && read_volatile(last) == 0x00d2_9922
    };
    s.check(
        "draw on the mapped screen",
        drawn,
        "its first and last pixel written and read back",
    );
    s.expect_err(
        "the kernel refuses to copy from screen memory",
        read_from(VA_SCREEN, 16),
        Error::BadAddress,
    );
    let straddle = k::retype(slot::UNTYPED, abi::obj::FRAME, SCREEN_FRAME).is_ok()
        && k::vspace_map(slot::SELF_VSPACE, SCREEN_FRAME, VA_SCREEN - PAGE, rw).is_ok()
        && read_from(VA_SCREEN - 8, 16) == Err(Error::BadAddress);
    // SAFETY: nothing uses the frame's page.
    let _ = unsafe { k::vspace_unmap(SCREEN_FRAME) };
    s.check(
        "the kernel refuses a buffer that runs from memory into the screen",
        straddle,
        "refused as a whole",
    );
    s.expect_err(
        "the same screen capability mapped twice",
        map(slot::SCREEN, VA_SCREEN_2),
        Error::AlreadyMapped,
    );

    // Derived copies start unmapped and map on their own.
    s.expect_ok(
        "derive a copy of the screen capability",
        k::cap_mint(slot::SCREEN, SCREEN_COPY, rw, 0),
    );
    s.expect_err(
        "a derived copy starts unmapped",
        unmap(SCREEN_COPY),
        Error::InvalidState,
    );
    s.expect_err(
        "screen mapped over pages in use",
        map(SCREEN_COPY, VA_SCREEN + PAGE),
        Error::AlreadyMapped,
    );
    // All or nothing: refused while only the last page of the range is in use,
    // then the whole range maps once that page is free again.
    let blocked = k::vspace_map(
        slot::SELF_VSPACE,
        SCREEN_FRAME,
        VA_SCREEN_2 + info.bytes - PAGE,
        rw,
    )
    .is_ok()
        && map(SCREEN_COPY, VA_SCREEN_2) == Err(Error::AlreadyMapped);
    // SAFETY: nothing uses the frame's page.
    let _ = unsafe { k::vspace_unmap(SCREEN_FRAME) };
    s.check(
        "a refused screen mapping leaves no page behind",
        blocked && map(SCREEN_COPY, VA_SCREEN_2).is_ok(),
        "refused while its last page was in use, then mapped whole",
    );
    // SAFETY: both mappings are live and show the same pixels.
    let shared = unsafe {
        write_volatile((VA_SCREEN_2 + 4) as *mut u32, 0x0022_99d2);
        fence(Ordering::SeqCst);
        read_volatile((VA_SCREEN + 4) as *const u32) == 0x0022_99d2
    };
    s.check(
        "a copy maps the same pixels elsewhere",
        shared,
        "drawn through one mapping, read through the other",
    );
    s.expect_ok("unmap the copy's mapping", unmap(SCREEN_COPY));
    s.expect_err(
        "unmap a screen capability twice",
        unmap(SCREEN_COPY),
        Error::InvalidState,
    );

    // Rights and types.
    let _ = k::cap_mint(slot::SCREEN, SCREEN_RO, Rights::READ, 0);
    let _ = k::cap_mint(slot::SCREEN, SCREEN_WO, Rights::WRITE, 0);
    let _ = k::cap_mint(slot::SELF_VSPACE, VSPACE_RO, Rights::READ, 0);
    s.check(
        "a READ-only copy reads the geometry",
        k::screen_info(SCREEN_RO) == Ok(info),
        "the same geometry",
    );
    s.expect_err(
        "screen mapped through a READ-only capability",
        map(SCREEN_RO, VA_SCREEN_2),
        Error::PermissionDenied,
    );
    s.expect_err(
        "screen geometry read through a WRITE-only capability",
        k::screen_info(SCREEN_WO),
        Error::PermissionDenied,
    );
    s.expect_err(
        "screen mapped through a READ-only address space capability",
        k::screen_map(SCREEN_COPY, VSPACE_RO, VA_SCREEN_2),
        Error::PermissionDenied,
    );
    s.expect_err(
        "console used as a screen",
        k::screen_info(slot::CONSOLE),
        Error::WrongType,
    );
    s.expect_err(
        "console used as the address space for the screen",
        k::screen_map(SCREEN_COPY, slot::CONSOLE, VA_SCREEN_2),
        Error::WrongType,
    );
    s.expect_err(
        "address space used as a screen",
        unmap(slot::SELF_VSPACE),
        Error::WrongType,
    );

    // A mapping ends with its capability.
    let mapped = map(SCREEN_WO, VA_SCREEN_2).is_ok();
    let deleted = k::cap_delete(SCREEN_WO).is_ok();
    s.check(
        "deleting a mapped screen capability removes its mapping",
        mapped && deleted && free(VA_SCREEN_2),
        "a frame maps at the first and last page of its range afterwards",
    );
    let mapped = k::cap_mint(SCREEN_COPY, SCREEN_WO, Rights::WRITE, 0).is_ok()
        && map(SCREEN_WO, VA_SCREEN_2).is_ok();
    let revoked = k::cap_revoke(SCREEN_COPY).is_ok();
    s.check(
        "revoking a screen capability removes the mappings of its copies",
        mapped && revoked && k::cap_info(SCREEN_WO).is_err() && free(VA_SCREEN_2),
        "the copy is gone and its range is free",
    );
    // ... and with its address space. The capability then counts as mapped
    // until it is unmapped, as a frame capability does.
    let mapped = k::process_spawn(slot::IMAGE_SANDBOX, PAGE_A, PAGE_B).is_ok()
        && k::screen_map(SCREEN_COPY, PAGE_B, VA_SCREEN_2).is_ok();
    let _ = k::thread_kill(PAGE_A);
    let _ = k::cap_delete(PAGE_A);
    let _ = k::cap_delete(PAGE_B);
    s.check(
        "a screen mapping ends with its address space",
        mapped
            && map(SCREEN_COPY, VA_SCREEN_2) == Err(Error::AlreadyMapped)
            && unmap(SCREEN_COPY).is_ok()
            && map(SCREEN_COPY, VA_SCREEN_2).is_ok()
            && unmap(SCREEN_COPY).is_ok(),
        "its capability counts as mapped until it is unmapped, then maps again",
    );
    let top = abi::USER_TOP - info.bytes;
    s.check(
        "screen mapped right below the top of user space",
        map(SCREEN_COPY, top).is_ok() && unmap(SCREEN_COPY).is_ok() && free(top),
        "its last page is the last page of user space",
    );

    let _ = k::cap_delete(SCREEN_COPY);

    // Map, unmap and revoke over and over. The root task's own mapping stays,
    // so the console is not redrawn every round.
    if test_kernel {
        let cycle = || {
            let _ = k::cap_mint(slot::SCREEN, SCREEN_COPY, rw, 0);
            let _ = map(SCREEN_COPY, VA_SCREEN_2);
            let _ = unmap(SCREEN_COPY);
            let _ = map(SCREEN_COPY, VA_SCREEN_2);
            let _ = k::cap_mint(SCREEN_COPY, SCREEN_WO, Rights::WRITE, 0);
            let _ = map(SCREEN_WO, top);
            let _ = map(SCREEN_WO, top); // refused: already mapped
            let _ = k::cap_revoke(SCREEN_COPY);
            let _ = k::cap_delete(SCREEN_COPY);
        };
        for _ in 0..4 {
            cycle(); // warm up
        }
        let before = k::kernel_stats(slot::CONSOLE).ok();
        for _ in 0..100 {
            cycle();
        }
        let after = k::kernel_stats(slot::CONSOLE).ok();
        s.check(
            "100 screen map, unmap and revoke cycles leak nothing",
            no_growth(before, after),
            StatsChange(before, after),
        );
    }
    s.expect_ok("unmap the screen", unmap(slot::SCREEN));
    s.check(
        "an unmapped screen range is free again",
        free(VA_SCREEN),
        "a frame maps at its first and last page",
    );
    for cap in [SCREEN_RO, SCREEN_FRAME, VSPACE_RO] {
        let _ = k::cap_delete(cap);
    }
}

/// System calls added for the entropy capability, `thread_kill` and the test-only
/// diagnostics.
fn kernel_interface_tests(s: &mut Suite, test_kernel: bool) {
    section("entropy, thread control and diagnostics");
    let a = s.expect_ok(
        "randomness through the entropy capability",
        k::random(slot::ENTROPY),
    );
    let b = k::random(slot::ENTROPY).ok();
    s.check(
        "two random values differ",
        a.is_some() && b.is_some() && a != b,
        "64 bits each from the kernel CSPRNG",
    );
    let _ = k::cap_mint(slot::ENTROPY, SCRATCH, Rights::GRANT, 0);
    s.expect_err(
        "randomness needs READ on the entropy capability",
        k::random(SCRATCH),
        Error::PermissionDenied,
    );
    let _ = k::cap_delete(SCRATCH);
    s.expect_err(
        "a console capability is no entropy source",
        k::random(slot::CONSOLE),
        Error::WrongType,
    );
    s.expect_err(
        "kill through a capability that is not a thread",
        k::thread_kill(slot::CONSOLE),
        Error::WrongType,
    );
    s.expect_err(
        "kill through an empty slot",
        k::thread_kill(SCRATCH),
        Error::EmptySlot,
    );
    // Console input is not ambient either.
    s.expect_err(
        "console input needs READ on the console",
        k::console_read(CONSOLE_W),
        Error::PermissionDenied,
    );
    s.expect_err(
        "console input through a capability that is not a console",
        k::console_read(slot::ENTROPY),
        Error::WrongType,
    );
    s.check(
        "console input never blocks",
        k::console_read(slot::CONSOLE).is_ok(),
        "returns at once, with or without a line",
    );

    // Processes can be created from the boot images the kernel verified.
    let image = k::cap_info(slot::IMAGE_SANDBOX);
    s.check(
        "the root task holds the verified boot images",
        image.is_ok_and(|i| i.obj_type == abi::obj::IMAGE && i.rights.contains(Rights::EXEC)),
        "image capabilities with EXEC",
    );
    let _ = k::cap_mint(slot::IMAGE_SANDBOX, SCRATCH, Rights::GRANT, 0);
    s.expect_err(
        "creating a process needs EXEC on the image",
        k::process_spawn(SCRATCH, PAGE_A, PAGE_B),
        Error::PermissionDenied,
    );
    let _ = k::cap_delete(SCRATCH);
    s.expect_err(
        "creating a process from something that is not an image",
        k::process_spawn(slot::SELF_VSPACE, PAGE_A, PAGE_B),
        Error::WrongType,
    );
    s.expect_err(
        "creating a process into an occupied slot",
        k::process_spawn(slot::IMAGE_SANDBOX, PAGE_A, slot::CONSOLE),
        Error::SlotOccupied,
    );
    s.expect_err(
        "creating a process with one slot for two capabilities",
        k::process_spawn(slot::IMAGE_SANDBOX, PAGE_A, PAGE_A),
        Error::InvalidArgument,
    );
    s.expect_err(
        "creating a process into the null slot",
        k::process_spawn(slot::IMAGE_SANDBOX, slot::NULL, PAGE_B),
        Error::BadSlot,
    );
    let created = k::process_spawn(slot::IMAGE_SANDBOX, PAGE_A, PAGE_B);
    let state = |thread: u64| k::cap_info(thread).map(|i| i.detail);
    let fresh = state(PAGE_A);
    let killed = k::thread_kill(PAGE_A);
    let dead = state(PAGE_A);
    let _ = k::cap_delete(PAGE_A);
    let _ = k::cap_delete(PAGE_B);
    s.check(
        "create a process from the sandbox image, then kill it",
        created.is_ok()
            && fresh == Ok(abi::thread_state::INACTIVE)
            && killed.is_ok()
            && dead == Ok(abi::thread_state::DEAD),
        "not started, then dead",
    );
    if test_kernel {
        // (The first process above let the kernel's tables reach their size.)
        let before = k::kernel_stats(slot::CONSOLE).ok();
        for _ in 0..3 {
            let _ = k::process_spawn(slot::IMAGE_SANDBOX, PAGE_A, PAGE_B);
            let _ = k::thread_kill(PAGE_A);
            let _ = k::cap_delete(PAGE_A);
            let _ = k::cap_delete(PAGE_B);
        }
        let after = k::kernel_stats(slot::CONSOLE).ok();
        s.check(
            "created and killed processes leave nothing behind",
            no_growth(before, after),
            StatsChange(before, after),
        );
    }

    if test_kernel {
        s.expect_err(
            "the kernel layout needs READ on the console",
            k::kernel_layout(CONSOLE_W),
            Error::PermissionDenied,
        );
    } else {
        s.expect_err(
            "no kernel statistics outside test kernels",
            k::kernel_stats(slot::CONSOLE),
            Error::NoSys,
        );
        s.expect_err(
            "no kernel layout outside test kernels",
            k::kernel_layout(slot::CONSOLE),
            Error::NoSys,
        );
        s.expect_err(
            "no probe processes outside test kernels",
            k::thread_start(slot::PROBE_THREAD_FIRST),
            Error::EmptySlot,
        );
    }
}

/// Notifications within the root task: signals, badges, rights, the console
/// binding.
fn notification_tests(s: &mut Suite) {
    section("notifications");
    let budget = || k::cap_info(slot::UNTYPED).map_or(0, |i| i.detail);
    let before = budget();
    if k::retype(slot::UNTYPED, abi::obj::NOTIFICATION, NTFN).is_err() {
        s.check("create a notification", false, "retype failed");
        return;
    }
    let charged = before.saturating_sub(budget());
    s.check(
        "create a notification from the memory budget",
        k::cap_info(NTFN).is_ok_and(|i| {
            i.obj_type == abi::obj::NOTIFICATION
                && i.rights == Rights::READ.union(Rights::WRITE).union(Rights::GRANT)
        }) && charged == abi::cost::NOTIFICATION,
        format_args!("{charged} bytes charged"),
    );
    s.check(
        "nothing is pending in a new notification",
        k::notify_poll(NTFN) == Ok(0),
        "poll returns 0 without blocking",
    );
    let signalled = k::notify_signal(NTFN).is_ok() && k::notify_signal(NTFN).is_ok();
    s.check(
        "unbadged signals set bit 0 and coalesce",
        signalled && k::notify_poll(NTFN) == Ok(1) && k::notify_poll(NTFN) == Ok(0),
        "two signals, one bit, cleared when taken",
    );
    let _ = k::cap_mint(NTFN, NTFN_COPY, Rights::WRITE, 0b100);
    let _ = k::cap_mint(NTFN, SCRATCH, Rights::WRITE, 0b10_0000);
    let _ = k::notify_signal(NTFN_COPY);
    let _ = k::notify_signal(SCRATCH);
    s.check(
        "the badges of the signallers tell the waiter who signalled",
        k::notify_wait(NTFN) == Ok(0b10_0100),
        "the wait returned at once with both badges",
    );
    s.expect_err(
        "waiting needs READ on the notification",
        k::notify_wait(NTFN_COPY),
        Error::PermissionDenied,
    );
    s.expect_err(
        "polling needs READ on the notification",
        k::notify_poll(NTFN_COPY),
        Error::PermissionDenied,
    );
    let _ = k::cap_delete(NTFN_COPY);
    let _ = k::cap_delete(SCRATCH);
    let _ = k::cap_mint(NTFN, NTFN_COPY, Rights::READ, 0);
    s.expect_err(
        "signalling needs WRITE on the notification",
        k::notify_signal(NTFN_COPY),
        Error::PermissionDenied,
    );
    s.expect_err(
        "binding console input needs WRITE on the notification",
        k::console_notify(slot::CONSOLE, Some(NTFN_COPY)),
        Error::PermissionDenied,
    );
    let _ = k::cap_delete(NTFN_COPY);
    s.expect_err(
        "binding console input needs READ on the console",
        k::console_notify(CONSOLE_W, Some(NTFN)),
        Error::PermissionDenied,
    );
    s.expect_err(
        "binding console input to something that is not a console",
        k::console_notify(slot::ENTROPY, Some(NTFN)),
        Error::WrongType,
    );
    s.expect_err(
        "an entropy capability is no notification",
        k::notify_wait(slot::ENTROPY),
        Error::WrongType,
    );
    s.expect_err(
        "a console capability is no notification",
        k::notify_signal(slot::CONSOLE),
        Error::WrongType,
    );
    let _ = k::notify_signal(NTFN);
    let detail = k::cap_info(NTFN).map(|i| i.detail);
    s.check(
        "cap_info does not reveal pending signals",
        detail == Ok(0) && k::notify_poll(NTFN) == Ok(1),
        "only READ on the notification shows them",
    );
    let bound = k::console_notify(slot::CONSOLE, Some(NTFN));
    let unbound = k::console_notify(slot::CONSOLE, None);
    let _ = k::notify_poll(NTFN);
    s.check(
        "bind console input to a notification and unbind it",
        bound.is_ok() && unbound.is_ok(),
        "READ on the console, WRITE on the notification",
    );
    let _ = k::cap_delete(NTFN);
    s.check(
        "deleting the notification refunds its budget",
        budget() == before,
        format_args!("{} bytes left", budget()),
    );
}

/// Event mode of console input. Nothing is typed while the suite runs, so the
/// queue stays empty: what keys and the mouse produce is tested on the host
/// (`kcore::input`, `kcore::mouse`) and by the desktop scenario.
fn input_tests(s: &mut Suite) {
    section("input events");
    s.expect_err(
        "input events need event mode",
        k::input_read(slot::CONSOLE),
        Error::InvalidState,
    );
    s.expect_err(
        "an input mode that does not exist",
        k::input_mode(slot::CONSOLE, 2),
        Error::InvalidArgument,
    );
    s.expect_err(
        "input mode u64::MAX",
        k::input_mode(slot::CONSOLE, u64::MAX),
        Error::InvalidArgument,
    );
    s.expect_err(
        "switching the input mode needs READ on the console",
        k::input_mode(CONSOLE_W, abi::input::EVENTS),
        Error::PermissionDenied,
    );
    s.expect_err(
        "rights are checked before the mode",
        k::input_mode(CONSOLE_W, 2),
        Error::PermissionDenied,
    );
    s.expect_err(
        "reading input events needs READ on the console",
        k::input_read(CONSOLE_W),
        Error::PermissionDenied,
    );
    s.expect_err(
        "the input mode of something that is not a console",
        k::input_mode(slot::ENTROPY, abi::input::EVENTS),
        Error::WrongType,
    );
    s.expect_err(
        "input events through something that is not a console",
        k::input_read(slot::ENTROPY),
        Error::WrongType,
    );
    if k::retype(slot::UNTYPED, abi::obj::NOTIFICATION, NTFN).is_err() {
        s.check("create a notification for input", false, "retype failed");
        return;
    }
    let bound = k::console_notify(slot::CONSOLE, Some(NTFN));
    let events = k::input_mode(slot::CONSOLE, abi::input::EVENTS);
    let empty = k::input_read(slot::CONSOLE);
    s.check(
        "switch console input to events, with nothing queued",
        bound.is_ok() && events.is_ok() && empty.is_ok_and(|e| e.is_empty()),
        "input_read returns no event, at once",
    );
    s.check(
        "no typed line in event mode",
        matches!(k::console_read(slot::CONSOLE), Ok(None)),
        "console_read returns none",
    );
    let unknown = k::input_mode(slot::CONSOLE, 2);
    s.check(
        "an unknown mode leaves event mode as it is",
        unknown == Err(Error::InvalidArgument) && k::input_read(slot::CONSOLE).is_ok(),
        "refused with EINVAL; input_read still works",
    );
    s.check(
        "the bound notification is not signalled without input",
        k::notify_poll(NTFN) == Ok(0),
        "neither switching nor reading signals it",
    );
    let lines = k::input_mode(slot::CONSOLE, abi::input::LINES);
    s.check(
        "switch console input back to lines",
        lines.is_ok()
            && k::input_read(slot::CONSOLE) == Err(Error::InvalidState)
            && matches!(k::console_read(slot::CONSOLE), Ok(None)),
        "input_read refused again; console_read works",
    );
    s.check(
        "still not signalled after switching back",
        k::notify_poll(NTFN) == Ok(0),
        "no line was typed",
    );
    let _ = k::console_notify(slot::CONSOLE, None);
    let _ = k::cap_delete(NTFN);
}

/// Creates a process from the sandbox image that waits on [`NTFN`] (with
/// `READ` only) and returns once it is blocked.
fn start_waiter(index: u64) -> bool {
    let started = k::process_spawn(slot::IMAGE_SANDBOX, PAGE_A, PAGE_B).is_ok()
        && k::thread_grant(PAGE_A, NTFN, sb::NOTIFICATION, Rights::READ, 0).is_ok()
        && start_process(PAGE_A, PAGE_B, index, None, false)
        && hello(index, mode::NOTIFY_WAIT);
    started
        && (0..1000).any(|_| {
            k::yield_now();
            k::cap_info(PAGE_A).is_ok_and(|i| i.detail == abi::thread_state::BLOCKED)
        })
}

/// The exit code a process reported to the root task, if its report arrives.
fn exit_code(index: u64) -> Option<u64> {
    match k::recv(ENDPOINT, None) {
        Ok(m)
            if m.is_fault()
                && m.badge == selftest::PROBE_FAULT_BADGE + index
                && m.words[0] == abi::EXIT_VECTOR =>
        {
            Some(m.words[1])
        }
        _ => None,
    }
}

/// Notifications between processes: a signal wakes a waiter in another
/// address space, destroying a notification releases its waiters, and a waiter
/// can be killed. Each test must end with no thread left waiting.
fn notification_process_tests(s: &mut Suite, test_kernel: bool) {
    section("notifications between processes");
    if k::retype(slot::UNTYPED, abi::obj::NOTIFICATION, NTFN).is_err() {
        s.check("create a notification", false, "retype failed");
        return;
    }
    let badge = 0x5a00;
    let index = NOTIFY_INDEX;
    let woken = start_waiter(index)
        && k::cap_mint(NTFN, NTFN_COPY, Rights::WRITE, badge).is_ok()
        && k::notify_signal(NTFN_COPY).is_ok();
    let _ = k::cap_delete(NTFN_COPY);
    let code = if woken { exit_code(index) } else { None };
    let _ = k::cap_delete(PAGE_A);
    s.check(
        "a signal wakes a process waiting in another address space",
        code == Some(badge),
        format_args!("it received {:#x}", code.unwrap_or(0)),
    );

    // Revoking takes the waiter's capability; deleting the last one destroys
    // the notification while the process still waits on it.
    let index = NOTIFY_INDEX + 1;
    let started = start_waiter(index);
    let destroyed = k::cap_revoke(NTFN).is_ok() && k::cap_delete(NTFN).is_ok();
    let code = if started && destroyed {
        exit_code(index)
    } else {
        None
    };
    let _ = k::cap_delete(PAGE_A);
    s.check(
        "destroying a notification releases the threads waiting on it",
        code == Some(selftest::EXIT_WAIT_FAILED | Error::Dead as u64),
        "the wait returned EDEAD",
    );

    // Kill a process blocked on a notification (the self-audit checks that the
    // notification no longer queues it).
    let index = NOTIFY_INDEX + 2;
    let created = k::retype(slot::UNTYPED, abi::obj::NOTIFICATION, NTFN).is_ok();
    let started = created && start_waiter(index);
    let alive = k::kernel_stats(slot::CONSOLE).ok();
    let killed = k::thread_kill(PAGE_A);
    let gone = k::kernel_stats(slot::CONSOLE).ok();
    let _ = k::cap_delete(PAGE_A);
    // With no waiter left, the signal stays pending.
    let pending = k::notify_signal(NTFN).is_ok() && k::notify_poll(NTFN) == Ok(1);
    s.check(
        "kill a process waiting on a notification",
        started && killed.is_ok() && pending && (!test_kernel || one_process_gone(alive, gone, 3)),
        "removed from the wait queue, everything reclaimed",
    );
    let _ = k::cap_delete(NTFN);
}

/// Kernel memory and object leaks, measured from the kernel's own counters.
fn leak_tests(s: &mut Suite) {
    section("kernel resource leaks");
    let rw = Rights::READ.union(Rights::WRITE);
    let cycle = |round: u64| {
        // A frame: create, map sparsely, alias through derived capabilities, revoke.
        let _ = k::retype(slot::UNTYPED, abi::obj::FRAME, LEAK);
        let _ = k::vspace_map(slot::SELF_VSPACE, LEAK, (round % 5 + 1) << 39, rw);
        for i in 1..4 {
            let _ = k::cap_mint(LEAK, LEAK + i, Rights::READ, 0);
            let _ = k::vspace_map(
                slot::SELF_VSPACE,
                LEAK + i,
                VA_LEAK + (i << 30),
                Rights::READ,
            );
        }
        let _ = k::cap_revoke(LEAK);
        let _ = k::cap_delete(LEAK);
        // An endpoint with badged copies.
        let _ = k::retype(slot::UNTYPED, abi::obj::ENDPOINT, LEAK);
        let _ = k::cap_mint(LEAK, LEAK + 1, Rights::WRITE, round + 1);
        let _ = k::cap_mint(LEAK + 1, LEAK + 2, Rights::WRITE, 0);
        let _ = k::cap_delete(LEAK + 1);
        let _ = k::cap_delete(LEAK);
        let _ = k::cap_delete(LEAK + 2);
        // A notification, signalled through a badged copy and bound to the console.
        let _ = k::retype(slot::UNTYPED, abi::obj::NOTIFICATION, LEAK);
        let _ = k::cap_mint(LEAK, LEAK + 1, Rights::WRITE, round + 1);
        let _ = k::notify_signal(LEAK + 1);
        let _ = k::console_notify(slot::CONSOLE, Some(LEAK + 1));
        let _ = k::console_notify(slot::CONSOLE, None);
        let _ = k::cap_delete(LEAK);
        let _ = k::cap_delete(LEAK + 1);
        // A delegated budget that is revoked together with what it paid for.
        let _ = k::cap_mint(slot::UNTYPED, LEAK, Rights::WRITE, 0);
        let _ = k::retype(LEAK, abi::obj::FRAME, LEAK + 1);
        let _ = k::retype(LEAK, abi::obj::ENDPOINT, LEAK + 2);
        let _ = k::retype(LEAK, abi::obj::NOTIFICATION, LEAK + 3);
        let _ = k::vspace_map(slot::SELF_VSPACE, LEAK + 1, VA_LEAK, rw);
        let _ = k::cap_revoke(LEAK);
        let _ = k::cap_delete(LEAK);
        // Failed operations must not leave anything behind either.
        let _ = k::retype(slot::UNTYPED, abi::obj::FRAME, slot::CONSOLE);
        let _ = k::retype(slot::UNTYPED, 99, LEAK);
        let _ = k::vspace_map(slot::SELF_VSPACE, LEAK, VA_LEAK, rw);
    };
    for round in 0..8 {
        cycle(round); // warm up: let the kernel's tables reach their steady size
    }
    let before = k::kernel_stats(slot::CONSOLE).ok();
    for round in 0..400 {
        cycle(round);
    }
    let after = k::kernel_stats(slot::CONSOLE).ok();
    s.check(
        "400 object life cycles leave no kernel memory or objects behind",
        no_growth(before, after),
        StatsChange(before, after),
    );
}

/// `true` if the kernel holds exactly the same resources in `after` as in
/// `before` (the heap may only shrink). An exact frame count also catches frames
/// that were freed twice or freed while still in use.
fn no_growth(before: Option<KernelStats>, after: Option<KernelStats>) -> bool {
    match (before, after) {
        (Some(b), Some(a)) => {
            a.free_frames == b.free_frames
                && a.heap_bytes <= b.heap_bytes
                && a.capabilities == b.capabilities
                && a.threads == b.threads
                && a.frames == b.frames
                && a.endpoints == b.endpoints
        }
        _ => false,
    }
}

/// What a leak check saw: the counters that differ between the two samples
/// (`name before -> after`), or the last sample if none does.
struct StatsChange(Option<KernelStats>, Option<KernelStats>);

impl Display for StatsChange {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let (Some(b), Some(a)) = (self.0, self.1) else {
            return f.write_str("the kernel's counters could not be read");
        };
        let fields = [
            ("frames free", b.free_frames, a.free_frames),
            ("heap bytes", b.heap_bytes, a.heap_bytes),
            ("capabilities", b.capabilities, a.capabilities),
            ("threads", b.threads, a.threads),
            ("frame objects", b.frames, a.frames),
            ("IPC objects", b.endpoints, a.endpoints),
        ];
        let mut changed = false;
        for (name, before, after) in fields {
            if before != after {
                if changed {
                    f.write_str(", ")?;
                }
                write!(f, "{name} {before} -> {after}")?;
                changed = true;
            }
        }
        if changed {
            Ok(())
        } else {
            write!(f, "{}", StatsLine(a))
        }
    }
}

struct StatsLine(k::KernelStats);

impl Display for StatsLine {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let s = &self.0;
        write!(
            f,
            "{} frames free, {} heap bytes, {} capabilities, {} threads",
            s.free_frames, s.heap_bytes, s.capabilities, s.threads
        )
    }
}

/// Grants the sandbox exactly the capabilities it needs — and nothing else.
fn setup_sandbox(s: &mut Suite) -> bool {
    section("least-privilege sandbox setup");
    let ok = k::retype(slot::UNTYPED, abi::obj::ENDPOINT, ENDPOINT).is_ok()
        && k::cap_mint(ENDPOINT, FAULT_EP, Rights::WRITE, selftest::FAULT_BADGE).is_ok()
        && k::retype(slot::UNTYPED, abi::obj::FRAME, SHARED).is_ok()
        && k::vspace_map(
            slot::SELF_VSPACE,
            SHARED,
            VA_SHARED,
            Rights::READ.union(Rights::WRITE),
        )
        .is_ok();
    if !ok {
        s.check("create endpoint and shared frame", false, "setup failed");
        return false;
    }
    // SAFETY: VA_SHARED was just mapped read-write and is one page long.
    unsafe {
        let page = core::slice::from_raw_parts_mut(VA_SHARED as *mut u8, 4096);
        page.fill(b'.');
        page[..20].copy_from_slice(selftest::SHARED_SECRET);
        page[4096 - 16..].copy_from_slice(b"end-of-the-page!");
    }
    let t = slot::SANDBOX_THREAD;
    s.expect_err(
        "confinement: passing on a capability without GRANT",
        k::thread_grant(t, CONSOLE_W, sb::CONSOLE, Rights::WRITE, 0),
        Error::PermissionDenied,
    );
    let grants = [
        (
            "send-only badged endpoint",
            ENDPOINT,
            sb::ENDPOINT,
            Rights::WRITE,
            selftest::CLIENT_BADGE,
        ),
        (
            "write-only console",
            slot::CONSOLE,
            sb::CONSOLE,
            Rights::WRITE,
            0,
        ),
        (
            "read-only shared frame",
            SHARED,
            sb::SHARED_FRAME,
            Rights::READ,
            0,
        ),
        (
            "map right on its own address space",
            slot::SANDBOX_VSPACE,
            sb::VSPACE,
            Rights::WRITE,
            0,
        ),
    ];
    for (what, src, dst, rights, badge) in grants {
        let r = k::thread_grant(t, src, dst, rights, badge);
        s.check(what, r.is_ok(), format_args!("slot {dst}, rights {rights}"));
    }
    s.expect_err(
        "granting into the null slot",
        k::thread_grant(t, slot::CONSOLE, abi::slot::NULL, Rights::WRITE, 0),
        Error::BadSlot,
    );
    s.expect_ok(
        "route sandbox faults to the root task",
        k::thread_set_fault_ep(t, FAULT_EP),
    );
    s.expect_ok("start the sandbox", k::thread_start(t));
    s.expect_err(
        "a running thread cannot be started again",
        k::thread_start(t),
        Error::InvalidState,
    );
    true
}

/// What a supervised process did before it ended.
#[derive(Default)]
struct Served {
    passed: u32,
    failed: u32,
    wrong_badge: bool,
    marks: [Option<KernelStats>; 4],
    /// Life-cycle tests: result of the root task's call to the probe.
    call: Option<k::Result<()>>,
    /// Life-cycle tests: kernel counters while the probe was alive and right
    /// after it died, before its report was collected.
    zombie: (Option<KernelStats>, Option<KernelStats>),
    /// The kernel's final report: `[vector, error, address, rip]` for a fault,
    /// `[EXIT_VECTOR, code, 0, 0]` for an exit.
    end: [u64; 4],
}

/// Serves one supervised process until the kernel reports that it is gone.
/// `hello` answers its first message (its role and arguments).
///
/// With `noise` the process is a fuzzer: its messages are answered but their
/// contents mean nothing.
fn serve(client_badge: u64, fault_badge: u64, hello: [u64; 4], noise: bool) -> Option<Served> {
    let mut served = Served::default();
    loop {
        let msg = k::recv(ENDPOINT, Some(RECV)).ok()?;
        if msg.is_fault() {
            if msg.badge == fault_badge {
                served.end = msg.words;
                return Some(served);
            }
            served.wrong_badge = true;
            continue;
        }
        if msg.badge != client_badge {
            served.wrong_badge = true;
        }
        // A transferred capability is never kept.
        if msg.info & abi::msg::CAP_TRANSFERRED != 0 {
            let _ = k::cap_delete(RECV);
        }
        let reply = match msg.words[0] {
            selftest::HELLO => {
                // Counters while the probe is certainly alive: once it has its
                // answer it may run, and exit, before the root task runs again.
                let alive = if hello[0] == mode::ZOMBIE {
                    k::kernel_stats(slot::CONSOLE).ok()
                } else {
                    None
                };
                let _ = k::reply(hello);
                after_hello(hello[0], alive, &mut served);
                continue;
            }
            _ if noise => [u64::MAX; 4],
            // Receiving again without replying abandons the call.
            selftest::ABANDON => continue,
            selftest::REPORT => {
                if msg.words[2] == 1 {
                    served.passed += 1;
                } else {
                    served.failed += 1;
                }
                [0; 4]
            }
            selftest::TRANSFER => [msg.info, 0, 0, 0],
            selftest::MARK => {
                if let Some(mark) = served.marks.get_mut(msg.words[1] as usize) {
                    *mark = k::kernel_stats(slot::CONSOLE).ok();
                }
                [0; 4]
            }
            selftest::DONE => [0; 4],
            _ => [u64::MAX; 4],
        };
        let _ = k::reply(reply);
    }
}

/// Life-cycle tests act right after a probe has learned its role; `alive` holds
/// the kernel's counters from just before it was answered.
fn after_hello(mode: u64, alive: Option<KernelStats>, served: &mut Served) {
    match mode {
        // Call the probe, which receives the call and dies without answering.
        mode::SERVER_DIES => {
            served.call = Some(k::call(SERVER, [selftest::HOLD, 0, 0, 0], None).map(|_| ()));
        }
        // Let the probe run and exit while nobody receives its report.
        mode::ZOMBIE => {
            let dead = settle(|now| alive.is_some_and(|a| now.capabilities < a.capabilities));
            served.zombie = (alive, dead);
        }
        _ => {}
    }
}

/// Gives the other processes time to run until the kernel's counters satisfy
/// `done` (or a generous limit passes); returns the last counters.
fn settle(done: impl Fn(&KernelStats) -> bool) -> Option<KernelStats> {
    let mut now = None;
    for _ in 0..1000 {
        k::yield_now();
        now = k::kernel_stats(slot::CONSOLE).ok();
        if now.as_ref().is_some_and(&done) {
            break;
        }
    }
    now
}

/// Runs the main sandbox and checks everything it reported.
fn run_sandbox(s: &mut Suite, layout: Option<KernelLayout>) {
    // On a test kernel the sandbox attacks live kernel memory.
    let (data, direct_map) = layout.map_or((0, 0), |l| (l.data, l.direct_map));
    let Some(served) = serve(
        selftest::CLIENT_BADGE,
        selftest::FAULT_BADGE,
        [mode::MAIN, data, direct_map, 0],
        false,
    ) else {
        s.check("serve the sandbox", false, "receive failed");
        return;
    };
    section("sandbox containment");
    let [vector, error, address, _] = served.end;
    let present = pf::PRESENT | pf::USER;
    if layout.is_some() {
        s.check(
            "sandbox killed on its kernel memory access",
            vector == vector::PAGE_FAULT && address == data && error & present == present,
            format_args!("page fault at {address:#x} (live kernel data), error {error:#x}"),
        );
    } else {
        s.check(
            "sandbox killed on its kernel memory access",
            vector == vector::PAGE_FAULT && address >= 0xffff_8000_0000_0000,
            "page fault in the kernel half, reported with the fault badge",
        );
    }
    s.check(
        "every message carried the client's badge",
        !served.wrong_badge,
        "clients cannot forge identity",
    );
    s.check(
        "sandbox escape attempts all refused",
        served.failed == 0 && served.passed > 0,
        format_args!("{} checks passed, {} failed", served.passed, served.failed),
    );
    s.expect_err(
        "killed thread cannot be restarted",
        k::thread_start(slot::SANDBOX_THREAD),
        Error::Dead,
    );
    if layout.is_none() {
        let _ = k::cap_delete(slot::SANDBOX_VSPACE);
        let _ = k::cap_delete(slot::SANDBOX_THREAD);
        s.skip(
            "sandbox leak measurements",
            "the kernel's counters exist in test kernels only",
        );
        return;
    }
    let [_, m1, m2, m3] = served.marks;
    s.check(
        "2000 map/unmap cycles by the sandbox leak nothing",
        no_growth(m1, m2),
        StatsChange(m1, m2),
    );
    s.check(
        "hitting the page-table quota leaks nothing",
        no_growth(m1, m3),
        StatsChange(m1, m3),
    );
    // Dropping the last capability to the dead sandbox's address space returns
    // its memory to the kernel.
    let before = k::kernel_stats(slot::CONSOLE).unwrap_or_default();
    let _ = k::cap_delete(slot::SANDBOX_VSPACE);
    let _ = k::cap_delete(slot::SANDBOX_THREAD);
    let after = k::kernel_stats(slot::CONSOLE).unwrap_or_default();
    s.check(
        "the dead sandbox's memory is reclaimed",
        after.free_frames > before.free_frames + 16,
        format_args!(
            "{} frames returned",
            after.free_frames.saturating_sub(before.free_frames)
        ),
    );
}

/// How a probe process ended, for the log.
struct Outcome([u64; 4]);

impl Display for Outcome {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let [vector, error, address, _] = self.0;
        match vector {
            abi::EXIT_VECTOR if error == selftest::EXIT_NOT_APPLICABLE => {
                f.write_str("not applicable: this machine lacks the feature")
            }
            abi::EXIT_VECTOR if error == selftest::EXIT_ESCAPED => f.write_str("NOT STOPPED"),
            abi::EXIT_VECTOR => write!(f, "exited with {error:#x}"),
            vector::PAGE_FAULT => write!(f, "killed: page fault at {address:#x}, error {error:#x}"),
            vector::GENERAL_PROTECTION => f.write_str("killed: general protection fault"),
            vector::INVALID_OPCODE => f.write_str("killed: invalid opcode"),
            vector::DEVICE_NOT_AVAILABLE => f.write_str("killed: device not available"),
            vector::DIVIDE_ERROR => f.write_str("killed: divide error"),
            vector::DEBUG => f.write_str("killed: debug trap"),
            other => write!(f, "killed: exception {other}"),
        }
    }
}

/// Starts one probe process per attack and checks that each ends exactly as it
/// must — and that the kernel gets all of its resources back.
fn run_probes(s: &mut Suite, layout: &KernelLayout) {
    section("fault containment: one process per attack");
    let rwx = Rights::READ.union(Rights::WRITE).union(Rights::EXEC);
    let screen = k::screen_info(slot::SCREEN).ok();
    let (mut min_freed, mut max_freed) = (u64::MAX, 0);
    let mut clean = true;
    for (i, probe) in selftest::PROBES.iter().enumerate() {
        let i = i as u64;
        let thread = slot::PROBE_THREAD_FIRST + i;
        let (client, fault) = (
            selftest::PROBE_CLIENT_BADGE + i,
            selftest::PROBE_FAULT_BADGE + i,
        );
        let before = k::kernel_stats(slot::CONSOLE).unwrap_or_default();

        let mut ready = k::thread_grant(thread, ENDPOINT, sb::ENDPOINT, Rights::WRITE, client)
            .is_ok()
            && k::thread_grant(thread, slot::CONSOLE, sb::CONSOLE, Rights::WRITE, 0).is_ok()
            && k::cap_mint(ENDPOINT, PROBE_FAULT, Rights::WRITE, fault).is_ok()
            && k::thread_set_fault_ep(thread, PROBE_FAULT).is_ok();
        let _ = k::cap_delete(PROBE_FAULT);
        // Attacks on kernel memory aim at live kernel memory.
        let target = match probe.target {
            Target::None => 0,
            Target::Code => layout.text,
            Target::Data => layout.data,
            Target::Stack => layout.stack,
            Target::Heap => layout.heap,
            Target::DirectMap => layout.direct_map,
        };
        let mut argument = target;
        if probe.mode == mode::FUZZ {
            // The fuzzer gets real capabilities so that its calls reach deep into
            // the kernel: a private frame, its address space, a memory budget.
            argument = k::random(slot::ENTROPY).unwrap_or_default();
            println!("  fuzzer seed: {argument:#x}");
            ready &= k::retype(slot::UNTYPED, abi::obj::FRAME, FUZZ_FRAME).is_ok()
                && k::thread_grant(thread, FUZZ_FRAME, sb::SHARED_FRAME, rwx, 0).is_ok()
                && k::thread_grant(
                    thread,
                    slot::PROBE_VSPACE_FIRST + i,
                    sb::VSPACE,
                    Rights::WRITE,
                    0,
                )
                .is_ok()
                && k::thread_grant(thread, slot::UNTYPED, sb::FUZZ_UNTYPED, Rights::WRITE, 0)
                    .is_ok();
        }
        if probe.mode == mode::WRITE_SCREEN_STRIP && screen.is_some() {
            // The screen, and the right to map it into the probe's own address
            // space. (Without a screen the probe has nothing to attack.)
            ready &= k::thread_grant(
                thread,
                slot::SCREEN,
                sb::SCREEN,
                Rights::READ.union(Rights::WRITE),
                0,
            )
            .is_ok()
                && k::thread_grant(
                    thread,
                    slot::PROBE_VSPACE_FIRST + i,
                    sb::VSPACE,
                    Rights::WRITE,
                    0,
                )
                .is_ok();
        }
        ready &= k::thread_start(thread).is_ok();
        let served = if ready {
            serve(
                client,
                fault,
                [probe.mode, argument, 0, 0],
                probe.mode == mode::FUZZ,
            )
        } else {
            None
        };
        let _ = k::cap_delete(FUZZ_FRAME);
        // An address space lives as long as a capability refers to it: dropping
        // ours lets the kernel reclaim the dead process's memory.
        let _ = k::cap_delete(slot::PROBE_VSPACE_FIRST + i);
        let _ = k::cap_delete(thread);
        let Some(served) = served else {
            s.check(probe.name, false, "could not run the probe");
            continue;
        };

        let [vector, error, address, _] = served.end;
        let exited = |code: u64| vector == abi::EXIT_VECTOR && error == code;
        let as_expected = match probe.expect {
            Expect::Fault {
                vector: v,
                error_bits,
            } => vector == v && error & error_bits == error_bits,
            Expect::KernelFault { error_bits } => {
                vector == vector::PAGE_FAULT
                    && address == target
                    && error & error_bits == error_bits
            }
            Expect::FaultEither(a, b) => vector == a || vector == b,
            Expect::FaultOrNotApplicable(v) => vector == v || exited(selftest::EXIT_NOT_APPLICABLE),
            Expect::ScreenFault { error: e } => match screen {
                Some(info) => {
                    vector == vector::PAGE_FAULT
                        && address == selftest::SCREEN_VA + info.bytes
                        && error == e
                }
                None => exited(selftest::EXIT_NOT_APPLICABLE),
            },
            Expect::Exit(code) => exited(code),
        };
        s.check(
            probe.name,
            as_expected && !served.wrong_badge,
            Outcome(served.end),
        );

        // The dead process must have given everything back.
        let after = k::kernel_stats(slot::CONSOLE).unwrap_or_default();
        let freed = after.free_frames.saturating_sub(before.free_frames);
        // (The fuzzer makes the kernel's tables grow to their working size, so its
        // memory balance is not comparable.)
        let fuzzer = probe.mode == mode::FUZZ;
        if !fuzzer {
            min_freed = min_freed.min(freed);
            max_freed = max_freed.max(freed);
        }
        clean &= after.threads + 1 == before.threads
            && after.capabilities + 2 == before.capabilities
            && after.endpoints == before.endpoints
            && after.frames == before.frames
            && (fuzzer || after.heap_bytes < before.heap_bytes);
    }
    s.check(
        "every terminated process returned all of its kernel objects",
        clean,
        "threads, capabilities, endpoints, frames, heap",
    );
    s.check(
        "every terminated process returned its memory",
        min_freed > 16 && max_freed - min_freed <= 8,
        format_args!("{min_freed}..{max_freed} frames each"),
    );
}

/// Grants the process with the capabilities in `thread` and `vspace` its client
/// endpoint, its console and (with `server`) the receive right on the server
/// endpoint, routes its report to the root task (or to the endpoint in slot
/// `fault_ep`) and starts it. `index` selects its badges.
///
/// The root task's capability to the address space is dropped first: the kernel
/// must reclaim the process's memory the moment it dies.
fn start_process(
    thread: u64,
    vspace: u64,
    index: u64,
    fault_ep: Option<u64>,
    server: bool,
) -> bool {
    let client = selftest::PROBE_CLIENT_BADGE + index;
    let mut ok = k::thread_grant(thread, ENDPOINT, sb::ENDPOINT, Rights::WRITE, client).is_ok()
        && k::thread_grant(thread, slot::CONSOLE, sb::CONSOLE, Rights::WRITE, 0).is_ok()
        && (!server || k::thread_grant(thread, SERVER, sb::SERVER_EP, Rights::READ, 0).is_ok());
    ok &= match fault_ep {
        Some(ep) => k::thread_set_fault_ep(thread, ep).is_ok(),
        None => {
            let badge = selftest::PROBE_FAULT_BADGE + index;
            let r = k::cap_mint(ENDPOINT, PROBE_FAULT, Rights::WRITE, badge)
                .and_then(|()| k::thread_set_fault_ep(thread, PROBE_FAULT));
            let _ = k::cap_delete(PROBE_FAULT);
            r.is_ok()
        }
    };
    let _ = k::cap_delete(vspace);
    ok && k::thread_start(thread).is_ok()
}

/// [`start_process`] for life-cycle probe `i`.
fn start_probe(i: u64, fault_ep: Option<u64>, server: bool) -> bool {
    start_process(
        slot::PROBE_THREAD_FIRST + i,
        slot::PROBE_VSPACE_FIRST + i,
        i,
        fault_ep,
        server,
    )
}

/// Receives probe `i`'s first message and tells it its role.
fn hello(i: u64, mode: u64) -> bool {
    match k::recv(ENDPOINT, None) {
        Ok(m) if m.words[0] == selftest::HELLO && m.badge == selftest::PROBE_CLIENT_BADGE + i => {
            k::reply([mode, 0, 0, 0]).is_ok()
        }
        _ => false,
    }
}

/// Runs probe `i` in `mode` under [`serve`].
fn supervise(i: u64, mode: u64, server: bool) -> Option<Served> {
    let served = if start_probe(i, None, server) {
        serve(
            selftest::PROBE_CLIENT_BADGE + i,
            selftest::PROBE_FAULT_BADGE + i,
            [mode, 0, 0, 0],
            false,
        )
    } else {
        None
    };
    let _ = k::cap_delete(slot::PROBE_THREAD_FIRST + i);
    served.filter(|sv| !sv.wrong_badge)
}

/// `true` if the probe exited normally with [`selftest::EXIT_OK`].
fn exited_ok(served: Option<&Served>) -> bool {
    served.is_some_and(|sv| sv.end == [abi::EXIT_VECTOR, selftest::EXIT_OK, 0, 0])
}

/// `true` if exactly one process, its `caps` capabilities and its memory went
/// away between `alive` and `gone`.
fn one_process_gone(alive: Option<KernelStats>, gone: Option<KernelStats>, caps: u64) -> bool {
    match (alive, gone) {
        (Some(a), Some(g)) => {
            g.threads + 1 == a.threads
                && g.capabilities + caps == a.capabilities
                && g.free_frames > a.free_frames + 16
        }
        _ => false,
    }
}

/// Process life cycle: calls that can never be answered, processes that die
/// while nobody listens, and processes killed from outside. Each test must end
/// with every thread unblocked and every resource returned — a kernel that got
/// one of them wrong would leave a thread waiting forever (and this suite would
/// hang until the test harness times out).
fn lifecycle_tests(s: &mut Suite) {
    section("process life cycle");
    if k::retype(slot::UNTYPED, abi::obj::ENDPOINT, SERVER).is_err() {
        s.check("create the server endpoint", false, "retype failed");
        return;
    }
    let first = selftest::ATTACKS as u64;

    // 1. A server that receives again without replying.
    let served = supervise(first, mode::ABANDONED_CALL, false);
    s.check(
        "a server that receives again without replying releases its caller",
        exited_ok(served.as_ref()),
        "the abandoned call returned EDEAD",
    );

    // 2. A server that dies while it owes a reply.
    let served = supervise(first + 1, mode::SERVER_DIES, true);
    let call = served.as_ref().and_then(|sv| sv.call);
    s.check(
        "a server that dies holding a call releases its caller",
        exited_ok(served.as_ref()) && call == Some(Err(Error::Dead)),
        format_args!(
            "the call returned {}",
            match call {
                Some(Err(e)) => e.name(),
                Some(Ok(())) => "success",
                None => "nothing",
            }
        ),
    );

    // 3. A process dies while nobody receives its report.
    let served = supervise(first + 2, mode::ZOMBIE, false);
    let (alive, dead) = served.as_ref().map_or((None, None), |sv| sv.zombie);
    let reclaimed = match (alive, dead) {
        (Some(a), Some(d)) => {
            d.capabilities + 2 == a.capabilities
                && d.free_frames > a.free_frames + 16
                && d.threads == a.threads
        }
        _ => false,
    };
    s.check(
        "a dead process returns its memory before its report is collected",
        exited_ok(served.as_ref()) && reclaimed,
        format_args!(
            "{} frames back while the report was still waiting",
            dead.map_or(0, |d| d.free_frames)
                .saturating_sub(alive.map_or(0, |a| a.free_frames))
        ),
    );

    // 4. A process dies and nobody can ever receive its report: the only
    //    capability to its fault endpoint is gone.
    let i = first + 3;
    let thread = slot::PROBE_THREAD_FIRST + i;
    let started = k::retype(slot::UNTYPED, abi::obj::ENDPOINT, ORPHAN).is_ok()
        && start_probe(i, Some(ORPHAN), false);
    let _ = k::cap_delete(ORPHAN);
    let alive = (started && hello(i, mode::ORPHANED_REPORT))
        .then(|| k::kernel_stats(slot::CONSOLE).ok())
        .flatten();
    let gone = settle(|now| alive.is_some_and(|a| now.threads < a.threads));
    let _ = k::cap_delete(thread);
    s.check(
        "a report nobody can receive does not keep the process alive",
        one_process_gone(alive, gone, 2)
            && alive
                .zip(gone)
                .is_some_and(|(a, g)| g.endpoints + 1 == a.endpoints),
        "process, memory and its orphaned fault endpoint all reclaimed",
    );

    // 5. Kill a running process.
    let i = first + 4;
    let thread = slot::PROBE_THREAD_FIRST + i;
    let started = start_probe(i, None, false) && hello(i, mode::SPIN);
    for _ in 0..3 {
        k::yield_now(); // the probe spins until the timer preempts it
    }
    let _ = k::cap_mint(thread, SCRATCH, Rights::READ, 0);
    s.expect_err(
        "killing needs WRITE on the thread capability",
        k::thread_kill(SCRATCH),
        Error::PermissionDenied,
    );
    let _ = k::cap_delete(SCRATCH);
    let alive = k::kernel_stats(slot::CONSOLE).ok();
    let killed = k::thread_kill(thread);
    let gone = k::kernel_stats(slot::CONSOLE).ok();
    s.check(
        "kill a running process from outside",
        started && killed.is_ok() && one_process_gone(alive, gone, 2),
        "thread, capabilities and memory reclaimed at once",
    );
    s.expect_err(
        "a killed process cannot be killed again",
        k::thread_kill(thread),
        Error::Dead,
    );
    s.expect_err(
        "a killed process cannot be restarted",
        k::thread_start(thread),
        Error::Dead,
    );
    let _ = k::cap_delete(thread);

    // 6. Kill a process blocked in IPC (the self-audit checks that no endpoint
    //    queue still names it).
    let i = first + 5;
    let thread = slot::PROBE_THREAD_FIRST + i;
    let started = start_probe(i, None, true) && hello(i, mode::BLOCK);
    k::yield_now(); // the probe blocks in recv on the server endpoint
    let alive = k::kernel_stats(slot::CONSOLE).ok();
    let killed = k::thread_kill(thread);
    let gone = k::kernel_stats(slot::CONSOLE).ok();
    let _ = k::cap_delete(thread);
    s.check(
        "kill a process blocked in IPC",
        // (it also held the receive right on the server endpoint)
        started && killed.is_ok() && one_process_gone(alive, gone, 3),
        "removed from the endpoint queue, everything reclaimed",
    );

    let _ = k::cap_delete(SERVER);
    let end = k::kernel_stats(slot::CONSOLE).unwrap_or_default();
    s.check(
        "only the root task is left",
        end.threads == 1 && end.endpoints == 1,
        format_args!("{}", StatsLine(end)),
    );
}

/// Entry point. `flags` come from the kernel (`abi::boot`).
#[unsafe(no_mangle)]
pub extern "C" fn _start(flags: u64) -> ! {
    k::set_console(slot::CONSOLE);
    // Only a test kernel reveals its layout (and offers the other diagnostics).
    let layout = k::kernel_layout(slot::CONSOLE).ok();
    if layout.is_some() {
        println!(
            "Kalkan root task running at {:#x} (randomised)",
            _start as *const () as usize
        );
        println!("Running the adversarial security test suite on a test kernel...");
    } else {
        println!("Kalkan root task running");
        println!("Running the adversarial security test suite (not a test kernel)...");
    }
    let mut s = Suite {
        passed: 0,
        failed: 0,
        skipped: 0,
    };
    capability_tests(&mut s);
    kernel_interface_tests(&mut s, layout.is_some());
    notification_tests(&mut s);
    input_tests(&mut s);
    pointer_tests(&mut s);
    memory_tests(&mut s);
    copy_tests(&mut s);
    quota_tests(&mut s);
    screen_tests(&mut s, layout.is_some());
    if layout.is_some() {
        leak_tests(&mut s);
    } else {
        s.skip(
            "kernel resource leaks",
            "the kernel's counters exist in test kernels only",
        );
    }
    if setup_sandbox(&mut s) {
        run_sandbox(&mut s, layout);
        if let Some(layout) = layout {
            run_probes(&mut s, &layout);
            lifecycle_tests(&mut s);
        } else {
            s.skip(
                "fault containment probes and process life cycle",
                "probe processes exist in test kernels only",
            );
        }
        notification_process_tests(&mut s, layout.is_some());
    }
    println!("==================================================================");
    if s.failed == 0 && s.skipped == 0 {
        println!("KALKAN-TEST: PASS - all {} security tests passed", s.passed);
    } else if s.failed == 0 {
        println!(
            "KALKAN-TEST: PASS - all {} security tests passed ({} groups skipped: not a test kernel)",
            s.passed, s.skipped
        );
    } else {
        println!(
            "KALKAN-TEST: FAIL - {} of {} security tests failed",
            s.failed,
            s.passed + s.failed
        );
    }
    println!("==================================================================");
    if flags & abi::boot::DESKTOP != 0 {
        // The shell takes over when the desktop cannot run or stops.
        if desktop::run(layout, s.passed, s.failed) == desktop::Next::Shell {
            shell::run(layout);
        }
    } else if flags & abi::boot::SHELL != 0 {
        shell::run(layout);
    }
    k::thread_exit(u64::from(s.failed))
}
