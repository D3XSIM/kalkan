# Kalkan architecture

## Overview

Kalkan is a single-CPU, x86-64 microkernel. The kernel implements a handful of
object types — **threads, endpoints, notifications, address spaces (VSpaces),
frames and untyped memory budgets**, plus the console, the screen, the entropy
source and the boot images — and the capabilities that name them. Everything else
(drivers, file systems, servers, the desktop) is meant to live in user space.

```text
            ┌──────────────────────────┐   ┌──────────────────────────┐
 CPL 3      │ init (root task)         │   │ sandbox (untrusted)      │
            │ CSpace: 6 initial caps   │◄──┤ CSpace: 4 granted caps   │
            │ own address space        │IPC│ own address space        │
            └────────────┬─────────────┘   └────────────┬─────────────┘
 ═══════════════════════ │ syscall / interrupt / fault ══│═══════════════════
            ┌────────────▼──────────────────────────────▼─────────────┐
 CPL 0      │ entry stubs: swapgs+lfence, clac, register scrubbing    │
            │ kernel::user_trap → syscall / IPC / fault / scheduler   │
            │ kcore: capability DB · rights · ELF · crypto (no unsafe)│
            │ mm: frames · W^X page tables · heap · user-memory copy  │
            │ arch: GDT/TSS/IDT · CPU hardening · APIC · entropy      │
            └─────────────────────────────────────────────────────────┘
```

### Trusted computing base

| Component | `unsafe` | Notes |
|---|---|---|
| `kcore` | forbidden | Capability database, rights, ELF validation, BLAKE2b, ChaCha20, bitmap, Spectre clamping |
| `kernel/src/kernel` | denied | Objects, scheduler, IPC, system calls, loader — written against safe interfaces only |
| `kernel/src/arch` | allowed, documented | Assembly entry paths, descriptor tables, MSRs, control registers |
| `kernel/src/mm` | allowed, documented | Page tables, direct-map access, heap |
| `kernel/src/boot.rs` | allowed, documented | Limine protocol structures |
| `kernel/src/sync.rs` | allowed, documented | Spin lock |
| Limine | — | Pinned binary, verified by tag, commit and BLAKE2b |

## Boot sequence

1. **Limine** loads the kernel at a random address (KASLR). Before loading, it verifies the BLAKE2b-512 digest of the kernel
   and of every module listed in `limine.conf`.
2. **Stage 1** (`boot_main`, on the bootloader's stack and page tables):
   serial log → GDT/TSS (with early IST stacks) → IDT → CPU feature detection →
   **hardening** (`cpu::harden`; fail-closed without NX/SMEP/SMAP) → entropy
   gathering → frame allocator → construction of the kernel's own page tables.
3. The kernel switches **page tables and stack in one instruction sequence** to
   its own guard-paged stack.
4. **Stage 2** (`stage2`): the TSS is pointed at the guarded kernel and IST
   stacks (they exist only in the kernel's own page tables) → heap → `syscall`
   MSRs → local APIC (x2APIC mode whenever the CPU supports it, xAPIC otherwise)
   → **security self check** (`posture::verify` reads back control registers and
   walks its own page tables) → **module verification** against digests compiled
   into the kernel (`init`, `sandbox`, `desktop`) → creation of `init` and
   `sandbox` → reclaiming (and zeroing)
   bootloader memory → first entry to user mode.

## Memory

### Kernel address space

| Region | Permissions | Placement |
|---|---|---|
| Kernel `.text` | `R-X` | KASLR (Limine) |
| Kernel `.rodata` (incl. relocated `.data.rel.ro`, `.got`) | `R--` | KASLR |
| Kernel `.data`/`.bss` | `RW-` NX | KASLR |
| Direct map of RAM | `RW-` NX (`R--` for the kernel image's own frames) | random PML4 slot + random 1 GiB offset, chosen by the kernel |
| Kernel stack (64 KiB) + 4 IST stacks (16 KiB: #DF, NMI, #MC, #DB) | `RW-` NX, guard page between each | random PML4 slot + random offset |
| Heap (64 GiB virtual) | `RW-` NX | random PML4 slot + random offset |
| Local APIC (xAPIC mode only; in x2APIC mode its registers are MSRs and nothing is mapped) | `RW-` NX, uncached | random PML4 slot + random offset |
| Framebuffer of the screen console (if the machine has one) | `RW-` NX, write-combining | same slot, random offset |

The heap's top-level page-table entry is created at boot, so every address space
created later shares it. No kernel mapping has the `USER` bit.

None of these addresses appears in the kernel's log: it prints `<hidden>`
instead (test kernels excepted, see [below](#test-kernels)).

The bootloader's own direct map sits at a predictable address, so the kernel does
not keep it: it builds a new one at a random location and switches to it together
with its page tables. Boot modules are recorded as physical ranges beforehand, and
the frame allocator is re-attached to its bitmap through the new mapping.

### Physical memory

`kcore::bitmap::FrameBitmap` tracks every 4 KiB frame. All frames start *used* and
are released from the firmware memory map, so unknown memory is never handed out.
Frames are zeroed on allocation and on free; double frees are fatal. Allocations
made on behalf of user space (objects, user page tables, program images) can never
dip into a reserve of 1024 frames kept for the kernel itself, so user activity can
never make a kernel allocation fail.

### Heap

A segregated-fit allocator with size classes 16 B – 2 KiB plus page-granular large
allocations (each followed by an unmapped guard page). Free-list pointers are
*safe-linked* (XOR with a per-boot secret and the block address) and validated on
every pop; freed blocks are poisoned and checked on reuse.

### User address spaces

The lower half (`0x40_0000 .. 0x7fff_ffff_0000`) is private to each process. The
upper half shares the kernel's page tables, which are supervisor-only. User
mappings are W^X by construction (`UserPerms` cannot represent W+X), and W^X also
holds per *frame*: the kernel counts writable and executable mappings of every
frame and refuses a mapping that would make the same frame writable in one place
and executable in another.

Page tables of an address space are limited to 64 frames, and `unmap` frees every
intermediate table that becomes empty, so mapping and unmapping at ever new
addresses cannot consume kernel memory.

Programs are position independent. The loader validates them with
`kcore::elf::parse`, places them at a random base inside a 1 TiB window, copies
segments into fresh zeroed frames, applies `R_X86_64_RELATIVE` relocations, maps
each page with its segment's permissions and creates a 64 KiB stack at a random
address with an unmapped guard page below.

### Accessing user memory

The kernel **never dereferences a user pointer**. `AddressSpace::copy_from_user`
validates the range against the user window, walks the page tables of the target
address space, requires every page to be present and user-accessible, and copies
through the direct map. SMAP therefore stays enabled permanently. The direct map
covers RAM only, so a page with a device memory type (the screen) is refused
like an unmapped one.

## Console

The kernel log goes to the first serial port and, if the bootloader hands over a
32-bit framebuffer, to the screen (`kernel/src/arch/x86_64/fbcon.rs`). The screen
console starts as the very first thing at boot — through the bootloader's
mapping — so that even a refusal to boot ("CPU lacks mandatory protection ...")
is visible on a machine without a serial port. It later continues on the kernel's
own mapping of the framebuffer, which is made only after checking that the
bootloader's description is one contiguous range of device memory and not RAM.

The console keeps the text in a character grid and draws only the cells that
changed; it never reads video memory, and every pixel row it writes is
bounds-checked against the mapping. The font is drawn in the source
(`font.rs`). Lines printed by user processes carry the process name in colour, so
output of untrusted code is told apart from the kernel's own at a glance; their
text reaches the log sanitised, so a process cannot colour or forge anything.

### The screen and the kernel's strip

A desktop draws in user space, on the pixels themselves: if the console has a
framebuffer, the root task receives a *screen* capability (slot 243), and
`screen_map` maps the screen into an address space (see
[SYSCALLS.md](SYSCALLS.md#the-screen)). The bottom of the screen stays the
kernel's — a *strip* of 14 font pixels at the console's scale (28 rows on a
1280×800 screen): an accent line, one line of text and room around it. A
mapping covers the framebuffer from its first byte up to the strip, rounded
down to whole pages, so no page of the strip is ever mapped into user space.

While a mapping exists the console is *confined* to the strip. It first wipes
its text off the pixels a process can now read (the log is not the process's
business), then shows the latest line the kernel printed itself — never a line
from a process, so a process cannot put words there — in the kernel's own
colours, next to a `kernel` badge, and it writes nothing above the strip. This is the screen's
trusted path: whatever a process draws above it, the bottom of the screen says
what the kernel says. When the last mapping goes, the console takes the whole
screen back and redraws it from its character grid; it does the same on a
panic and at shutdown.

The pixels are device memory, not frames. A mapping is made of 4 KiB pages,
user, writable, never executable, write-combining (PAT entry 1); it costs page
tables within the address space's quota and nothing else, and nothing is freed
when it goes. As with frames, each screen capability records where it mapped
the screen — one mapping per capability, a derived copy starts unmapped — and
the mapping ends with `screen_unmap`, with the capability (deleted, revoked, or
gone with its capability space) or with the address space. Each address space
counts the screen mappings in it, and the kernel counts them all: the first
confines the console, the last one gone frees it.

### Input

Input is polled, not interrupt driven: on every timer tick and whenever a process
asks, the kernel looks at the serial port's receiver and at the PS/2 controller
(`arch/x86_64/input.rs`), so no interrupt path was added for it. At boot the
kernel enables the controller's mouse port and the mouse's reporting, with the
controller's interrupts off, and logs whether a mouse answered; every wait for
the controller or the mouse is bounded, so a machine without either boots all
the same. The arch code only moves bytes, each marked with the device it came
from; everything that interprets them is a pure state machine in `kcore`,
tested on the host with every byte value in every state: the scan code decoder
(set 1, US layout, `E0` keys, the `E1` sequence of Pause and the "fake shifts"
around Print Screen), the decoder of the mouse's three-byte packets
(`kcore::mouse`, which finds the start of a packet again after a lost byte),
the editor for the one line being typed, and the event queue
(`kcore::input::Input` holds them together).

Console input has two modes (`input_mode`, see
[SYSCALLS.md](SYSCALLS.md#input-events)). In *line mode*, the default, the
kernel echoes the line being typed, marked with `> ` so it cannot be mistaken
for output, and hands it — at most 40 printable characters, in registers, no
user pointer involved — to a process that calls `console_read` with `READ` on
the console capability; mouse packets are decoded and dropped. In *event mode*,
which a desktop uses, nothing is echoed: key presses and releases (with the
modifiers held and the character typed), serial bytes and mouse movements
become events in a queue of 128, which `input_read` empties five at a time, in
registers. Moves of the mouse are merged while nobody reads, so it cannot fill
the queue; other events are dropped when the queue is full.

A reader does not have to poll: `console_notify` binds a notification that the
kernel signals whenever a line is ready or events are queued (see
[Notifications](#notifications)). The shell waits on it between commands.

## Execution model

* **One kernel stack, event driven.** Every entry from user mode pushes a
  `TrapFrame` at the top of the kernel stack. `kernel::user_trap` saves it into
  the current thread, handles the event to completion, picks the next thread and
  overwrites the frame with that thread's registers. The common exit path restores
  it and executes `iretq`.
* **Interrupts are disabled in kernel mode** — with one exception, the idle
  loop. The kernel is never preempted and never sleeps while it handles an
  event; a trap taken *in* kernel mode is a bug and panics.
* **Idle.** When no thread can run but one waits on the notification bound to
  console input, `user_trap` releases the kernel lock, clears the current
  thread and executes `sti; hlt; cli` (`arch::entry::idle`). The interrupt that
  ends the halt — the timer — is taken in kernel mode and only acknowledged; the
  kernel then polls the devices, and either resumes a thread that became
  runnable (auditing first, with the `audit` feature) or halts again. `sti`
  only takes effect after `hlt` has begun, so no interrupt can be lost in
  between. If no thread can run and none waits for a device, nothing could ever
  wake one: the kernel reports a deadlock and shuts down, as before.
* **Preemption** of user threads comes from the local APIC timer.
* **Entry hardening:** `swapgs` only when coming from user mode, followed by
  `lfence`; `clac`; `cld`; all general purpose registers zeroed before Rust code
  runs. **Exit hardening:** CS/SS forced to user selectors, RFLAGS sanitised
  (IF set; IOPL, NT, AC, TF cleared), CPU buffers cleared with `verw` where
  supported. The kernel never uses `sysret`.

## Capabilities

```text
CSpace of init                 CSpace of sandbox
┌────┬──────────────────┐      ┌────┬──────────────────────┐
│  4 │ Console  -w-g    │──┐   │  1 │ Endpoint -w-- badge=c│
│ 12 │ Endpoint rw-g    │──┼──►│  2 │ Console  -w--        │
│ 14 │ Frame    rwxg    │──┼──►│  6 │ Frame    r---        │
└────┴──────────────────┘  │   │  7 │ VSpace   -w--        │
                           │   └────┴──────────────────────┘
        derivation tree ───┘   (sandbox cannot pass any of these on: no GRANT)
```

* A capability is `(object, rights, badge)`. Rights are `READ`, `WRITE`, `EXEC`,
  `GRANT`.
* `mint` derives a capability with a **subset** of the rights; a badge can be set
  once, on an unbadged capability.
* Moving a capability into **another** CSpace (`thread_grant`, IPC transfer)
  requires `GRANT` on it.
* `revoke(c)` deletes every capability derived from `c`, transitively, in every
  CSpace. `delete` re-parents children, so they remain reachable by revocation.
* Frame capabilities remember where *they* mapped the frame; deleting or revoking
  the capability removes the mapping.
* Object lifetime is reference counted; ids are generational, so a stale id can
  never refer to a new object.

## IPC

Synchronous rendezvous through endpoints; no message buffering in the kernel.

| Operation | Needs | Effect |
|---|---|---|
| `send(ep, msg[4], cap?)` | `WRITE` on `ep` | Blocks until a receiver arrives |
| `recv(ep, slot?)` | `READ` on `ep` | Blocks until a sender arrives; gets badge, words, flags |
| `call(ep, msg[4], cap?)` | `WRITE` on `ep` | `send` + wait for the reply |
| `reply(msg[4])` | one-shot reply right from the last `call` received | Wakes the caller |

**Faults** are delivered as IPC: if a thread faults and has a fault endpoint, the
kernel sends `[vector, error code, address, rip]` with the badge of the fault
endpoint capability and then terminates the thread. A supervised thread that
exits voluntarily is reported the same way (`[0x100, exit code, 0, 0]`), so a
supervisor is never left waiting for a thread that is gone. Otherwise the thread is
terminated immediately. A fault never affects the kernel or other threads.

## Notifications

Asynchronous signals, after seL4's notification objects. A notification is one
word of bits:

| Operation | Needs | Effect |
|---|---|---|
| `notify_signal(n)` | `WRITE` on `n` | ORs the capability's badge (bit 0 if unbadged) into the word, or hands it to the first waiter; never blocks |
| `notify_wait(n)` | `READ` on `n` | Returns and clears the word; blocks while it is 0 |
| `notify_poll(n)` | `READ` on `n` | Returns and clears the word, 0 if nothing was signalled |
| `console_notify(console, n)` | `READ` on the console, `WRITE` on `n` | The kernel signals `n` when a typed line is ready |

Signals coalesce in the word, so nothing is ever queued: a signaller can neither
block nor make the kernel allocate. Badges identify signallers, exactly as they
identify IPC clients. A notification costs 128 bytes of a budget; when its last
capability goes away, waiting threads are released with `EDEAD`. The kernel's
own binding to console input is a weak reference (the notification's
generational id), so it can never keep a notification alive or outlive it.

### Thread life cycle

No thread waits forever, and no dead thread keeps its resources:

* A dying thread releases its capability space, its address space and every
  capability it held **at once**. Until its report has been received, only its
  small kernel record remains (`zombie`), queued on the fault endpoint.
* A thread keeps its fault endpoint alive as a *handler*, not as a capability.
  When the last capability to an endpoint goes away, nobody can ever receive from
  it again: the endpoint is *orphaned*, every thread waiting on it is released
  with `EDEAD`, queued reports are dropped, and later reports are never queued.
* The one-shot reply right of a `call` is never lost silently: a server that
  receives again without replying, or that dies while it owes a reply, releases
  the caller with `EDEAD`.
* `thread_kill` (needs `WRITE` on the thread capability) terminates a thread from
  outside — running, ready or blocked — and unlinks it from every queue. No
  report is sent: the holder of the capability decided.
* Randomness is a capability too: `random` needs `READ` on the entropy
  capability, which the root task can pass on or withhold.

### Creating processes

`process_spawn` creates a process from a **boot image**: one of the programs the
bootloader loaded, which the kernel copied into its own memory and verified
against the digest compiled into it (it is that copy which runs). There is no way
to start code from anywhere else. The authority is an image capability with
`EXEC`; the root task gets one per image. The new process has an empty capability
space and a fresh address space with its own random layout, and stays inactive
until its creator has granted it capabilities and started it — exactly like the
processes the kernel creates at boot.

The root task's **shell** (`user/init/src/shell.rs`, enabled by `cmdline: shell`
in the boot configuration) is built on these two system calls: it reads lines
with `console_read` and starts, supervises and kills instances of the sandbox
image, each with nothing but a badged send-only endpoint and a write-only
console.

The **desktop** (`user/desktop`, with `cmdline: desktop`) is started the same way,
from its own verified image, after the suite: the root task grants it five
capabilities — a badged send-only endpoint of its own, the console with `READ`
(input events), the screen, its own address space (to map the screen) and a
notification — none with `GRANT`, and serves its requests
(`user/init/src/desktop.rs`): starting, supervising and killing jobs, the
attacks, memory figures, shutdown. Its window system is a library without
`unsafe` code or a heap (`gui/`), tested on the host. If the desktop dies, the
root task switches input back to lines and falls back to the shell. See
[DESKTOP.md](DESKTOP.md).

## Resource accounting

User space can only create objects (`untyped_retype`) from an *untyped* budget
capability. Every object records which budget paid for it and refunds it when it
is destroyed. Capabilities to new objects are recorded as children of the untyped
capability, so revoking a delegated budget destroys everything built from it. Kernel tables (capabilities, CSpaces, threads, endpoints, notifications,
frames, VSpaces) also have hard upper bounds, sized so that no process can
exhaust them for the others: the capability table has room for every capability
space to be full at once, and the endpoint and notification tables for every
endpoint or notification the root budget can pay for.

## Self-audit

`kernel/src/kernel/audit.rs` can verify the complete object graph at any time:
it recounts every reference from capabilities, threads and fault handlers,
re-derives the per-frame mapping counters, compares every capability-held mapping
with the actual page tables — and, the other way round, accounts for every page
present in a user page table and recounts the page tables against the quota —
checks budget conservation, IPC queues, notification wait queues (never pending
bits and waiters at once), the call/reply bookkeeping, thread states
(including terminated threads) and the run queue, and re-checks the invariants of
the derivation tree. The screen is checked the same way: every page of the
framebuffer in a user page table belongs to a recorded screen mapping, at its
offset and with exactly the flags `screen_map` uses — never a page of the strip
— the counts per address space and in total match the records, and the console
is confined to its strip exactly while a mapping exists.

It runs once before the first user instruction and once at shutdown. Built with
the `audit` feature (as `cargo xtask test` does) it runs after every trap, which
turns the adversarial test suite and the system call fuzzer into a search for
state corruption rather than just for crashes. See [TESTING.md](TESTING.md).

## Test kernels

A kernel built with the `selftest` feature (`cargo xtask run` and `cargo xtask
test` build one; `cargo xtask build` does not) differs from a normal kernel in
exactly three ways:

* besides `init` and `sandbox` it creates `PROBE_COUNT` further, inactive
  instances of the sandbox image at boot ("probes"), each with its own address
  space, capability space and ASLR layout, and hands their thread and address
  space capabilities to the root task. The test suite starts one per attack or
  life-cycle test. They are ordinary untrusted processes;
* it answers the diagnostic system calls `kernel_stats` (resource counters for
  the leak tests) and `kernel_layout` (addresses of live kernel code, data, stack,
  heap and direct map, so that the suite attacks the real kernel despite KASLR) —
  both need `READ` on the console capability, which no untrusted process gets;
* its log shows addresses instead of `<hidden>`.

A normal kernel answers both system calls with `ENOSYS`. `cargo xtask test` boots
one as well and checks all of this.

