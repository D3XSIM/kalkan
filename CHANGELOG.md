# Changelog

## Unreleased

### Added

* **A graphical desktop** (`cmdline: desktop`, which `cargo xtask run --window`
  and the USB image boot): windows that move, resize, minimize and maximize, a
  floating dock with a start button and a start menu, desktop icons, the shortcuts
  people expect (Windows key, Alt+Tab, Alt+F4, Ctrl+Alt+T), and four apps — a
  Terminal with the shell's commands, a Task Manager, a Security Center that
  runs any of the 54 attacks in a new process with one click and shows how the
  kernel stopped it, and About Kalkan, which lists the desktop's own
  capabilities. The desktop is an **untrusted process** started from a verified
  boot image with five capabilities and no memory budget: it draws through a
  screen capability, reads input events from the console and asks the root task
  for everything else. It never reads video memory: it composes what changed in
  a band of ordinary memory and copies it out. Its window system (`kalkan-gui`)
  is a library without `unsafe` code, a heap or dependencies. See
  [docs/DESKTOP.md](docs/DESKTOP.md).
* **The desktop's look**: a midnight-indigo theme, a wallpaper of three soft
  lights and a glass shield, windows with rounded corners, a lit title bar,
  soft shadows and a hairline of light, a floating glass dock (with a mark under
  each running app) and a status capsule, a start menu of glass, and one family
  of icons — rounded tiles lit from above with a white glyph. Everything is
  drawn per pixel from signed distances in integer arithmetic, so there are no
  images in the binary. Text is **Roboto** and **Roboto Mono** (Apache-2.0,
  Google), baked by `gui/tools/bake_font.py` into 104 KB of anti-aliased
  coverage maps under `gui/src/fontdata/` with their licence notice: data, not
  a Cargo package, so the no-third-party-crates claim holds. The kernel's own
  console font and its strip are unchanged, on purpose: the strip stays
  recognisable as the kernel's.
* **The screen capability** (`screen_info`, `screen_map`, `screen_unmap`): maps
  the framebuffer — writable, never executable, write-combining — above **the
  kernel's strip**, a band at the bottom of the screen that only the kernel
  draws and that starts on a page boundary, so no mapping can include a pixel of
  it. While the screen is mapped, the kernel's console shows its latest line
  there, marked `kernel`; lines that processes print never appear in it, so a
  process cannot fake a kernel message. The kernel wipes its own text off the
  screen before it hands the pixels out, takes the whole screen back when the
  last mapping goes, and refuses to copy from screen memory.
* **Input events and the PS/2 mouse** (`input_mode`, `input_read`): with `READ`
  on the console, input switches from typed lines to events — keys down and up
  (scan code set 1 with modifiers and the US-layout character, Pause and Print
  Screen included), serial bytes, and mouse moves and buttons — queued up to 128
  and read five at a time. The PS/2 mouse is enabled at boot and polled like
  the keyboard, with the controller's interrupts off.
* **The root task serves the desktop**: it starts it with exactly its five
  capabilities, answers its requests — the suite's result, jobs, attacks and
  their outcome, memory figures, capabilities, shutdown — on an endpoint of its
  own, answering before it does anything that takes long, and falls back to the
  text shell if the desktop dies. The shell and the desktop share one job
  runner.
* **Notification objects** (`untyped_retype` with type `NOTIFICATION`):
  asynchronous signals. `notify_signal` ORs the badge of the signaller's
  capability into a word and never blocks; `notify_wait` blocks until the word
  is non-zero and takes it; `notify_poll` takes it without blocking. Signals
  coalesce, so nothing is queued in the kernel. Destroying a notification
  releases its waiters with `EDEAD` and refunds its budget.
* **`console_notify`**: the kernel signals a notification whenever a typed line
  is ready, or in event mode whenever events are queued, so a reader can sleep
  instead of polling. The shell and the desktop do.
* **An idle CPU.** When no thread can run but one waits for console input, the
  kernel halts the CPU until the next interrupt instead of spinning (or of
  reporting a deadlock). The shutdown statistics count idle wake-ups.
* `cargo xtask` honours `CARGO_TARGET_DIR`; `cargo xtask test --only <scenario>`
  runs one scenario (`suite`, `shell`, `keyboard`, `desktop`).
* `cargo xtask run --window` shows the desktop full screen: in a window, the
  mouse slipped out over the window's edges. `--windowed` keeps the window;
  Ctrl+Alt+F leaves full screen, Ctrl+Alt+G gives the mouse back.

### Fixed

* The line editor: Enter on a line whose characters had all been erased again
  left the line unfinished on the screen, so the next line continued it; typing
  again on such a line drew its `> ` marker a second time.
* A process life-cycle test could sample the kernel's counters after its probe
  had already exited, and fail (a race in the test, not in the kernel). A leak
  check that fails now names the counters that changed.

### Tests

* 65 more checks than v0.3.0 — **219** on a test kernel with a screen, 188 on
  one without, 148 on a production kernel:
  * notifications: their semantics and rights in the root task, five sandbox
    escape attempts, and three tests across processes — a signal wakes a waiter
    in another address space with the right badge, a destroyed notification
    releases its waiter with `EDEAD`, a killed waiter leaves the wait queue and
    everything is reclaimed;
  * the screen: 32 checks in the root task (geometry, bad addresses, one mapping
    per capability, all or nothing, derived copies, rights, delete, revoke and
    the death of the address space, no kernel copies from the pixels, a fresh
    mapping that shows none of the console's text, no leaks) and a probe that
    maps the screen, writes its last pixel and then the first byte after it —
    the kernel's strip — and must die of a page fault at exactly that address;
  * input: 14 checks of both modes, their rights and the console binding;
  * 10 more sandbox escape attempts (85 in all), and the fuzzer calls every
    system call from 19 to 31.
* The self-audit accounts for every screen page in every address space against
  the mappings the kernel recorded, and checks that the console is confined to
  its strip exactly while a mapping exists. On a machine with a screen the
  suite must report the mapped screen; on one without, the check that there is
  no screen capability.
* Host tests: the keyboard decoder in every state and the mouse decoder on every
  one of the 2^24 three-byte packets, the event queue, the line editor; 40 tests
  of the window system against a fake root task, in which every partial redraw
  must equal a full one, pixel for pixel.
* Two QEMU scenarios driven through QMP like a person would: **keyboard** types
  into the shell on the emulated PS/2 keyboard, and **desktop** clicks the start
  button, opens a Terminal with Ctrl+Alt+T, runs `ps`, drags the window by
  exactly (+120, +60), runs an attack and requires the kernel's strip to
  change, starts and kills a job, walks the start menu with Alt+Tab and Alt+F4,
  and shuts down from the menu — with screenshots, which CI keeps next to the
  logs. The shell scenario requires the kernel to have idled.

### ABI changes

* New system calls `notify_signal` (23), `notify_wait` (24), `notify_poll` (25),
  `console_notify` (26), `screen_info` (27), `screen_map` (28),
  `screen_unmap` (29), `input_mode` (30) and `input_read` (31); object types
  `NOTIFICATION` (9) and `SCREEN` (10). `kernel_stats` counts notifications
  together with endpoints.
* `abi::input` (event encoding, key codes, modifier and button bits) and
  `abi::screen` (pixel format); boot flag `DESKTOP`; root-task slots 242 (the
  desktop's image) and 243 (the screen, empty without a usable framebuffer);
  `PROBE_COUNT` is 61.

## v0.3.0 — 2026-12-15

### Added

* **Screen console.** The kernel log is mirrored on the machine's framebuffer,
  so Kalkan can be watched — and its refusals to boot read — on machines without
  a serial port. The framebuffer is mapped supervisor-only, never executable and
  write-combining at a random address, after checking that it is device memory
  and not RAM; the font is drawn in the source. `cargo xtask run --window` shows
  it in a QEMU window.
* A boot scenario on a machine without a graphics adapter.
* **Console input**: the kernel polls the PS/2 keyboard and the serial line,
  echoes the line being typed, and hands it to a holder of `READ` on the console
  (`console_read`). Keystrokes need a capability like everything else.
* **`process_spawn`**: create a process from one of the boot images the kernel
  verified. The root task holds an image capability for each.
* **An interactive shell** in the root task (`cmdline: shell`; on by default in
  `cargo xtask run`, the demo package and the USB image): `ps`, `attacks`,
  `attack <n>`, `spin`, `kill <job>`, `caps`, `mem`, `exit`.
* **`cargo xtask image`**: a disk image for USB sticks, to boot Kalkan on a real
  machine — FAT32 on a GUID partition table, both written without third-party
  code and boot-tested in QEMU.
* `cap_info` returns a fourth value: the state of a thread, or what is left of a
  memory budget.

### Fixed

* The kernel kept pointers to the boot modules in bootloader memory, which it
  zeroes and frees at the end of boot. Nothing used them afterwards, so it was
  harmless, but the code claimed that memory was never reclaimed. The kernel now
  copies each module into its own memory and verifies that copy.

* `cargo xtask run` reported a false leak ("hitting the page-table quota leaks
  nothing") in v0.2.0: the kernel it boots has no audit after every trap, its
  heap grew by one page during the test, and the exact frame comparison counted
  that as a leak. Frames the heap holds for reuse now count as available, and
  `cargo xtask test` also runs the suite on that kernel, which it never did.

## v0.2.0 — 2026-11-19

### Security fixes

* A server that called `ep_recv` again without replying, or that died while it
  owed a reply, left its caller blocked forever. The caller is now released
  with `EDEAD`, and the self-audit checks that every waiting caller is owed its
  reply by exactly one live thread.
* A dead process kept its memory until somebody received its fault report —
  forever, if nobody did. It now releases its capability space, address space
  and capabilities at once; a report that nobody can ever receive (its fault
  endpoint lost its last capability) is dropped.
* When a mapping failed and was rolled back, the page tables it had created were
  freed without invalidating the CPU's paging-structure caches.
* A handful of full capability spaces could exhaust the kernel's global
  capability table for every other process. The capability and endpoint tables
  are now sized so that no process can exhaust them for the others.
* The TSS pointed at the guarded interrupt stacks before the kernel had switched
  to the page tables that map them; an NMI in that window would have reset the
  machine.

### Added

* `thread_kill`: terminate a thread you hold a `WRITE` capability to.
* Randomness is a capability: `random` needs `READ` on the new entropy object.
* **Test kernels** (`selftest` feature): probe processes, the diagnostic system
  calls `kernel_stats` and `kernel_layout`, and addresses in the log exist only
  there. A normal kernel answers the diagnostics with `ENOSYS` and prints
  `<hidden>` instead of addresses.
* The local APIC runs in x2APIC mode whenever the CPU supports it.
* `cargo xtask dist`: a demo package that runs without Rust.

### Tests

* The kernel-memory attacks hit unmapped addresses under KASLR and therefore
  proved nothing. They now attack kernel code, data, stack, heap and the direct
  map at their real addresses and must fault with the page-present bit set.
* Six process life-cycle tests (abandoned calls, a server dying with a call,
  reports nobody collects or can ever collect, `thread_kill` on running and
  blocked processes); exact leak checks.
* The self-audit walks every user page table in the reverse direction.
* New scenarios: a normal kernel (no test facilities, no addresses in the log),
  the local APIC in x2APIC and in xAPIC mode, stricter randomisation and
  tampered-kernel checks. **143** checks on a test kernel, 75 on a normal one.

### ABI changes

* `random(entropy)` takes a capability; new `thread_kill` (18) and
  `kernel_layout` (20); `kernel_stats` moved from 18 to 19. See
  [docs/SYSCALLS.md](docs/SYSCALLS.md).

## v0.1.0 — 2026-11-18

First publication: the capability microkernel, the verified boot chain, the
adversarial test suite, and the first round of deep security testing (the
self-audit after every trap, one probe process per hardware attack, the system
call fuzzer, the boot scenarios).
