# How Kalkan is tested

Kalkan's security claims are only worth something if they are checked, so every
claim in the README is backed by a test that runs on each commit. This document
describes the layers, what each one proves, and how to extend them.

```text
cargo test -p kalkan-core -p kalkan-gui -p xtask      # host tests (seconds)
cargo test -p kalkan-core --release -- --ignored      # stress tests (seconds in release)
cargo xtask check                                     # static checks of the claims
cargo xtask test --quick                              # suite + one tamper test in QEMU (~1 min)
cargo xtask test                                      # every scenario (~4 min) — what CI runs
cargo xtask test --only desktop                       # one scenario: suite, shell, keyboard, desktop
```

## 1. The policy core on the host (`kcore`)

`kcore` contains every access-control decision and is pure, `unsafe`-free Rust, so
it is tested like an ordinary library — 87 tests plus 4 stress tests.

| Technique | What it covers |
|---|---|
| **Exhaustive tests** | Every `(parent rights, requested rights)` pair: derivation can only remove rights. Every `(index, length)` pair for the Spectre index clamp on small tables. |
| **Differential model test** | The capability database is driven with random operations (`insert_root`, `insert_child`, `mint`, `delete`, `revoke`) next to a deliberately naive, independently written reference model. After *every* step the result code and the complete contents of every slot must agree. 96 000 steps per run, 1.9 million in the stress test. The arena and the frame bitmap have model tests of the same kind. |
| **Independent test vectors** | BLAKE2b is checked against RFC 7693 and against digests produced by Python's `hashlib` for lengths around every block boundary; ChaCha20 against RFC 8439 and against keystream produced by OpenSSL, including a counter near its maximum. |
| **Generators and mutation** | Random *valid* ELF images must be accepted; each single violation (W+X segment, wrapping address range, entry outside the image, ...) must be rejected with the right error; truncations and millions of random mutations must never panic, and anything accepted must satisfy W^X. |
| **Hostile input** | The keyboard decoder, the mouse decoder, the line editor and the event queue are fed every byte value in every state (the stress tests: every three bytes after every keyboard state, every one of the 2^24 three-byte mouse packets): nothing but printable ASCII ever reaches a line, a line never exceeds its bound, events are always well formed, both decoders are back in step after garbage, and the queue never holds more than 128 events. Random streams from all three devices, in both modes, read at random moments, must keep every key event in order, add up every mouse movement and keep the position of every button change. Line mode is checked against the decoder it had before key events existed: it types exactly the same. |
| **Coverage-guided fuzzing** | `fuzz/` holds libFuzzer targets for the ELF validator and the capability database (run in CI). |

### The desktop's window system (`kalkan-gui`)

The [desktop](DESKTOP.md)'s window manager, apps and drawing code are a library
without `unsafe` code or a heap, so they run on the host too, against a fake
root task — 40 tests:

* **Behaviour**: focus and z-order, Alt+Tab, the start menu by mouse and by
  keyboard, minimizing, maximizing and restoring, dragging (the exact `move`
  line) and keeping windows on the screen, desktop icons, the Terminal's line
  editing and commands (`spin`, `kill 1`, `attack 5`, the shell's wording), the
  Task Manager's jobs, the Security Center running attacks, attacks that need a
  test kernel on a production one, shutting down from the menu — each checked
  against the [serial log lines](DESKTOP.md#serial-log-what-the-tests-read) the
  QEMU scenario reads.
* **Pixels**: after every step of every behaviour test, the screen as redrawn
  rectangle by rectangle must equal the screen drawn from scratch; nothing is
  drawn outside a clip for any rectangle, huge and negative coordinates
  included; tiny and odd screen sizes; every printable ASCII character has a
  glyph in every font.
* **Previews**: whole screens (1280×800 and 1024×768: the empty desktop, the
  start menu, three windows, the Terminal, the Security Center) rendered to PNG
  files in `target/gui-preview/`, to look at the design without booting.

## 2. Static checks (`cargo xtask check`)

Cheap checks that keep the README honest:

* `Cargo.lock` contains **only** the workspace's own packages — no third-party code;
* `kcore` forbids `unsafe`, the kernel denies it outside `arch`, `boot`, `mm` and
  `sync`, and no `unsafe` token appears anywhere else;
* the kernel contains no `stac`, `sysret` or `sysexit` instruction;
* every CI action is pinned to a commit hash and the workflow token is read-only;
* `docs/SYSCALLS.md` documents exactly the system calls the ABI defines.

Clippy additionally enforces a `// SAFETY:` comment on every `unsafe` block.

## 3. The kernel audits itself

`kernel/src/kernel/audit.rs` recomputes every derived quantity in the kernel from
first principles and compares it with the stored state:

* reference counts of frames, endpoints, address spaces and budgets, recounted
  from all capabilities, threads and fault handlers;
* per-frame writable/executable mapping counters, W^X per frame, and **the page
  tables themselves**, in both directions: every mapping a capability claims must
  be present with exactly those permissions and no two capabilities may claim one
  address (every audit); every page present in a user page table must belong to
  a capability mapping or to the program image the kernel loaded, must never be
  writable and executable at once, and the number of page tables must match the
  quota counter (every 64th audit, and at boot and shutdown);
* the screen: the mappings counted per address space and in total match what
  the screen capabilities record, every recorded mapping is in the page tables,
  and every page of the framebuffer in a user page table belongs to a recorded
  mapping at its offset, writable, never executable — never a page of the
  kernel's strip; the console is confined to its strip exactly while a mapping
  exists;
* budget conservation (`remaining + outstanding charges == total`);
* IPC queues and thread states (every blocked thread is queued exactly once, no
  endpoint has senders and receivers waiting at the same time, an endpoint no
  capability refers to has nobody waiting on it);
* call/reply bookkeeping: every caller waiting for a reply is owed one by exactly
  one live thread (no lost replies);
* terminated threads waiting to deliver their report hold no capabilities and no
  address space;
* the run queue (no lost wake-ups, no duplicates);
* the structural invariants of the capability derivation tree.

`cargo xtask test` builds the kernel with the `audit` feature, which runs this
audit **after every trap** — about 44 000 times per boot — so any system call
sequence that corrupts kernel state is caught at the exact call that did it. A
regular build runs the audit once at shutdown.

## 4. The adversarial suite in QEMU

A test kernel (feature `selftest`, see
[ARCHITECTURE.md](ARCHITECTURE.md#test-kernels)) boots a root task (`user/init`)
and 62 instances of an untrusted program (`user/sandbox`). The suite currently
makes 219 checks on a machine with a screen, and 188 on one without (where the
screen tests have nothing to map):

* **Root task tests** — misuse of every system call from a *privileged* position:
  rights escalation, forged slots, W+X, aliasing, kernel pointers, buffers that
  cross page boundaries, budget and page-table quotas, revocation of delegated
  budgets, the entropy capability and `thread_kill`, notifications (badges,
  coalescing, rights, the console binding, budget refunds), input events (both
  modes, rights, unknown modes, no signal without input), the screen (bad
  addresses, one mapping per capability, all or nothing, derived copies, rights,
  delete and revoke, no kernel copies from the pixels, a fresh mapping that
  shows none of the console's text), and leak tests that compare the kernel's
  own resource counters before and after hundreds of object life cycles (free
  frames must match *exactly*: a frame freed twice or while still in use would
  show).
* **The main sandbox** — 85 escape attempts with exactly four capabilities:
  ambient authority (including keystrokes, mouse moves, signals and the screen
  it holds no capability for), escalation by derivation, badge forgery, capability
  smuggling over IPC, flooding its capability space, deep derivation chains,
  memory exhaustion through page tables, hostile pointers, terminal escape
  injection — and finally a direct read of kernel memory.
* **55 probe processes** — one hardware-level attack each, because an attack that
  works kills the process: reading, writing and executing kernel code, data,
  stack, heap and the kernel's direct map **at their real, randomised addresses**
  (the test kernel tells the suite where they are), breaking W^X,
  executing the stack, stack overflow, non-canonical addresses, `hlt`, `cli`,
  `wrmsr`, `mov cr3`, port I/O, `lidt`/`lgdt`/`ltr`, `int n`, `rdtsc`, `rdpmc`,
  `sgdt`/`sidt`, SSE/x87/AVX, `xsetbv`, `wrgsbase`, `iretq`/`retf` into ring 0,
  loading kernel segments, `sysenter`, single-stepping into the kernel, system
  calls with a hostile stack pointer and flags, a write one byte past a screen
  mapping into the kernel's strip, and more. The root task checks that each
  probe ended with exactly the expected exception and that the kernel got every
  byte and object back. Attacks on kernel memory must fault at exactly the
  attacked address with the page-present bit set: the page exists, so the
  privilege check, not a missing mapping, stopped the access. The write into
  the strip must fault at exactly the first byte after the mapping on a page
  that is not mapped at all (on a machine without a screen the probe has
  nothing to attack and reports "not applicable").
* **6 process life-cycle tests** — a server that abandons a call or dies while it
  owes a reply (the caller must get `EDEAD`), a process whose report nobody
  receives yet (its memory must come back at once) or can ever receive (its
  fault endpoint lost its last capability: the process must vanish completely),
  and `thread_kill` on a running and on a blocked process.
* **3 notification tests between processes** — processes created with
  `process_spawn` wait on a notification: a signal from the root task must wake
  one in its own address space with the right badge, destroying the
  notification must release one with `EDEAD`, and killing one must remove it
  from the wait queue and reclaim everything.
* **A system call fuzzer** — 24 000 calls with adversarial arguments, steered at
  capabilities the fuzzer really holds (a frame, its address space, a memory
  budget) so that the calls reach deep into the kernel — including the
  notification calls, on notifications it creates itself, and every call from
  `kernel_stats` on (console input, the screen, input events). The per-trap
  audit is the oracle.

To add an attack: add a `mode` constant and a `Probe` entry in
`user/libkalkan/src/selftest.rs`, implement it in `user/sandbox/src/probes.rs`,
and bump `PROBE_COUNT` in `kcore/src/abi.rs`.

A kernel built **without** the `selftest` feature has no probes and no
diagnostics; the root task notices and runs everything else (the rest is reported
as `[SKIP]`).

On a machine without a framebuffer there is no screen capability: the root task
checks that slot 243 is empty and reports the other screen tests as `[N/A]`
(neither passed nor skipped), and the probe that attacks the strip reports "not
applicable".

## 5. Scenarios around the suite (`xtask/src/scenarios.rs`)

| Scenario | Requirement |
|---|---|
| Test kernel with 128 MiB, 256 MiB and 5 GiB of RAM, with the local APIC in x2APIC (MSR) and in xAPIC (MMIO) mode, with and without a graphics adapter (screen console) | All checks pass (219 with a screen, 188 without); the kernel audit holds; no panic; no debug trap reaches kernel mode; nothing a user process printed contains an escape sequence. |
| Test kernel without the audit after every trap (what `cargo xtask run` boots) | All 219 checks pass: the audit's own allocations must not be what makes the leak checks hold. |
| Interactive shell: commands typed over the serial line after the suite | The kernel echoes each line; the shell starts processes from the sandbox image, one attacks kernel memory and is killed by the page fault, another is listed and killed, a third gets the screen and dies writing the first byte past it, in the kernel's strip; `exit` shuts down cleanly. While the shell waits for a line (on a notification bound to the console) the kernel must idle: the shutdown statistics must count idle wake-ups. |
| Keyboard: the shell typed on the PS/2 keyboard (keys pressed through QMP) | The kernel echoes the keystrokes like serial input; the shell answers `help`; a screenshot of the kernel's screen console (`target/kalkan-keyboard.png`) is not blank; `exit` shuts down cleanly. |
| The desktop (`cmdline: desktop`), driven with the mouse and the keyboard through QMP, checked against [its serial log](DESKTOP.md#serial-log-what-the-tests-read) and screenshots (see below) | It reports `ready`; the kernel's strip below it is not blank and differs from the desktop; a click on the start button opens the menu; Ctrl+Alt+T opens a Terminal, which runs `ps`; dragging its title bar by (+120, +60) moves it exactly that far; `attack 5` (writing kernel data) ends in a page fault the kernel reports, and the kernel's strip changes; `spin` starts a process that `kill 1` kills; Esc, Ctrl+Esc and the Windows key close and open the menu; every entry of the menu, chosen with Down and Enter, opens an app that takes turns with the Terminal on Alt+Tab and closes on Alt+F4, until the entry that shuts down; then a clean exit like every other boot: the suite passed, the audit holds, no `error:` line, no escape sequences, the CPU idled while the desktop waited. |
| Boot from the disk image for USB sticks (FAT32 on a GUID partition table, written by `xtask`) | The firmware's and the bootloader's own file system drivers read it; the suite passes. |
| Normal kernel (no `selftest` feature) | No probe processes; `kernel_stats` and `kernel_layout` answer `ENOSYS`; no address anywhere in the kernel's log; every test that does not need the test facilities passes. |
| Randomisation | Kernel image, direct map, kernel stack/heap/MMIO slots, and the load addresses of `init` and `sandbox` differ between two boots of machines whose layout ranges are identical. |
| CPUs without SMEP, without SMAP, without NX | The kernel refuses to boot (fail-closed) and names the missing protection. |
| A module with one flipped byte / swapped modules / a truncated module / an extra module / a missing module (digests stripped from the bootloader config, as an attacker would) | The kernel refuses before any user code runs. |
| A kernel with one flipped byte | The bootloader never starts it and stays at its error screen. |

### Keyboard, mouse and screenshots

The keyboard and desktop scenarios drive the machine the way a person would.
QEMU listens for its machine protocol (QMP) on a free TCP port of the loopback
interface (`-qmp tcp:127.0.0.1:<port>,server=on,wait=off`), and `xtask` talks to
it with a small client of its own (`xtask/src/qmp.rs`, with a minimal JSON reader
and writer — no third-party code):

* `input-send-event` presses and releases keys by QEMU's key names (`qcode`:
  `a`, `ret`, `shift`, `meta_l`, ...) and moves and clicks the PS/2 mouse. Keys
  are paced and mouse moves are cut into steps of at most 100 units, so that
  QEMU's 16-byte PS/2 queue never overflows while the kernel polls the
  controller on its timer tick.
* `screendump` writes the screen as a PPM file; `xtask` keeps it as PNG
  (`xtask/src/screenshot.rs`: uncompressed, with CRC-32 and Adler-32) and
  compares regions of pixels: is a region blank, did it change between two
  screenshots, what is its main colour.
* The serial log stays the oracle. `qemu::Session` reads it while the scenario
  runs: before each action it waits until the guest has been quiet for a moment,
  then it waits (with a time limit) for the line that answers the action, and
  reads the numbers in it — where the start button is, where a window opened —
  to aim the next action. The pointer is first pushed into the top left corner,
  where it stops, so its position is known from then on.

The JSON reader and writer, the QMP exchange (against a fake server), the PPM
reader and the PNG writer (decoded again, checksums verified) have host tests
of their own in `cargo test -p xtask`.

A failure names the step, the line that did not come (or the error line that
came instead), the log and a screenshot of the moment, for example
`target/kalkan-desktop.log` and `target/kalkan-desktop-failed.png`. A passing
desktop run leaves its screenshots in `target/kalkan-desktop-<n>-<step>.png`
and keeps the last one as `target/kalkan-desktop.png`. If the desktop stops,
the root task falls back to its shell; the scenario notices that line and fails
at once instead of waiting.

`cargo xtask test --only desktop` builds the audited test kernel and runs that
scenario alone (no static checks); `keyboard`, `shell` and `suite` work the same
way. To check a new desktop feature, add a step to
`xtask/src/scenarios/desktop.rs`: act (`keys`, `type_text`, `click`, `drag`),
then `expect` the line the desktop prints in answer, as listed in
[DESKTOP.md](DESKTOP.md#serial-log-what-the-tests-read), and take a screenshot
(`shot`) when the picture itself matters.

## 6. Review

Independent passes complement the tests: a line-by-line audit of the kernel
(which found the page-table exhaustion issue fixed in v0.1), a hands-on
penetration test from the sandbox's position — about 15 000 attack system calls,
plus runs with deliberately increased privileges — which found no way in, and a
review of the hardening changes, which found that the kernel-memory probes hit
unmapped addresses under KASLR, a missing TLB invalidation when a failed mapping
is rolled back, a capability table that a few full capability spaces could
exhaust, and reply rights that could be lost without the audit noticing. All of
these are fixed, and the suite now covers them.

## What the tests cannot show

Tests demonstrate the presence of protections, not the absence of bugs. In
particular they run on an emulated CPU that lacks some features (IBRS/STIBP), so
those code paths never execute, and hardware side channels (Spectre-class
attacks, MDS) are mitigated by design but not *measured*; and nothing here is a
formal proof. See [THREAT_MODEL.md](THREAT_MODEL.md#known-limitations).
