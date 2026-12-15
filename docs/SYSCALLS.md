# System call reference

Calling convention: `syscall` with the number in `rax` and arguments in `rdi`,
`rsi`, `rdx`, `r10`, `r8`, `r9`. The status is returned in `rax` (0 = success),
results in `rdi`, `rsi`, `rdx`, `r10`, `r8`, `r9`. `rcx` and `r11` are clobbered.
Numbers and error codes are defined in [`kcore/src/abi.rs`](../kcore/src/abi.rs).

Every capability argument is a **slot index** in the caller's capability space.

| # | Name | Arguments | Required rights | Returns |
|---|---|---|---|---|
| 0 | `debug_write` | console, ptr, len (≤ 4096) | `WRITE` on a console cap | — |
| 1 | `cap_mint` | src, dst, rights, badge | rights ⊆ rights(src); badge only if src unbadged | — |
| 2 | `cap_delete` | slot | — | — |
| 3 | `cap_revoke` | slot | — | — |
| 4 | `cap_info` | slot | — | type, rights, badge, detail (the state of a thread: 0 not started, 1 running, 2 waiting, 3 dead; the bytes left in a memory budget; otherwise 0 — never the pending bits of a notification) |
| 5 | `untyped_retype` | untyped, type (`FRAME`/`ENDPOINT`/`NOTIFICATION`), dst | `WRITE` on untyped | — (the new capability is a child of the untyped capability: revoking it destroys the object) |
| 6 | `vspace_map` | vspace, frame, vaddr, perms | `WRITE` on vspace; perms ⊆ rights(frame); never `W+X`, and never writable while the frame is executable elsewhere (or vice versa) | — |
| 7 | `vspace_unmap` | frame | — | — |
| 8 | `thread_grant` | thread, src, dst, rights, badge | `WRITE` on thread; `GRANT` on src | — |
| 9 | `thread_start` | thread | `WRITE` on thread | — |
| 10 | `thread_set_fault_ep` | thread, endpoint | `WRITE` on both | — |
| 11 | `thread_exit` | code | — | does not return |
| 12 | `yield` | — | — | — |
| 13 | `ep_send` | ep, m0, m1, m2, m3, cap | `WRITE` on ep (+`GRANT` on cap) | — |
| 14 | `ep_recv` | ep, recv_slot | `READ` on ep | badge, m0–m3, flags |
| 15 | `ep_call` | ep, m0, m1, m2, m3, cap | `WRITE` on ep (+`GRANT` on cap) | m0–m3 of the reply |
| 16 | `ep_reply` | m0, m1, m2, m3 | one-shot reply right | — |
| 17 | `random` | entropy | `READ` on an entropy cap | 64 bits from the kernel CSPRNG |
| 18 | `thread_kill` | thread | `WRITE` on thread | — (does not return if the caller kills itself) |
| 19 | `kernel_stats` | console | `READ` on a console cap; **test kernels only** | available frames (free, or held by the kernel heap for reuse), heap bytes, capabilities, threads, frame objects, IPC objects (endpoints and notifications) (diagnostics for the leak tests) |
| 20 | `kernel_layout` | console | `READ` on a console cap; **test kernels only** | addresses of kernel code, kernel data, the kernel image in the direct map, the kernel stack and a kernel heap object (so the attacks of the test suite hit live kernel memory despite KASLR) |
| 21 | `console_read` | console | `READ` on a console cap | length and up to 40 characters (in five registers) of the next line typed on the keyboard or the serial line; length 0 if no line is complete. Never blocks |
| 22 | `process_spawn` | image, thread_dst, vspace_dst | `EXEC` on a boot image cap; both slots free | — (the thread and address space capabilities of a new, not yet started process appear in the two slots) |
| 23 | `notify_signal` | notification | `WRITE` on a notification cap | — (sets the cap's badge, or bit 0 if it has none, in the notification's word and wakes one waiting thread; never blocks) |
| 24 | `notify_wait` | notification | `READ` on a notification cap | the signalled bits, which are cleared (blocks until there are some) |
| 25 | `notify_poll` | notification | `READ` on a notification cap | the signalled bits, which are cleared, or 0; never blocks |
| 26 | `console_notify` | console, notification (or `NO_CAP`) | `READ` on a console cap; `WRITE` on the notification | — (the kernel signals the notification, with the badge of this capability, whenever a typed line is ready for `console_read` or, in event mode, input events are queued for `input_read`, at once if some already are; `NO_CAP` removes the binding) |
| 27 | `screen_info` | screen | `READ` on a screen cap | width, the rows the holder may draw (all above the kernel's strip), bytes per row, pixel format, size of the mapping `screen_map` creates |
| 28 | `screen_map` | screen, vspace, vaddr | `WRITE` on the screen cap and on the vspace | — (the screen's pixels, without the kernel's strip, appear read-write and never executable at `vaddr`; one mapping per capability, removed with it; while one exists the kernel's console keeps to its strip) |
| 29 | `screen_unmap` | screen | a screen cap with a mapping | — (removes the mapping made through this capability) |
| 30 | `input_mode` | console, mode (`LINES` or `EVENTS`) | `READ` on a console cap | — (in event mode the keyboard, the mouse and the serial line deliver events for `input_read` instead of lines; queued input is discarded) |
| 31 | `input_read` | console | `READ` on a console cap in event mode | count and up to five events, one per register (key code, pressed, character and modifiers, or mouse movement and buttons — see `kcore::abi::input`); count 0 if none is queued. Never blocks |

*Test kernels* are built with the `selftest` feature (`cargo xtask run`/`test`).
Every other kernel answers `kernel_stats` and `kernel_layout` with `ENOSYS`,
creates no probe processes, and prints no addresses in its log.

`cap = u64::MAX` (`NO_CAP`) means "no capability". Slot 0 is the null slot: it is
always empty and is rejected as a destination (`EBADSLOT`).

## Console input and new processes

* **Input is a capability.** The kernel collects what is typed (PS/2 keyboard,
  US layout, or the serial line) into one line of at most 40 printable
  characters and echoes it, marked with `> `. `console_read` hands a complete
  line to a holder of `READ` on the console; until then further input is
  dropped. The devices are polled on the timer tick, not interrupt driven.
* **Readers wait instead of polling.** `console_notify` binds a notification to
  console input. A reader that found no line waits on it: a line completed in
  between leaves its signal pending, so the wait returns at once and no line is
  missed. When every thread waits and one of them waits on the bound
  notification, the kernel halts the CPU until the next interrupt (*idle*)
  instead of reporting a deadlock. There is one binding; it is a weak reference
  that ends when the notification is destroyed.
* **Processes come from verified images only.** `process_spawn` starts another
  instance of a boot image, i.e. of a program whose digest the kernel checked at
  boot; there is no way to run code from anywhere else. The new process has an
  empty capability space, a fresh randomised address space, and does nothing
  until its creator grants it capabilities and starts it. Its memory is not
  charged to a budget; the number of processes is bounded by the kernel's
  tables (64), so an image capability belongs in trusted hands.
* The root task receives its boot flags in its first argument register: bit 0 is
  set if the boot configuration says `cmdline: shell`.

## Input events

* **Two modes, one console.** `input_mode` switches console input between
  *line mode* (`LINES`, the default: typed lines for `console_read`, echoed)
  and *event mode* (`EVENTS`): nothing is echoed, and every key that goes down
  or up, every byte from the serial line and every move of the mouse becomes an
  event for `input_read`. Every successful call, even one that names the
  current mode, discards the line being typed (complete or not), every queued
  event and whatever had arrived from the devices but had not been looked at
  yet. An unknown mode fails with `EINVAL` and changes nothing. In event mode
  `console_read` finds no line; in line mode `input_read` fails with `ESTATE`.
* **One event per register.** `input_read` returns the number of events (0 to
  5) in `rdi` and the events in `rsi`, `rdx`, `r10`, `r8`, `r9`, oldest first,
  encoded as in [`kcore::abi::input`](../kcore/src/abi.rs); unused registers
  are 0.

  | Event | Fields |
  |---|---|
  | key | code (PS/2 scan code set 1 make code, `0x80 \|` for keys with the `E0` prefix: Pause, which has no code of its own, is `0xC5`, Print Screen `0xB7`); pressed or released (a key held down repeats as further presses); the character it types (US layout: Shift and Caps Lock change it, Ctrl, Alt and the GUI keys do not; Enter `\n`, Backspace `0x08`, Tab `\t`, Escape `0x1b`; 0 for keys that type nothing and for every release); the modifiers in effect after it (Shift, Ctrl, Alt, GUI while the left or the right one is held; Caps Lock while it is on) |
  | serial byte | a press of key code 0, modifiers 0. `\r`, `\n` and `\r\n` each become one `\n`, `0x7f` becomes `0x08`; NUL and bytes above `0x7f` are dropped |
  | mouse | the movement since the previous mouse event in mouse units (right and down are positive), and the buttons held after it. A packet that neither moves nor changes a button is no event |

* **The queue is bounded.** At most 128 events wait; nothing is allocated per
  event. A mouse move that leaves the buttons as they are is merged into the
  newest queued event if that is such a move too, so a moving mouse takes one
  place in the queue however long nobody reads it. Every other event takes a
  place of its own, and when the queue is full, new events are dropped and the
  older ones kept. A change of the buttons is never merged with anything: the
  reader always knows where the mouse was when a button went down or up. Key
  and mouse events carry the modifiers and buttons held, not only the change,
  so a reader that lost events is right again with the next one.
* **Waiting works as for lines.** The notification bound with `console_notify`
  is signalled whenever events are queued, and at once when it is bound while
  some are. A reader takes events until `input_read` returns fewer than five,
  then waits.
* **The mouse is polled like the keyboard.** At boot the kernel enables the
  PS/2 controller's mouse port and the mouse's reporting at its default
  settings (three-byte packets, 100 a second), and turns the controller's
  interrupts off; the kernel log says whether a mouse answered. In line mode
  its packets are decoded only to stay in step with them, and dropped.

## The screen

* **The pixels are a capability.** If the screen console has a framebuffer
  (32 bits per pixel), the root task holds a screen capability in slot 243;
  otherwise the slot is empty. `screen_map` makes the screen's pixels appear
  read-write, never executable and write-combining at a page-aligned `vaddr`;
  the whole range must lie in user space (`EFAULT` otherwise). It maps every
  page or none: if one of them is in use the call fails with `EMAPPED`, and
  with `ENOMEM` when the address space's page-table quota runs out. The pixels
  are device memory, not frames: a mapping costs page tables and nothing else,
  is charged to no budget and frees nothing when it goes.
* **The kernel keeps a strip.** The bottom of the screen — one line of text
  with some room around it, 14 pixels of the console's font high (28 rows on a
  1280×800 screen) — belongs to the kernel. `screen_info` reports the rows
  above it; `bytes`, the size of a mapping, is the screen from its first byte
  up to the strip, rounded down to whole pages, so it never holds a byte of the
  strip (and may end in the middle of the row after the last one it reports).
  No page of the strip is ever mapped into user space: a write one byte past a
  mapping faults (a probe of the suite checks exactly that). The first mapping
  starts from a blank screen: the kernel wipes its console's text off the
  pixels a mapping shows. While a mapping exists, the kernel draws its console
  only in the strip — the latest line it printed itself, never text from a
  process, next to a `kernel` badge — and when the last one goes, the console
  takes the whole screen back and redraws it. It does the same on a panic and
  at shutdown.
* **One mapping per capability**, as for frames: a second `screen_map` through
  the same capability fails with `EMAPPED`, a derived copy (`cap_mint`,
  `thread_grant`, IPC) starts unmapped and can map the screen elsewhere. A
  mapping ends with `screen_unmap` (`ESTATE` if the capability has none), with
  the capability (deleted, revoked, or gone with the capability space that held
  it) and with the address space. After the address space is gone the
  capability still counts as mapped until `screen_unmap`, which then succeeds
  and does nothing.
* **The kernel never touches the pixels for a process.** System calls that read
  user memory (`debug_write`) refuse a buffer with a page of the screen in it
  (`EFAULT`): the kernel copies through its map of RAM, and the screen is not
  RAM.

## Notifications

A notification is one word of signal bits, created from a memory budget
(`untyped_retype` with type `NOTIFICATION`, 128 bytes) with the rights `READ`
(wait and poll), `WRITE` (signal) and `GRANT`. Mint copies with different
badges for different signallers: a waiter receives the OR of the badges that
signalled since it last looked, so it knows who did. Signals coalesce — nothing
is queued, so signalling cannot exhaust kernel memory — and a signaller never
blocks. When the last capability to a notification goes away, every thread
waiting on it is released with `EDEAD` and its budget is refunded.

## Thread life cycle

* A thread ends by `thread_exit`, by a fault, or by `thread_kill`. Its capability
  space, its address space (unless capabilities still refer to it) and every
  capability it held are released **at once**.
* After an exit or a fault, the kernel sends a report to the thread's fault
  endpoint (see the `FAULT` flag below). Until somebody receives it, only the
  thread's small kernel record remains. If no capability to that endpoint exists
  any more, nobody could ever receive the report: it is dropped and the record
  removed. `thread_kill` sends no report: whoever holds the thread capability
  decided the outcome.
* A thread that terminates while it owes a reply, or a server that calls
  `ep_recv` again without replying, releases the waiting caller with `EDEAD`. No
  thread waits forever for a reply that can no longer come.

## Errors

| Code | Name | Meaning |
|---|---|---|
| 1 | `EINVAL` | Malformed argument (unknown rights bits, bad object type, ...) |
| 2 | `EPERM` | Missing right, rights escalation, or transfer without `GRANT` |
| 3 | `EBADSLOT` | Slot index outside the capability space |
| 4 | `EEMPTY` | Slot is empty |
| 5 | `EEXIST` | Destination slot is occupied |
| 6 | `ETYPE` | Capability refers to the wrong kind of object |
| 7 | `ENOMEM` | Budget or kernel limit exhausted |
| 8 | `EFAULT` | Invalid user pointer or address (kernel half, unmapped, overflow) |
| 9 | `ENOSYS` | Unknown system call |
| 10 | `ESTATE` | Object in the wrong state (e.g. starting a running thread) |
| 11 | `EDEAD` | The object or peer was destroyed |
| 12 | `EMAPPED` | Address, frame capability or screen capability already mapped |
| 13 | `EWX` | Writable + executable mapping requested |

A failing system call never changes kernel state. Rights are checked before the
object type, so a capability that is both of the wrong type and lacks the required
right yields `EPERM`.

## IPC message flags (`r9` after `ep_recv`)

| Bit | Name | Meaning |
|---|---|---|
| 0 | `CAP_TRANSFERRED` | A capability was placed in `recv_slot` |
| 1 | `CAP_REFUSED` | The sender attached a capability but the transfer was refused |
| 2 | `FAULT` | Kernel-generated report about a supervised thread: `[vector, error, address, rip]` for a fault, `[EXIT_VECTOR (0x100), exit code, 0, 0]` for a voluntary exit |

## Initial capabilities of the root task

| Slot | Object | Rights |
|---|---|---|
| 1 | own VSpace | `rwxg` |
| 2 | own thread | `rwxg` |
| 3 | untyped budget (128 KiB) | `rwxg` |
| 4 | debug console | `rw-g` |
| 5 | sandbox thread (not started) | `rwxg` |
| 6 | sandbox VSpace | `rwxg` |
| 7 | entropy (the kernel CSPRNG) | `r--g` |
| 240, 241, 242 | boot images `init`, `sandbox` and `desktop` | `--xg` |
| 243 | the screen (only if the machine has a framebuffer the kernel can hand out) | `rw-g` |
| 64… | probe threads (test kernels only, `PROBE_COUNT` of them) | `rwxg` |
| 128… | probe VSpaces (test kernels only) | `rwxg` |
