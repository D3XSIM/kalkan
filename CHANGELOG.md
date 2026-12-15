# Changelog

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
