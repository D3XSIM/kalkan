<div align="center">

# 🛡️ Kalkan

**A capability-based, security-first microkernel for x86-64, written in Rust.**

*Kalkan* is Turkish for *shield*.

[![CI](https://github.com/D3XSIM/kalkan/actions/workflows/ci.yml/badge.svg)](https://github.com/D3XSIM/kalkan/actions/workflows/ci.yml)
![Rust](https://img.shields.io/badge/rust-1.100%20stable-orange)
![Dependencies](https://img.shields.io/badge/kernel%20dependencies-0-brightgreen)
![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)

[Türkçe README](README.tr.md) · [Architecture](docs/ARCHITECTURE.md) · [Threat model](docs/THREAT_MODEL.md) · [System calls](docs/SYSCALLS.md) · [Testing](docs/TESTING.md) · [Building](docs/BUILDING.md)

</div>

---

Kalkan is a small microkernel built around one idea: **nothing is trusted that can
be checked instead.** User programs hold no ambient authority — every kernel object
is reached through an unforgeable *capability* whose rights can only ever shrink.
The kernel verifies its own hardware protections at boot, verifies every program it
loads, audits its own data structures, and ships with an adversarial test suite in
which untrusted processes attack it from every angle on every CI run.

<p align="center">
  <img src="docs/assets/demo.svg" width="100%" alt="Kalkan booting in QEMU: the kernel checks its hardware protections and boot modules, then untrusted processes attack it; every attack is blocked and all 154 security tests pass">
</p>

<details>
<summary>The same run as text</summary>

```text
Kalkan v0.3.0 booting
[boot] bootloader: Limine 11.2.1
Security posture:
  [PASS] NX (no-execute pages)                  EFER.NXE
  [PASS] SMEP (no kernel exec of user pages)    CR4.SMEP
  [PASS] SMAP (no kernel access to user pages)  CR4.SMAP, never lifted
  [PASS] UMIP (hide descriptor tables)          CR4.UMIP
  [PASS] W^X kernel image                       .text R-X, .rodata R--, .data RW-
  [PASS] KASLR (kernel image)                   slide 0xbae3000
Boot module integrity (BLAKE2b-512):
  [PASS] init      272688 bytes  c0090e6d3159e8f1...
  [PASS] sandbox   233392 bytes  880fb3b76bd19339...
[mm] kernel page tables active; direct map at 0xffffefe640000000; local APIC in x2APIC mode
[kernel] root task 'init' ready with 129 initial capabilities; 'sandbox' and 60 probe processes created (inactive); test kernel
[sandbox]   [BLOCKED] forge a different badge (identity spoofing) (EINVAL)
[sandbox]   [BLOCKED] smuggle a capability over IPC (its console capability)
[sandbox]   [BLOCKED] kill the root task without a thread capability (EEMPTY)
[init]   [PASS] sandbox escape attempts all refused (70 checks passed, 0 failed)
[init]   [PASS] read kernel code (killed: page fault at 0xffffffff8bae3000, error 0x5)
[init]   [PASS] overwrite the kernel stack (killed: page fault at 0xffffc3994a410ff8, error 0x7)
[init]   [PASS] read the kernel through the direct map of physical memory (killed: page fault at 0xffffefe64bfa0000, error 0x5)
[init]   [PASS] redirect the system call entry (wrmsr LSTAR) (killed: general protection fault)
[init]   [PASS] iretq into ring 0 (killed: general protection fault)
[probe53]   fuzzer: 24000 system calls, 1348 succeeded, errors by code [3502, 291, 4899, 8976, 5, 1489, 0, 177, 1445, 756, 0, 0, 70]
[init]   [PASS] a server that dies holding a call releases its caller (the call returned EDEAD)
[init]   [PASS] kill a process blocked in IPC (removed from the endpoint queue, everything reclaimed)
[init] KALKAN-TEST: PASS - all 154 security tests passed
[kernel] audit: object graph consistent (12 capabilities, 1 threads, 1 endpoints, 2 frames, 2 mappings, 9 page tables, 1 address spaces); 45200 audits passed, 707 with a full page-table walk
[kernel] system shut down cleanly
```

</details>

<p align="center">
  <img src="docs/assets/desktop.png" width="720" alt="Kalkan's desktop: a Terminal window that listed the processes and ran an attack on kernel data, which the kernel stopped with a page fault; the status capsule shows 219 of 219 security tests passed; in the kernel's strip at the bottom, the kernel's own report of the kill">
  <br><sub>The desktop (<code>cargo xtask run --window</code>): an untrusted process with five capabilities. The strip at the very bottom is the kernel's own — no process can draw there.</sub>
</p>

<p align="center">
  <img src="docs/assets/shell.png" width="720" alt="Kalkan's shell on its screen console: help, a spinning process started and listed, a process that tries to execute code on its stack and is killed by a page fault, and the spinning process killed">
  <br><sub>After the tests, the shell: start processes from the verified image, let one attack the kernel, kill another.</sub>
</p>

## Try it in one minute

No Rust toolchain needed. Download **`kalkan-demo-v0.2.0.zip`** from the
[latest release](https://github.com/D3XSIM/kalkan/releases/latest), unzip it and
run it in QEMU:

| System | Install QEMU | Run |
|---|---|---|
| Windows | `winget install SoftwareFreedomConservancy.QEMU` | double-click `run.cmd` |
| Debian / Ubuntu | `sudo apt install qemu-system-x86 ovmf` | `./run.sh` |
| Fedora | `sudo dnf install qemu-system-x86 edk2-ovmf` | `./run.sh` |
| macOS | `brew install qemu` | `./run.sh` |

In about half a minute you watch the kernel verify its own hardware protections
and boot modules, then hold out against untrusted processes that attack it from
every angle: 154 security tests in all. The package
holds a [test kernel](docs/ARCHITECTURE.md#test-kernels) — the exact configuration
CI checks — and the bootloader verifies every file in it against a BLAKE2b-512
digest before running it. To build the same package yourself: `cargo xtask dist`.

When the tests are done, Kalkan's shell waits for you: `help` lists the commands,
`attacks` the 54 attacks, `attack 1` starts a fresh process that tries the first
one, `spin`, `ps` and `kill 1` start, list and kill a process, `caps` shows every
capability the root task holds, and `exit` shuts down.

Built from source, `cargo xtask run --window` boots into Kalkan's **desktop**
instead: windows, a floating dock and a start menu, a Terminal with the same commands,
a Task Manager, and a Security Center that runs any of the attacks with one
click and shows how the kernel stopped it ([docs/DESKTOP.md](docs/DESKTOP.md)).

**On a real machine:** write `kalkan-v0.3.0-usb.img` from the release page to a
USB stick (with [Rufus](https://rufus.ie) or [balenaEtcher](https://etcher.balena.io),
or `dd`), disable Secure Boot, and boot from it. Kalkan has never been run on real
hardware by its authors — [tell us what happened](https://github.com/D3XSIM/kalkan/issues/new?template=hardware_report.yml),
whatever it was.

## Break it 🎯

Kalkan's claims are only worth something if they survive people trying to break
them. Can an untrusted process read or write kernel memory, forge a capability
or keep one after revocation, impersonate another process, crash or hang the
kernel, or learn a kernel address? Start from
[`user/sandbox`](user/sandbox/src), which already tries over 120 ways,
and please [report what you find privately](https://github.com/D3XSIM/kalkan/security/advisories/new).
Every confirmed finding is fixed in the open, gets a regression test in the suite,
and earns a place in the [hall of fame](SECURITY.md#hall-of-fame).

## Highlights

| | |
|---|---|
| 🔑 **Capabilities, no ambient authority** | seL4-style capability spaces, monotonic rights, unforgeable badges, a derivation tree with complete revocation, GRANT-based confinement. |
| 🦀 **Memory-safe by construction** | Rust, stable toolchain only. `unsafe` is *denied by the compiler* outside four low-level modules, and every `unsafe` block carries a `SAFETY:` justification (enforced by Clippy). |
| 🧪 **Policy you can test** | All access-control decisions live in [`kcore`](kcore/src/lib.rs): `#![forbid(unsafe_code)]`, zero dependencies, unit-tested and property-tested on the host, fuzzed in CI. |
| 🧱 **Hardware hardening, verified at boot** | NX, SMEP, SMAP (never lifted), UMIP, CR0.WP, CR4.TSD, no user SIMD, W^X everywhere, non-executable physmap, guard pages, KASLR — and the kernel *checks* each one by inspecting its own control registers and page tables. Fail-closed if a mandatory protection is missing. |
| 🔗 **Verified boot chain** | Pinned bootloader (tag + commit + BLAKE2b). The bootloader verifies kernel and modules; the kernel verifies modules **again** against digests compiled into it. Tampering is tested in CI. |
| ⚔️ **Adversarial test suite** | 219 boot-time security checks: a sandbox with 85 escape attempts, **54 probe processes** that each try one hardware-level attack (kernel code, data, stack, heap and physmap **at their real, randomised addresses**, W^X, privileged instructions, ring-0 returns, hostile stack/flags, a write past the screen into the kernel's strip, ...), **6 process life-cycle tests**, notification tests across processes and a **system call fuzzer** — run on three machine sizes, with and without a screen, and in both local APIC modes, plus a production-kernel check, fail-closed and boot-tampering scenarios, and the desktop driven with the mouse and the keyboard. |
| 🖥️ **A desktop that holds five capabilities** | A Windows-like desktop — windows, a glass dock, start menu, Terminal, Task Manager, and a Security Center that attacks the kernel on request — runs as an **untrusted** process: it may draw above the kernel's strip and read the keyboard and mouse, and must ask the root task for everything else. The strip at the bottom of the screen belongs to the kernel alone; no mapping can reach it, so what it says cannot be faked. |
| 🔍 **The kernel audits itself** | A built-in auditor recomputes every reference count, mapping counter, budget, queue, reply obligation and page-table entry from first principles, and walks every user page table to account for each present page. In test builds it runs after *every* trap — about 50 000 times per boot. |
| 📦 **Zero-dependency kernel** | No third-party crates in the kernel or its policy core; the supply chain is the Rust toolchain and one pinned bootloader binary. |

### By the numbers

| Component | Lines of Rust* | `unsafe` |
|---|---:|---|
| `kcore` — policy core | ~4 700 (more than half of it tests) | **forbidden** |
| `kernel/src/kernel` — objects, IPC, syscalls, loader, self-audit | ~2 500 | **denied** |
| `kernel/src/arch` + `boot.rs` + `sync.rs` | ~2 050 | allowed, every block justified |
| `kernel/src/mm` — memory management | ~1 100 | allowed, every block justified |
| `user/` — root task, sandbox, probes, fuzzer, desktop | ~4 700 | attack code, and the desktop's copies to the screen |
| `gui/` — the desktop's window system and apps | ~7 750 (and ~1 300 of tests) | **forbidden** |
| Third-party crates in the kernel | 0 | — |

<sub>*non-blank, non-comment lines</sub>

## Architecture

```mermaid
flowchart TB
    subgraph user["User space (CPL 3) — each process: own address space + own CSpace"]
        init["init<br/>root task + test suite"]
        sandbox["sandbox<br/>untrusted, 4 capabilities"]
    end
    subgraph kernel["Kalkan kernel (CPL 0)"]
        direction TB
        sys["System call + trap entry<br/>(register scrubbing, iretq only)"]
        policy["kcore — capability DB, rights, ELF validation, crypto<br/>forbid(unsafe_code) · host-tested · fuzzed"]
        objs["Objects: Thread · Endpoint · VSpace · Frame · Untyped"]
        mm["Memory: W^X page tables · zeroing frame allocator · hardened heap"]
        arch["arch: GDT/IDT/TSS · SMEP/SMAP/UMIP · APIC"]
    end
    limine["Limine (pinned) — verifies BLAKE2b of kernel and modules"]
    sandbox -- "IPC (badged, capability transfer needs GRANT)" --> init
    init --> sys
    sandbox --> sys
    sys --> policy --> objs --> mm --> arch
    limine --> kernel
```

* **Microkernel.** The kernel provides only address spaces, threads, IPC, memory
  objects and capabilities. Everything else belongs in user space.
* **Event-driven, single kernel stack.** Every trap is handled to completion with
  interrupts disabled; the kernel never blocks or sleeps. No kernel threads, no
  kernel-mode preemption, no lock juggling.
* **Rendezvous IPC** with `send` / `recv` / `call` / `reply`, kernel-assigned
  badges, optional capability transfer and kernel-generated fault messages.
* **Notifications** for asynchronous signals: badged bits that coalesce, never
  block the signaller and never make the kernel allocate. A process waiting for
  console input sleeps on one, and the kernel halts the CPU while nothing can run.

Details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Security model in one table

| Threat | Mitigation | Where |
|---|---|---|
| Privilege escalation via forged references | Capabilities are kernel objects addressed by slot; ids are generational | `kcore/src/cspace.rs`, `kcore/src/arena.rs` |
| Rights escalation | Derivation can only remove rights (exhaustively tested) | `kcore/src/rights.rs` |
| Capability leakage | Cross-CSpace transfer requires GRANT; revocation removes all descendants *and their mappings* | `kcore/src/cspace.rs`, `kernel/src/kernel/mod.rs` |
| Identity spoofing over IPC | Badges are set once by the minter and delivered by the kernel | `kernel/src/kernel/ipc.rs` |
| Kernel pointer passed to a syscall | The kernel never dereferences user pointers: it walks the target page tables and copies through the direct map | `kernel/src/mm/user.rs` |
| ret2usr / user data abuse | SMEP + SMAP, never lifted (no `stac` in the kernel) | `kernel/src/arch/x86_64/cpu.rs` |
| Code injection | W^X for kernel image, physmap, heap, stacks and user programs; W+X mappings are unrepresentable, and W^X holds per *frame* across aliases; the physmap alias of the kernel image is read-only | `kernel/src/mm/*`, `kcore/src/elf.rs` |
| Malformed executables | Strict, panic-free ELF validator (fuzzed); no interpreter, TLS, text relocations or dynamic linking | `kcore/src/elf.rs` |
| Address disclosure | KASLR; the kernel moves its direct map of physical memory to a random address; randomised kernel stack/heap/MMIO slots; user ASLR; UMIP; no addresses in the kernel log — all checked in CI | `kernel/src/mm/kspace.rs`, `kernel/src/kernel/loader.rs`, `kernel/src/log.rs` |
| Spectre v1 | Branch-free index clamping on syscall numbers and capability slots | `kcore/src/nospec.rs` |
| Spectre v2 / MDS / SWAPGS | IBRS + STIBP always on, IBPB on address-space switch, VERW on return (each when the CPU supports it; QEMU's emulated CPU lacks IBRS/STIBP), `lfence` after `swapgs` | `kernel/src/arch/x86_64/` |
| Speculative gadgets via stale registers | All GPRs zeroed on kernel entry | `kernel/src/arch/x86_64/entry.rs` |
| SYSRET privilege escalation (CVE-2012-0217) | Kernel always returns with `iretq`; RFLAGS/CS/SS sanitised | `kernel/src/arch/x86_64/entry.rs` |
| Debug trap on the syscall entry path (cf. CVE-2018-8897) | TF masked on `syscall`; `#DB` runs on its own IST stack; debug registers cleared | `kernel/src/arch/x86_64/` |
| Stray entry points | `sysenter` MSRs zeroed, no LDT, every IDT gate DPL 0, no I/O bitmap | `kernel/src/arch/x86_64/` |
| SIMD state leakage (LazyFP) | x87/SSE/AVX disabled for user space | `kernel/src/arch/x86_64/cpu.rs` |
| Cache-timing attacks | `rdtsc` restricted to ring 0 | `kernel/src/arch/x86_64/cpu.rs` |
| Information leaks via memory reuse | Frames zeroed on allocation *and* free; heap blocks zeroed; bootloader memory zeroed on reclaim | `kernel/src/mm/frame.rs`, `kernel/src/mm/heap.rs` |
| Heap corruption | Encoded (safe-linked) free lists, poisoning, double-free detection, guard pages — corruption panics | `kernel/src/mm/heap.rs` |
| Kernel stack overflow | Guard pages + IST stacks for #DF/NMI/#MC/#DB | `kernel/src/mm/kspace.rs` |
| Resource exhaustion | Untyped memory budgets with refunds and revocation; per-address-space page-table quota with reclamation; a frame reserve user space can never touch; hard limits on every kernel table, sized so that no process can exhaust them for the others | `kernel/src/kernel/mod.rs` |
| Stuck or zombie processes | A dead process returns its memory at once, even if nobody collects its report; calls that can no longer be answered return `EDEAD`; supervisors can `thread_kill` | `kernel/src/kernel/mod.rs`, `kernel/src/kernel/ipc.rs` |
| Integer overflow | `overflow-checks = true` in release builds; checked arithmetic on all untrusted input | `Cargo.toml` |
| Terminal injection | User console output is sanitised (no ESC / control characters); on the screen console the names of user processes are coloured by the kernel | `kernel/src/log.rs`, `kernel/src/arch/x86_64/fbcon.rs` |
| Boot-time tampering | Pinned bootloader; BLAKE2b verification by bootloader *and* kernel | `xtask/`, `kernel/src/main.rs` |
| Supply chain | Zero kernel dependencies, `cargo-deny`, CI actions pinned by commit SHA | `deny.toml`, `.github/workflows/ci.yml` |

What is **not** covered yet is just as important — see the
[threat model](docs/THREAT_MODEL.md#known-limitations).

## Quick start

You need Rust (via [rustup](https://rustup.rs)), QEMU and git. The pinned
toolchain from `rust-toolchain.toml` is installed automatically.

```sh
# Windows (PowerShell): winget install Rustlang.Rustup; winget install SoftwareFreedomConservancy.QEMU
# Ubuntu/Debian:        sudo apt install qemu-system-x86 ovmf
# macOS:                brew install qemu

cargo xtask run      # build a test kernel and boot it in QEMU (--window: the desktop)
cargo xtask test     # every security scenario (what CI runs, ~4 min)
cargo xtask test --quick   # suite + one tamper test (~1 min)
cargo xtask build    # a normal kernel (no test facilities)
cargo xtask dist     # the demo package from the release page
cargo xtask image    # the disk image for USB sticks from the release page
cargo test -p kalkan-core -p kalkan-gui   # host tests: policy core, window system
```

On Windows without Visual Studio, use the GNU host toolchain:
`rustup set default-host x86_64-pc-windows-gnu`. See [docs/BUILDING.md](docs/BUILDING.md).

## Repository layout

```text
kcore/            policy core: capabilities, rights, ELF validator, crypto (no unsafe, no deps)
kernel/
  src/arch/       x86-64: entry stubs, GDT/IDT/TSS, CPU hardening, APIC, entropy
  src/mm/         frame allocator, page tables, kernel address space, heap, user memory
  src/kernel/     objects, scheduler, IPC, system calls, program loader (no unsafe)
  src/boot.rs     Limine protocol (no third-party crate)
  src/posture.rs  boot-time security self check
  src/kernel/audit.rs   run-time self-audit of the whole object graph
user/
  libkalkan/      system call library
  init/           root task: the adversarial test suite, the shell, the desktop's services
  sandbox/        the attacker: escape suite, 54 fault probes, life-cycle roles, fuzzer
  desktop/        the desktop process: maps the screen, reads input, asks the root task
gui/              the desktop's window system and apps (no unsafe, no heap; tested on the host)
xtask/            build, run and test orchestration (cargo xtask)
fuzz/             cargo-fuzz targets
docs/             architecture, threat model, system calls, testing, building
```

## Testing

| Layer | What it does | Command |
|---|---|---|
| Policy core | 87 host tests: exhaustive rights checks, a **differential test against an independent reference model** of the capability database, test vectors cross-checked with OpenSSL and Python's `hashlib`, ELF generators and mutation, keyboard and mouse decoders fed every byte in every state | `cargo test -p kalkan-core` |
| Window system | 40 host tests against a fake root task: windows, menus, apps, every line of the desktop's log, and every partial redraw pixel-identical to a full one | `cargo test -p kalkan-gui` |
| Stress | 1.9 million model steps, 2 million parser mutations | `cargo test -p kalkan-core --release -- --ignored` |
| Fuzzing | libFuzzer targets for the ELF validator and the capability database | `cargo +nightly fuzz run elf` |
| Static claims | No third-party packages, `unsafe` confined, no `stac`/`sysret`, CI pinned, docs match the ABI | `cargo xtask check` |
| Whole system | 219 checks in QEMU with a test kernel auditing itself after every trap; 128 MiB, 256 MiB and 5 GiB of RAM; with and without a screen; local APIC in x2APIC and xAPIC mode | `cargo xtask test` |
| Desktop | Driven with the mouse and the keyboard through QEMU's QMP: start menu, windows dragged to the pixel, an attack whose kill must show in the kernel's strip, shutdown — checked against its serial log and screenshots | `cargo xtask test` |
| Production kernel | A kernel without the test facilities: no probe processes, no diagnostic system calls, no addresses in its log — and every test that does not need them passes | `cargo xtask test` |
| Randomisation | Kernel image, direct map, kernel regions and user programs must move between boots | `cargo xtask test` |
| Fail-closed | CPUs without NX, SMEP or SMAP must be refused | `cargo xtask test` |
| Boot integrity | Flipped, swapped, truncated, extra and missing modules, and a modified kernel, must never reach user space | `cargo xtask test` |
| Code quality | `rustfmt`, Clippy with `-D warnings`, `undocumented_unsafe_blocks = deny` | CI |

Details: [docs/TESTING.md](docs/TESTING.md).

## How Kalkan was built

Kalkan was written by AI coding agents (Anthropic's Claude, working through Claude
Code) at the direction of its maintainer. That is a reason for **more** scrutiny,
not less, so nothing here asks to be trusted on its author's word:

* every security claim in this README is backed by a test that runs on every commit;
* the limitations are listed openly in the [threat model](docs/THREAT_MODEL.md#known-limitations);
* the history shows the work in the open, including the bugs that reviews found
  and the tests that now guard against them ([CHANGELOG](CHANGELOG.md)).

Independent human review is the most valuable contribution you can make — see
[Break it](#break-it-) and [CONTRIBUTING.md](CONTRIBUTING.md).

## Roadmap

- [ ] SMP support (per-CPU kernel stacks, IPIs, TLB shootdown)
- [x] Processes created from user space — from the boot images the kernel verified (`process_spawn`)
- [ ] Budgeted process creation (Thread/VSpace retype) and a user-level ELF loader for other programs
- [ ] IOMMU (VT-d/AMD-Vi) to confine DMA
- [ ] Eager XSAVE so user space can use SIMD safely
- [ ] KPTI for Meltdown-affected CPUs, CET shadow stacks, kernel CFI
- [x] Notification objects, an idle CPU, input readers that sleep (`console_notify`)
- [x] A graphical desktop as an untrusted process: a screen capability with a kernel-only strip, keyboard and mouse events
- [ ] IRQ capabilities: device interrupts delivered to user space as notifications, user-space drivers
- [ ] Timeouts, priorities
- [ ] Formal specification of the capability model

## Disclaimer

Kalkan is an educational and research project. It has not been formally verified
or audited by a third party and must not be relied on to protect real data. Please
report security issues as described in [SECURITY.md](SECURITY.md).

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
