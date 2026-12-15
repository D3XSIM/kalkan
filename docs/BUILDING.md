# Building and running Kalkan

## Requirements

* [rustup](https://rustup.rs). The exact toolchain (stable 1.100.0, with the
  `x86_64-unknown-none` target, `rustfmt` and `clippy`) is pinned in
  `rust-toolchain.toml` and installed automatically on first use.
* QEMU (`qemu-system-x86_64`) with UEFI firmware (OVMF / edk2).
* git (used once to fetch the pinned Limine release).

No C compiler, assembler, `make` or `xorriso` is needed.

### Windows

```powershell
winget install Rustlang.Rustup
winget install SoftwareFreedomConservancy.QEMU   # ships edk2 firmware in C:\Program Files\qemu\share
```

Without Visual Studio Build Tools, use the self-contained GNU host toolchain:

```powershell
rustup set default-host x86_64-pc-windows-gnu
```

If the checkout's path contains characters outside ASCII, the GNU linker and
QEMU's FAT emulation may fail to open files under `target/`. Point the build at
an ASCII directory; `cargo xtask` follows `CARGO_TARGET_DIR`:

```powershell
$env:CARGO_TARGET_DIR = "C:\kalkan-target"
```

### Linux (Debian/Ubuntu)

```sh
sudo apt install qemu-system-x86 ovmf git
```

### macOS

```sh
brew install qemu git
```

## Commands

| Command | What it does |
|---|---|
| `cargo xtask build` | Builds user programs, validates them, builds a normal kernel with their digests, fetches and verifies Limine, assembles `target/esp/` |
| `cargo xtask run` | Like `build`, but a *test kernel* (feature `selftest`), booted in QEMU with the serial console on your terminal. After the tests the shell waits for commands; `exit` shuts down |
| `cargo xtask image` | A disk image for USB sticks (`target/dist/kalkan-v<version>-usb.img`): a test kernel that runs the suite and then the desktop on a real machine (the shell if the machine has no screen) |
| `cargo xtask check` | Static checks: no third-party packages, `unsafe` confinement, forbidden instructions, CI pinning, docs vs ABI |
| `cargo xtask test` | Static checks, then a normal kernel and a test kernel (features `qemu-exit`, `audit`, `selftest`) and every QEMU scenario: the suite on three machine sizes and in both local APIC modes, the normal kernel, the shell over the serial line and on the PS/2 keyboard, randomisation, fail-closed CPUs, boot tampering, and last the desktop, driven with the mouse and the keyboard (~4 min) |
| `cargo xtask test --quick` | The suite on the default machine and one tamper test (~1 min) |
| `cargo xtask test --only <scenario>` | One scenario on the test kernel, without the static checks: `suite`, `shell`, `keyboard` or `desktop` |
| `cargo xtask dist` | The demo package of the release page: a test kernel plus run scripts for Windows, Linux and macOS, in `target/dist/`. The scripts show no window, so the kernel starts the shell on the serial console |
| `cargo xtask run --window` | Like `run`, with the machine's screen shown full screen by QEMU: after the tests the kernel starts the desktop ([DESKTOP.md](DESKTOP.md)); the serial log stays on your terminal. Click once to give the machine the mouse; Ctrl+Alt+G gives it back, Ctrl+Alt+F leaves full screen. Full screen because the mouse slips out over the edges of a window |
| `cargo xtask run --windowed` | The same in an ordinary QEMU window, for when full screen is in the way (a second monitor, a screen recording) |
| `cargo xtask build --debug` / `run --debug` | Same with a debug kernel |
| `cargo test -p kalkan-core -p xtask` | Host tests of the policy core and the build tool |
| `cargo test -p kalkan-core --release -- --ignored` | Stress tests (millions of model steps and mutations) |
| `cargo +nightly fuzz run elf` (in `fuzz/`) | Fuzz the ELF validator (needs `cargo install cargo-fuzz`) |

Serial logs of every boot are written to `target/kalkan-*.log`, screenshots of
the scenarios that look at the screen to `target/kalkan-*.png` (the last
picture of the desktop is `target/kalkan-desktop.png`). How the tests work is
described in [TESTING.md](TESTING.md).

What the root task starts after the security suite is chosen by a line that
`xtask` writes into the boot configuration (`limine.conf`): `cmdline: shell`
(the shell, on the serial console and the screen) or `cmdline: desktop` (the
desktop; the shell instead if the machine has no screen). Without the line, the
root task shuts down after the suite, as `cargo xtask build` and the test
scenarios expect.

## Environment variables

| Variable | Purpose |
|---|---|
| `KALKAN_QEMU` | Path to `qemu-system-x86_64` |
| `KALKAN_OVMF` | Path to the OVMF/edk2 *code* firmware image |
| `KALKAN_OVMF_VARS` | Optional variable store template |

## How the boot partition is built

```text
target/esp/
├── EFI/BOOT/BOOTX64.EFI          Limine (tag v11.2.1-binary, commit + BLAKE2b pinned)
└── boot/
    ├── kalkan                    kernel (PIE, relocated by Limine → KASLR)
    ├── init, sandbox, desktop    user programs (PIE, relocated by the kernel → ASLR)
    └── limine/limine.conf        every path carries #<BLAKE2b-512>
```

QEMU exposes the directory as a FAT disk (`-drive file=fat:rw:esp`). To boot real
hardware, copy the contents of `target/esp/` to a FAT32-formatted USB stick and
boot it in UEFI mode. The kernel refuses to start on CPUs without NX, SMEP and
SMAP.

## Real hardware

Kalkan has only been tested in QEMU so far; reports from real machines are very
welcome (see the "Real hardware report" issue form).

1. `cargo xtask image`, or download the `.img` file from the release page.
2. Write the image to a USB stick: with Rufus or balenaEtcher, or
   `dd if=kalkan-v<version>-usb.img of=/dev/sdX bs=1M` (this erases the stick —
   check the device name twice).
3. Disable Secure Boot (the bootloader is not signed) and boot the stick in UEFI
   mode.

The image holds a test kernel: it runs the security suite on your machine and
then starts the desktop (or, without a screen, the shell). For a normal kernel,
run `cargo xtask build` and copy the contents of `target/esp/` to a
FAT32-formatted stick instead.

The log appears on the screen and on the first serial port (COM1, 115200 baud,
8N1). If the CPU lacks a protection Kalkan insists on (NX, SMEP, SMAP), it says
so and stops.

## Troubleshooting

* **`linker 'x86_64-w64-mingw32-gcc' not found` / `link.exe not found`** — set the
  default host as described above, or install Visual Studio Build Tools.
* **`PANIC: High memory allocator: Out of memory`** — printed by the bootloader, not
  the kernel: the virtual machine needs at least 128 MiB of RAM for the firmware
  and Limine.
* **`UEFI firmware (OVMF) not found`** — install `ovmf`, or set `KALKAN_OVMF`.
* **`no reference digest ... compiled in`** — the kernel was built without
  `cargo xtask`; it refuses to run unverified modules by design.
