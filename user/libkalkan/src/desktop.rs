//! The desktop: what the root task hands the desktop process, and what the
//! desktop may ask of the root task.
//!
//! The desktop is an ordinary, untrusted process. It holds exactly the
//! capabilities in [`slot`] — it can draw on the screen, take keyboard and mouse
//! input and print to the serial log — and nothing else: no memory budget, no
//! process, no boot image. Everything that needs more authority (starting,
//! attacking and killing processes, reading the memory budget, shutting down) is
//! a [`request`] to the root task, which decides.
//!
//! A request is `call(slot::ENDPOINT, [request, argument, 0, 0])`. The first word
//! of the reply is 0 on success or an [`crate::Error`] code; the other three
//! words are the results documented with each request.
//!
//! The root task replies *before* it does anything that could take long (it may
//! not receive any other message while it owes the desktop a reply): a request
//! that starts a process returns as soon as the process runs, and the root task
//! supervises the process afterwards. The desktop's next request then waits until
//! the root task is ready for it.

/// Capability slots in the desktop's capability space.
pub mod slot {
    /// Badged send right on the root task's desktop endpoint (`WRITE`).
    pub const ENDPOINT: u64 = 1;
    /// The console (`READ | WRITE`): input events, and lines for the serial log.
    pub const CONSOLE: u64 = 2;
    /// The screen (`READ | WRITE`).
    pub const SCREEN: u64 = 3;
    /// The desktop's own address space (`WRITE`), to map the screen into.
    pub const VSPACE: u64 = 4;
    /// A notification (`READ | WRITE`) to bind to console input
    /// (`console_notify`) and to wait on.
    pub const INPUT: u64 = 5;
    /// First free slot.
    pub const FIRST_FREE: u64 = 8;
}

/// Request codes (the first word of a call).
pub mod request {
    /// `[SYSTEM, 0]` → `[0, tests passed, tests failed, flags]`: the result of the
    /// security test suite the root task ran at boot, and [`super::flags`].
    pub const SYSTEM: u64 = 1;
    /// `[JOB, index]` → `[0, kind, state, 0]`: job slot `index` (from 0 to
    /// [`super::JOBS`] − 1): its [`super::job`] kind and, for a live job, its
    /// thread state (`abi::thread_state`). `EINVAL` for an index out of range.
    pub const JOB: u64 = 2;
    /// `[SPIN, 0]` → `[0, index, 0, 0]`: starts a process that runs until it is
    /// killed, in job slot `index`. `ENOMEM` if every job slot is in use.
    pub const SPIN: u64 = 3;
    /// `[KILL, index]` → `[0, 0, 0, 0]`: kills the job in slot `index`; its
    /// memory goes back to the kernel. `EEMPTY` if the slot holds no job.
    pub const KILL: u64 = 4;
    /// `[ATTACK, n]` → `[0, 0, 0, 0]`: starts a process that tries attack `n`
    /// (1-based index into `selftest::PROBES`, as the shell's `attacks` lists
    /// them; the fuzzer is not an attack). The root task supervises it to its end;
    /// [`RESULT`] then tells how it ended. `EINVAL` for an unknown attack, `ESTATE`
    /// if the attack needs to know where the kernel is and this is not a test
    /// kernel, `ENOMEM` if every job slot is in use.
    pub const ATTACK: u64 = 5;
    /// `[RESULT, 0]` → `[0, vector, error, address]`: the kernel's report on the
    /// last attack process: the exception that killed it (with the error code and,
    /// for a page fault, the address), or `abi::EXIT_VECTOR` and its exit code if
    /// it exited (`selftest::EXIT_ESCAPED`: the attack was *not* stopped).
    /// `ESTATE` if no attack has ended yet.
    pub const RESULT: u64 = 6;
    /// `[MEMORY, 0]` → `[0, budget, free frames, kernel heap bytes]`: the bytes
    /// left in the root task's memory budget, and two kernel counters (0 unless
    /// this is a test kernel).
    pub const MEMORY: u64 = 7;
    /// `[CAP, slot]` → `[0, type, rights, badge]`: the root task's capability in
    /// `slot` (`abi::obj` type, `Rights` bits). `EEMPTY` for an empty slot,
    /// `EBADSLOT` outside the capability space.
    pub const CAP: u64 = 8;
    /// `[SHUTDOWN, 0]` → `[0, 0, 0, 0]`, then the root task stops every job and
    /// exits, and the kernel shuts the machine down.
    pub const SHUTDOWN: u64 = 9;
}

/// Bits of the `flags` word of [`request::SYSTEM`].
pub mod flags {
    /// A test kernel: it reveals where it is, so every attack can be aimed at the
    /// real kernel, and it keeps the counters [`super::request::MEMORY`] reports.
    pub const TEST_KERNEL: u64 = 1 << 0;
}

/// Kinds of job ([`request::JOB`]).
pub mod job {
    /// The slot is free.
    pub const NONE: u64 = 0;
    /// A process that runs until it is killed ([`super::request::SPIN`]).
    pub const SPIN: u64 = 1;
}

/// Number of job slots.
pub const JOBS: u64 = 8;
