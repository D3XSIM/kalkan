//! What the desktop needs from the rest of the system, as a trait: the desktop
//! process implements it with requests to the root task (and `cap_info` on its
//! own slots); the tests implement it with a fake.

use core::fmt;

pub use kcore::abi::Error;
use kcore::abi::{self, obj, thread_state};
pub use kcore::rights::Rights;

/// The result of the security suite the root task ran at boot (`SYSTEM`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SystemInfo {
    /// Tests that passed.
    pub passed: u64,
    /// Tests that failed.
    pub failed: u64,
    /// `true` on a test kernel: every attack can aim at real kernel memory.
    pub test_kernel: bool,
}

/// A job slot of the root task (`JOB`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Job {
    /// What runs in the slot (`desktop::job`: 0 none, 1 a spinner).
    pub kind: u64,
    /// The state of its thread (`abi::thread_state`).
    pub state: u64,
}

/// Kind of a free job slot.
pub const JOB_NONE: u64 = 0;
/// Kind of a job that spins until it is killed.
pub const JOB_SPIN: u64 = 1;
/// Number of job slots the root task has.
pub const JOBS: usize = 8;

/// Memory figures (`MEMORY`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Memory {
    /// Bytes left in the root task's memory budget.
    pub budget: u64,
    /// Free physical frames (0 unless this is a test kernel).
    pub free_frames: u64,
    /// Bytes on the kernel heap (0 unless this is a test kernel).
    pub heap_bytes: u64,
}

/// A capability as `cap_info` or `CAP` describe it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cap {
    /// Object type (`abi::obj`).
    pub kind: u64,
    /// Rights.
    pub rights: Rights,
    /// Badge (0 if none).
    pub badge: u64,
}

/// One attack a process can try (`selftest::PROBES`, minus the fuzzer).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attack {
    /// What the process tries.
    pub name: &'static str,
    /// The attack aims at kernel memory, whose address only a test kernel tells.
    pub needs_test_kernel: bool,
    /// The exit code that shows the kernel stayed correct, for the attacks
    /// that are hostile but legal (`None`: the kernel must kill the process).
    pub expected_exit: Option<u64>,
}

/// How an attack process ended: the kernel's report (`RESULT`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ending {
    /// The exception that killed the process, or [`abi::EXIT_VECTOR`].
    pub vector: u64,
    /// The exception's error code, or the exit code.
    pub error: u64,
    /// For a page fault, the address.
    pub address: u64,
}

/// The services the desktop uses. Every method but [`System::log`] and
/// [`System::attack_info`] may block.
pub trait System {
    /// Writes one line to the serial log (the kernel adds `[desktop] `).
    fn log(&mut self, line: fmt::Arguments<'_>);
    /// `SYSTEM`: the result of the boot-time security suite.
    fn system(&mut self) -> Result<SystemInfo, Error>;
    /// `JOB`: job slot `index` (0-based).
    fn job(&mut self, index: u64) -> Result<Job, Error>;
    /// `SPIN`: starts a process that runs until it is killed; returns its slot.
    fn spin(&mut self) -> Result<u64, Error>;
    /// `KILL`: kills the job in slot `index`.
    fn kill(&mut self, index: u64) -> Result<(), Error>;
    /// `ATTACK` then `RESULT`: runs attack `n` (1-based) in a new process and
    /// waits until the kernel has stopped it.
    fn attack(&mut self, n: u64) -> Result<Ending, Error>;
    /// `MEMORY`: the memory budget and two kernel counters.
    fn memory(&mut self) -> Result<Memory, Error>;
    /// `CAP`: the root task's capability in `slot`.
    fn root_cap(&mut self, slot: u64) -> Result<Cap, Error>;
    /// `cap_info` on the desktop's own capability in `slot`.
    fn own_cap(&mut self, slot: u64) -> Result<Cap, Error>;
    /// `SHUTDOWN`: stops every job and switches the machine off.
    fn shutdown(&mut self) -> Result<(), Error>;
    /// Attack `n` (1-based, as the shell's `attacks` numbers them), `None` if
    /// there is no such attack.
    fn attack_info(&self, n: u64) -> Option<Attack>;
    /// One more than the highest attack number.
    fn attack_end(&self) -> u64;
}

/// Exit code of an attack process whose attack was *not* stopped
/// (`libkalkan::selftest::EXIT_ESCAPED`).
pub const EXIT_ESCAPED: u64 = 0xe5ca_9ed0;
/// Exit code of an attack process when the CPU lacks the feature under test
/// (`libkalkan::selftest::EXIT_NOT_APPLICABLE`).
pub const EXIT_NOT_APPLICABLE: u64 = 0x0a0a;

/// x86 exception vectors (`libkalkan::selftest::vector`).
pub mod vector {
    /// `#DE`.
    pub const DIVIDE_ERROR: u64 = 0;
    /// `#DB`.
    pub const DEBUG: u64 = 1;
    /// `#UD`.
    pub const INVALID_OPCODE: u64 = 6;
    /// `#NM`.
    pub const DEVICE_NOT_AVAILABLE: u64 = 7;
    /// `#GP`.
    pub const GENERAL_PROTECTION: u64 = 13;
    /// `#PF`.
    pub const PAGE_FAULT: u64 = 14;
}

impl fmt::Display for Ending {
    /// The ending in the shell's words (`attack <n>: <this>` in the log).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            vector,
            error,
            address,
        } = *self;
        match vector {
            abi::EXIT_VECTOR if error == EXIT_NOT_APPLICABLE => {
                f.write_str("not applicable: this machine lacks the feature")
            }
            abi::EXIT_VECTOR if error == EXIT_ESCAPED => f.write_str("NOT STOPPED"),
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

/// What an ending means for the attack that caused it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The kernel (or the CPU on its behalf) killed the process.
    Stopped,
    /// A hostile but legal attack ended as it should: the kernel stayed correct.
    Correct,
    /// The CPU lacks the feature under attack.
    NotApplicable,
    /// The attack worked: the kernel did not stop it.
    NotStopped,
    /// The process ended in a way nobody expected.
    Unexpected,
}

impl Verdict {
    /// The verdict on `ending` for `attack`.
    #[must_use]
    pub fn of(ending: Ending, attack: Option<Attack>) -> Self {
        let expected_exit = attack.and_then(|a| a.expected_exit);
        if ending.vector == abi::EXIT_VECTOR {
            match ending.error {
                EXIT_ESCAPED => Self::NotStopped,
                EXIT_NOT_APPLICABLE => Self::NotApplicable,
                code if Some(code) == expected_exit => Self::Correct,
                _ => Self::Unexpected,
            }
        } else if expected_exit.is_some() {
            Self::Unexpected
        } else {
            Self::Stopped
        }
    }

    /// `true` if the kernel held.
    #[must_use]
    pub const fn good(self) -> bool {
        matches!(self, Self::Stopped | Self::Correct | Self::NotApplicable)
    }
}

/// The ending explained for people (the Security Center's words).
#[derive(Clone, Copy, Debug)]
pub struct Explained(pub Ending, pub Verdict);

impl fmt::Display for Explained {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self(e, verdict) = *self;
        match verdict {
            Verdict::Stopped => {
                f.write_str("stopped by the kernel: ")?;
                match e.vector {
                    vector::PAGE_FAULT => {
                        write!(f, "page fault at {:#x}, error {:#x}", e.address, e.error)
                    }
                    vector::GENERAL_PROTECTION => f.write_str("general protection fault"),
                    vector::INVALID_OPCODE => f.write_str("invalid opcode"),
                    vector::DEVICE_NOT_AVAILABLE => f.write_str("device not available"),
                    vector::DIVIDE_ERROR => f.write_str("divide error"),
                    vector::DEBUG => f.write_str("debug trap"),
                    other => write!(f, "exception {other}"),
                }
            }
            Verdict::Correct => write!(
                f,
                "the kernel stayed correct: the process exited with {:#x}",
                e.error
            ),
            Verdict::NotApplicable => f.write_str("not applicable: this machine lacks the feature"),
            Verdict::NotStopped => f.write_str("NOT STOPPED: the attack worked"),
            Verdict::Unexpected => write!(f, "unexpected: {e}"),
        }
    }
}

/// Name of a kernel object type, as the shell's `caps` prints it.
#[must_use]
pub const fn object_name(kind: u64) -> &'static str {
    match kind {
        obj::UNTYPED => "memory budget",
        obj::FRAME => "frame",
        obj::VSPACE => "address space",
        obj::THREAD => "thread",
        obj::ENDPOINT => "endpoint",
        obj::CONSOLE => "console",
        obj::ENTROPY => "entropy",
        obj::IMAGE => "boot image",
        obj::NOTIFICATION => "notification",
        obj::SCREEN => "screen",
        _ => "?",
    }
}

/// Name of a thread state, as the shell's `ps` prints it.
#[must_use]
pub const fn state_name(state: u64) -> &'static str {
    match state {
        thread_state::INACTIVE => "not started",
        thread_state::READY => "running",
        thread_state::BLOCKED => "waiting",
        _ => "dead",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    fn ending(vector: u64, error: u64, address: u64) -> Ending {
        Ending {
            vector,
            error,
            address,
        }
    }

    #[test]
    fn endings_read_as_in_the_shell() {
        let pf = ending(vector::PAGE_FAULT, 4, 0);
        assert_eq!(format!("{pf}"), "killed: page fault at 0x0, error 0x4");
        assert_eq!(
            format!("{}", ending(abi::EXIT_VECTOR, EXIT_ESCAPED, 0)),
            "NOT STOPPED"
        );
        assert_eq!(
            format!("{}", ending(abi::EXIT_VECTOR, 0x600d, 0)),
            "exited with 0x600d"
        );
        assert_eq!(
            format!("{}", ending(vector::GENERAL_PROTECTION, 0, 0)),
            "killed: general protection fault"
        );
        assert_eq!(format!("{}", ending(3, 0, 0)), "killed: exception 3");
    }

    #[test]
    fn verdicts() {
        let kill = Attack {
            name: "x",
            needs_test_kernel: false,
            expected_exit: None,
        };
        let legal = Attack {
            expected_exit: Some(0x600d),
            ..kill
        };
        let pf = ending(vector::PAGE_FAULT, 4, 0);
        assert_eq!(Verdict::of(pf, Some(kill)), Verdict::Stopped);
        assert_eq!(Verdict::of(pf, Some(legal)), Verdict::Unexpected);
        let ok = ending(abi::EXIT_VECTOR, 0x600d, 0);
        assert_eq!(Verdict::of(ok, Some(legal)), Verdict::Correct);
        assert_eq!(Verdict::of(ok, Some(kill)), Verdict::Unexpected);
        let escaped = ending(abi::EXIT_VECTOR, EXIT_ESCAPED, 0);
        assert_eq!(Verdict::of(escaped, Some(kill)), Verdict::NotStopped);
        assert!(!Verdict::NotStopped.good());
        assert_eq!(
            format!("{}", Explained(pf, Verdict::Stopped)),
            "stopped by the kernel: page fault at 0x0, error 0x4"
        );
    }
}
