//! The root task's side of the graphical desktop (`docs/DESKTOP.md`).
//!
//! With `cmdline: desktop` the root task starts the desktop once the test suite
//! has run: an untrusted process from the verified boot image `desktop`, holding
//! exactly five capabilities (`libkalkan::desktop::slot`), none of which it can
//! pass on — none carries `GRANT`:
//!
//! | Desktop slot | Capability | Rights |
//! |---|---|---|
//! | `ENDPOINT` | the desktop endpoint, badged [`CLIENT_BADGE`] | `WRITE` |
//! | `CONSOLE` | the console | `READ`, `WRITE` |
//! | `SCREEN` | the screen | `READ`, `WRITE` |
//! | `VSPACE` | its own address space | `WRITE` |
//! | `INPUT` | a notification | `READ`, `WRITE` |
//!
//! The root task then answers the desktop's requests (`libkalkan::desktop::request`)
//! on that endpoint, which is the desktop's alone: the jobs the desktop starts
//! report to the root task's own endpoint, as they do from the shell
//! ([`super::jobs`]), so supervising a job never takes one of the desktop's
//! requests and no job can pose as the desktop. Unknown requests, and requests
//! that come with a capability, are refused with `EINVAL`; a request is never
//! able to hand the root task a capability (it receives without a slot for one).
//!
//! Every request is answered before anything that takes long: receiving any
//! message while the desktop waits for its answer would abandon the desktop's
//! call (`EDEAD`). So `SPIN` answers once the new process runs, and only then
//! gives it its role; `ATTACK` answers once the attack process runs, and only
//! then supervises it to its end (`RESULT` tells how it ended). Meanwhile the
//! desktop's next request waits. `SHUTDOWN` is answered, then the root task stops
//! every job and the desktop itself, and exits: the kernel shuts the machine down.
//!
//! The kernel reports the desktop's end on the desktop endpoint too, with
//! [`FAULT_BADGE`]. Then the root task says how the desktop ended (an exit code
//! as a bare number: the desktop chooses it), switches console input back to
//! lines, stops the desktop's jobs, removes what it created for the desktop and
//! hands over to the shell. The desktop's mapping of the screen goes with its
//! address space, so the kernel's console takes the whole screen back. A machine
//! without a screen gets the shell straight away.

use libkalkan::desktop::{flags, job, request, slot as ds};
use libkalkan::selftest::Probe;
use libkalkan::{self as k, Error, KernelLayout, Message, Rights, abi, abi::slot, println};

use super::Outcome;
use super::jobs::{self, JOBS, Jobs};

// Capability slots of the root task.
/// The desktop endpoint: the desktop's requests and the kernel's report on its
/// end.
const DESKTOP_EP: u64 = 231;
/// The badged copy of [`DESKTOP_EP`] the kernel reports the desktop's end
/// through (only until it is installed).
const DESKTOP_FAULT: u64 = 232;
/// The desktop's thread.
const DESKTOP_THREAD: u64 = 233;
/// The desktop's address space, until it is handed to the desktop.
const DESKTOP_VSPACE: u64 = 234;
/// The notification the desktop waits on for input.
const DESKTOP_INPUT: u64 = 235;

/// Badge of the desktop's requests.
const CLIENT_BADGE: u64 = 0xde5c_c11e;
/// Badge of the kernel's report on the desktop's end.
const FAULT_BADGE: u64 = 0xde5c_fa17;

/// What comes after the desktop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Next {
    /// The operator shut the system down from the desktop.
    ShutDown,
    /// The desktop could not run or has stopped: the shell takes over.
    Shell,
}

/// Starts the desktop and serves it until it stops. `passed` and `failed`
/// count the security tests (the desktop shows them); `layout` is known on
/// test kernels only.
pub fn run(layout: Option<KernelLayout>, passed: u32, failed: u32) -> Next {
    if k::cap_info(slot::SCREEN).map(|info| info.obj_type) != Ok(abi::obj::SCREEN) {
        println!("no screen: starting the shell instead");
        return Next::Shell;
    }
    println!("Starting the desktop...");
    if let Err((what, e)) = start() {
        println!("the desktop cannot start: {what} ({})", e.name());
        stop();
        return Next::Shell;
    }
    let mut server = Server {
        layout,
        passed,
        failed,
        jobs: Jobs::default(),
        result: None,
    };
    let next = server.serve();
    server.jobs.kill_all();
    stop();
    if next == Next::ShutDown {
        println!("desktop closed");
    }
    next
}

/// Creates the desktop endpoint, the notification and the desktop process,
/// hands the process its five capabilities and starts it. On failure: what
/// failed.
fn start() -> Result<(), (&'static str, Error)> {
    let rw = Rights::READ.union(Rights::WRITE);
    jobs::endpoint().map_err(|e| ("no endpoint for its jobs", e))?;
    k::retype(slot::UNTYPED, abi::obj::ENDPOINT, DESKTOP_EP).map_err(|e| ("no endpoint", e))?;
    k::retype(slot::UNTYPED, abi::obj::NOTIFICATION, DESKTOP_INPUT)
        .map_err(|e| ("no notification", e))?;
    k::process_spawn(slot::IMAGE_DESKTOP, DESKTOP_THREAD, DESKTOP_VSPACE)
        .map_err(|e| ("no process", e))?;
    let grants = [
        (DESKTOP_EP, ds::ENDPOINT, Rights::WRITE, CLIENT_BADGE),
        (slot::CONSOLE, ds::CONSOLE, rw, 0),
        (slot::SCREEN, ds::SCREEN, rw, 0),
        (DESKTOP_VSPACE, ds::VSPACE, Rights::WRITE, 0),
        (DESKTOP_INPUT, ds::INPUT, rw, 0),
    ];
    for (src, dst, rights, badge) in grants {
        k::thread_grant(DESKTOP_THREAD, src, dst, rights, badge)
            .map_err(|e| ("a capability cannot be granted", e))?;
    }
    // The kernel reports the desktop's end on the desktop endpoint, with a
    // badge that no request carries.
    let routed = k::cap_mint(DESKTOP_EP, DESKTOP_FAULT, Rights::WRITE, FAULT_BADGE)
        .and_then(|()| k::thread_set_fault_ep(DESKTOP_THREAD, DESKTOP_FAULT));
    let _ = k::cap_delete(DESKTOP_FAULT);
    routed.map_err(|e| ("its end cannot be reported", e))?;
    // With the desktop's own capability the only one to its address space, the
    // kernel reclaims its memory the moment it dies.
    let _ = k::cap_delete(DESKTOP_VSPACE);
    k::thread_start(DESKTOP_THREAD).map_err(|e| ("it cannot be started", e))
}

/// Stops the desktop if it still runs, switches console input back to lines
/// and removes everything [`start`] created.
fn stop() {
    // (A desktop that has ended already cannot be killed: `EDEAD`.)
    let _ = k::thread_kill(DESKTOP_THREAD);
    // A kernel without event mode (`ENOSYS`) has kept input in lines anyway.
    match k::input_mode(slot::CONSOLE, abi::input::LINES) {
        Ok(()) | Err(Error::NoSys) => {}
        Err(e) => println!("console input stays in event mode: {}", e.name()),
    }
    let _ = k::console_notify(slot::CONSOLE, None);
    for cap in [
        DESKTOP_THREAD,
        DESKTOP_VSPACE,
        DESKTOP_FAULT,
        DESKTOP_INPUT,
        DESKTOP_EP,
    ] {
        let _ = k::cap_delete(cap);
    }
}

/// The root task while it serves the desktop.
struct Server {
    /// Where the kernel is (test kernels only).
    layout: Option<KernelLayout>,
    /// The security tests that passed at boot.
    passed: u32,
    /// The security tests that failed at boot.
    failed: u32,
    /// The processes the desktop started.
    jobs: Jobs,
    /// The kernel's report on the last attack process, once it has ended.
    result: Option<[u64; 4]>,
}

/// What the root task does once it has answered a request.
enum Then {
    /// It waits for the next request.
    Wait,
    /// It tells the process just started in job slot `.0` to spin.
    Spin(usize),
    /// It supervises the process just started in job slot `job`, which tries
    /// `probe` on the kernel memory at `target`.
    Attack {
        job: usize,
        probe: Probe,
        target: u64,
    },
    /// It stops serving: the operator shut the system down.
    ShutDown,
}

impl Server {
    /// Answers the desktop's requests until the desktop ends or asks for the
    /// shutdown.
    fn serve(&mut self) -> Next {
        loop {
            // No receive slot: a capability sent along never arrives.
            let msg = match k::recv(DESKTOP_EP, None) {
                Ok(msg) => msg,
                Err(e) => {
                    println!("the desktop cannot be served: {}", e.name());
                    return Next::Shell;
                }
            };
            if msg.is_fault() {
                // Only the kernel sends these: the desktop has ended.
                if msg.badge != FAULT_BADGE {
                    continue;
                }
                match msg.words {
                    // The desktop chooses its exit code, so it is only a number
                    // here: it gets none of the words the attack processes'
                    // codes get (`selftest::EXIT_ESCAPED` reads "NOT STOPPED").
                    [abi::EXIT_VECTOR, code, _, _] => {
                        println!("the desktop stopped: exited with {code:#x}");
                    }
                    end => println!("the desktop stopped: {}", Outcome(end)),
                }
                return Next::Shell;
            }
            let (reply, then) = match self.request(&msg) {
                Ok(([a, b, c], then)) => ([0, a, b, c], then),
                Err(e) => ([e as u64, 0, 0, 0], Then::Wait),
            };
            // Answer first: receiving any other message (a job's too) before
            // the answer would abandon the desktop's call.
            let _ = k::reply(reply);
            match then {
                Then::Wait => {}
                Then::Spin(job) => {
                    self.jobs.spin(job);
                }
                Then::Attack { job, probe, target } => {
                    self.result = jobs::supervise(job, &probe, target);
                }
                Then::ShutDown => return Next::ShutDown,
            }
        }
    }

    /// Carries out one request: the three result words of the answer, and what
    /// to do once it is sent.
    fn request(&mut self, msg: &Message) -> Result<([u64; 3], Then), Error> {
        // Nobody else holds the badge; nothing is accepted along with a request.
        if msg.badge != CLIENT_BADGE {
            return Err(Error::PermissionDenied);
        }
        if msg.info & (abi::msg::CAP_TRANSFERRED | abi::msg::CAP_REFUSED) != 0 {
            return Err(Error::InvalidArgument);
        }
        let [code, argument, _, _] = msg.words;
        Ok(match code {
            request::SYSTEM => {
                let flags = if self.layout.is_some() {
                    flags::TEST_KERNEL
                } else {
                    0
                };
                let (passed, failed) = (u64::from(self.passed), u64::from(self.failed));
                ([passed, failed, flags], Then::Wait)
            }
            request::JOB => {
                let index = job_index(argument)?;
                let words = match self.jobs.get(index) {
                    Some(kind) => [kind.code(), state(index), 0],
                    None => [job::NONE, 0, 0],
                };
                (words, Then::Wait)
            }
            request::SPIN => {
                let index = self.jobs.free().ok_or(Error::OutOfMemory)?;
                jobs::launch(index, None)?;
                ([index as u64, 0, 0], Then::Spin(index))
            }
            request::KILL => {
                let index = job_index(argument)?;
                if self.jobs.get(index).is_none() {
                    return Err(Error::EmptySlot);
                }
                self.jobs.kill(index)?;
                ([0; 3], Then::Wait)
            }
            request::ATTACK => {
                let probe = usize::try_from(argument)
                    .ok()
                    .and_then(jobs::probe)
                    .ok_or(Error::InvalidArgument)?;
                let target = jobs::target(&probe, self.layout).ok_or(Error::InvalidState)?;
                let index = self.jobs.free().ok_or(Error::OutOfMemory)?;
                jobs::launch(index, Some(&probe))?;
                let then = Then::Attack {
                    job: index,
                    probe,
                    target,
                };
                ([0; 3], then)
            }
            request::RESULT => {
                let [vector, error, address, _] = self.result.ok_or(Error::InvalidState)?;
                ([vector, error, address], Then::Wait)
            }
            request::MEMORY => {
                let budget = k::cap_info(slot::UNTYPED).map_or(0, |info| info.detail);
                // Zeros unless this is a test kernel.
                let stats = k::kernel_stats(slot::CONSOLE).unwrap_or_default();
                ([budget, stats.free_frames, stats.heap_bytes], Then::Wait)
            }
            request::CAP => {
                let info = k::cap_info(argument)?;
                ([info.obj_type, info.rights.bits(), info.badge], Then::Wait)
            }
            request::SHUTDOWN => ([0; 3], Then::ShutDown),
            _ => return Err(Error::InvalidArgument),
        })
    }
}

/// The job slot a `JOB` or `KILL` request names (`EINVAL` beyond the last).
fn job_index(argument: u64) -> Result<usize, Error> {
    usize::try_from(argument)
        .ok()
        .filter(|&index| index < JOBS)
        .ok_or(Error::InvalidArgument)
}

/// The state of the thread of job `job` (`abi::thread_state`).
fn state(job: usize) -> u64 {
    k::cap_info(jobs::thread(job)).map_or(abi::thread_state::DEAD, |info| info.detail)
}
