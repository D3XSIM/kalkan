//! The interactive shell of the root task.
//!
//! Started after the test suite when the boot configuration asks for it
//! (`cmdline: shell`), or when the desktop cannot run or stops. It reads lines
//! from the console — keystrokes, like everything else, need a capability — and
//! lets the operator start processes from the verified sandbox image, watch them,
//! attack the kernel with them and kill them ([`super::jobs`]).
//!
//! Between two lines the shell sleeps on a notification that the kernel signals
//! when a line is ready (`console_notify`): while nobody types and no process
//! runs, the CPU is halted rather than busy.

use libkalkan::selftest::{self, mode};
use libkalkan::{self as k, KernelLayout, abi, abi::slot, println};

use super::jobs::{self, JOBS, Jobs};
use super::{Outcome, StatsLine};

/// The notification the kernel signals when a typed line is ready.
const INPUT: u64 = 230;

fn help() {
    println!("commands:");
    println!("  ps            the processes started from this shell");
    println!("  attacks       the attacks a process can try");
    println!("  attack <n>    start a process that tries attack <n>");
    println!("  spin          start a process that runs until it is killed");
    println!("  kill <job>    kill a process");
    println!("  caps          the capabilities of the root task");
    println!("  mem           memory budget and kernel counters");
    println!("  exit          shut down");
}

/// The first free job slot; says so if there is none.
fn free_slot(jobs: &Jobs) -> Option<usize> {
    let free = jobs.free();
    if free.is_none() {
        println!("all {JOBS} job slots are in use: kill one first");
    }
    free
}

fn attacks() {
    for (n, probe) in selftest::PROBES.iter().enumerate() {
        if probe.mode != mode::FUZZ {
            println!("  {:>2}  {}", n + 1, probe.name);
        }
    }
}

fn attack(arg: &str, layout: Option<KernelLayout>, jobs: &Jobs) {
    let Some(probe) = arg.parse::<usize>().ok().and_then(jobs::probe) else {
        println!("usage: attack <n>, with a number from \"attacks\"");
        return;
    };
    let Some(target) = jobs::target(&probe, layout) else {
        println!("this attack needs to know where the kernel is: only a test kernel tells");
        return;
    };
    let Some(job) = free_slot(jobs) else {
        return;
    };
    println!("a new process tries to {} ...", probe.name);
    if jobs::launch(job, Some(&probe)).is_err() {
        return;
    }
    if let Some(end) = jobs::supervise(job, &probe, target) {
        println!("result: {}", Outcome(end));
    }
}

fn spin(jobs: &mut Jobs) {
    let Some(job) = free_slot(jobs) else {
        return;
    };
    if jobs::launch(job, None).is_ok() && jobs.spin(job) {
        println!("job {} started: it runs until you kill it", job + 1);
    }
}

fn state_name(thread: u64) -> &'static str {
    match k::cap_info(thread).map(|info| info.detail) {
        Ok(abi::thread_state::INACTIVE) => "not started",
        Ok(abi::thread_state::READY) => "running",
        Ok(abi::thread_state::BLOCKED) => "waiting",
        _ => "dead",
    }
}

fn ps(jobs: &Jobs) {
    println!(
        "  init   root task (this shell)  {}",
        state_name(slot::SELF_THREAD)
    );
    for (job, kind) in jobs.iter() {
        println!(
            "  job {}  {:<22}  {}",
            job + 1,
            kind.name(),
            state_name(jobs::thread(job))
        );
    }
}

fn kill(arg: &str, jobs: &mut Jobs) {
    let job = arg.parse::<usize>().ok().map(|n| n.wrapping_sub(1));
    let Some(job) = job.filter(|&j| jobs.get(j).is_some()) else {
        println!("usage: kill <job>, with a job number from \"ps\"");
        return;
    };
    match jobs.kill(job) {
        Ok(()) => println!("job {} killed: its memory is back with the kernel", job + 1),
        Err(e) => println!("kill failed: {}", e.name()),
    }
}

fn caps() {
    let mut count = 0;
    for s in 1..abi::CSPACE_SLOTS as u64 {
        let Ok(info) = k::cap_info(s) else {
            continue;
        };
        let kind = match info.obj_type {
            abi::obj::UNTYPED => "memory budget",
            abi::obj::FRAME => "frame",
            abi::obj::VSPACE => "address space",
            abi::obj::THREAD => "thread",
            abi::obj::ENDPOINT => "endpoint",
            abi::obj::CONSOLE => "console",
            abi::obj::ENTROPY => "entropy",
            abi::obj::IMAGE => "boot image",
            abi::obj::NOTIFICATION => "notification",
            abi::obj::SCREEN => "screen",
            _ => "?",
        };
        count += 1;
        if info.badge == 0 {
            println!("  slot {s:>3}  {kind:<14} {}", info.rights);
        } else {
            println!(
                "  slot {s:>3}  {kind:<14} {}  badge {:#x}",
                info.rights, info.badge
            );
        }
    }
    println!("{count} capabilities: everything the root task can do");
}

fn mem() {
    if let Ok(info) = k::cap_info(slot::UNTYPED) {
        println!("memory budget: {} bytes left", info.detail);
    }
    match k::kernel_stats(slot::CONSOLE) {
        Ok(stats) => println!("kernel: {}", StatsLine(stats)),
        Err(_) => println!("kernel counters: only a test kernel has them"),
    }
}

/// Runs the shell until the operator leaves it.
pub fn run(layout: Option<KernelLayout>) {
    // The jobs report to the root task's endpoint; make sure it exists.
    if jobs::endpoint().is_err() {
        println!("the shell cannot start: no endpoint");
        return;
    }
    // Without a notification (an exhausted budget) the shell polls instead.
    let input = (k::retype(slot::UNTYPED, abi::obj::NOTIFICATION, INPUT).is_ok()
        && k::console_notify(slot::CONSOLE, Some(INPUT)).is_ok())
    .then_some(INPUT);
    let mut jobs = Jobs::default();
    println!("Kalkan shell: type \"help\" for the commands.");
    loop {
        let line = match k::console_read(slot::CONSOLE) {
            Ok(Some(line)) => line,
            Ok(None) => {
                // A line that completes after `console_read` looked leaves its
                // signal pending, so the wait returns at once: none is missed.
                match input {
                    Some(n) if k::notify_wait(n).is_ok() => {}
                    _ => k::yield_now(),
                }
                continue;
            }
            Err(e) => {
                println!("no console input ({}): leaving the shell", e.name());
                break;
            }
        };
        let text = line.as_str().trim();
        let (command, arg) = text.split_once(' ').unwrap_or((text, ""));
        match command {
            "help" => help(),
            "ps" => ps(&jobs),
            "attacks" => attacks(),
            "attack" => attack(arg.trim(), layout, &jobs),
            "spin" => spin(&mut jobs),
            "kill" => kill(arg.trim(), &mut jobs),
            "caps" => caps(),
            "mem" => mem(),
            "exit" | "shutdown" => break,
            "" => {}
            _ => println!("unknown command \"{command}\": type \"help\""),
        }
    }
    jobs.kill_all();
    if input.is_some() {
        let _ = k::console_notify(slot::CONSOLE, None);
        let _ = k::cap_delete(INPUT);
    }
    println!("shell closed");
}
