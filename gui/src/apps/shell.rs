//! The Terminal's commands: the root task's text shell (`user/init/src/shell.rs`)
//! as the desktop can offer it, through requests to the root task.

use super::terminal::{Kind, Terminal};
use super::{Action, Context};
use crate::system::{self, Ending, Error, JOB_NONE, JOB_SPIN, JOBS, Verdict};
use crate::text::Grouped;

const COMMANDS: [(&str, &str); 10] = [
    ("ps", "the processes"),
    ("attacks", "the attacks a process can try"),
    ("attack <n>", "start a process that tries attack <n>"),
    ("spin", "start a process that runs until it is killed"),
    ("kill <job>", "kill a process"),
    ("caps", "the capabilities of the root task"),
    ("mem", "memory budget and kernel counters"),
    ("clear", "clear the window"),
    ("help", "this list"),
    ("exit", "shut down"),
];

/// Runs one command line (already trimmed).
pub fn run(t: &mut Terminal, line: &str, cx: &mut Context<'_>) {
    let (command, arg) = line.split_once(' ').unwrap_or((line, ""));
    let arg = arg.trim();
    match command {
        "help" => help(t),
        "ps" => ps(t, cx),
        "attacks" => attacks(t, cx),
        "attack" => attack(t, arg, cx),
        "spin" => spin(t, cx),
        "kill" => kill(t, arg, cx),
        "caps" => caps(t, cx),
        "mem" => mem(t, cx),
        "clear" => t.clear(),
        "exit" | "shutdown" => {
            t.print(Kind::Dim, format_args!("shutting down ..."));
            cx.effects.action = Some(Action::Shutdown);
        }
        "" => {}
        _ => t.print(
            Kind::Error,
            format_args!("unknown command \"{command}\": type \"help\""),
        ),
    }
}

/// Completes the command being typed if only one command starts with it.
pub fn complete(t: &mut Terminal, cx: &mut Context<'_>) {
    let typed = t.input();
    if typed.contains(' ') || typed.is_empty() {
        cx.effects.redraw = false;
        return;
    }
    let mut found = None;
    for (usage, _) in COMMANDS {
        let name = usage.split(' ').next().unwrap_or(usage);
        if name.starts_with(typed) {
            if found.is_some() {
                cx.effects.redraw = false;
                return;
            }
            found = Some((name, usage.contains(' ')));
        }
    }
    if let Some((name, takes_argument)) = found {
        let mut text = crate::text::Text::<16>::new();
        text.push_str(name);
        if takes_argument {
            text.push(b' ');
        }
        t.complete_to(text.as_str());
    }
}

fn help(t: &mut Terminal) {
    t.print(Kind::Output, format_args!("commands:"));
    for (usage, what) in COMMANDS {
        t.print(Kind::Output, format_args!("  {usage:<12}  {what}"));
    }
}

fn job_name(kind: u64) -> &'static str {
    match kind {
        JOB_SPIN => "spin",
        _ => "process",
    }
}

fn ps(t: &mut Terminal, cx: &mut Context<'_>) {
    t.print(
        Kind::Output,
        format_args!("  {:<9}{:<22}  {}", "init", "root task", "running"),
    );
    t.print(
        Kind::Output,
        format_args!("  {:<9}{:<22}  {}", "desktop", "this desktop", "running"),
    );
    for i in 0..JOBS as u64 {
        match cx.sys.job(i) {
            Ok(job) if job.kind != JOB_NONE => {
                let mut name = crate::text::Text::<8>::new();
                let _ = core::fmt::Write::write_fmt(&mut name, format_args!("job {}", i + 1));
                t.print(
                    Kind::Output,
                    format_args!(
                        "  {:<9}{:<22}  {}",
                        name.as_str(),
                        job_name(job.kind),
                        system::state_name(job.state)
                    ),
                );
            }
            Ok(_) => {}
            Err(e) => {
                t.print(
                    Kind::Error,
                    format_args!("cannot read job slot {}: {}", i + 1, e.name()),
                );
                break;
            }
        }
    }
}

fn attacks(t: &mut Terminal, cx: &mut Context<'_>) {
    for n in 1..cx.sys.attack_end() {
        let Some(a) = cx.sys.attack_info(n) else {
            continue;
        };
        if a.needs_test_kernel && !cx.info.test_kernel {
            t.print(
                Kind::Dim,
                format_args!("  {n:>2}  {} (test kernel only)", a.name),
            );
        } else {
            t.print(Kind::Output, format_args!("  {n:>2}  {}", a.name));
        }
    }
}

fn attack(t: &mut Terminal, arg: &str, cx: &mut Context<'_>) {
    let found = arg
        .parse::<u64>()
        .ok()
        .and_then(|n| cx.sys.attack_info(n).map(|a| (n, a)));
    let Some((n, a)) = found else {
        t.print(
            Kind::Error,
            format_args!("usage: attack <n>, with a number from \"attacks\""),
        );
        return;
    };
    if a.needs_test_kernel && !cx.info.test_kernel {
        no_layout(t);
        return;
    }
    t.print(
        Kind::Output,
        format_args!("a new process tries to {} ...", a.name),
    );
    cx.effects.action = Some(Action::Attack { n, terminal: true });
}

fn no_layout(t: &mut Terminal) {
    t.print(
        Kind::Error,
        format_args!("this attack needs to know where the kernel is: only a test kernel tells"),
    );
}

fn slots_full(t: &mut Terminal) {
    t.print(
        Kind::Error,
        format_args!("all {JOBS} job slots are in use: kill one first"),
    );
}

/// Prints how attack `n` ended.
pub fn attack_done(t: &mut Terminal, n: u64, result: Result<Ending, Error>, cx: &mut Context<'_>) {
    match result {
        Ok(ending) => {
            let verdict = Verdict::of(ending, cx.sys.attack_info(n));
            let kind = if verdict.good() {
                Kind::Good
            } else {
                Kind::Error
            };
            t.print(kind, format_args!("result: {ending}"));
        }
        Err(Error::OutOfMemory) => slots_full(t),
        Err(Error::InvalidState) => no_layout(t),
        Err(e) => t.print(
            Kind::Error,
            format_args!("the attack could not run: {}", e.name()),
        ),
    }
}

fn spin(t: &mut Terminal, cx: &mut Context<'_>) {
    match cx.sys.spin() {
        Ok(index) => {
            t.print(
                Kind::Output,
                format_args!("job {} started: it runs until you kill it", index + 1),
            );
            cx.effects.jobs_changed = true;
        }
        Err(Error::OutOfMemory) => slots_full(t),
        Err(e) => t.print(
            Kind::Error,
            format_args!("cannot create a process: {}", e.name()),
        ),
    }
}

fn kill(t: &mut Terminal, arg: &str, cx: &mut Context<'_>) {
    let usage = |t: &mut Terminal| {
        t.print(
            Kind::Error,
            format_args!("usage: kill <job>, with a job number from \"ps\""),
        );
    };
    let Some(n) = arg
        .parse::<u64>()
        .ok()
        .filter(|n| (1..=JOBS as u64).contains(n))
    else {
        usage(t);
        return;
    };
    match cx.sys.kill(n - 1) {
        Ok(()) => {
            t.print(
                Kind::Output,
                format_args!("job {n} killed: its memory is back with the kernel"),
            );
            cx.effects.jobs_changed = true;
        }
        Err(Error::EmptySlot) => usage(t),
        Err(e) => t.print(Kind::Error, format_args!("kill failed: {}", e.name())),
    }
}

fn caps(t: &mut Terminal, cx: &mut Context<'_>) {
    let mut count = 0;
    for slot in 1..kcore::abi::CSPACE_SLOTS as u64 {
        match cx.sys.root_cap(slot) {
            Ok(cap) => {
                count += 1;
                let kind = system::object_name(cap.kind);
                if cap.badge == 0 {
                    t.print(
                        Kind::Output,
                        format_args!("  slot {slot:>3}  {kind:<14} {}", cap.rights),
                    );
                } else {
                    t.print(
                        Kind::Output,
                        format_args!(
                            "  slot {slot:>3}  {kind:<14} {}  badge {:#x}",
                            cap.rights, cap.badge
                        ),
                    );
                }
            }
            Err(Error::EmptySlot) => {}
            Err(Error::BadSlot) => break,
            Err(e) => {
                t.print(
                    Kind::Error,
                    format_args!("cannot read slot {slot}: {}", e.name()),
                );
                return;
            }
        }
    }
    t.print(
        Kind::Output,
        format_args!("{count} capabilities: everything the root task can do"),
    );
}

fn mem(t: &mut Terminal, cx: &mut Context<'_>) {
    match cx.sys.memory() {
        Ok(m) => {
            t.print(
                Kind::Output,
                format_args!("memory budget: {} bytes left", Grouped(m.budget)),
            );
            if cx.info.test_kernel {
                t.print(
                    Kind::Output,
                    format_args!(
                        "kernel: {} frames free, {} heap bytes",
                        Grouped(m.free_frames),
                        Grouped(m.heap_bytes)
                    ),
                );
            } else {
                t.print(
                    Kind::Dim,
                    format_args!("kernel counters: only a test kernel has them"),
                );
            }
        }
        Err(e) => t.print(
            Kind::Error,
            format_args!("cannot read the memory figures: {}", e.name()),
        ),
    }
}
