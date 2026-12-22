//! Command line. Exit codes: 0 nothing to do, 1 a server is not protected or
//! somebody has to look at it, 2 something could not be checked or done.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::process::{Command, ExitCode};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use clap::{Args, Parser, Subcommand};
use serde_json::json;
use sshlift::report::{self, Report, Status};
use sshlift::target::{self, Target};
use sshlift::{demo, probe};

/// Servers visited at the same time.
const AT_ONCE: usize = 16;

#[derive(Parser)]
#[command(
    name = "sshlift",
    version,
    about = "Shows whether SSH servers use post-quantum key exchange, and turns it on.",
    after_help = "SSHLift by LAZYFROG"
)]
struct Cli {
    #[command(subcommand)]
    command: Action,
}

#[derive(Subcommand)]
enum Action {
    /// Ask servers what they offer. No login, no key and no changes
    Check(CheckArgs),
    /// Show made-up results, without contacting anything
    Demo,
    /// Turn it on for the SSH server on this machine (Linux, with sudo)
    ///
    /// Shows the change first and asks. Undoes it by itself unless you confirm
    /// with a new login.
    Fix {
        /// Show what would change, and stop
        #[arg(long)]
        dry_run: bool,
        /// Minutes to log in again and confirm
        #[arg(long, default_value_t = 3, value_parser = clap::value_parser!(u32).range(1..=30))]
        minutes: u32,
    },
    /// Confirm the change, from a new login
    Keep,
    /// Take the change back, now or any time later
    Undo {
        #[arg(long, hide = true, default_value = "you")]
        by: String,
    },
    /// Show whether a change is waiting, confirmed or undone
    Status,
}

#[derive(Args)]
struct CheckArgs {
    /// host, user@host, host:port or a name from your SSH settings
    #[arg(value_name = "SERVER", required_unless_present_any = ["mine", "from"])]
    servers: Vec<String>,
    /// Also check every server named in your SSH settings
    #[arg(long)]
    mine: bool,
    /// Also check the servers in this file, one on each line (- for standard input)
    #[arg(long, value_name = "FILE")]
    from: Option<String>,
    /// Seconds to wait for each server
    #[arg(long, default_value_t = 10, value_parser = clap::value_parser!(u64).range(1..=120))]
    timeout: u64,
    /// List every key exchange each server offers
    #[arg(long, short)]
    verbose: bool,
    /// Machine-readable output
    #[arg(long)]
    json: bool,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match &cli.command {
        Action::Check(args) => check(args),
        Action::Demo => show_demo(),
        other => Ok(on_this_server(other)),
    };
    match result {
        Ok(code) => ExitCode::from(code),
        // `sshlift ... | head` closing early is not a failure.
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::from(2)
        }
    }
}

#[cfg(target_os = "linux")]
fn on_this_server(action: &Action) -> u8 {
    use clap::ValueEnum;
    use sshlift::change::{self, By};
    use sshlift::server::Stop;

    let result = match action {
        Action::Fix { dry_run, minutes } => change::fix(*minutes, *dry_run),
        Action::Keep => change::keep(),
        Action::Undo { by } => change::undo(By::from_str(by, false).unwrap_or(By::You)),
        _ => change::status(),
    };
    let Err(stop) = result else { return 0 };
    // Not eprintln, which would panic if the window is gone.
    let (code, word) = match &stop {
        Stop::Blocked(_) => (2, "not possible here"),
        Stop::Failed(_) => (2, "error"),
        Stop::NeedsYou(_) => (1, "NEEDS YOU"),
    };
    let _ = writeln!(io::stderr(), "{word}: {}", stop.text());
    code
}

#[cfg(not(target_os = "linux"))]
fn on_this_server(_: &Action) -> u8 {
    eprintln!("not possible here: run this on the Linux server itself");
    2
}

fn check(args: &CheckArgs) -> io::Result<u8> {
    let config = target::user_config()
        .map(|path| target::read_config(&path))
        .unwrap_or_default();
    let mut names = args.servers.clone();
    let mut more = Vec::new();
    if let Some(file) = &args.from {
        match read_from(file) {
            Ok(text) => more = target::read_list(&text),
            Err(error) => {
                eprintln!("error: {file}: {error}");
                return Ok(2);
            }
        }
    }
    if args.mine {
        more.extend(config.hosts.iter().cloned());
    }
    for name in more {
        if !names.contains(&name) {
            names.push(name);
        }
    }
    if names.is_empty() {
        eprintln!("error: no servers are named there; give one instead");
        return Ok(2);
    }

    // `ssh -G` runs any `Match exec` commands, which a check should not do.
    let everybodys = target::system_config()
        .map(|path| target::read_config(&path))
        .unwrap_or_default();
    let mut use_ssh = !config.runs_commands && !everybodys.runs_commands;
    if !use_ssh {
        eprintln!(
            "note: your SSH settings may run commands, so they are not read through ssh. \
             Give real host names."
        );
    }
    if use_ssh && target::output(Command::new("ssh").args(["-Q", "kex"])).is_none() {
        eprintln!("note: no ssh command here, so what you would get is not shown.");
        use_ssh = false;
    }

    for name in &args.servers {
        if let Err(why) = target::parse(name) {
            eprintln!("error: {why}");
            return Ok(2);
        }
    }
    // One odd name in a list must not hide all the others.
    let targets = at_once(&names, |name| target::resolve(name, use_ssh));
    let reports = visit(&names, &targets, Duration::from_secs(args.timeout));
    let mut out = io::stdout().lock();
    if args.json {
        writeln!(
            out,
            "{}",
            json!({ "schema_version": 2, "servers": reports })
        )?;
    } else {
        report::print(&reports, args.verbose, &mut out)?;
    }
    Ok(exit_code(&reports))
}

fn read_from(file: &str) -> io::Result<String> {
    let mut bytes = Vec::new();
    match file {
        "-" => io::stdin().read_to_end(&mut bytes)?,
        _ => std::fs::File::open(file)?.read_to_end(&mut bytes)?,
    };
    // As PowerShell 5 writes with >.
    if bytes.starts_with(&[0xff, 0xfe]) {
        return Err(io::Error::other("this is UTF-16; save it as UTF-8"));
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// Does one thing to every item, several at a time, and keeps their order.
fn at_once<T: Sync, R: Send>(items: &[T], work: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let next = AtomicUsize::new(0);
    let done = Mutex::new(Vec::with_capacity(items.len()));
    std::thread::scope(|scope| {
        for _ in 0..AT_ONCE.min(items.len()) {
            scope.spawn(|| {
                while let Some((index, item)) = {
                    let index = next.fetch_add(1, Ordering::Relaxed);
                    items.get(index).map(|item| (index, item))
                } {
                    let result = work(item);
                    done.lock().unwrap().push((index, result));
                }
            });
        }
    });
    let mut done = done.into_inner().unwrap();
    done.sort_by_key(|(index, _)| *index);
    done.into_iter().map(|(_, result)| result).collect()
}

/// Visits each server once, however many names lead to it.
fn visit(names: &[String], targets: &[Result<Target, String>], timeout: Duration) -> Vec<Report> {
    let mut places: Vec<(&str, u16)> = Vec::new();
    for target in targets.iter().flatten().filter(|t| t.via.is_none()) {
        if !places.contains(&(&target.host, target.port)) {
            places.push((&target.host, target.port));
        }
    }
    let found = at_once(&places, |(host, port)| probe::probe(host, *port, timeout));
    let offers: HashMap<_, _> = places.into_iter().zip(found).collect();
    let report = |target: &Target| match (target.via, offers.get(&(&*target.host, target.port))) {
        (Some(via), _) => Report::failed(
            target,
            format!("Reached through {via}. Run sshlift from a machine next to it."),
        ),
        (None, Some(Ok(offer))) => Report::from_offer(target, offer),
        (None, Some(Err(why))) => Report::failed(target, why.clone()),
        (None, None) => Report::failed(target, "the check itself failed".into()),
    };
    let both = names.iter().zip(targets);
    both.map(|(name, target)| match target {
        Ok(target) => report(target),
        Err(why) => Report::failed(&Target::plain(name, name), why.clone()),
    })
    .collect()
}

fn show_demo() -> io::Result<u8> {
    let mut out = io::stdout().lock();
    writeln!(out, "DEMO: these servers are made up.\n")?;
    report::print(&demo::reports(), false, &mut out)?;
    Ok(0)
}

fn exit_code(reports: &[Report]) -> u8 {
    // The worst one counts.
    match reports.iter().map(|r| r.status).min() {
        Some(Status::NotProtected | Status::ServerOnly) => 1,
        Some(Status::Unknown) => 2,
        _ => 0,
    }
}
