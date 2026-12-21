//! Command line. Exit codes: 0 every server is protected, 1 failure, 2 invalid
//! usage, 3 a server could not be checked or is not one `fix` can change, 4 a
//! server is not protected, 5 somebody has to look at it.

use std::collections::HashMap;
use std::io::{self, Write};
use std::process::{Command, ExitCode};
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
    #[arg(value_name = "SERVER", required_unless_present = "mine")]
    servers: Vec<String>,
    /// Also check every server named in your SSH settings
    #[arg(long)]
    mine: bool,
    /// Seconds to wait for each server
    #[arg(long, default_value_t = 10, value_parser = clap::value_parser!(u64).range(1..=120))]
    timeout: u64,
    /// List every key exchange each server offers
    #[arg(long, short)]
    verbose: bool,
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
            ExitCode::from(1)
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
        Stop::Blocked(_) => (3, "not possible here"),
        Stop::Failed(_) => (1, "error"),
        Stop::NeedsYou(_) => (5, "NEEDS YOU"),
    };
    let _ = writeln!(io::stderr(), "{word}: {}", stop.text());
    code
}

#[cfg(not(target_os = "linux"))]
fn on_this_server(_: &Action) -> u8 {
    eprintln!("not possible here: run this on the Linux server itself");
    3
}

fn check(args: &CheckArgs) -> io::Result<u8> {
    let config = target::user_config()
        .map(|path| target::read_config(&path))
        .unwrap_or_default();
    let mut names = args.servers.clone();
    if args.mine {
        for host in &config.hosts {
            if !names.contains(host) {
                names.push(host.clone());
            }
        }
    }
    if names.is_empty() {
        eprintln!("error: your SSH settings name no servers; give one instead");
        return Ok(2);
    }

    // `ssh -G` runs any `Match exec` commands, which a check should not do.
    let mut use_ssh = !config.runs_commands;
    if !use_ssh {
        eprintln!(
            "note: your SSH settings run commands, so they are not read through ssh. \
             Give real host names."
        );
    }
    if use_ssh && target::output(Command::new("ssh").args(["-Q", "kex"])).is_none() {
        eprintln!("note: no ssh command here, so what you would get is not shown.");
        use_ssh = false;
    }

    let mut targets = Vec::new();
    for name in &names {
        match target::resolve(name, use_ssh) {
            Ok(target) => targets.push(Ok(target)),
            Err(why) if args.servers.contains(name) => {
                eprintln!("error: {why}");
                return Ok(2);
            }
            // One odd name in the settings must not hide all the others.
            Err(why) => targets.push(Err(Report::failed(&Target::plain(name, name), why))),
        }
    }
    let reports = visit(&targets, Duration::from_secs(args.timeout));
    let mut out = io::stdout().lock();
    if args.json {
        writeln!(
            out,
            "{}",
            json!({ "schema_version": 1, "servers": reports })
        )?;
    } else {
        report::print(&reports, args.verbose, &mut out)?;
    }
    Ok(exit_code(&reports))
}

/// Visits each server once, however many names lead to it.
fn visit(targets: &[Result<Target, Report>], timeout: Duration) -> Vec<Report> {
    let mut places: Vec<(&str, u16)> = Vec::new();
    for target in targets.iter().flatten().filter(|t| t.via.is_none()) {
        if !places.contains(&(&target.host, target.port)) {
            places.push((&target.host, target.port));
        }
    }
    let mut offers = HashMap::new();
    for group in places.chunks(AT_ONCE) {
        std::thread::scope(|scope| {
            let one = |(host, port)| scope.spawn(move || probe::probe(host, port, timeout));
            let running: Vec<_> = group.iter().copied().map(one).collect();
            for (thread, place) in running.into_iter().zip(group) {
                let offer = thread.join();
                offers.insert(
                    *place,
                    offer.unwrap_or_else(|_| Err("the check itself failed".into())),
                );
            }
        });
    }
    let report = |target: &Target| match (target.via, offers.get(&(&*target.host, target.port))) {
        (Some(via), _) => Report::failed(
            target,
            format!("Reached through {via}. Run sshlift from a machine next to it."),
        ),
        (None, Some(Ok(offer))) => Report::from_offer(target, offer),
        (None, Some(Err(why))) => Report::failed(target, why.clone()),
        (None, None) => Report::failed(target, "the check itself failed".into()),
    };
    targets
        .iter()
        .map(|target| target.as_ref().map_or_else(Report::clone, report))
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
        Some(Status::NotProtected) => 4,
        Some(Status::Unknown) => 3,
        _ => 0,
    }
}
