//! Command line. Exit codes: 0 every server is protected, 1 failure, 2 invalid
//! usage, 3 a server could not be checked, 4 a server is not protected.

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
    about = "Shows whether SSH servers use post-quantum key exchange.",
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
            Ok(target) => targets.push(target),
            Err(why) => {
                eprintln!("error: {why}");
                return Ok(2);
            }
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

fn visit(targets: &[Target], timeout: Duration) -> Vec<Report> {
    let one = |target: &Target| {
        if let Some(via) = target.via {
            let why = format!("Reached through {via}. Run sshlift from a machine next to it.");
            return Report::failed(target, why);
        }
        match probe::probe(&target.host, target.port, timeout) {
            Ok(offer) => Report::from_offer(target, &offer),
            Err(why) => Report::failed(target, why),
        }
    };
    let mut reports = Vec::new();
    for group in targets.chunks(AT_ONCE) {
        std::thread::scope(|scope| {
            let running: Vec<_> = group.iter().map(|t| scope.spawn(move || one(t))).collect();
            for (thread, target) in running.into_iter().zip(group) {
                let report = thread.join();
                reports.push(
                    report.unwrap_or_else(|_| {
                        Report::failed(target, "the check itself failed".into())
                    }),
                );
            }
        });
    }
    reports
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
