//! Turns what you type into a host and port, using your own `ssh` so that
//! names from your SSH settings work the same way they do there.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// As you wrote it.
    pub name: String,
    pub host: String,
    pub port: u16,
    /// Your client's key exchange list for this host, in order.
    pub client_kex: Vec<String>,
    /// Why it cannot be reached directly.
    pub via: Option<&'static str>,
}

impl Target {
    /// The text as it stands: a host, on the usual port.
    pub fn plain(name: &str, host: &str) -> Self {
        Self {
            name: name.into(),
            host: host.into(),
            port: 22,
            client_kex: Vec::new(),
            via: None,
        }
    }
}

/// `host`, `user@host`, `host:port` or `[v6]:port`. Anything that could be
/// taken for an option or a command is refused.
pub fn parse(text: &str) -> Result<(String, Option<u16>), String> {
    let allowed = |c: char| c.is_ascii_alphanumeric() || "._-@:[]%".contains(c);
    if text.is_empty() || text.starts_with('-') || !text.chars().all(allowed) {
        return Err(format!("{text:?} is not a host name"));
    }
    let (user, place) = match text.rsplit_once('@') {
        Some((user, place)) => (Some(user), place),
        None => (None, text),
    };
    let (host, port) = if let Some(rest) = place.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .ok_or_else(|| format!("{text:?} is missing a ]"))?;
        match after.strip_prefix(':') {
            None if !after.is_empty() => {
                return Err(format!(
                    "{text:?} has something other than :port after the ]"
                ));
            }
            port => (host, port),
        }
    } else {
        match place.split_once(':') {
            // More than one colon is a bare IPv6 address.
            Some((host, port)) if !port.contains(':') => (host, Some(port)),
            _ => (place, None),
        }
    };
    let port = port
        .map(|p| p.parse::<u16>().ok().filter(|p| *p != 0))
        .map(|p| p.ok_or_else(|| format!("{text:?} has a port that is not 1 to 65535")))
        .transpose()?;
    if host.is_empty() || host.starts_with('-') {
        return Err(format!("{text:?} has no host name"));
    }
    let host = match user {
        Some(user) => format!("{user}@{host}"),
        None => host.into(),
    };
    Ok((host, port))
}

/// Asks `ssh -G` how it would connect. Without `ssh`, or when your settings
/// run commands to decide, the text is taken as it stands.
pub fn resolve(text: &str, use_ssh: bool) -> Result<Target, String> {
    let (host, port) = parse(text)?;
    let plain = host.rsplit_once('@').map_or(host.as_str(), |(_, h)| h);
    let mut target = Target::plain(text, plain);
    target.port = port.unwrap_or(22);
    if !use_ssh {
        return Ok(target);
    }
    let mut command = Command::new("ssh");
    command.arg("-G");
    if let Some(port) = port {
        command.args(["-p", &port.to_string()]);
    }
    let Some(settings) = output(command.arg("--").arg(&host)) else {
        return Ok(target);
    };
    apply(&mut target, &settings);
    Ok(target)
}

fn apply(target: &mut Target, settings: &str) {
    for line in settings.lines() {
        let Some((key, value)) = line.split_once(' ') else {
            continue;
        };
        match key {
            "hostname" => target.host = value.into(),
            "port" => target.port = value.parse().unwrap_or(target.port),
            "kexalgorithms" => {
                target.client_kex = value.split(',').map(String::from).collect();
            }
            "proxyjump" if value != "none" => target.via = Some("a jump host"),
            "proxycommand" if value != "none" => target.via = Some("a proxy command"),
            _ => {}
        }
    }
}

/// Standard output of a command that succeeded.
pub fn output(command: &mut Command) -> Option<String> {
    let done = command.stdin(Stdio::null()).output().ok()?;
    done.status
        .success()
        .then(|| String::from_utf8_lossy(&done.stdout).into_owned())
}

pub fn user_config() -> Option<PathBuf> {
    let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })?;
    Some(PathBuf::from(home).join(".ssh").join("config"))
}

/// The host names written out in your SSH settings (patterns such as `*` are
/// not servers), and whether any of it runs a command to decide things.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Config {
    pub hosts: Vec<String>,
    pub runs_commands: bool,
}

pub fn read_config(path: &Path) -> Config {
    let mut config = Config::default();
    read_into(path, 0, &mut config);
    config
}

fn read_into(path: &Path, depth: u8, config: &mut Config) {
    // Includes may loop.
    let Ok(text) = std::fs::read_to_string(path) else {
        return;
    };
    for line in text.lines() {
        let line = line.trim();
        let split = line.split_once(|c: char| c.is_whitespace() || c == '=');
        let Some((key, value)) = split else {
            continue;
        };
        let value = value.trim_start_matches(|c: char| c.is_whitespace() || c == '=');
        let words = value.split_whitespace().map(|w| w.trim_matches('"'));
        match key.to_ascii_lowercase().as_str() {
            "host" => {
                for word in words {
                    let is_pattern = word.contains(['*', '?', '!']);
                    if !is_pattern && !config.hosts.iter().any(|h| h == word) {
                        config.hosts.push(word.into());
                    }
                }
            }
            "match" if value.to_ascii_lowercase().contains("exec") => config.runs_commands = true,
            "include" if depth < 4 => {
                for word in words {
                    for file in included(path, word) {
                        read_into(&file, depth + 1, config);
                    }
                }
            }
            _ => {}
        }
    }
}

/// Relative paths are inside the settings folder. `*` is allowed in the file
/// name only, which is how it is normally written.
fn included(from: &Path, pattern: &str) -> Vec<PathBuf> {
    let Some(folder) = from.parent() else {
        return Vec::new();
    };
    let path = match pattern.strip_prefix("~/") {
        Some(rest) => folder.parent().unwrap_or(folder).join(rest),
        None => folder.join(pattern),
    };
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let Some((start, end)) = name.split_once('*') else {
        return vec![path];
    };
    let Some(entries) = path.parent().and_then(|p| std::fs::read_dir(p).ok()) else {
        return Vec::new();
    };
    let mut found: Vec<_> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            name.len() >= start.len() + end.len() && name.starts_with(start) && name.ends_with(end)
        })
        .collect();
    found.sort();
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets() {
        for (text, host, port) in [
            ("example.com", "example.com", None),
            ("me@box:2222", "me@box", Some(2222)),
            ("192.168.0.9:22", "192.168.0.9", Some(22)),
            ("[::1]:2200", "::1", Some(2200)),
            ("fe80::1%eth0", "fe80::1%eth0", None),
        ] {
            assert_eq!(parse(text), Ok((host.into(), port)), "{text}");
        }
    }

    #[test]
    fn nothing_that_could_be_an_option_or_a_command() {
        for text in [
            "",
            "-oProxyCommand=calc",
            "me@-oX",
            "a b",
            "a;rm",
            "$(id)",
            "a|b",
            "h:0",
            "h:70000",
            "[::1",
            "[::1]22",
            ":22",
        ] {
            assert!(parse(text).is_err(), "{text:?}");
        }
    }

    #[test]
    fn settings_from_ssh() {
        let mut target = resolve("box", false).unwrap();
        apply(
            &mut target,
            "hostname 10.0.0.5\nport 2200\nproxyjump bastion\nkexalgorithms a,b\n",
        );
        assert_eq!((target.host.as_str(), target.port), ("10.0.0.5", 2200));
        assert_eq!(target.client_kex, ["a", "b"]);
        assert_eq!(target.via, Some("a jump host"));
    }

    #[test]
    fn hosts_in_the_settings_file() {
        let folder = std::env::temp_dir().join(format!("sshlift-config-{}", std::process::id()));
        std::fs::create_dir_all(folder.join("more")).unwrap();
        std::fs::write(
            folder.join("config"),
            "# Host no\nInclude more/*.conf config\nHost web db *.lan !x\n  HostName 1.2.3.4\nHost=\"nas\"\nHost *\n",
        )
        .unwrap();
        std::fs::write(
            folder.join("more/a.conf"),
            "host jump\nMatch exec \"true\"\n",
        )
        .unwrap();
        let config = read_config(&folder.join("config"));
        std::fs::remove_dir_all(&folder).unwrap();
        assert_eq!(config.hosts, ["jump", "web", "db", "nas"]);
        assert!(config.runs_commands);
    }
}
