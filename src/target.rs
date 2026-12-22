//! Turns what you type into a host and port, using your own `ssh` so that
//! names from your SSH settings work the same way they do there.

use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

use crate::plan;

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

/// The settings for everybody on this computer, which ssh reads as well.
pub fn system_config() -> Option<PathBuf> {
    if cfg!(windows) {
        let data = std::env::var_os("ProgramData")?;
        return Some(PathBuf::from(data).join("ssh").join("ssh_config"));
    }
    Some("/etc/ssh/ssh_config".into())
}

/// The host names written out in your SSH settings (patterns such as `*` are
/// not servers), and whether any of it runs a command to decide things.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Config {
    pub hosts: Vec<String>,
    /// Also set when some of it cannot be read here, because then nobody knows.
    pub runs_commands: bool,
}

/// Follows `Include` the way ssh does: a relative path starts in the folder of
/// the first file, also when an included file names it.
pub fn read_config(path: &Path) -> Config {
    let mut config = Config::default();
    let folder = path.parent().unwrap_or(Path::new(""));
    let mut seen = Vec::new();
    read_into(path, folder, &mut seen, &mut config);
    config
}

fn read_into(path: &Path, folder: &Path, seen: &mut Vec<PathBuf>, config: &mut Config) {
    // Includes may loop.
    if seen.iter().any(|p| p == path) {
        return;
    }
    seen.push(path.into());
    let text = match std::fs::read(path) {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(error) => {
            config.runs_commands |= error.kind() != std::io::ErrorKind::NotFound;
            return;
        }
    };
    for line in text.lines() {
        let line = line.trim();
        let split = line.split_once(|c: char| c.is_whitespace() || c == '=');
        let Some((key, value)) = split else {
            continue;
        };
        let value = value.trim_start_matches(|c: char| c.is_whitespace() || c == '=');
        match key.trim_matches('"').to_ascii_lowercase().as_str() {
            "host" => {
                for word in words(value) {
                    let is_pattern = word.contains(['*', '?', '!']);
                    if !is_pattern && !config.hosts.contains(&word) {
                        config.hosts.push(word);
                    }
                }
            }
            "match" if value.to_ascii_lowercase().contains("exec") => config.runs_commands = true,
            "include" => {
                for word in words(value) {
                    match included(folder, &word) {
                        Some(files) => {
                            for file in files {
                                read_into(&file, folder, seen, config);
                            }
                        }
                        None => config.runs_commands = true,
                    }
                }
            }
            _ => {}
        }
    }
}

/// Splits at spaces, but not inside quotes. A comment ends the line.
fn words(value: &str) -> Vec<String> {
    let mut found = Vec::new();
    for (index, part) in value.split('"').enumerate() {
        if index % 2 == 1 {
            found.push(part.to_string());
            continue;
        }
        for word in part.split_whitespace() {
            if word.starts_with('#') {
                return found;
            }
            found.push(word.into());
        }
    }
    found
}

/// The files that a name with `*` and `?` stands for, in any part of it.
/// `None` when it is written in a way that is not understood here.
fn included(folder: &Path, pattern: &str) -> Option<Vec<PathBuf>> {
    // Sets of characters, variables, and the folders of other people.
    let path = match pattern.strip_prefix("~/") {
        Some(rest) => folder.parent().unwrap_or(folder).join(rest),
        None if pattern.starts_with('~') => return None,
        None => folder.join(pattern),
    };
    if pattern.contains(['[', '$', '%', '{']) {
        return None;
    }
    let mut found = vec![PathBuf::new()];
    for part in path.components() {
        let name = part.as_os_str().to_string_lossy();
        if !name.contains(['*', '?']) || matches!(part, Component::Prefix(_)) {
            for path in &mut found {
                path.push(part);
            }
            continue;
        }
        let mut next = Vec::new();
        for folder in found {
            // As in ssh, a folder that is not there has no files.
            for entry in std::fs::read_dir(folder).into_iter().flatten().flatten() {
                if plan::fits(&name, &entry.file_name().to_string_lossy()) {
                    next.push(entry.path());
                }
            }
        }
        next.sort();
        found = next;
    }
    found.retain(|path| !path.is_dir());
    Some(found)
}

/// Server names from a list: one on each line, `#` starts a comment.
pub fn read_list(text: &str) -> Vec<String> {
    let text = text.trim_start_matches('\u{feff}');
    let lines = text.lines().map(|line| {
        let line = line.split('#').next().unwrap_or("");
        line.trim().to_string()
    });
    lines.filter(|line| !line.is_empty()).collect()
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

    /// A `.ssh` folder with these files, read from its `config`.
    fn config_of(tag: &str, files: &[(&str, &[u8])]) -> Config {
        let home = std::env::temp_dir().join(format!("sshlift-{tag}-{}", std::process::id()));
        for (name, text) in files {
            let path = home.join(".ssh").join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        let config = read_config(&home.join(".ssh/config"));
        std::fs::remove_dir_all(&home).unwrap();
        config
    }

    #[test]
    fn hosts_in_the_settings_file() {
        let config = config_of(
            "hosts",
            &[
                (
                    "config",
                    b"# Host no\nInclude more/*.conf config\nHost web db *.lan !x # old\n\
                      \x20 HostName 1.2.3.4\nHost=\"nas\"\nHost *\n",
                ),
                ("more/a.conf", b"host jump\nInclude b.conf\n"),
                // Relative to .ssh, and not to the file that names it.
                ("b.conf", b"Host right\n"),
                ("more/b.txt", b"Host wrong\n"),
            ],
        );
        assert_eq!(config.hosts, ["jump", "right", "web", "db", "nas"]);
        assert!(!config.runs_commands);
    }

    #[test]
    fn commands_are_found_wherever_they_hide() {
        let exec: &[u8] = b"Match exec \"true\"\n";
        for (tag, include, file) in [
            ("star", "Include work/*/config", "work/one/config"),
            ("question", "Include conf?", "conf1"),
            ("quotes", "Include \"my files/a\"", "my files/a"),
            ("home", "Include ~/.ssh/x", "x"),
        ] {
            let config = config_of(tag, &[("config", include.as_bytes()), (file, exec)]);
            assert!(config.runs_commands, "{include}");
        }
        // Not UTF-8, which ssh does not mind.
        let config = config_of("bytes", &[("config", b"# caf\xe9\nMatch exec true\n")]);
        assert!(config.runs_commands);
        // Nobody knows what these are, so it must not be called safe.
        for (tag, include) in [("set", "Include conf[12]"), ("var", "Include ${HOME}/x")] {
            assert!(
                config_of(tag, &[("config", include.as_bytes())]).runs_commands,
                "{include}"
            );
        }
        assert!(!config_of("none", &[("config", b"Include gone/*.conf gone\n")]).runs_commands);
    }

    #[test]
    fn lists() {
        assert_eq!(
            read_list("\u{feff}web\r\n# all of these\n\n  me@db:2222  # old\n"),
            ["web", "me@db:2222"]
        );
    }
}
