//! What a visit found, as text or JSON.

use std::io::{self, Write};

use serde::Serialize;

use crate::kex;
use crate::probe::Offer;
use crate::target::Target;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    NotProtected,
    /// The server can, but your own ssh would pick an older method.
    ServerOnly,
    Unknown,
    Protected,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub name: String,
    pub host: String,
    pub port: u16,
    pub status: Status,
    pub banner: Option<String>,
    /// Post-quantum key exchanges the server offers.
    pub offers: Vec<String>,
    pub all_offered: Vec<String>,
    /// What your own ssh would end up using.
    pub yours: Option<String>,
    pub yours_is_protected: Option<bool>,
    pub pq_host_key: bool,
    /// Weak spots that have nothing to do with quantum computers.
    pub weaknesses: Vec<String>,
    pub notes: Vec<String>,
}

impl Report {
    pub fn failed(target: &Target, why: String) -> Self {
        Self {
            name: target.name.clone(),
            host: target.host.clone(),
            port: target.port,
            status: Status::Unknown,
            banner: None,
            offers: Vec::new(),
            all_offered: Vec::new(),
            yours: None,
            yours_is_protected: None,
            pq_host_key: false,
            weaknesses: Vec::new(),
            notes: vec![why],
        }
    }

    pub fn from_offer(target: &Target, offer: &Offer) -> Self {
        let mut report = Self::failed(target, String::new());
        report.notes.clear();
        report.all_offered = offer.kex.clone();
        report.all_offered.retain(|name| !kex::is_marker(name));
        report.offers = report.all_offered.clone();
        report.offers.retain(|name| kex::is_hybrid(name));
        report.pq_host_key = kex::has_pq_signature(&offer.host_keys);
        report.weaknesses = kex::weaknesses(offer);
        report.banner = Some(offer.banner.clone());
        report.yours = kex::negotiate(&target.client_kex, &offer.kex).map(String::from);
        report.yours_is_protected = report.yours.as_deref().map(kex::is_hybrid);
        if report.offers.is_empty() {
            report.status = Status::NotProtected;
            report.notes.push(kex::advice(&offer.banner).into());
        } else {
            report.status = Status::Protected;
            if report.yours_is_protected == Some(false) {
                report.status = Status::ServerOnly;
                let both = kex::in_common(&target.client_kex, &offer.kex);
                report.notes.push(both.map_or_else(
                    || {
                        "The server can do it, but your own ssh cannot. Update it, or look at \
                         KexAlgorithms in your SSH settings."
                            .into()
                    },
                    |name| {
                        format!(
                            "The server can do it and so can your own ssh, but yours prefers an \
                             older method. Put this line at the top of your SSH settings, \
                             ~/.ssh/config:\nKexAlgorithms ^{name}"
                        )
                    },
                ));
            } else if !target.client_kex.is_empty() && report.yours.is_none() {
                report
                    .notes
                    .push("Your own ssh shares no key exchange with this server.".into());
            }
        }
        report
    }
}

pub fn print(reports: &[Report], verbose: bool, out: &mut impl Write) -> io::Result<()> {
    let width = reports
        .iter()
        .map(|r| r.name.len())
        .max()
        .unwrap_or(0)
        .min(32);
    for report in reports {
        let (word, color) = match report.status {
            Status::Protected => ("PROTECTED", "32"),
            Status::ServerOnly => ("SERVER ONLY", "31"),
            Status::NotProtected => ("NOT PROTECTED", "31"),
            Status::Unknown => ("NOT CHECKED", "33"),
        };
        let word = paint(&format!("{word:<13}"), color);
        let software = report.banner.as_deref().map_or("", software);
        writeln!(out, "{:<width$}  {word}  {software}", report.name)?;
        if !report.offers.is_empty() {
            writeln!(out, "    offers   {}", report.offers.join(", "))?;
        }
        if let Some(yours) = &report.yours {
            writeln!(out, "    you get  {yours}")?;
        }
        if verbose && !report.all_offered.is_empty() {
            writeln!(out, "    all      {}", report.all_offered.join(", "))?;
        }
        for note in report.notes.iter().chain(&report.weaknesses) {
            for line in note.lines().flat_map(|part| wrap(part, 84)) {
                writeln!(out, "    {line}")?;
            }
        }
    }
    if reports.len() > 1 {
        let count = |status| reports.iter().filter(|r| r.status == status).count();
        let mut parts = vec![format!("{} protected", count(Status::Protected))];
        if count(Status::ServerOnly) > 0 {
            parts.push(format!("{} on the server only", count(Status::ServerOnly)));
        }
        parts.push(format!("{} not protected", count(Status::NotProtected)));
        parts.push(format!("{} not checked", count(Status::Unknown)));
        writeln!(out, "\n{}", parts.join(", "))?;
    }
    let mut protected = reports.iter().filter(|r| r.status == Status::Protected);
    if let Some(first) = protected.next() {
        let unsure = first.yours.is_none() || protected.any(|r| r.yours.is_none());
        writeln!(
            out,
            "\nProtected means recorded traffic cannot be decrypted later by a quantum computer{}",
            if unsure {
                ",\nwhen your ssh uses one of these too."
            } else {
                "."
            }
        )?;
    }
    Ok(())
}

/// Breaks at spaces, so that a long note does not split words in a terminal.
fn wrap(text: &str, width: usize) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    for word in text.split_whitespace() {
        match lines.last_mut() {
            Some(line) if line.len() + 1 + word.len() <= width => {
                line.push(' ');
                line.push_str(word);
            }
            _ => lines.push(word.into()),
        }
    }
    lines
}

/// `SSH-2.0-OpenSSH_9.6p1 Ubuntu-3` is shown as `OpenSSH_9.6p1 Ubuntu-3`.
fn software(banner: &str) -> &str {
    banner.splitn(3, '-').nth(2).unwrap_or(banner)
}

/// Color is extra; the words say everything. https://no-color.org
fn paint(text: &str, color: &str) -> String {
    use std::io::IsTerminal;
    if std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty()) || !io::stdout().is_terminal() {
        return text.into();
    }
    format!("\x1b[1;{color}m{text}\x1b[0m")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_only_when_your_own_ssh_uses_it() {
        let list = |names: &str| names.split(',').map(String::from).collect::<Vec<_>>();
        let offer = Offer {
            banner: "SSH-2.0-OpenSSH_9.6".into(),
            kex: list("sntrup761x25519-sha512@openssh.com,curve25519-sha256"),
            host_keys: Vec::new(),
            ciphers: Vec::new(),
            macs: Vec::new(),
        };
        for (yours, status, note) in [
            ("", Status::Protected, ""),
            (
                "sntrup761x25519-sha512@openssh.com,curve25519-sha256",
                Status::Protected,
                "",
            ),
            // As the ssh of Ubuntu 22.04 does.
            (
                "curve25519-sha256,sntrup761x25519-sha512@openssh.com",
                Status::ServerOnly,
                "KexAlgorithms ^sntrup761x25519-sha512@openssh.com",
            ),
            ("curve25519-sha256", Status::ServerOnly, "yours cannot"),
            ("none-shared", Status::Protected, "shares no"),
        ] {
            let mut target = Target::plain("x", "x");
            target.client_kex = list(yours);
            target.client_kex.retain(|name| !name.is_empty());
            let report = Report::from_offer(&target, &offer);
            assert_eq!(report.status, status, "{yours}");
            let notes = report
                .notes
                .concat()
                .replace("your own ssh cannot", "yours cannot");
            assert!(notes.contains(note), "{notes}");
        }
    }

    #[test]
    fn long_notes_break_between_words() {
        assert_eq!(super::wrap("aaa bbb ccc", 7), ["aaa bbb", "ccc"]);
        assert_eq!(
            super::wrap("a-word-too-long-to-fit b", 5),
            ["a-word-too-long-to-fit", "b"]
        );
        assert!(super::wrap("", 5).is_empty());
    }
}
