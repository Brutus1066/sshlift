//! Reads what a server offers. An SSH server sends its version line and its
//! list of algorithms in clear text before anyone logs in (RFC 4253), so this
//! needs no account, no key and no cryptography.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

/// What we call ourselves. It appears in the server's log.
const IDENTIFICATION: &str = concat!("SSH-2.0-SSHLift_", env!("CARGO_PKG_VERSION"), "\r\n");
/// RFC 4253 lets a server talk before its version line.
const MAX_LINES: usize = 50;
const MAX_LINE: usize = 1024;
const MAX_PACKET: u32 = 256 * 1024;
const MSG_KEXINIT: u8 = 20;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offer {
    /// Such as `SSH-2.0-OpenSSH_10.0p2 Debian-7`, cleaned.
    pub banner: String,
    pub kex: Vec<String>,
    pub host_keys: Vec<String>,
    /// Both directions together.
    pub ciphers: Vec<String>,
    pub macs: Vec<String>,
}

/// Connects, reads the offer and hangs up. `timeout` covers the whole visit.
pub fn probe(host: &str, port: u16, timeout: Duration) -> Result<Offer, String> {
    let deadline = Instant::now() + timeout;
    let addresses: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|_| "no such host".to_string())?
        .collect();
    let mut last = "no such host".to_string();
    for (index, address) in addresses.iter().enumerate() {
        // A dead first address, often IPv6, must leave time for the others.
        let share = remaining(deadline)? / (addresses.len() - index) as u32;
        match TcpStream::connect_timeout(address, share) {
            Ok(stream) => return converse(stream, deadline),
            Err(error) => last = explain(&error),
        }
    }
    Err(last)
}

fn converse(mut stream: TcpStream, deadline: Instant) -> Result<Offer, String> {
    stream
        .set_write_timeout(Some(remaining(deadline)?))
        .and_then(|()| stream.write_all(IDENTIFICATION.as_bytes()))
        .map_err(|e| explain(&e))?;
    read_offer(&mut Timed { stream, deadline }).map_err(|e| match e.kind() {
        io::ErrorKind::InvalidData => e.to_string(),
        _ => explain(&e),
    })
}

/// A read timeout that a server sending one byte at a time cannot stretch.
struct Timed {
    stream: TcpStream,
    deadline: Instant,
}

impl Read for Timed {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let left =
            remaining(self.deadline).map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?;
        self.stream.set_read_timeout(Some(left))?;
        self.stream.read(buffer)
    }
}

fn remaining(deadline: Instant) -> Result<Duration, String> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or_else(|| "no answer in time".into())
}

fn explain(error: &io::Error) -> String {
    use io::ErrorKind as Kind;
    match error.kind() {
        Kind::ConnectionRefused => "nothing is listening on that port".into(),
        Kind::TimedOut | Kind::WouldBlock => "no answer in time".into(),
        Kind::UnexpectedEof | Kind::ConnectionReset | Kind::ConnectionAborted => {
            "the server hung up before saying what it supports".into()
        }
        Kind::NetworkUnreachable | Kind::HostUnreachable => "unreachable from here".into(),
        _ => error.to_string(),
    }
}

fn bad(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why.to_string())
}

/// The version line, then the first packet.
pub fn read_offer(from: &mut impl Read) -> io::Result<Offer> {
    let banner = version_line(from)?;
    if !(banner.starts_with("SSH-2.0-") || banner.starts_with("SSH-1.99-")) {
        return Err(bad("this server only speaks the old SSH 1 protocol"));
    }
    let mut length = [0; 4];
    from.read_exact(&mut length)?;
    let length = u32::from_be_bytes(length);
    if !(2..=MAX_PACKET).contains(&length) {
        return Err(bad("that is not an SSH packet"));
    }
    let mut packet = vec![0; length as usize];
    from.read_exact(&mut packet)?;
    let padding = usize::from(packet[0]);
    let end = packet
        .len()
        .checked_sub(padding)
        .filter(|end| *end > 1)
        .ok_or_else(|| bad("that is not an SSH packet"))?;
    let mut payload = &packet[1..end];
    let cut = || bad("the server's list of algorithms is cut short");
    let (&kind, rest) = payload.split_first().ok_or_else(cut)?;
    if kind != MSG_KEXINIT {
        return Err(bad("the server did not send its list of algorithms"));
    }
    // A random cookie, then the lists.
    payload = rest.get(16..).ok_or_else(cut)?;
    let mut next = || name_list(&mut payload).ok_or_else(cut);
    let (kex, host_keys) = (next()?, next()?);
    // One list for each direction.
    let ciphers = [next()?, next()?].concat();
    let macs = [next()?, next()?].concat();
    Ok(Offer {
        banner,
        kex,
        host_keys,
        ciphers,
        macs,
    })
}

fn version_line(from: &mut impl Read) -> io::Result<String> {
    let mut turned_away = false;
    for number in 0..MAX_LINES {
        let mut line = Vec::new();
        loop {
            // One byte at a time, so that nothing of the packet is taken.
            let mut byte = [0];
            from.read_exact(&mut byte).map_err(|error| {
                // Something else answered and left, such as a web server.
                let spoke = number > 0 || !line.is_empty();
                match error.kind() {
                    io::ErrorKind::UnexpectedEof if turned_away => bad(
                        "the server is turning visitors away for now, because it had too many. \
                         Try again later",
                    ),
                    io::ErrorKind::UnexpectedEof if spoke => bad("this is not an SSH server"),
                    _ => error,
                }
            })?;
            match byte[0] {
                b'\n' => break,
                _ if line.len() >= MAX_LINE => return Err(bad("this is not an SSH server")),
                other => line.push(other),
            }
        }
        if line.starts_with(b"SSH-") {
            return Ok(printable(&line, 255));
        }
        // What OpenSSH says instead of its version when it is busy or cross.
        turned_away |= line.starts_with(b"Exceeded MaxStartups")
            || line.starts_with(b"Not allowed at this time");
    }
    Err(bad("this is not an SSH server"))
}

/// A length, then names separated by commas.
fn name_list(from: &mut &[u8]) -> Option<Vec<String>> {
    let length = u32::from_be_bytes(from.get(..4)?.try_into().ok()?) as usize;
    let bytes = from.get(4..4usize.checked_add(length)?)?;
    *from = &from[4 + length..];
    Some(
        bytes
            .split(|b| *b == b',')
            .filter(|name| !name.is_empty())
            .take(200)
            .map(|name| printable(name, 64))
            .collect(),
    )
}

/// Remote text goes to a terminal, so only plain printable ASCII survives.
fn printable(bytes: &[u8], max: usize) -> String {
    bytes
        .iter()
        .take(max)
        .filter(|b| (b' '..=b'~').contains(b))
        .map(|b| char::from(*b))
        .collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// What a server sends: its version line and a KEXINIT packet.
    pub fn greeting(banner: &str, kex: &str, host_keys: &str) -> Vec<u8> {
        let mut payload = vec![MSG_KEXINIT];
        payload.extend([7; 16]);
        for list in [
            kex, host_keys, "aes", "aes", "mac", "mac", "none", "none", "", "",
        ] {
            payload.extend((list.len() as u32).to_be_bytes());
            payload.extend(list.as_bytes());
        }
        payload.extend([0; 5]);
        let padding = 8;
        let mut out = format!("{banner}\r\n").into_bytes();
        out.extend(((payload.len() + padding + 1) as u32).to_be_bytes());
        out.push(padding as u8);
        out.extend(payload);
        out.extend(std::iter::repeat_n(0, padding));
        out
    }

    #[test]
    fn reads_the_lists() {
        let bytes = greeting("SSH-2.0-OpenSSH_10.0", "a,b", "ssh-ed25519");
        let offer = read_offer(&mut bytes.as_slice()).unwrap();
        assert_eq!(offer.banner, "SSH-2.0-OpenSSH_10.0");
        assert_eq!(offer.kex, ["a", "b"]);
        assert_eq!(offer.host_keys, ["ssh-ed25519"]);
        assert_eq!(offer.ciphers, ["aes", "aes"]);
        assert_eq!(offer.macs, ["mac", "mac"]);
    }

    #[test]
    fn talk_before_the_version_line_is_skipped() {
        let mut bytes = b"Welcome!\r\n\r\n".to_vec();
        bytes.extend(greeting("SSH-2.0-x", "a", "b"));
        assert_eq!(read_offer(&mut bytes.as_slice()).unwrap().kex, ["a"]);
    }

    #[test]
    fn a_web_server_is_called_what_it_is() {
        let answer = b"HTTP/1.1 400 Bad Request\r\n\r\n<html>";
        let error = read_offer(&mut answer.as_slice()).unwrap_err();
        assert_eq!(error.to_string(), "this is not an SSH server");
    }

    #[test]
    fn a_busy_server_is_not_called_something_else() {
        for answer in ["Exceeded MaxStartups\r\n", "Not allowed at this time\r\n"] {
            let error = read_offer(&mut answer.as_bytes()).unwrap_err();
            assert!(error.to_string().contains("turning visitors away"));
        }
    }

    #[test]
    fn escape_codes_never_reach_the_terminal() {
        let bytes = greeting("SSH-2.0-\x1b[31mred\x07", "a\x1b]0;x", "b");
        let offer = read_offer(&mut bytes.as_slice()).unwrap();
        let all = format!("{}{}", offer.banner, offer.kex.concat());
        assert!(!all.contains(['\x1b', '\x07']), "{all:?}");
    }

    #[test]
    fn hostile_or_broken_answers_are_errors() {
        let good = greeting("SSH-2.0-x", "a", "b");
        let mut huge = b"SSH-2.0-x\r\n".to_vec();
        huge.extend(u32::MAX.to_be_bytes());
        let mut padded = good.clone();
        padded[15] = 255;
        let cases: Vec<Vec<u8>> = vec![
            Vec::new(),
            b"HTTP/1.1 400 Bad Request\r\n\r\n".to_vec(),
            b"SSH-1.5-old\r\n".to_vec(),
            vec![b'x'; 100_000],
            b"hello\n".repeat(1000),
            huge,
            padded,
        ];
        for case in cases {
            assert!(read_offer(&mut case.as_slice()).is_err());
        }
        // Cut off anywhere, it must fail rather than panic or half-answer.
        for length in 0..good.len() - 8 {
            assert!(read_offer(&mut &good[..length]).is_err(), "{length}");
        }
    }
}
