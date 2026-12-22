//! The program against stand-in servers on this machine.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::{Command, Output};

/// A version line and one KEXINIT packet, as a server sends them.
fn greeting(kex: &str) -> Vec<u8> {
    let mut payload = vec![20];
    payload.extend([0; 16]);
    for list in [
        kex,
        "ssh-ed25519",
        "a",
        "a",
        "m",
        "m",
        "none",
        "none",
        "",
        "",
    ] {
        payload.extend((list.len() as u32).to_be_bytes());
        payload.extend(list.as_bytes());
    }
    payload.extend([0; 5]);
    let mut out = b"SSH-2.0-OpenSSH_9.9 test\r\n".to_vec();
    out.extend(((payload.len() + 9) as u32).to_be_bytes());
    out.push(8);
    out.extend(payload);
    out.extend([0; 8]);
    out
}

/// Answers one visitor and returns its address.
fn server(answer: Vec<u8>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut ours = [0; 64];
        let read = stream.read(&mut ours).unwrap();
        assert!(ours[..read].starts_with(b"SSH-2.0-SSHLift_"));
        stream.write_all(&answer).unwrap();
        // Wait for the visitor to leave first.
        let _ = stream.read(&mut ours);
    });
    address
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sshlift"))
        .args(args)
        // The developer's own SSH settings must not change the results.
        .env("HOME", env!("CARGO_TARGET_TMPDIR"))
        .env("USERPROFILE", env!("CARGO_TARGET_TMPDIR"))
        // Nor may their ssh: an old one would not use what the stand-in offers.
        .env("PATH", "")
        .output()
        .unwrap()
}

fn text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

#[test]
fn protected_and_not_protected() {
    let good = server(greeting("mlkem768x25519-sha256,curve25519-sha256"));
    let output = run(&["check", &good]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(text(&output).contains("PROTECTED"));

    let plain = server(greeting("curve25519-sha256,kex-strict-s-v00@openssh.com"));
    let output = run(&["check", &plain, "-v"]);
    assert_eq!(output.status.code(), Some(1));
    let out = text(&output);
    assert!(out.contains("NOT PROTECTED"), "{out}");
    assert!(!out.contains("kex-strict"), "{out}");
}

#[test]
fn json_and_the_worst_result_wins() {
    let good = server(greeting("sntrup761x25519-sha512"));
    let web = server(b"HTTP/1.1 400 Bad Request\r\n\r\n".to_vec());
    let output = run(&["check", &good, &web, "--json", "--timeout", "5"]);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["schema_version"], 2);
    assert_eq!(value["servers"][0]["status"], "protected");
    assert_eq!(value["servers"][1]["status"], "unknown");
}

/// A home folder with these SSH settings, for `--mine`.
fn run_mine(tag: &str, config: &str) -> Output {
    let home = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(tag);
    std::fs::create_dir_all(home.join(".ssh")).unwrap();
    std::fs::write(home.join(".ssh/config"), config).unwrap();
    Command::new(env!("CARGO_BIN_EXE_sshlift"))
        .args(["check", "--mine", "--json", "--timeout", "5"])
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .output()
        .unwrap()
}

#[test]
fn an_odd_name_in_the_settings_does_not_hide_the_others() {
    let good = server(greeting("mlkem768x25519-sha256"));
    // The Match line keeps ssh out of it: it reads the real home folder.
    let config = format!("Host work/web {good}\nMatch exec \"true\"\n");
    let output = run_mine("odd", &config);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["servers"][0]["name"], "work/web");
    assert_eq!(value["servers"][0]["status"], "unknown");
    assert_eq!(value["servers"][1]["status"], "protected");
}

#[test]
fn one_visit_for_two_names_of_a_server() {
    // The stand-in answers one visitor only, so a second visit would fail.
    let good = server(greeting("mlkem768x25519-sha256"));
    let output = run(&["check", &good, &format!("me@{good}"), "--json"]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["servers"].as_array().unwrap().len(), 2);
}

#[test]
fn servers_from_a_file() {
    let good = server(greeting("mlkem768x25519-sha256"));
    let plain = server(greeting("curve25519-sha256"));
    let file = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("servers.txt");
    let text = format!("# mine\r\n{good}\r\n\r\nme@{plain} # old\r\nodd/name\r\n");
    std::fs::write(&file, text).unwrap();
    let output = run(&["check", "--from", file.to_str().unwrap(), "--json"]);
    // Not protected is worse than not checked.
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let status = |index: usize| value["servers"][index]["status"].clone();
    assert_eq!(status(0), "protected");
    assert_eq!(status(1), "not_protected");
    assert_eq!(status(2), "unknown");
}

#[test]
fn more_servers_than_visits_at_a_time_stay_in_order() {
    let names: Vec<String> = (0..40)
        .map(|n| {
            let kex = ["curve25519-sha256", "mlkem768x25519-sha256"][n % 2];
            server(greeting(kex))
        })
        .collect();
    let mut args = vec!["check", "--json"];
    args.extend(names.iter().map(String::as_str));
    let value: serde_json::Value = serde_json::from_slice(&run(&args).stdout).unwrap();
    for (index, name) in names.iter().enumerate() {
        let found = &value["servers"][index];
        assert_eq!(found["name"], name.as_str());
        assert_eq!(found["status"], ["not_protected", "protected"][index % 2]);
    }
}

#[test]
fn bad_input_is_refused() {
    for args in [
        &["check", "a;b"][..],
        &["check", "--", "-oProxyCommand=x"],
        &["check", "--mine"],
        &["check", "--from", "no-such-file"],
        &["check"],
    ] {
        assert_eq!(run(args).status.code(), Some(2), "{args:?}");
    }
}

#[test]
fn demo_is_labelled() {
    let output = run(&["demo"]);
    assert!(output.status.success());
    assert!(text(&output).starts_with("DEMO"));
}
