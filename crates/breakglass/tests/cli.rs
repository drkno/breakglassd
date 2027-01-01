use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::thread;

fn run(home: &PathBuf, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_breakglass"))
        .args(args)
        .env("HOME", home)
        .output()
        .unwrap()
}

fn temp_home(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("breakglass-cli-{}-{}", name, std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Answers the given bodies to consecutive requests, then returns its address.
fn fake_server(bodies: Vec<String>) -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    thread::spawn(move || {
        for body in bodies {
            let (mut s, _) = l.accept().unwrap();
            let _ = s.read(&mut [0u8; 16384]);
            let _ = write!(s, "HTTP/1.1 200 OK\r\n\r\n{}", body);
        }
    });
    addr
}

#[test]
fn yes_requires_expect_host_for_reboots() {
    let home = temp_home("yes");
    for cmd in ["reboot", "force-reboot"] {
        let out = run(&home, &[cmd, "127.0.0.1:1", "--yes"]);
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains("--yes requires --expect-host"));
    }
    let _ = fs::remove_dir_all(home);
}

#[test]
fn health_fails_when_daemon_is_not_ready() {
    let home = temp_home("health");
    for (body, ok) in [("{\"ok\":true}\n", true), ("{\"ok\":false}\n", false), ("{}\n", false)] {
        let addr = fake_server(vec![body.to_string()]);
        let out = run(&home, &["health", &addr]);
        assert_eq!(out.status.success(), ok);
        assert_eq!(String::from_utf8_lossy(&out.stdout), body);
    }
    let _ = fs::remove_dir_all(home);
}

#[test]
fn server_text_cannot_control_the_terminal() {
    let home = temp_home("esc");
    let addr = fake_server(vec!["{\"ok\":true,\"host\":\"\x1b]0;x\x07\"}\n".to_string()]);
    let out = run(&home, &["health", &addr]);
    assert!(out.status.success());
    assert!(!out.stdout.contains(&0x1b) && !out.stdout.contains(&0x07));
    let _ = fs::remove_dir_all(home);
}

#[test]
fn generated_p384_key_is_found_by_default_and_never_overwritten() {
    let home = temp_home("keys");
    assert!(run(&home, &["keygen", "-t", "p384", "--no-passphrase"]).status.success());
    let key = home.join(".ssh/id_breakglass_ecdsa_p384");
    let pub_key = home.join(".ssh/id_breakglass_ecdsa_p384.pub");

    // Found without -k, loads, and the unsafe hostname is refused before anything is signed.
    let nonce = "ab".repeat(32);
    let addr = fake_server(vec![format!("{{\"nonce\":\"{}\",\"host\":\"a\\u001bb\"}}", nonce)]);
    let out = run(&home, &["status", &addr]);
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(err.contains("unsafe hostname"), "{}", err);

    // An existing public key alone also blocks keygen.
    fs::remove_file(&key).unwrap();
    let before = fs::read(&pub_key).unwrap();
    let out = run(&home, &["keygen", "-t", "p384", "--no-passphrase"]);
    assert!(!out.status.success());
    assert!(!key.exists());
    assert_eq!(fs::read(&pub_key).unwrap(), before);
    let _ = fs::remove_dir_all(home);
}
