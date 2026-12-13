//! `--update`. Nothing here reaches the network: both refusals come before it.

use berzam::{lang, update};
use std::path::PathBuf;
use std::process::Command;

#[test]
fn the_newest_release_is_a_number_not_a_word() {
    let listing = "a1\trefs/tags/v0.6.0\n\
                   a2\trefs/tags/v0.10.0\n\
                   a3\trefs/tags/v0.6.1\n\
                   a4\trefs/tags/v0.11.0-rc1\n\
                   a5\trefs/tags/v1.2\n\
                   a6\trefs/tags/v1.2.3.4\n\
                   not a tag\n";
    assert_eq!(update::newest(listing), Some((0, 10, 0)));
    assert_eq!(update::newest(""), None);
}

#[test]
fn only_a_cargo_install_is_recognised() {
    let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("cargo-root");
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("bin")).unwrap();
    let exe = root.join("bin/berzam");
    let list = |text: &str| std::fs::write(root.join(".crates2.json"), text).unwrap();
    assert_eq!(update::cargo_root(&exe), None);
    list(r#"{"installs":{"ripgrep 14.0.0 (registry)":{}}}"#);
    assert_eq!(update::cargo_root(&exe), None);
    list(r#"{"installs":{"berzam 0.6.1 (git+https://example)":{}}}"#);
    assert_eq!(update::cargo_root(&exe), Some(root.as_path()));
    assert_eq!(update::cargo_root(&root.join("berzam")), None);
}

#[test]
fn update_is_refused_as_root_and_outside_a_cargo_install() {
    // The test binary is in target/, and `unshare -rn` runs the tests as root.
    // SAFETY: geteuid only reads.
    let root = unsafe { libc::geteuid() } == 0;
    let out = Command::new(env!("CARGO_BIN_EXE_berzam"))
        .args(["--update", "--lang", "en"])
        // Should a refusal ever be lost, there is still no git to reach out with.
        .env("PATH", "")
        .output()
        .unwrap();
    let key = if root {
        "update_root"
    } else {
        "update_not_cargo"
    };
    assert_eq!(out.status.code(), Some(2));
    let said = String::from_utf8_lossy(&out.stderr);
    assert_eq!(said.trim(), lang::Lang("en").text(key));
}
