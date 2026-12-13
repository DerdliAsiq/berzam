//! `--update`: installs the newest tagged release, and only when asked. A scan never
//! comes here.

use crate::lang::Lang;
use std::path::Path;
use std::process::{Command, ExitCode, Stdio};

const REPOSITORY: &str = "https://github.com/DerdliAsiq/berzam";

pub type Version = (u32, u32, u32);

/// "0.6.1" and nothing longer or shorter.
fn version(text: &str) -> Option<Version> {
    let mut parts = text.split('.').map(|part| part.parse().ok());
    let found = (parts.next()??, parts.next()??, parts.next()??);
    parts.next().is_none().then_some(found)
}

fn tag((major, minor, patch): Version) -> String {
    format!("v{major}.{minor}.{patch}")
}

/// The newest `vX.Y.Z` in the output of `git ls-remote --tags --refs`. Anything else,
/// a pre-release included, is not a release.
pub fn newest(listing: &str) -> Option<Version> {
    listing
        .lines()
        .filter_map(|line| version(line.split_once("refs/tags/v")?.1))
        .max()
}

/// The folder `cargo install` put this program in: cargo keeps its list there.
pub fn cargo_root(exe: &Path) -> Option<&Path> {
    let bin = exe.parent()?;
    let root = bin.parent()?;
    let list = std::fs::read_to_string(root.join(".crates2.json")).ok()?;
    (bin.ends_with("bin") && list.contains("\"berzam ")).then_some(root)
}

pub fn run(lang: Lang) -> ExitCode {
    let refuse = |key: &str| {
        eprintln!("{}", lang.text(key));
        ExitCode::from(2)
    };
    let fail = |key: &str| {
        eprintln!("{}", lang.text(key));
        ExitCode::FAILURE
    };
    // Both refusals come before anything reaches the network. As root, whatever was
    // downloaded would be built and run as root.
    // SAFETY: geteuid only reads.
    if unsafe { libc::geteuid() } == 0 {
        return refuse("update_root");
    }
    let Ok(exe) = std::env::current_exe() else {
        return refuse("update_not_cargo");
    };
    let Some(root) = cargo_root(&exe) else {
        return refuse("update_not_cargo");
    };

    let listed = Command::new("git")
        .args(["ls-remote", "--tags", "--refs", REPOSITORY])
        // A wrong address must fail, not wait for a password.
        .env("GIT_TERMINAL_PROMPT", "0")
        .stderr(Stdio::inherit())
        .output();
    let latest = listed
        .ok()
        .filter(|out| out.status.success())
        .and_then(|out| newest(&String::from_utf8_lossy(&out.stdout)));
    let Some(latest) = latest else {
        return fail("update_check_failed");
    };
    let current = version(env!("CARGO_PKG_VERSION")).expect("our version is X.Y.Z");
    // Never backwards: a build from the source may be ahead of the last release.
    if latest <= current {
        eprintln!(
            "{}",
            lang.text("update_current")
                .replace("{v}", env!("CARGO_PKG_VERSION"))
        );
        return ExitCode::SUCCESS;
    }

    eprintln!(
        "{}",
        lang.text("update_running")
            .replace("{v}", &tag(latest))
            .replace("{c}", &tag(current))
    );
    // The tag is written from the numbers, never copied from what the server sent.
    let installed = Command::new("cargo")
        .args(["install", "--git", REPOSITORY, "--tag", &tag(latest)])
        .args(["--locked", "--root"])
        .arg(root)
        .status();
    match installed {
        Ok(status) if status.success() => ExitCode::SUCCESS,
        _ => fail("update_failed"),
    }
}
