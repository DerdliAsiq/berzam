//! `--help` in three languages, and the man page and shell completions that must name
//! every option it names.

use berzam::lang::Lang;
use std::process::Command;

fn help(lang: &str) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_berzam"))
        .args(["--help", "--lang", lang])
        .env_remove("COLUMNS")
        .output()
        .unwrap();
    assert!(out.status.success());
    String::from_utf8(out.stdout).unwrap()
}

/// The long option names, without the dashes.
fn options() -> Vec<String> {
    let text = help("en");
    let start = text.find("Options:").expect("options");
    text[start..]
        .lines()
        .filter_map(|line| {
            // "  -p, --ports <PORTS>  text" or "      --lang <LANG>  text".
            let line = line.trim_start();
            let line = match line.strip_prefix('-') {
                Some(rest) if !rest.starts_with('-') => {
                    rest.get(1..)?.trim_start_matches([',', ' '])
                }
                _ => line,
            };
            let name = line.strip_prefix("--")?.split_whitespace().next()?;
            Some(name.to_string())
        })
        .collect()
}

#[test]
fn help_speaks_the_chosen_language() {
    for code in ["tr", "az", "en"] {
        let lang = Lang(code);
        let text = help(code);
        for key in [
            "help_about",
            "help_options",
            "help_arguments",
            "help_ports",
            "help_help",
        ] {
            let first_words: String = lang.text(key).chars().take(20).collect();
            assert!(
                first_words != "?" && text.contains(&first_words),
                "{code} {key}:\n{text}"
            );
        }
    }
    // A missing text shows as "?" alone.
    for code in ["tr", "az", "en"] {
        let text = help(code);
        assert!(!text.lines().any(|line| line.ends_with("  ?")), "{text}");
    }
    let turkish = help("tr");
    assert!(
        !turkish.contains("Options:") && !turkish.contains("Print help"),
        "{turkish}"
    );
    // Without a value after it, `--lang` is still clap's to complain about.
    let out = Command::new(env!("CARGO_BIN_EXE_berzam"))
        .arg("--lang")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn the_man_page_and_completions_name_every_option() {
    let options = options();
    assert!(options.len() >= 31, "{options:?}");
    let man = include_str!("../man/berzam.1").replace("\\-", "-");
    let bash = include_str!("../completions/bash/berzam");
    let zsh = include_str!("../completions/zsh/_berzam");
    let fish = include_str!("../completions/fish/berzam.fish");
    for name in options {
        let long = format!("--{name}");
        assert!(man.contains(&long), "man page: {long}");
        assert!(bash.contains(&long), "bash: {long}");
        assert!(zsh.contains(&long), "zsh: {long}");
        assert!(fish.contains(&format!("-l {name} ")), "fish: {long}");
    }
}

#[test]
fn the_man_page_carries_the_version() {
    let man = include_str!("../man/berzam.1");
    let version = format!("berzam {}", env!("CARGO_PKG_VERSION"));
    assert!(man.lines().next().unwrap().contains(&version), "{version}");
    let changelog = include_str!("../debian/changelog");
    let first = format!("berzam ({}-", env!("CARGO_PKG_VERSION"));
    assert!(changelog.starts_with(&first), "{first}");
}
