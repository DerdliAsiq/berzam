# Contributing

How the code is put together: `docs/ARCHITECTURE.md`. Behaviour here: `CODE_OF_CONDUCT.md`.
Security problems: `SECURITY.md`.

## Before a pull request

```
cargo fmt
cargo clippy --all-targets
unshare -rn sh -c 'ip link set lo up && cargo test'
```

The last command runs the SYN and no-route tests too, without root. Plain `cargo test` skips them.

## Rules

- Add a test that fails without your change.
- Automated tests only scan listeners they open on `127.0.0.1`.
- Do not copy or read Nmap's data files (`nmap-service-probes`, `nmap-os-db`): their license differs.
- Text from the scanned host is untrusted. Never print it without cleaning it.
- Think twice before adding a dependency: Debian has to package each one.

## Translations and explanations

Corrections from native speakers are very welcome: edit `lang/<code>.txt`. A new port needs a
line in every language file and in `lang/services.txt`. For a new language see "Adding a language"
in `README.md`.

Contributions are under GPL-3.0-or-later, see `LICENSE`.
