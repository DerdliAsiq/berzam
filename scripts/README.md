# Check scripts

A script asks one open port a question. The ones in this folder ship with Berzam; your own run
with `--script`:

```
berzam 192.168.1.10 --script mysmtp.rhai
```

```rust
// mysmtp.rhai: does this mail server offer encryption?
fn ports() { [25, 587] }

fn check() {
    if !recv_line().starts_with("220") { return; }
    send("EHLO scanner\r\n");
    loop {
        let line = recv_line();
        if line.contains("STARTTLS") { info("offers STARTTLS"); break; }
        if line == "" || line.starts_with("250 ") { warn("does not offer encryption"); break; }
    }
    send("QUIT\r\n");
}
```

The language is [Rhai](https://rhai.rs/book/). A script runs only if its ports are among the
scanned ones and found open. Its name is the file name without `.rhai` (`mysmtp` above), and it is
shown beside what the script reports. Built-in ones are named with dashes, like `smb-signing`.

## What a script can do

| Function | |
|---|---|
| `send(text)`, `send(bytes)` | Write to the port |
| `recv()`, `recv_bytes()` | One read, as text or bytes. Empty when nothing more comes |
| `recv_line()` | One line, with its line ending |
| `recv_exact(n)` | `n` bytes (at most 8192), fewer if the other side stops first |
| `text(bytes)` | Bytes as text |
| `start_tls()` | Speak TLS from here on; false if there is no handshake. The certificate is not verified |
| `service(port)` | Say that the service usually on `port` is what answered; nothing is shown |
| `hex("fe 53")` | Bytes from hexadecimal |
| `warn(text)` | A problem: shown under the port with `!` |
| `info(text)` | A finding: shown at the end of the line |
| `quote(text)` | Text taken from the target: shown in «» |

There is no other way out: no address can be chosen, no file opened, no process started. `eval`,
`import` and `sleep` do not exist. A script is stopped after one `--timeout`, after 200,000
operations, or when a value grows too large. `--script-timeout MS` gives scripts a time of their
own. TLS is spoken only after `start_tls()`.

A script may name categories with `fn categories() { ["info"] }`; `--only-check` and
`--skip-check` choose built-in checks by name, category or `smb*`. The categories of the built-in
checks are `info` (only asks) and `login` (tries a login without a password, which the server's
log shows). `--script-dir DIR` runs every `*.rhai` file in a folder.

## Run only scripts you trust

The closed environment protects **your computer**. It does not protect the target: a script can
send any bytes to the port it is for, including ones that change or delete data. The closed
environment is one layer of defence, not a guarantee.

## Contributing a check

Checks that ship with Berzam only gather information: no password guessing, no exploits, nothing
that changes data. Give message keys to `warn` and `info` and add the texts to `lang/*.txt` in all
three languages. Write protocol messages from the protocol's own specification, never from
another scanner's scripts. Add a `fn categories()`, a `check_<name>` text, a `<key>_do` action
for every warning, the name in `script::builtins()`, a test in `tests/checks.rs` and a row in
[PROVENANCE.md](PROVENANCE.md).
