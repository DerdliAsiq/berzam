// Does this HTTPS site tell browsers to come back encrypted (Strict-Transport-Security,
// RFC 6797)? The front page's headers are read over TLS.
// Written for Berzam. License: GPL-3.0-or-later.
fn ports() { [443, 8443] }
fn categories() { ["info"] }

// The whole reply, until the server closes or the time is up.
fn page() {
    let all = "";
    loop {
        let part = recv();
        if part == "" || all.len() > 30000 {
            return all;
        }
        all += part;
    }
}

fn check() {
    if !start_tls() {
        return;
    }
    send("GET / HTTP/1.0\r\nHost: localhost\r\n\r\n");
    let reply = page().to_lower();
    if reply.starts_with("http/") && !reply.contains("\nstrict-transport-security:") {
        info("no_hsts");
    }
}
