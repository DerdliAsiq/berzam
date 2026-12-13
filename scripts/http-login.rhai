// Does this unencrypted page ask for a password? The front page is read; nothing is
// typed into it.
// Written for Berzam. License: GPL-3.0-or-later.
fn ports() { [80, 81, 3000, 5000, 8000, 8008, 8080, 8081, 8888, 9000, 9090, 10000] }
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
    send("GET / HTTP/1.0\r\nHost: localhost\r\n\r\n");
    let reply = page().to_lower();
    if !reply.starts_with("http/") {
        return;
    }
    let basic = reply.sub_string(8, 5) == " 401 " && reply.contains("www-authenticate: basic");
    if basic || reply.contains("type=\"password\"") || reply.contains("type='password'")
        || reply.contains("type=password") {
        warn("plain_login");
    }
}
