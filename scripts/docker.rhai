// Is the Docker remote API open without a certificate? Only its version is asked for
// (Docker Engine API, GET /version). Nothing is listed or changed.
// Written for Berzam. License: GPL-3.0-or-later.
fn ports() { [2375] }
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
    send("GET /version HTTP/1.0\r\n\r\n");
    let reply = page();
    if reply.starts_with("HTTP/") && reply.sub_string(8, 5) == " 200 " && reply.contains("ApiVersion") {
        service(2375);
        warn("docker_open");
    }
}
