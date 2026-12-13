// Does this FTP server let anyone in without a password? One anonymous login is
// tried, so it appears in the server's log. Nothing is listed or downloaded.
// Written for Berzam. License: GPL-3.0-or-later.
fn ports() { [21] }
fn categories() { ["login"] }

// The last line of one reply. "230-" opens a reply that ends with "230 " (RFC 959).
fn reply() {
    let first = recv_line();
    if first.len() < 4 || first[3] != '-' {
        return first;
    }
    let end = first.sub_string(0, 3) + " ";
    loop {
        let line = recv_line();
        if line == "" || line.starts_with(end) {
            return line;
        }
    }
}

fn check() {
    if !reply().starts_with("220") {
        return;
    }
    send("USER anonymous\r\n");
    let answer = reply();
    if answer.starts_with("331") {
        send("PASS anonymous@\r\n");
        answer = reply();
    }
    if answer.starts_with("230") {
        warn("ftp_anonymous");
    }
    send("QUIT\r\n");
}
