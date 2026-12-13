// Is this a Telnet server? Nothing is sent: a Telnet server begins with IAC commands
// (RFC 854).
// Written for Berzam. License: GPL-3.0-or-later.
fn ports() { [23] }
fn categories() { ["info"] }

fn check() {
    let hello = recv_exact(3);
    // IAC (255), then WILL, WONT, DO or DONT (251 to 254).
    if hello.len() == 3 && hello[0] == 0xff && hello[1] >= 0xfb && hello[1] <= 0xfe {
        service(23);
        warn("telnet_open");
    }
}
