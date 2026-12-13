// Does this VNC screen sharing ask for a password? The version is answered and the list
// of security types read (RFC 6143). Nobody logs in.
// Written for Berzam. License: GPL-3.0-or-later.
fn ports() { [5900, 5901] }
fn categories() { ["info"] }

fn check() {
    let version = text(recv_exact(12));
    if !version.starts_with("RFB ") {
        return;
    }
    service(5900);
    if version.starts_with("RFB 003.003") {
        // The old version names the one method itself: 1 is none.
        send("RFB 003.003\n");
        let kind = recv_exact(4);
        if kind.len() == 4 && kind[3] == 1 {
            warn("vnc_no_auth");
        } else if kind.len() == 4 && kind[3] == 2 {
            info("vnc_auth");
        }
        return;
    }
    send(if version.starts_with("RFB 003.007") { "RFB 003.007\n" } else { "RFB 003.008\n" });
    let count = recv_exact(1);
    if count.len() == 0 || count[0] == 0 {
        return;
    }
    let types = recv_exact(count[0]);
    for i in 0..types.len() {
        if types[i] == 1 {
            warn("vnc_no_auth");
            return;
        }
    }
    if types.len() > 0 {
        info("vnc_auth");
    }
}
