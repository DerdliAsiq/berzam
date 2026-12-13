// Does this SSH server still offer algorithms known to be weak? The server's list of
// algorithms (SSH_MSG_KEXINIT, RFC 4253 section 7.1) is read. Nobody logs in.
// Written for Berzam. License: GPL-3.0-or-later.
fn ports() { [22, 2222] }
fn categories() { ["info"] }

fn check() {
    // Other lines may come before the version (RFC 4253 section 4.2).
    let line = recv_line();
    for i in 0..20 {
        if line == "" || line.starts_with("SSH-") {
            break;
        }
        line = recv_line();
    }
    if !line.starts_with("SSH-") {
        return;
    }
    send("SSH-2.0-Berzam\r\n");
    let head = recv_exact(4);
    if head.len() < 4 || head[0] != 0 || head[1] != 0 {
        return;
    }
    let length = head[2] * 256 + head[3];
    if length < 22 || length > 8000 {
        return;
    }
    // Padding length, then the message: 20 is KEXINIT.
    let packet = recv_exact(length);
    if packet.len() < length || packet[1] != 20 {
        return;
    }
    let offered = text(packet);
    for weak in ["diffie-hellman-group1-sha1", "diffie-hellman-group-exchange-sha1", "3des-cbc",
                 "arcfour", "blowfish-cbc", "cast128-cbc", "hmac-md5", "ssh-dss"] {
        if offered.contains(weak) {
            warn("ssh_weak");
            return;
        }
    }
}
