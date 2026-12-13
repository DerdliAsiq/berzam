// Does this server still accept TLS 1.0 or 1.1? One ClientHello offering TLS 1.1 at
// most is sent (RFC 4346, RFC 8996) and the answering ServerHello read.
// Written for Berzam. License: GPL-3.0-or-later.
fn ports() { [443, 465, 636, 990, 993, 995, 8443] }
fn categories() { ["info"] }

fn check() {
    // Record: handshake, 82 bytes. Handshake: ClientHello, 78 bytes, version 1.1.
    let hello = hex("16 0301 0052 01 00004e 0302");
    // 32 bytes of "random", which nothing secret depends on here, and no session.
    hello += hex("0000000000000000000000000000000000000000000000000000000000000000 00");
    // Seven CBC cipher suites and no compression.
    hello += hex("000e c013 c014 c009 c00a 002f 0035 000a 01 00");
    // Extensions: curves, point format, renegotiation information.
    hello += hex("0017 000a 0008 0006 001d 0017 0018 000b 0002 01 00 ff01 0001 00");
    send(hello);
    let reply = recv_exact(11);
    // A handshake record holding a ServerHello; its version says what was agreed.
    if reply.len() == 11 && reply[0] == 22 && reply[5] == 2 && reply[9] == 3 && reply[10] <= 2 {
        warn("old_tls");
    }
}
