// Does Windows Remote Desktop insist on Network Level Authentication (a password before
// the screen)? One connection request asking for TLS only is sent: X.224 with
// RDP_NEG_REQ (MS-RDPBCGR 2.2.1.1) in a TPKT header (RFC 1006). Nobody logs in.
// Written for Berzam. License: GPL-3.0-or-later.
fn ports() { [3389] }
fn categories() { ["info"] }

fn check() {
    send(hex("03000013 0e e0 0000 0000 00 01 00 0800 01000000"));
    let reply = recv_exact(11);
    // A TPKT header, then an X.224 Connection Confirm.
    if reply.len() < 11 || reply[0] != 3 || reply[5] != 0xd0 {
        return;
    }
    service(3389);
    // Without a negotiation structure only the old protection is spoken.
    if reply[2] * 256 + reply[3] < 19 {
        warn("rdp_nla_off");
        return;
    }
    reply += recv_exact(8);
    if reply.len() < 19 {
        return;
    }
    // Type 2: accepted. Type 3: refused, with a code.
    if reply[11] == 2 || (reply[11] == 3 && reply[15] == 2) {
        warn("rdp_nla_off");
    } else if reply[11] == 3 && reply[15] == 5 {
        info("rdp_nla_required");
    }
}
