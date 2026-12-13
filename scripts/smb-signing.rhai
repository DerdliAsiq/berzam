// Does this Windows file sharing server insist on signed messages? One SMB2 NEGOTIATE
// request is sent, built from Microsoft's MS-SMB2 specification. Nobody logs in.
// Written for Berzam. License: GPL-3.0-or-later.
fn ports() { [445] }
fn categories() { ["info"] }

fn check() {
    // Direct TCP header: zero, then the length of what follows (108 bytes).
    let request = hex("00 00006c");
    // Packet header: protocol id, size 64, command NEGOTIATE, one credit, the rest zero.
    request += hex("fe534d42 4000 0000 00000000 0000 0100 00000000 00000000");
    request += hex("0000000000000000 00000000 00000000 0000000000000000");
    request += hex("00000000000000000000000000000000");
    // NEGOTIATE: size 36, four dialects, signing enabled, no capabilities.
    request += hex("2400 0400 0100 0000 00000000");
    // Client GUID and start time, both zero.
    request += hex("00000000000000000000000000000000 0000000000000000");
    // Dialects 2.0.2, 2.1, 3.0 and 3.0.2.
    request += hex("0202 1002 0003 0203");
    send(request);

    let reply = blob();
    while reply.len() < 72 {
        let part = recv_bytes();
        if part.len() == 0 {
            return;
        }
        reply += part;
    }
    // An SMB2 header, status success, then a response of size 65.
    if reply[4] != 0xfe || reply[5] != 0x53 || reply[6] != 0x4d || reply[7] != 0x42 {
        return;
    }
    if reply[12] != 0 || reply[13] != 0 || reply[14] != 0 || reply[15] != 0 || reply[68] != 65 {
        return;
    }
    service(445);
    // SecurityMode bit 2: signing is required.
    if (reply[70] & 0x02) == 0 {
        warn("smb_signing_off");
    } else {
        info("smb_signing_on");
    }
}
