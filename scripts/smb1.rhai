// Does this server still speak SMB version 1? One NEGOTIATE request offering only the
// "NT LM 0.12" dialect is sent (MS-CIFS 2.2.4.52). Nobody logs in.
// Written for Berzam. License: GPL-3.0-or-later.
fn ports() { [445] }
fn categories() { ["info"] }

fn check() {
    // NetBIOS session message of 47 bytes, then the 32 byte SMB header.
    let request = hex("0000002f ff534d42 72 00000000 18 0100 0000 0000000000000000");
    request += hex("0000 ffff 0100 0000 0000");
    // No parameter words; 12 bytes holding one dialect string.
    request += hex("00 0c00 02 4e54204c4d20302e3132 00");
    send(request);

    let reply = recv_exact(39);
    if reply.len() < 39 || reply[4] != 0xff || reply[5] != 0x53 || reply[6] != 0x4d {
        return;
    }
    if reply[7] != 0x42 || reply[8] != 0x72 || reply[36] == 0 {
        return;
    }
    if reply[9] != 0 || reply[10] != 0 || reply[11] != 0 || reply[12] != 0 {
        return;
    }
    service(445);
    // DialectIndex 0 is the one we offered; 0xffff means none.
    if reply[37] == 0 && reply[38] == 0 {
        warn("smb1_on");
    }
}
