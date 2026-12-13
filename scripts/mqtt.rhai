// Does this MQTT broker let anyone connect? One CONNECT without a name or password is
// sent (MQTT 3.1.1, section 3.1), then DISCONNECT. It appears in the broker's log.
// Written for Berzam. License: GPL-3.0-or-later.
fn ports() { [1883] }
fn categories() { ["login"] }

fn check() {
    // Clean session, keep alive 60 s, client identifier "berzam".
    send(hex("10 12 0004 4d515454 04 02 003c 0006 6265727a616d"));
    let reply = recv_exact(4);
    if reply.len() < 4 || reply[0] != 0x20 || reply[1] != 2 {
        return;
    }
    service(1883);
    if reply[3] == 0 {
        send(hex("e000"));
        warn("mqtt_anonymous");
    } else if reply[3] == 4 || reply[3] == 5 {
        info("mqtt_auth");
    }
}
