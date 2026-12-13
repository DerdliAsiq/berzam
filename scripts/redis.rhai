// Does this Redis ask for a password? Only PING is sent: nothing is read or changed.
// Written for Berzam. License: GPL-3.0-or-later.
fn ports() { [6379] }
fn categories() { ["info"] }

fn check() {
    send("PING\r\n");
    let reply = recv_line();
    if reply.starts_with("+PONG") || reply.starts_with("-NOAUTH") || reply.starts_with("-DENIED") {
        service(6379);
    }
    if reply.starts_with("+PONG") {
        warn("redis_no_auth");
    } else if reply.starts_with("-NOAUTH") {
        info("redis_auth");
    } else if reply.starts_with("-DENIED") {
        // Protected mode turns away other machines: not the same as "no password".
        info("redis_protected");
    }
}
