// Does this Redis ask for a password? Only PING is sent: nothing is read or changed.
fn ports() { [6379] }

fn check() {
    send("PING\r\n");
    let reply = recv_line();
    if reply.starts_with("+PONG") {
        warn("redis_no_auth");
    } else if reply.starts_with("-NOAUTH") {
        info("redis_auth");
    } else if reply.starts_with("-DENIED") {
        // Protected mode turns away other machines: not the same as "no password".
        info("redis_protected");
    }
}
