// Does this memcached answer anyone? Only "version" is sent (memcached protocol.txt).
// Written for Berzam. License: GPL-3.0-or-later.
fn ports() { [11211] }
fn categories() { ["info"] }

fn check() {
    send("version\r\n");
    if recv_line().starts_with("VERSION ") {
        service(11211);
        warn("memcached_open");
    }
}
