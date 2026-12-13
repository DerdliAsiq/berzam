// Is this PostgreSQL, and can the connection be encrypted? One SSLRequest is sent
// (PostgreSQL protocol, "SSL Session Encryption"); the answer is one byte.
// Written for Berzam. License: GPL-3.0-or-later.
fn ports() { [5432] }
fn categories() { ["info"] }

fn check() {
    send(hex("00000008 04d2162f"));
    let answer = recv();
    if answer == "S" || answer == "N" {
        service(5432);
    }
    if answer == "N" {
        info("postgres_no_tls");
    }
}
