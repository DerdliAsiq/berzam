// Does this MongoDB answer without a password? One listDatabases command, names only,
// is sent as an OP_MSG (MongoDB wire protocol, BSON). The names are not shown.
// Written for Berzam. License: GPL-3.0-or-later.
fn ports() { [27017] }
fn categories() { ["info"] }

fn check() {
    // Header: length 71, request 1, reply to 0, opcode 2013; no flags; one body section.
    let request = hex("47000000 01000000 00000000 dd070000 00000000 00");
    // A 50 byte document: listDatabases: 1, nameOnly: true, $db: "admin".
    request += hex("32000000 10 6c697374446174616261736573 00 01000000");
    request += hex("08 6e616d654f6e6c79 00 01 02 246462 00 06000000 61646d696e 00 00");
    send(request);

    let reply = "";
    loop {
        let part = recv();
        if part == "" || reply.len() > 30000 {
            return;
        }
        reply += part;
        if reply.contains("requires authentication") || reply.contains("Unauthorized") {
            service(27017);
            info("mongodb_auth");
            return;
        }
        if reply.contains("databases") {
            service(27017);
            warn("mongodb_no_auth");
            return;
        }
    }
}
