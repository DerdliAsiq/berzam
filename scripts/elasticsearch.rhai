// Does this Elasticsearch answer without a password? Its front page is asked for.
// Written for Berzam. License: GPL-3.0-or-later.
fn ports() { [9200] }
fn categories() { ["info"] }

// The whole reply, until the server closes or the time is up.
fn page() {
    let all = "";
    loop {
        let part = recv();
        if part == "" || all.len() > 30000 {
            return all;
        }
        all += part;
    }
}

fn check() {
    send("GET / HTTP/1.0\r\n\r\n");
    let reply = page();
    if !reply.starts_with("HTTP/") {
        return;
    }
    let status = reply.sub_string(8, 5);
    if status == " 200 " && reply.contains("cluster_name") && reply.contains("You Know, for Search") {
        service(9200);
        warn("es_no_auth");
    } else if status == " 401 " && reply.contains("security_exception") {
        service(9200);
        info("es_auth");
    }
}
