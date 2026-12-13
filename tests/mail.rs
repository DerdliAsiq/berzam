//! STARTTLS, against small servers on 127.0.0.1 only.

use berzam::tls::{self, Mail, StartTls};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

const WAIT: Duration = Duration::from_millis(1500);

fn server(talk: impl Fn(TcpStream) + Send + Sync + 'static) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let talk = Arc::new(talk);
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let talk = talk.clone();
            std::thread::spawn(move || talk(stream));
        }
    });
    addr
}

fn tls_config() -> Arc<rustls::ServerConfig> {
    let key = rcgen::generate_simple_self_signed(["mail.test".into()]).unwrap();
    #[allow(deprecated)] // see src/tls.rs
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![key.cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(key.signing_key.serialize_der().into()),
        )
        .unwrap();
    Arc::new(config)
}

/// Says `greeting`, then answers each expected line; after the last, speaks TLS.
fn mail(
    greeting: &'static str,
    talk: &'static [(&'static str, &'static str)],
    tls: bool,
) -> SocketAddr {
    let config = tls_config();
    server(move |mut c| {
        let _ = c.write_all(greeting.as_bytes());
        let mut lines = BufReader::new(c.try_clone().unwrap());
        for (expected, reply) in talk {
            let mut line = String::new();
            if lines.read_line(&mut line).unwrap_or(0) == 0 || !line.starts_with(expected) {
                return;
            }
            let _ = c.write_all(reply.as_bytes());
        }
        if tls {
            let connection = rustls::ServerConnection::new(config.clone()).unwrap();
            let mut stream = rustls::StreamOwned::new(connection, c);
            let _ = stream.read(&mut [0u8; 16]);
        }
    })
}

async fn starttls(addr: SocketAddr, kind: Mail) -> Option<StartTls> {
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    tls::starttls(tcp, kind, None, WAIT).await
}

#[tokio::test(flavor = "multi_thread")]
async fn the_certificate_is_read_after_starttls() {
    let cases = [
        (
            Mail::Smtp,
            mail(
                "220 mx\r\n",
                &[
                    ("EHLO ", "250-mx\r\n250 STARTTLS\r\n"),
                    ("STARTTLS", "220 go\r\n"),
                ],
                true,
            ),
        ),
        (
            Mail::Imap,
            mail(
                "* OK ready\r\n",
                &[
                    (
                        "a1 CAPABILITY",
                        "* CAPABILITY IMAP4rev1 STARTTLS\r\na1 OK\r\n",
                    ),
                    ("a2 STARTTLS", "a2 OK go\r\n"),
                ],
                true,
            ),
        ),
        (
            Mail::Pop,
            mail("+OK ready\r\n", &[("STLS", "+OK go\r\n")], true),
        ),
    ];
    for (kind, addr) in cases {
        match starttls(addr, kind).await {
            Some(StartTls::Cert(cert)) => assert!(cert.self_signed, "{kind:?}"),
            other => panic!("{kind:?}: {other:?}"),
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_mail_server_without_starttls_is_told_apart() {
    let smtp = mail(
        "220 mx\r\n",
        &[("EHLO ", "250-mx\r\n250 PIPELINING\r\n")],
        false,
    );
    assert!(matches!(
        starttls(smtp, Mail::Smtp).await,
        Some(StartTls::NotOffered)
    ));
    let pop = mail(
        "+OK ready\r\n",
        &[("STLS", "-ERR unknown command\r\n")],
        false,
    );
    assert!(matches!(
        starttls(pop, Mail::Pop).await,
        Some(StartTls::NotOffered)
    ));
    // Not a mail server at all: nothing is claimed.
    let other = mail("SSH-2.0-x\r\n", &[], false);
    assert!(starttls(other, Mail::Smtp).await.is_none());
    assert_eq!(tls::mail(25), Some(Mail::Smtp));
    assert_eq!(tls::mail(587), Some(Mail::Smtp));
    assert_eq!(tls::mail(143), Some(Mail::Imap));
    assert_eq!(tls::mail(110), Some(Mail::Pop));
    assert_eq!(tls::mail(80), None);
}
