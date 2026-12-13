//! Reads the certificate of a TLS port. It is read, never trusted.

use crate::scan::{ask_http, clean, Web};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error, SignatureScheme};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{timeout_at, Instant};
use tokio_rustls::TlsConnector;
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate, X509Name};
use x509_parser::public_key::PublicKey;

/// Ports that expect TLS as soon as we connect.
pub const PORTS: [u16; 11] = [443, 465, 636, 990, 993, 995, 2376, 5986, 6443, 8443, 10250];
pub(crate) const HTTPS_PORTS: [u16; 2] = [443, 8443];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cert {
    pub name: String,
    pub issuer: String,
    pub self_signed: bool,
    /// Days until it expires, rounded up. Negative once it has.
    pub days_left: i64,
    pub version: String,
    /// Signed with SHA-1 or MD5, or an RSA key shorter than 2048 bits.
    pub weak: bool,
}

/// Accepts every certificate, because we only look at it. Nothing secret is ever
/// sent over these connections: do not reuse this to talk to a server you trust.
#[derive(Debug)]
struct ReadOnly(Arc<CryptoProvider>);

impl ServerCertVerifier for ReadOnly {
    fn verify_server_cert(
        &self,
        _: &CertificateDer,
        _: &[CertificateDer],
        _: &ServerName,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn connector() -> &'static TlsConnector {
    static CONNECTOR: OnceLock<TlsConnector> = OnceLock::new();
    CONNECTOR.get_or_init(|| TlsConnector::from(config()))
}

/// The settings for looking at a server, not trusting it.
pub(crate) fn config() -> Arc<ClientConfig> {
    static CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    let config = CONFIG.get_or_init(|| {
        // Marked deprecated for lacking post-quantum key exchange, which protects
        // secrets; we send none. The other provider needs a C toolchain to build.
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .expect("ring supports the default versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(ReadOnly(provider)))
            .with_no_client_auth();
        Arc::new(config)
    });
    config.clone()
}

fn now() -> i64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    since.map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

fn common_name(name: &X509Name) -> Option<String> {
    let first = name.iter_common_name().next()?.as_str().ok()?;
    Some(clean(first)).filter(|n| !n.is_empty())
}

/// The bytes come from the scanned host: every text is cleaned like a banner.
pub(crate) fn parse(der: &[u8], version: String) -> Option<Cert> {
    let (_, x509) = X509Certificate::from_der(der).ok()?;
    let alternative = || {
        let names = x509.subject_alternative_name().ok().flatten()?;
        names.value.general_names.iter().find_map(|n| match n {
            GeneralName::DNSName(dns) => Some(clean(dns)),
            _ => None,
        })
    };
    let subject = common_name(x509.subject())
        .or_else(alternative)
        .unwrap_or_else(|| clean(&x509.subject().to_string()));
    let issuer = common_name(x509.issuer()).unwrap_or_else(|| clean(&x509.issuer().to_string()));
    let left = x509.validity().not_after.timestamp() - now();
    Some(Cert {
        name: subject,
        issuer,
        self_signed: x509.subject().as_raw() == x509.issuer().as_raw(),
        // Part of a day counts as a day; anything past the end is negative.
        days_left: if left > 0 {
            (left + 86_399) / 86_400
        } else {
            left.div_euclid(86_400).min(-1)
        },
        version,
        weak: weak(&x509),
    })
}

/// Signature algorithms that are no longer safe: MD2, MD5 and SHA-1 with RSA, DSA or
/// ECDSA.
const WEAK_SIGNATURES: [&str; 6] = [
    "1.2.840.113549.1.1.2",
    "1.2.840.113549.1.1.4",
    "1.2.840.113549.1.1.5",
    "1.2.840.10040.4.3",
    "1.2.840.10045.4.1",
    "1.3.14.3.2.29",
];

fn weak(x509: &X509Certificate) -> bool {
    let signature = x509.signature_algorithm.algorithm.to_id_string();
    let short =
        matches!(x509.public_key().parsed(), Ok(PublicKey::RSA(key)) if key.key_size() < 2048);
    short || WEAK_SIGNATURES.contains(&signature.as_str())
}

/// Mail protocols that start in plain text and switch to TLS when asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mail {
    Smtp,
    Imap,
    Pop,
}

pub fn mail(port: u16) -> Option<Mail> {
    match port {
        25 | 587 => Some(Mail::Smtp),
        143 => Some(Mail::Imap),
        110 => Some(Mail::Pop),
        _ => None,
    }
}

#[derive(Debug)]
pub enum StartTls {
    Cert(Cert),
    /// A mail server that offers no encryption.
    NotOffered,
}

/// Longest reply read before TLS.
const REPLY_LIMIT: usize = 4096;

/// Reads lines until one starts with `end`, within the limit. The lines, together.
async fn until(tcp: &mut TcpStream, end: &str, deadline: Instant) -> Option<String> {
    let mut all = Vec::new();
    let mut chunk = [0u8; 512];
    loop {
        let text = String::from_utf8_lossy(&all);
        let complete = text.ends_with('\n') && text.lines().any(|line| line.starts_with(end));
        if complete {
            return Some(text.into_owned());
        }
        if all.len() >= REPLY_LIMIT {
            return None;
        }
        let n = timeout_at(deadline, tcp.read(&mut chunk))
            .await
            .ok()?
            .ok()?;
        if n == 0 {
            return None;
        }
        all.extend_from_slice(&chunk[..n]);
    }
}

async fn say(tcp: &mut TcpStream, line: &str, deadline: Instant) -> Option<()> {
    let sent = timeout_at(deadline, tcp.write_all(line.as_bytes())).await;
    sent.ok()?.ok()
}

/// Asks a mail server to switch to TLS (RFC 3207, RFC 3501, RFC 2595) and reads its
/// certificate. None if it did not behave like that kind of server.
pub async fn starttls(
    mut tcp: TcpStream,
    kind: Mail,
    server_name: Option<&str>,
    wait: Duration,
) -> Option<StartTls> {
    let deadline = Instant::now() + wait;
    match kind {
        Mail::Smtp => {
            until(&mut tcp, "220 ", deadline).await?;
            say(&mut tcp, "EHLO berzam\r\n", deadline).await?;
            let offered = until(&mut tcp, "250 ", deadline).await?;
            if !offered.to_ascii_uppercase().contains("STARTTLS") {
                return Some(StartTls::NotOffered);
            }
            say(&mut tcp, "STARTTLS\r\n", deadline).await?;
            until(&mut tcp, "220 ", deadline).await?;
        }
        Mail::Imap => {
            until(&mut tcp, "* OK", deadline).await?;
            say(&mut tcp, "a1 CAPABILITY\r\n", deadline).await?;
            let offered = until(&mut tcp, "a1 ", deadline).await?;
            if !offered.to_ascii_uppercase().contains("STARTTLS") {
                return Some(StartTls::NotOffered);
            }
            say(&mut tcp, "a2 STARTTLS\r\n", deadline).await?;
            until(&mut tcp, "a2 OK", deadline).await?;
        }
        Mail::Pop => {
            until(&mut tcp, "+OK", deadline).await?;
            say(&mut tcp, "STLS\r\n", deadline).await?;
            // "-ERR" says no; anything else is not a POP3 server.
            let answer = until(&mut tcp, "", deadline).await?;
            if answer.starts_with("-ERR") {
                return Some(StartTls::NotOffered);
            }
            if !answer.starts_with("+OK") {
                return None;
            }
        }
    }
    let left = deadline.checked_duration_since(Instant::now())?;
    let (cert, _) = read_on(tcp, server_name, None, left).await?;
    Some(StartTls::Cert(cert))
}

/// The certificate of an open connection and, for HTTPS, the server's name. None if
/// there is no handshake. `ask` is for HTTPS: whether to ask for the page title too.
/// `wait` covers the handshake and the request.
pub async fn read_on(
    tcp: TcpStream,
    server_name: Option<&str>,
    ask: Option<bool>,
    wait: Duration,
) -> Option<(Cert, Web)> {
    let deadline = Instant::now() + wait;
    // A host name is sent along (SNI); for an IP address nothing is.
    let name = match server_name.and_then(|n| ServerName::try_from(n.to_string()).ok()) {
        Some(name) => name,
        None => ServerName::IpAddress(tcp.peer_addr().ok()?.ip().into()),
    };
    let mut tls = timeout_at(deadline, connector().connect(name, tcp))
        .await
        .ok()?
        .ok()?;
    let (_, session) = tls.get_ref();
    let version = format!("{:?}", session.protocol_version()?);
    let cert = parse(session.peer_certificates()?.first()?, version)?;
    let web = match ask {
        Some(title) => ask_http(&mut tls, title, deadline).await,
        None => Web::default(),
    };
    Some((cert, web))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn weak_signatures_and_short_keys_are_noticed() {
        // Made with: openssl req -x509 -newkey rsa:1024 -sha1
        let old = include_bytes!("../tests/data/weak-cert.der");
        assert!(parse(old, "TLSv1_2".into()).unwrap().weak);
        // SHA-256, so only the 1024 bit key is at fault.
        let short = include_bytes!("../tests/data/short-key-cert.der");
        assert!(parse(short, "TLSv1_2".into()).unwrap().weak);
        let new = rcgen::generate_simple_self_signed(["x.test".into()]).unwrap();
        assert!(!parse(new.cert.der(), "TLSv1_3".into()).unwrap().weak);
    }
}
