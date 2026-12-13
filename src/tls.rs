//! Reads the certificate of a TLS port. It is read, never trusted.

use crate::scan::{banner_from, clean};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error, SignatureScheme};
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{timeout, timeout_at, Instant};
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate, X509Name};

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
    CONNECTOR.get_or_init(|| {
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
        TlsConnector::from(Arc::new(config))
    })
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
fn parse(der: &[u8], version: String) -> Option<Cert> {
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
    })
}

async fn server_header(tls: &mut TlsStream<TcpStream>) -> Option<String> {
    tls.write_all(b"HEAD / HTTP/1.0\r\n\r\n").await.ok()?;
    let mut buf = [0u8; 512];
    let n = tls.read(&mut buf).await.ok()?;
    banner_from(&buf[..n])
}

/// The certificate and, for HTTPS, the server's name. None if there is no handshake.
pub async fn read(
    addr: SocketAddr,
    server_name: Option<&str>,
    http: bool,
    wait: Duration,
) -> Option<(Cert, Option<String>)> {
    let tcp = timeout(wait, TcpStream::connect(addr)).await.ok()?.ok()?;
    read_on(tcp, server_name, http, wait).await
}

/// The same on an open connection. `wait` covers the handshake and the request.
pub async fn read_on(
    tcp: TcpStream,
    server_name: Option<&str>,
    http: bool,
    wait: Duration,
) -> Option<(Cert, Option<String>)> {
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
    let banner = if http {
        timeout_at(deadline, server_header(&mut tls))
            .await
            .ok()
            .flatten()
    } else {
        None
    };
    Some((cert, banner))
}
