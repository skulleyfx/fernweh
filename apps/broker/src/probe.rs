//! Host liveness probe: TLS 1.3 handshake to `<ip>:28989` and the SHA-256 of the
//! leaf certificate DER. The handshake signature is verified against the
//! presented key (so the host really holds it) but the chain is not: PLANK host
//! certificates are self-signed and trust comes from the TOFU pin.
//!
//! After certificate pinning, the broker reads the Host's coarse occupancy
//! flag from `/serverinfo`. It never reads or returns a session owner.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::util::sha256;

#[async_trait]
pub trait Prober: Send + Sync {
    /// SHA-256 over the leaf certificate DER, or an error string when offline.
    async fn probe(&self, fqdn: &str, ip: Ipv4Addr, port: u16) -> Result<[u8; 32], String>;
    /// Coarse occupancy and the installed PLANK version, only from the already
    /// pinned Host identity. Older Hosts and failed status requests return
    /// unknown rather than "free".
    async fn server_info(&self, _fqdn: &str, _ip: Ipv4Addr, _port: u16, _cert: [u8; 32]) -> ServerInfo {
        ServerInfo::default()
    }
}

/// What the broker reads from a pinned Host's `/serverinfo`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ServerInfo {
    pub busy: Option<bool>,
    /// `<PlankHostVersion>`, only when it is a short plain version string.
    pub version: Option<String>,
}

#[derive(Debug)]
struct AnyCertTls13(Arc<CryptoProvider>);

impl ServerCertVerifier for AnyCertTls13 {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _m: &[u8],
        _c: &CertificateDer<'_>,
        _d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 not allowed".into()))
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

pub struct TlsProber {
    connector: TlsConnector,
    timeout: Duration,
}

impl TlsProber {
    pub fn new(timeout: Duration) -> anyhow::Result<TlsProber> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyCertTls13(provider)))
            .with_no_client_auth();
        Ok(TlsProber { connector: TlsConnector::from(Arc::new(cfg)), timeout })
    }
}

#[async_trait]
impl Prober for TlsProber {
    async fn probe(&self, fqdn: &str, ip: Ipv4Addr, port: u16) -> Result<[u8; 32], String> {
        let name = ServerName::try_from(fqdn.to_string()).map_err(|e| e.to_string())?;
        let fut = async {
            let tcp = TcpStream::connect(SocketAddr::from((ip, port))).await.map_err(|e| e.to_string())?;
            let tls = self.connector.connect(name, tcp).await.map_err(|e| e.to_string())?;
            let (_, conn) = tls.get_ref();
            let leaf = conn.peer_certificates().and_then(|c| c.first()).ok_or("no certificate")?;
            Ok::<_, String>(sha256(leaf.as_ref()))
        };
        tokio::time::timeout(self.timeout, fut).await.map_err(|_| "timeout".to_string())?
    }

    async fn server_info(&self, fqdn: &str, ip: Ipv4Addr, port: u16, cert: [u8; 32]) -> ServerInfo {
        let Ok(name) = ServerName::try_from(fqdn.to_string()) else {
            return ServerInfo::default();
        };
        let fut = async {
            let tcp = TcpStream::connect(SocketAddr::from((ip, port))).await.ok()?;
            let mut tls = self.connector.connect(name, tcp).await.ok()?;
            let leaf = tls.get_ref().1.peer_certificates()?.first()?;
            if sha256(leaf.as_ref()) != cert {
                return None;
            }
            let request = format!("GET /serverinfo HTTP/1.1\r\nHost: {fqdn}\r\nConnection: close\r\n\r\n");
            tls.write_all(request.as_bytes()).await.ok()?;
            let mut body = Vec::new();
            tls.take(16 * 1024).read_to_end(&mut body).await.ok()?;
            Some(parse_server_info(&body))
        };
        tokio::time::timeout(self.timeout, fut).await.ok().flatten().unwrap_or_default()
    }
}

fn success_body(response: &[u8]) -> Option<&str> {
    let response = std::str::from_utf8(response).ok()?;
    let (headers, body) = response.split_once("\r\n\r\n")?;
    if !headers.starts_with("HTTP/1.1 200 ") && !headers.starts_with("HTTP/1.0 200 ") {
        return None;
    }
    Some(body)
}

fn xml_value<'a>(body: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    Some(body.split_once(open.as_str())?.1.split_once(close.as_str())?.0)
}

fn parse_busy_response(response: &[u8]) -> Option<bool> {
    match xml_value(success_body(response)?, "PlankWorkstationBusy")? {
        "1" => Some(true),
        "0" => Some(false),
        _ => None,
    }
}

/// A version is shown to users: digits, letters, '.', '-', '+' only, 1-32 long.
fn parse_version_response(response: &[u8]) -> Option<String> {
    let v = xml_value(success_body(response)?, "PlankHostVersion")?.trim();
    let ok = !v.is_empty()
        && v.len() <= 32
        && v.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'));
    ok.then(|| v.to_string())
}

fn parse_server_info(response: &[u8]) -> ServerInfo {
    ServerInfo { busy: parse_busy_response(response), version: parse_version_response(response) }
}

#[cfg(test)]
mod busy_tests {
    use super::{parse_busy_response, parse_version_response};

    #[test]
    fn reads_only_a_clean_version_from_successful_response() {
        assert_eq!(
            parse_version_response(b"HTTP/1.1 200 OK\r\n\r\n<PlankHostVersion>1.0.103.59</PlankHostVersion>"),
            Some("1.0.103.59".to_string())
        );
        assert_eq!(
            parse_version_response(b"HTTP/1.1 503 Busy\r\n\r\n<PlankHostVersion>1.0</PlankHostVersion>"),
            None
        );
        assert_eq!(parse_version_response(b"HTTP/1.1 200 OK\r\n\r\n<PlankHostVersion><b>x</b></PlankHostVersion>"), None);
        assert_eq!(parse_version_response(b"HTTP/1.1 200 OK\r\n\r\n<PlankHostVersion></PlankHostVersion>"), None);
        assert_eq!(parse_version_response(b"HTTP/1.1 200 OK\r\n\r\n<root/>"), None);
    }

    #[test]
    fn reports_only_explicit_status_from_successful_response() {
        assert_eq!(
            parse_busy_response(b"HTTP/1.1 200 OK\r\n\r\n<PlankWorkstationBusy>1</PlankWorkstationBusy>"),
            Some(true)
        );
        assert_eq!(
            parse_busy_response(b"HTTP/1.1 200 OK\r\n\r\n<PlankWorkstationBusy>0</PlankWorkstationBusy>"),
            Some(false)
        );
        assert_eq!(
            parse_busy_response(b"HTTP/1.1 503 Busy\r\n\r\n<PlankWorkstationBusy>0</PlankWorkstationBusy>"),
            None
        );
        assert_eq!(parse_busy_response(b"HTTP/1.1 200 OK\r\n\r\n<root/>"), None);
    }
}

/// Test double: fixed hash per host, `None` = offline.
pub struct FakeProber {
    pub certs: std::sync::Mutex<std::collections::HashMap<String, Option<[u8; 32]>>>,
    pub busy: std::sync::Mutex<std::collections::HashMap<String, Option<bool>>>,
    pub versions: std::sync::Mutex<std::collections::HashMap<String, String>>,
}

#[async_trait]
impl Prober for FakeProber {
    async fn probe(&self, fqdn: &str, _ip: Ipv4Addr, _port: u16) -> Result<[u8; 32], String> {
        match self.certs.lock().unwrap().get(fqdn) {
            Some(Some(h)) => Ok(*h),
            _ => Err("connection refused".into()),
        }
    }

    async fn server_info(&self, fqdn: &str, _ip: Ipv4Addr, _port: u16, _cert: [u8; 32]) -> ServerInfo {
        ServerInfo {
            busy: self.busy.lock().unwrap().get(fqdn).copied().flatten(),
            version: self.versions.lock().unwrap().get(fqdn).cloned(),
        }
    }
}
