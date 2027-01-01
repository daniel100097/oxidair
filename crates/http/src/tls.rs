// SPDX-License-Identifier: GPL-2.0-or-later

//! TLS with the router's certificates.

use crate::io::Timed;
use base::{Error, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{verify_server_name, Resumption, WebPkiServerVerifier};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::ParsedCertificate;
use rustls::{
    CertificateError, ClientConfig, ClientConnection, DigitallySignedStruct, RootCertStore, SignatureScheme,
};
use std::net::TcpStream;
use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::Instant;

/// The certificates that a server may be signed with.
#[derive(Clone)]
pub struct Roots(From);

#[derive(Clone)]
enum From {
    System,
    Pem(Arc<ClientConfig>),
}

/// Where Linux systems keep them: the first file that is there and everything in
/// the directories.
const CERT_FILES: [&str; 6] = [
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/pki/tls/cacert.pem",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/ssl/cert.pem",
];
const CERT_DIRS: [&str; 2] = ["/etc/ssl/certs", "/etc/pki/tls/certs"];

impl Roots {
    /// Those of the router. They are read once, when the first is needed.
    pub fn system() -> Roots {
        Roots(From::System)
    }
    /// Those of a PEM file. None: There is no certificate in it.
    pub fn from_pem(pem: &[u8]) -> Option<Roots> {
        let mut store = RootCertStore::empty();
        add(&mut store, pem);
        (!store.is_empty()).then(|| Roots(From::Pem(config(store))))
    }
    fn config(&self) -> Arc<ClientConfig> {
        static SYSTEM: OnceLock<Arc<ClientConfig>> = OnceLock::new();
        match &self.0 {
            From::System => SYSTEM.get_or_init(|| config(system_roots())).clone(),
            From::Pem(c) => c.clone(),
        }
    }
}

fn add(store: &mut RootCertStore, pem: &[u8]) {
    // A block that is no certificate is skipped.
    for cert in CertificateDer::pem_slice_iter(pem).flatten() {
        let mut one = RootCertStore::empty();
        if one.add(cert).is_ok() && one.roots.first().is_some_and(|r| !trusted(store, r)) {
            store.roots.append(&mut one.roots);
        }
    }
}

type Anchor = rustls::pki_types::TrustAnchor<'static>;

fn trusted(store: &RootCertStore, a: &Anchor) -> bool {
    store
        .roots
        .iter()
        .any(|r| r.subject == a.subject && r.subject_public_key_info == a.subject_public_key_info)
}

fn system_roots() -> RootCertStore {
    let var = |name: &str| std::env::var(name).ok().filter(|v| !v.is_empty());
    let mut store = RootCertStore::empty();
    let files = var("SSL_CERT_FILE").map_or(CERT_FILES.map(String::from).to_vec(), |f| vec![f]);
    if let Some(pem) = files.iter().find_map(|f| std::fs::read(f).ok()) {
        add(&mut store, &pem);
    }
    let dirs = var("SSL_CERT_DIR")
        .map_or(CERT_DIRS.map(String::from).to_vec(), |d| d.split(':').map(String::from).collect());
    for f in dirs.iter().filter_map(|d| Path::new(d).read_dir().ok()).flatten().flatten() {
        if let Ok(pem) = std::fs::read(f.path()) {
            add(&mut store, &pem);
        }
    }
    store
}

/// ring is what builds for every router. The compiler's note is about
/// post-quantum key exchanges, which ring does not have: They matter for secrets
/// that last for years.
#[expect(deprecated, reason = "see above")]
fn provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

fn config(store: RootCertStore) -> Arc<ClientConfig> {
    let provider = Arc::new(provider());
    let roots = Arc::new(store);
    let inner = WebPkiServerVerifier::builder_with_provider(roots.clone(), provider.clone()).build().ok();
    let versions = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12]);
    #[expect(clippy::expect_used, reason = "ring has cipher suites for both versions, whatever the input")]
    let mut c = versions
        .expect("TLS versions of ring")
        .dangerous() // only the name of the method: Verifier asks webpki
        .with_custom_certificate_verifier(Arc::new(Verifier { roots, inner }))
        .with_no_client_auth();
    c.resumption = Resumption::disabled();
    Arc::new(c)
}

/// webpki, and one thing more: A certificate that is in the list
/// itself is good for its names, also when it is one of a CA, as those that a
/// console makes for itself often are.
#[derive(Debug)]
struct Verifier {
    roots: Arc<RootCertStore>,
    /// None: There are no certificates at all.
    inner: Option<Arc<WebPkiServerVerifier>>,
}

const UNKNOWN: rustls::Error = rustls::Error::InvalidCertificate(CertificateError::UnknownIssuer);

impl Verifier {
    fn in_the_list(&self, cert: &CertificateDer<'_>) -> bool {
        let mut one = RootCertStore::empty();
        one.add(cert.clone().into_owned()).is_ok()
            && one.roots.first().is_some_and(|a| trusted(&self.roots, a))
    }
}

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        cert: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let inner = self.inner.as_ref().ok_or(UNKNOWN)?;
        let err = match inner.verify_server_cert(cert, chain, name, ocsp, now) {
            Ok(v) => return Ok(v),
            Err(e) => e,
        };
        // webpki refuses a CA in the place of a server with one of its own errors
        if !matches!(err, rustls::Error::InvalidCertificate(CertificateError::Other(_))) {
            return Err(err);
        }
        if !self.in_the_list(cert) {
            return Err(UNKNOWN);
        }
        verify_server_name(&ParsedCertificate::try_from(cert)?, name)?;
        let bad = |e| Err(rustls::Error::InvalidCertificate(e));
        match validity(cert) {
            None => bad(CertificateError::BadEncoding),
            Some((from, _)) if now.as_secs() < from => bad(CertificateError::NotValidYet),
            Some((_, to)) if now.as_secs() > to => bad(CertificateError::Expired),
            Some(_) => Ok(ServerCertVerified::assertion()),
        }
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.as_ref().ok_or(UNKNOWN)?.verify_tls12_signature(message, cert, dss)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.as_ref().ok_or(UNKNOWN)?.verify_tls13_signature(message, cert, dss)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        provider().signature_verification_algorithms.supported_schemes()
    }
}

/// The time in which a certificate is valid, in seconds since 1970.
pub(crate) fn validity(cert: &[u8]) -> Option<(u64, u64)> {
    let (_, cert, _) = der(cert)?;
    let (_, mut tbs, _) = der(cert)?;
    if tbs.first() == Some(&0xa0) {
        tbs = der(tbs)?.2; // the version
    }
    for _ in 0..3 {
        tbs = der(tbs)?.2; // serial number, algorithm, issuer
    }
    let (_, times, _) = der(tbs)?;
    let (kind, from, rest) = der(times)?;
    let (kind2, to, _) = der(rest)?;
    Some((time(kind, from)?, time(kind2, to)?))
}

/// The first element: its tag, its content and what comes after it.
fn der(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&[tag, len], rest) = b.split_first_chunk::<2>()?;
    let (len, rest) = match len {
        0..=0x7f => (len as usize, rest),
        0x81..=0x83 => {
            let (n, rest) = rest.split_at_checked((len & 0x7f) as usize)?;
            (n.iter().fold(0, |a, b| a << 8 | *b as usize), rest)
        }
        _ => return None,
    };
    let (content, rest) = rest.split_at_checked(len)?;
    Some((tag, content, rest))
}

/// YYMMDDhhmmssZ (tag 23) or YYYYMMDDhhmmssZ (tag 24).
#[expect(clippy::arithmetic_side_effects, reason = "12 or 14 digits, so no number here has more than 12")]
fn time(tag: u8, text: &[u8]) -> Option<u64> {
    let digits = std::str::from_utf8(text).ok()?.strip_suffix('Z')?;
    if !digits.bytes().all(|b| b.is_ascii_digit()) || digits.len() != if tag == 24 { 14 } else { 12 } {
        return None;
    }
    let (year, rest) = digits.split_at_checked(digits.len() - 10)?;
    let year = match (tag, year.parse::<u64>().ok()?) {
        (24, y) => y,
        (_, y) if y < 50 => 2000 + y,
        (_, y) => 1900 + y,
    };
    let n = |i: usize| rest.get(i..i + 2)?.parse::<u64>().ok();
    let (month, day) = (n(0)?, n(2)?);
    if year < 1970 || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    // Days from 1970 of the civil calendar, the year starts in March
    let (y, m) = if month > 2 { (year, month - 3) } else { (year - 1, month + 9) };
    let days = y * 365 + y / 4 - y / 100 + y / 400 + (m * 153 + 2) / 5 + day - 1;
    Some(days.checked_sub(719_468)? * 86400 + n(4)? * 3600 + n(6)? * 60 + n(8)?)
}

/// Starts TLS on a connection. The certificate must be good for `host`,
/// whatever address the connection goes to.
pub(crate) fn connect(
    sock: &TcpStream,
    host: &str,
    roots: &Roots,
    until: Instant,
) -> Result<ClientConnection> {
    let host = host.split('%').next().unwrap_or(host).trim_end_matches('.');
    let name = ServerName::try_from(host.to_string()).map_err(|_| {
        Error::new("tls: either ServerName or InsecureSkipVerify must be specified in the tls.Config")
    })?;
    let mut tls = ClientConnection::new(roots.config(), name).map_err(|e| failure(&e, host))?;
    let mut sock = Timed { sock, until };
    while tls.is_handshaking() {
        match tls.complete_io(&mut sock) {
            Ok(_) => {}
            Err(e) => return Err(error(e, host)),
        }
    }
    Ok(tls)
}

/// Does the TLS handshake and nothing else.
pub fn handshake(sock: &TcpStream, host: &str, roots: &Roots, limit: base::Dur) -> Result<()> {
    connect(sock, host, roots, crate::io::until(limit)).map(|_| ())
}

/// An error of TLS in words that help who reads the log.
pub(crate) fn error(e: std::io::Error, host: &str) -> Error {
    match e.get_ref().and_then(|e| e.downcast_ref::<rustls::Error>()) {
        Some(e) => failure(e, host),
        None if e.kind() == std::io::ErrorKind::UnexpectedEof => Error::new("EOF"),
        None => e.into(),
    }
}

fn failure(e: &rustls::Error, host: &str) -> Error {
    use rustls::Error as E;
    use CertificateError as C;
    let failed = |why: String| Error::new(format!("tls: failed to verify certificate: x509: {why}"));
    match e {
        E::InvalidCertificate(c) => match c {
            C::UnknownIssuer => failed("certificate signed by unknown authority".into()),
            C::NotValidForNameContext { presented, .. } => failed(wrong_name(presented, host)),
            C::NotValidForName => failed(wrong_name(&[], host)),
            C::Expired | C::ExpiredContext { .. } | C::NotValidYet | C::NotValidYetContext { .. } => {
                let now = base::clock::now().utc("%Y-%m-%dT%H:%M:%SZ");
                failed(format!("certificate has expired or is not yet valid: current time {now} ({c})"))
            }
            c => failed(c.to_string()),
        },
        E::InvalidMessage(_) => Error::new("tls: first record does not look like a TLS handshake"),
        E::AlertReceived(a) => Error::new(format!("remote error: tls: {a:?}")),
        e => Error::new(format!("tls: {e}")),
    }
}

/// The names of the kind that `host` is. rustls writes them as
/// `DnsName("a.test")` and `IpAddress(192.0.2.1)`.
fn wrong_name(presented: &[String], host: &str) -> String {
    let address = host.parse::<std::net::IpAddr>().is_ok();
    let bare = |n: &String| {
        let (kind, name) = n.split_once('(')?;
        let name = name.trim_end_matches(')').trim_matches('"').to_string();
        (kind.starts_with("Ip") == address).then_some(name)
    };
    let names: Vec<String> = presented.iter().filter_map(bare).collect();
    match (names.is_empty(), address) {
        (true, true) => {
            format!("cannot validate certificate for {host} because it doesn't contain any IP SANs")
        }
        (true, false) => format!("certificate is not valid for any names, but wanted to match {host}"),
        _ => format!("certificate is valid for {}, not {host}", names.join(", ")),
    }
}

#[cfg(test)]
#[path = "tls_tests.rs"]
pub(crate) mod tests;
